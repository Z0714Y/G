package main

import (
  "archive/zip"
  "bytes"
  "crypto/sha256"
  "encoding/hex"
  "encoding/json"
  "errors"
  "fmt"
  "io"
  "net/http"
  "net/netip"
  "os"
  "os/exec"
  "path/filepath"
  "strings"
  "sync"
  "time"

  "github.com/maxmind/mmdbwriter"
  "github.com/oschwald/maxminddb-golang/v2"
)

type sourceResult struct {
  Name   string `json:"name"`
  Family string `json:"family"`
  Status string `json:"status"`
  Count  int    `json:"count"`
  Error  string `json:"error,omitempty"`
}

type databaseResult struct {
  Success bool   `json:"success"`
  Path    string `json:"path,omitempty"`
  SHA256  string `json:"sha256,omitempty"`
  Error   string `json:"error,omitempty"`
}

type buildResult struct {
  Trigger string         `json:"trigger"`
  CN      databaseResult `json:"cn"`
  ASN     databaseResult `json:"asn"`
  Sources []sourceResult `json:"sources"`
}

const maxSourceBytes = 64 * 1024 * 1024
const maxSourceRetries = 3
const maxSourceWorkers = 4

var client = &http.Client{Timeout: 45 * time.Second}

func main() {
  if err := run(); err != nil {
    fmt.Fprintln(os.Stderr, err)
    os.Exit(1)
  }
}

func run() error {
  // Build and validate CN and ASN databases independently.
  if err := os.MkdirAll("output", 0755); err != nil {
    return err
  }

  trigger := os.Getenv("GITHUB_EVENT_NAME")
  if trigger == "" {
    trigger = "manual"
  }

  result := buildResult{Trigger: trigger}
  var wg sync.WaitGroup
  wg.Add(2)
  go func() {
    defer wg.Done()
    result.CN = buildCN(&result.Sources)
  }()
  go func() {
    defer wg.Done()
    result.ASN = buildASN()
  }()
  wg.Wait()

  data, err := json.MarshalIndent(result, "", "  ")
  if err != nil {
    return err
  }
  if err := os.WriteFile("output/build.json", data, 0644); err != nil {
    return err
  }

  writeSummary(result)
  fmt.Printf("CN: %t, ASN: %t\n", result.CN.Success, result.ASN.Success)
  return nil
}

func buildCN(sources *[]sourceResult) databaseResult {
  fail := func(err error) databaseResult {
    return databaseResult{Error: err.Error()}
  }

  privateDir := filepath.Join("private", "Maxmind")
  countryMMDB := filepath.Join(privateDir, "Country.mmdb")
  countryCSV := filepath.Join(privateDir, "GeoLite2-Country-CSV.zip")

  if err := verifyFile(countryMMDB); err != nil {
    return fail(fmt.Errorf("Country.mmdb: %w", err))
  }
  if err := extractCountryCSV(countryCSV); err != nil {
    return fail(fmt.Errorf("Country CSV: %w", err))
  }
  if err := copyFile(countryMMDB, filepath.Join("output", "Country.mmdb")); err != nil {
    return fail(err)
  }
  if err := runTool("mmdbverify", "-file", filepath.Join("output", "Country.mmdb")); err != nil {
    return fail(fmt.Errorf("Country.mmdb validation: %w", err))
  }

  configData, err := os.ReadFile("config.json")
  if err != nil {
    return fail(err)
  }
  var config map[string]any
  if err := json.Unmarshal(configData, &config); err != nil {
    return fail(err)
  }

  inputs, ok := config["input"].([]any)
  if !ok {
    return fail(errors.New("config.json: input must be an array"))
  }

  validV4, validV6 := 0, 0
  sourceDir := filepath.Join("output", "sources")
  if err := os.MkdirAll(sourceDir, 0755); err != nil {
    return fail(err)
  }

  type fetchedSource struct {
    body []byte
    count int
    err error
  }
  fetched := make([]fetchedSource, len(inputs))
  reports := make([]sourceResult, len(inputs))
  reportSet := make([]bool, len(inputs))
  sem := make(chan struct{}, maxSourceWorkers)
  var sourceWG sync.WaitGroup

  for index, item := range inputs {
    entry, ok := item.(map[string]any)
    if !ok {
      return fail(fmt.Errorf("config input %d is invalid", index))
    }
    if entry["type"] != "text" {
      continue
    }

    args, ok := entry["args"].(map[string]any)
    if !ok {
      reports[index] = sourceResult{Name: fmt.Sprintf("source-%d", index+1), Status: "failed", Error: "missing args"}
      reportSet[index] = true
      continue
    }

    uri, _ := args["uri"].(string)
    name, _ := args["mark"].(string)
    family, _ := args["onlyIPType"].(string)
    if name == "" {
      name = uri
    }

    sourceWG.Add(1)
    go func(index int, uri, family string) {
      defer sourceWG.Done()
      sem <- struct{}{}
      defer func() { <-sem }()
      body, err := fetchText(uri)
      if err != nil {
        fetched[index].err = err
        return
      }
      count, err := validateRanges(body, family)
      fetched[index] = fetchedSource{body: body, count: count, err: err}
    }(index, uri, family)
  }
  sourceWG.Wait()

  filtered := make([]any, 0, len(inputs))
  for index, item := range inputs {
    entry := item.(map[string]any)
    if entry["type"] != "text" {
      filtered = append(filtered, item)
      continue
    }

    args, ok := entry["args"].(map[string]any)
    if !ok {
      if reportSet[index] {
        *sources = append(*sources, reports[index])
      }
      continue
    }

    name, _ := args["mark"].(string)
    uri, _ := args["uri"].(string)
    family, _ := args["onlyIPType"].(string)
    if name == "" {
      name = uri
    }

    result := fetched[index]
    if result.err != nil {
      *sources = append(*sources, sourceResult{Name: name, Family: family, Status: "skipped", Error: result.err.Error()})
      continue
    }

    localPath := filepath.Join(sourceDir, fmt.Sprintf("%02d.txt", index+1))
    if err := os.WriteFile(localPath, result.body, 0644); err != nil {
      *sources = append(*sources, sourceResult{Name: name, Family: family, Status: "skipped", Error: err.Error()})
      continue
    }
    args["uri"] = "./" + filepath.ToSlash(localPath)
    filtered = append(filtered, entry)
    *sources = append(*sources, sourceResult{Name: name, Family: family, Status: "success", Count: result.count})
    if family == "ipv4" {
      validV4++
    } else if family == "ipv6" {
      validV6++
    }
  }

  if validV4 == 0 || validV6 == 0 {
    return fail(fmt.Errorf("insufficient CN sources: IPv4 sources=%d, IPv6 sources=%d", validV4, validV6))
  }

  config["input"] = filtered
  outputConfig, ok := config["output"].([]any)
  if !ok || len(outputConfig) == 0 {
    return fail(errors.New("config.json: output must contain a conversion"))
  }
  tempConfig := filepath.Join("output", "config.json")
  tempData, err := json.MarshalIndent(config, "", "  ")
  if err != nil {
    return fail(err)
  }
  if err := os.WriteFile(tempConfig, tempData, 0644); err != nil {
    return fail(err)
  }

  if err := runTool("geoip", "convert", "-c", "./"+filepath.ToSlash(tempConfig)); err != nil {
    return fail(fmt.Errorf("CN conversion: %w", err))
  }

  outputPath := filepath.Join("output", "cn.mmdb")
  if err := normalizeMMDB(outputPath, countryMMDB); err != nil {
    return fail(fmt.Errorf("CN metadata normalization: %w", err))
  }
  if err := runTool("mmdbverify", "-file", outputPath); err != nil {
    return fail(fmt.Errorf("cn.mmdb validation: %w", err))
  }
  hash, err := hashFile(outputPath)
  if err != nil {
    return fail(err)
  }
  return databaseResult{Success: true, Path: outputPath, SHA256: hash}
}


func normalizeMMDB(path, sourcePath string) error {
  source, err := maxminddb.Open(sourcePath)
  if err != nil {
    return err
  }
  buildEpoch := int64(source.Metadata.BuildEpoch)
  source.Close()
  if buildEpoch <= 0 {
    return errors.New("source Country.mmdb has no valid build epoch")
  }

  tree, err := mmdbwriter.Load(path, mmdbwriter.Options{
    BuildEpoch: buildEpoch,
    IncludeReservedNetworks: true,
    RecordSize: 24,
  })
  if err != nil {
    return err
  }

  tempPath := path + ".tmp"
  file, err := os.Create(tempPath)
  if err != nil {
    return err
  }
  _, writeErr := tree.WriteTo(file)
  closeErr := file.Close()
  if writeErr != nil {
    os.Remove(tempPath)
    return writeErr
  }
  if closeErr != nil {
    os.Remove(tempPath)
    return closeErr
  }
  return os.Rename(tempPath, path)
}

func buildASN() databaseResult {
  source := filepath.Join("private", "Maxmind", "ASN.mmdb")
  target := filepath.Join("output", "asn.mmdb")
  if err := verifyFile(source); err != nil {
    return databaseResult{Error: fmt.Sprintf("ASN.mmdb: %v", err)}
  }
  if err := copyFile(source, target); err != nil {
    return databaseResult{Error: err.Error()}
  }
  if err := runTool("mmdbverify", "-file", target); err != nil {
    return databaseResult{Error: fmt.Sprintf("asn.mmdb validation: %v", err)}
  }
  hash, err := hashFile(target)
  if err != nil {
    return databaseResult{Error: err.Error()}
  }
  return databaseResult{Success: true, Path: target, SHA256: hash}
}

func extractCountryCSV(archivePath string) error {
  archive, err := zip.OpenReader(archivePath)
  if err != nil {
    return err
  }
  defer archive.Close()

  wanted := map[string]bool{
    "GeoLite2-Country-Locations-en.csv": false,
    "GeoLite2-Country-Blocks-IPv4.csv": false,
    "GeoLite2-Country-Blocks-IPv6.csv": false,
  }
  targetDir := filepath.Join("geolite2")
  if err := os.MkdirAll(targetDir, 0755); err != nil {
    return err
  }

  for _, file := range archive.File {
    base := filepath.Base(file.Name)
    if _, ok := wanted[base]; !ok {
      continue
    }
    reader, err := file.Open()
    if err != nil {
      return err
    }
    target, err := os.Create(filepath.Join(targetDir, base))
    if err != nil {
      reader.Close()
      return err
    }
    _, copyErr := io.Copy(target, io.LimitReader(reader, 256<<20))
    closeErr := target.Close()
    reader.Close()
    if copyErr != nil {
      return copyErr
    }
    if closeErr != nil {
      return closeErr
    }
    wanted[base] = true
  }

  for name, found := range wanted {
    if !found {
      return fmt.Errorf("missing %s in archive", name)
    }
    info, err := os.Stat(filepath.Join(targetDir, name))
    if err != nil || info.Size() < 100 {
      return fmt.Errorf("%s is missing or too small", name)
    }
  }
  return nil
}

func fetchText(uri string) ([]byte, error) {
  if !strings.HasPrefix(uri, "https://") {
    return nil, errors.New("source URL must use HTTPS")
  }
  var lastErr error
  for attempt := 1; attempt <= maxSourceRetries; attempt++ {
    request, err := http.NewRequest(http.MethodGet, uri, nil)
    if err != nil {
      return nil, err
    }
    request.Header.Set("User-Agent", "GeoDB/1.0")
    response, err := client.Do(request)
    if err != nil {
      lastErr = err
    } else {
      body, readErr := io.ReadAll(io.LimitReader(response.Body, maxSourceBytes+1))
      response.Body.Close()
      if readErr != nil {
        lastErr = readErr
      } else if len(body) > maxSourceBytes {
        lastErr = fmt.Errorf("source response exceeds the %d MiB limit", maxSourceBytes/(1<<20))
      } else if response.StatusCode >= 200 && response.StatusCode < 300 {
        trimmed := bytes.TrimSpace(body)
        lower := bytes.ToLower(trimmed)
        if len(trimmed) == 0 || bytes.HasPrefix(lower, []byte("<!doctype html")) || bytes.HasPrefix(lower, []byte("<html")) {
          return nil, errors.New("empty or HTML response")
        }
        return body, nil
      } else {
        lastErr = fmt.Errorf("HTTP %d", response.StatusCode)
        if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone {
          return nil, lastErr
        }
        if response.StatusCode == http.StatusTooManyRequests {
          retryAfter := response.Header.Get("Retry-After")
          delay := time.Duration(0)
          if seconds, parseErr := time.ParseDuration(retryAfter + "s"); parseErr == nil {
            delay = seconds
          } else if retryTime, timeErr := http.ParseTime(retryAfter); timeErr == nil {
            delay = time.Until(retryTime)
          }
          if delay > time.Minute {
            delay = time.Minute
          }
          if delay > 0 {
            time.Sleep(delay)
          }
        }
      }
    }
    if attempt < maxSourceRetries {
      time.Sleep(time.Duration(attempt*2) * time.Second)
    }
  }
  return nil, lastErr
}

// validateRanges rejects malformed or mismatched address families.
func validateRanges(data []byte, family string) (int, error) {
  if family != "ipv4" && family != "ipv6" {
    return 0, fmt.Errorf("unsupported IP family %q", family)
  }
  lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
  valid, invalid := 0, 0
  for _, line := range lines {
    line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
    if line == "" || strings.HasPrefix(line, "#") {
      continue
    }
    if index := strings.Index(line, "#"); index >= 0 {
      line = strings.TrimSpace(line[:index])
    }
    prefix, err := netip.ParsePrefix(line)
    if err != nil {
      address, addressErr := netip.ParseAddr(line)
      if addressErr != nil {
        invalid++
        continue
      }
      prefix = netip.PrefixFrom(address, address.BitLen())
    }
    if (family == "ipv4" && !prefix.Addr().Is4()) || (family == "ipv6" && !prefix.Addr().Is6()) {
      invalid++
      continue
    }
    valid++
  }
  if valid == 0 {
    return 0, fmt.Errorf("no valid %s ranges", family)
  }
  if invalid > 3 && invalid*20 > valid {
    return 0, fmt.Errorf("too many invalid lines: %d valid, %d invalid", valid, invalid)
  }
  return valid, nil
}

func verifyFile(path string) error {
  info, err := os.Stat(path)
  if err != nil {
    return err
  }
  if !info.Mode().IsRegular() || info.Size() < 1024 {
    return errors.New("file is missing, not regular, or too small")
  }
  return nil
}

func copyFile(source, target string) error {
  input, err := os.Open(source)
  if err != nil {
    return err
  }
  defer input.Close()
  if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
    return err
  }
  output, err := os.Create(target)
  if err != nil {
    return err
  }
  _, copyErr := io.Copy(output, input)
  closeErr := output.Close()
  if copyErr != nil {
    return copyErr
  }
  return closeErr
}

func hashFile(path string) (string, error) {
  file, err := os.Open(path)
  if err != nil {
    return "", err
  }
  defer file.Close()
  hash := sha256.New()
  if _, err := io.Copy(hash, file); err != nil {
    return "", err
  }
  return hex.EncodeToString(hash.Sum(nil)), nil
}

func runTool(name string, args ...string) error {
  commandArgs := append([]string{"tool", name}, args...)
  command := exec.Command("go", commandArgs...)
  command.Stdout = os.Stdout
  command.Stderr = os.Stderr
  return command.Run()
}

func writeSummary(result buildResult) {
  path := os.Getenv("GITHUB_STEP_SUMMARY")
  if path == "" {
    return
  }
  file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
  if err != nil {
    return
  }
  defer file.Close()

  status := "Success"
  if !result.CN.Success && !result.ASN.Success {
    status = "Failed"
  } else if !result.CN.Success || !result.ASN.Success {
    status = "Partial Success"
  }
  fmt.Fprintf(file, "## GeoDB build\n\nStatus: %s\nTrigger: `%s`\n\n", status, result.Trigger)
  writeDatabaseSummary(file, "cn.mmdb", result.CN)
  writeDatabaseSummary(file, "asn.mmdb", result.ASN)
  successful, skipped := 0, 0
  for _, source := range result.Sources {
    if source.Status == "success" {
      successful++
    } else {
      skipped++
    }
  }
  fmt.Fprintf(file, "\nCN sources: %d successful, %d skipped\n", successful, skipped)
  fmt.Fprintln(file, "\n### CN sources")
  for _, source := range result.Sources {
    fmt.Fprintf(file, "- %s (%s): %s, ranges: %d", source.Name, source.Family, source.Status, source.Count)
    if source.Error != "" {
      fmt.Fprintf(file, " — %s", source.Error)
    }
    fmt.Fprintln(file)
  }
}

func writeDatabaseSummary(file *os.File, name string, result databaseResult) {
  status := "Failed"
  if result.Success {
    status = "Success"
  }
  fmt.Fprintf(file, "- **%s**: %s", name, status)
  if result.SHA256 != "" {
    fmt.Fprintf(file, " — SHA-256: `%s`", result.SHA256)
  }
  if result.Error != "" {
    fmt.Fprintf(file, " — %s", result.Error)
  }
  fmt.Fprintln(file)
}

