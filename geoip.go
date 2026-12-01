// geoip.go builds, validates, and publishes customized CN and ASN MaxMind databases.
package main

import (
  "archive/zip"
  "bytes"
  "crypto/sha256"
  "encoding/base64"
  "encoding/csv"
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
  "regexp"
  "strconv"
  "strings"
  "sync"
  "time"

  "github.com/maxmind/mmdbwriter"
  "github.com/maxmind/mmdbwriter/mmdbtype"
  "github.com/oschwald/geoip2-golang/v2"
  "github.com/oschwald/maxminddb-golang/v2"
  "go4.org/netipx"
)

// --- 构建结果与报告数据结构 ---
type sourceResult struct {
  Name    string `json:"name"`
  Family  string `json:"family"`
  Status  string `json:"status"`
  Count   int    `json:"valid"`
  Unique  int    `json:"normalized_prefixes"`
  Invalid       int    `json:"invalid"`
  Duplicates    int    `json:"same_source_duplicates"`
  CrossDup      int    `json:"cross_source_duplicates"`
  Overlap       int    `json:"overlapping_prefixes"`
  Error         string `json:"error,omitempty"`
}

type rangeStats struct {
  Valid      int
  Unique     int
  Invalid    int
  Duplicates int
  CrossDup   int
  Overlap    int
  Prefixes   []netip.Prefix
}

type cnBuildStats struct {
  MaxMindIPv4          int   `json:"maxmind_ipv4"`
  MaxMindIPv6          int   `json:"maxmind_ipv6"`
  InputIPv4            int   `json:"input_ipv4"`
  InputIPv6            int   `json:"input_ipv6"`
  MergedIPv4           int   `json:"merged_ipv4"`
  MergedIPv6           int   `json:"merged_ipv6"`
  CrossDuplicateIPv4   int   `json:"cross_duplicate_ipv4"`
  CrossDuplicateIPv6   int   `json:"cross_duplicate_ipv6"`
  OverlapIPv4          int   `json:"overlap_ipv4"`
  OverlapIPv6          int   `json:"overlap_ipv6"`
  AggregationIPv4      int   `json:"aggregation_reduction_ipv4"`
  AggregationIPv6      int   `json:"aggregation_reduction_ipv6"`
  PrivateOverlapIPv4   int   `json:"private_overlap_ipv4"`
  PrivateOverlapIPv6   int   `json:"private_overlap_ipv6"`
  PrivateIPv4          int   `json:"private_ipv4"`
  PrivateIPv6          int   `json:"private_ipv6"`
  FinalIPv4            int   `json:"final_ipv4"`
  FinalIPv6            int   `json:"final_ipv6"`
}

type databaseResult struct {
  Success bool          `json:"success"`
  Path    string        `json:"path,omitempty"`
  SHA256  string        `json:"sha256,omitempty"`
  Error   string        `json:"error,omitempty"`
  Stats   *cnBuildStats `json:"stats,omitempty"`
  Size    int64         `json:"size_bytes,omitempty"`
}

type buildResult struct {
  Trigger string         `json:"trigger"`
  CN      databaseResult `json:"cn"`
  ASN     databaseResult `json:"asn"`
  Sources []sourceResult `json:"sources"`
}

// --- 全局限制与公共客户端 ---
const maxSourceBytes = 64 * 1024 * 1024
const maxSourceRetries = 3
const maxSourceWorkers = 4

var client = &http.Client{Timeout: 45 * time.Second}

// --- 程序入口与整体流程调度 ---
func main() {
  if err := run(); err != nil {
    fmt.Fprintln(os.Stderr, err)
    os.Exit(1)
  }
}

// run coordinates toolchain maintenance, independent database builds, reporting, and publication.
func run() error {
  // Build and validate CN and ASN databases independently.
  if err := os.MkdirAll("output", 0755); err != nil {
    return err
  }
  if os.Getenv("GITHUB_ACTIONS") == "true" && os.Getenv("GEODB_SKIP_TOOLCHAIN") != "true" {
    if err := updateToolchain(); err != nil {
      return err
    }
    if err := runCommand("go", "build", "-o", "output/geodb-runner", "."); err != nil {
      return err
    }
    command := exec.Command("./output/geodb-runner")
    command.Env = append(os.Environ(), "GEODB_SKIP_TOOLCHAIN=true")
    command.Stdout = os.Stdout
    command.Stderr = os.Stderr
    return command.Run()
  }

  trigger := os.Getenv("GITHUB_EVENT_NAME")
  if trigger == "" {
    trigger = "manual"
  }

  result := buildResult{Trigger: trigger}
  // CN and ASN do not depend on each other; one successful build is enough to continue publication.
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

  if !result.CN.Success && !result.ASN.Success {
    return errors.New("both database builds failed")
  }
  if os.Getenv("GITHUB_ACTIONS") == "true" {
    if err := publishDatabases(result); err != nil {
      return fmt.Errorf("publication: %w", err)
    }
  }
  return nil
}

// --- CN 数据构建：数据源获取、筛选与转换 ---
// buildCN combines enabled CN sources, calculates range statistics, and validates the resulting MMDB.
func buildCN(sources *[]sourceResult) databaseResult {
  stats := new(cnBuildStats)
  fail := func(err error) databaseResult { return databaseResult{Error: err.Error(), Stats:stats} }
  privateDir := filepath.Join("private", "Maxmind")
  countryMMDB := filepath.Join(privateDir, "Country.mmdb")
  if err := verifyFile(countryMMDB); err != nil { return fail(err) }

  data, err := os.ReadFile("config.json")
  if err != nil { return fail(err) }
  var config map[string]any
  if err := json.Unmarshal(data, &config); err != nil { return fail(err) }
  inputs, ok := config["input"].([]any)
  if !ok { return fail(errors.New("config.json: input must be an array")) }
  paths := [3]string{
    "geolite2/GeoLite2-Country-Locations-en.csv",
    "geolite2/GeoLite2-Country-Blocks-IPv4.csv",
    "geolite2/GeoLite2-Country-Blocks-IPv6.csv",
  }
  texts := make([]map[string]any, 0, len(inputs))
  hasCSV, hasPrivate := false, false
  for i, raw := range inputs {
    entry, ok := raw.(map[string]any)
    if !ok { return fail(fmt.Errorf("config input %d is invalid", i)) }
    enabled, ok := entry["enabled"].(bool)
    if !ok { return fail(fmt.Errorf("config input %d: enabled must be a boolean", i)) }
    if !enabled {
      args, _ := entry["args"].(map[string]any)
      switch entry["type"] {
      case "text":
        name, _ := args["mark"].(string)
        family, _ := args["onlyIPType"].(string)
        *sources = append(*sources, sourceResult{Name:name, Family:family, Status:"disabled"})
      case "maxmindGeoLite2CountryCSV":
        *sources = append(*sources,
          sourceResult{Name:"MaxMind GeoLite2", Family:"ipv4", Status:"disabled"},
          sourceResult{Name:"MaxMind GeoLite2", Family:"ipv6", Status:"disabled"},
        )
      case "private":
        *sources = append(*sources, sourceResult{Name:"PRIVATE", Family:"all", Status:"disabled"})
      default:
        return fail(fmt.Errorf("unsupported config input type %q", entry["type"]))
      }
      continue
    }
    args, _ := entry["args"].(map[string]any)
    switch entry["type"] {
    case "maxmindGeoLite2CountryCSV":
      if entry["action"] != "add" { return fail(errors.New("MaxMind CSV input action must be add")) }
      hasCSV = true
      for n, key := range []string{"country", "ipv4", "ipv6"} {
        if value, ok := args[key].(string); ok && value != "" { paths[n] = value }
      }
    case "text":
      if entry["action"] != "add" { return fail(errors.New("text input action must be add")) }
      texts = append(texts, entry)
    case "private":
      if entry["action"] != "add" { return fail(errors.New("private input action must be add")) }
      hasPrivate = true
    default:
      return fail(fmt.Errorf("unsupported config input type %q", entry["type"]))
    }
  }
  if !hasCSV && len(texts) == 0 {
    return fail(errors.New("config.json has no enabled CN data sources"))
  }
  if hasCSV {
    if err := extractCountryCSV(filepath.Join(privateDir, "GeoLite2-Country-CSV.zip")); err != nil {
      return fail(fmt.Errorf("Country CSV: %w", err))
    }
  }
  output, err := countryOutputConfig(config)
  if err != nil { return fail(err) }

  builder := new(netipx.IPSetBuilder)
  hasIPv4, hasIPv6 := false, false
  prior4, prior6 := make([]netip.Prefix, 0), make([]netip.Prefix, 0)
  sourceUnique4, sourceUnique6 := 0, 0
  if hasCSV {
    count4, count6, unique4, unique6, err := addMaxMindCN(paths, builder)
    if err != nil { return fail(fmt.Errorf("MaxMind CN CSV: %w", err)) }
    stats.MaxMindIPv4, stats.MaxMindIPv6 = count4, count6
    stats.InputIPv4 += count4
    stats.InputIPv6 += count6
    hasIPv4, hasIPv6 = count4 > 0, count6 > 0
    maxSet, setErr := builder.IPSet()
    if setErr != nil { return fail(setErr) }
    for _, prefix := range maxSet.Prefixes() {
      if prefix.Addr().Is4() { prior4 = append(prior4, prefix) } else { prior6 = append(prior6, prefix) }
    }
    sourceUnique4 += unique4
    sourceUnique6 += unique6
    *sources = append(*sources,
      sourceResult{Name:"MaxMind GeoLite2", Family:"ipv4", Status:"success", Count:count4, Unique:unique4},
      sourceResult{Name:"MaxMind GeoLite2", Family:"ipv6", Status:"success", Count:count6, Unique:unique6},
    )
  }

  type fetchedSource struct { body []byte; err error }
  // Fetch sources concurrently, but cap parallel requests to avoid exhausting network resources.
  fetched := make([]fetchedSource, len(texts))
  sem := make(chan struct{}, maxSourceWorkers)
  var wg sync.WaitGroup
  for i, entry := range texts {
    args, _ := entry["args"].(map[string]any)
    uri, _ := args["uri"].(string)
    wg.Add(1)
    go func(i int, uri string) {
      defer wg.Done()
      sem <- struct{}{}
      defer func(){ <-sem }()
      fetched[i].body, fetched[i].err = fetchText(uri)
    }(i, uri)
  }
  wg.Wait()

  for i, entry := range texts {
    args, _ := entry["args"].(map[string]any)
    name, family := fmt.Sprintf("source-%d", i+1), ""
    if value, ok := args["mark"].(string); ok && value != "" { name = value }
    family, _ = args["onlyIPType"].(string)
    // A failed optional source is recorded and skipped; other sources remain usable.
    if fetched[i].err != nil {
      *sources = append(*sources, sourceResult{Name:name, Family:family, Status:"skipped", Error:fetched[i].err.Error()})
      continue
    }
    parsed, err := addTextRanges(builder, fetched[i].body, family)
    if err == nil {
      previous := prior4
      if family == "ipv6" { previous = prior6 }
      parsed.CrossDup, parsed.Overlap = compareSourcePrefixes(parsed.Prefixes, previous)
      if family == "ipv4" {
        stats.CrossDuplicateIPv4 += parsed.CrossDup
        stats.OverlapIPv4 += parsed.Overlap
        sourceUnique4 += parsed.Unique
        prior4 = append(prior4, parsed.Prefixes...)
      } else {
        stats.CrossDuplicateIPv6 += parsed.CrossDup
        stats.OverlapIPv6 += parsed.Overlap
        sourceUnique6 += parsed.Unique
        prior6 = append(prior6, parsed.Prefixes...)
      }
    }
    if err != nil {
      *sources = append(*sources, sourceResult{Name:name, Family:family, Status:"skipped", Count:parsed.Valid, Unique:parsed.Unique, Invalid:parsed.Invalid, Error:err.Error()})
      continue
    }
    *sources = append(*sources, sourceResult{Name:name, Family:family, Status:"success", Count:parsed.Valid, Unique:parsed.Unique, Invalid:parsed.Invalid, Duplicates:parsed.Duplicates, CrossDup:parsed.CrossDup, Overlap:parsed.Overlap})
    if family == "ipv4" {
      hasIPv4 = true
      stats.InputIPv4 += parsed.Valid
    } else if family == "ipv6" {
      hasIPv6 = true
      stats.InputIPv6 += parsed.Valid
    }
  }
  if !hasIPv4 || !hasIPv6 { return fail(fmt.Errorf("insufficient CN sources: IPv4=%t, IPv6=%t", hasIPv4, hasIPv6)) }

  var errStats error
  *stats, errStats = collectCNStatsWithPrivate(builder, stats, hasPrivate)
  stats.AggregationIPv4 = maxInt(0, sourceUnique4-stats.MergedIPv4-stats.CrossDuplicateIPv4)
  stats.AggregationIPv6 = maxInt(0, sourceUnique6-stats.MergedIPv6-stats.CrossDuplicateIPv6)
  if errStats != nil { return fail(fmt.Errorf("CN range statistics: %w", errStats)) }
  outputPath := filepath.Join(output.OutputDir, output.OutputName)
  if err := buildCountryMMDBWithPrivate(countryMMDB, outputPath, builder, hasPrivate); err != nil { return fail(fmt.Errorf("CN conversion: %w", err)) }
  if err := validateCountryMMDBWithPrivate(outputPath, hasPrivate); err != nil { return fail(fmt.Errorf("cn.mmdb validation: %w", err)) }
  info, err := os.Stat(outputPath)
  if err != nil { return fail(err) }
  hash, err := hashFile(outputPath)
  if err != nil { return fail(err) }
  return databaseResult{Success:true, Path:outputPath, SHA256:hash, Stats:stats, Size:info.Size()}
}

type countryOutput struct { OutputDir, OutputName string }

// countryOutputConfig restricts configurable output to the repository's expected output/cn.mmdb path.
func countryOutputConfig(config map[string]any) (countryOutput, error) {
  outputs, ok := config["output"].([]any)
  if !ok || len(outputs) != 1 { return countryOutput{}, errors.New("config.json: exactly one output is required") }
  entry, ok := outputs[0].(map[string]any)
  if !ok || entry["type"] != "maxmindMMDB" || entry["action"] != "output" { return countryOutput{}, errors.New("config.json: output must be maxmindMMDB") }
  args, ok := entry["args"].(map[string]any)
  if !ok { return countryOutput{}, errors.New("config.json: output args are required") }
  dir, _ := args["outputDir"].(string)
  name, _ := args["outputName"].(string)
  if dir == "" { dir = "./output" }
  if name == "" { name = "cn.mmdb" }
  if filepath.Clean(dir) != "output" || name != "cn.mmdb" { return countryOutput{}, errors.New("config.json: output must target output/cn.mmdb") }
  return countryOutput{OutputDir:dir, OutputName:name}, nil
}

// --- MaxMind CSV 与 IP 网段解析 ---
// addMaxMindCN maps location IDs to country codes, then adds only CN IPv4 and IPv6 blocks.
func addMaxMindCN(paths [3]string, builder *netipx.IPSetBuilder) (int, int, int, int, error) {
  file, err := os.Open(paths[0])
  if err != nil { return 0, 0, 0, 0, err }
  reader := csv.NewReader(file)
  reader.FieldsPerRecord = -1
  if _, err := reader.Read(); err != nil { file.Close(); return 0, 0, 0, 0, err }
  countries := map[string]string{}
  for {
    row, err := reader.Read()
    if err == io.EOF { break }
    if err != nil { file.Close(); return 0, 0, 0, 0, err }
    if len(row) < 5 { file.Close(); return 0, 0, 0, 0, errors.New("invalid locations CSV row") }
    id, code := strings.TrimSpace(row[0]), strings.ToUpper(strings.TrimSpace(row[4]))
    if id != "" && code != "" { countries[id] = code }
  }
  if err := file.Close(); err != nil { return 0, 0, 0, 0, err }
  if len(countries) == 0 { return 0, 0, 0, 0, errors.New("empty country locations") }
  builder4, builder6 := new(netipx.IPSetBuilder), new(netipx.IPSetBuilder)
  count4, err := addMaxMindBlocks(paths[1], "ipv4", countries, builder4)
  if err != nil { return count4, 0, 0, 0, err }
  count6, err := addMaxMindBlocks(paths[2], "ipv6", countries, builder6)
  if err != nil { return count4, count6, 0, 0, err }
  if count4+count6 == 0 { return 0, 0, 0, 0, errors.New("no CN ranges in MaxMind CSV") }
  set4, err := builder4.IPSet()
  if err != nil { return count4, count6, 0, 0, err }
  set6, err := builder6.IPSet()
  if err != nil { return count4, count6, 0, 0, err }
  builder.AddSet(set4)
  builder.AddSet(set6)
  return count4, count6, len(set4.Prefixes()), len(set6.Prefixes()), nil
}

func addMaxMindBlocks(path, family string, countries map[string]string, builder *netipx.IPSetBuilder) (int, error) {
  file, err := os.Open(path)
  if err != nil { return 0, err }
  defer file.Close()
  reader := csv.NewReader(file)
  reader.FieldsPerRecord = -1
  if _, err := reader.Read(); err != nil { return 0, err }
  count := 0
  for {
    row, err := reader.Read()
    if err == io.EOF { break }
    if err != nil { return count, err }
    if len(row) < 4 { return count, errors.New("invalid blocks CSV row") }
    code := ""
    for _, id := range row[1:4] { if value := countries[strings.TrimSpace(id)]; value != "" { code = value; break } }
    if code != "CN" { continue }
    prefix, err := parsePrefix(row[0])
    if err != nil { return count, fmt.Errorf("invalid %s prefix %q: %w", family, row[0], err) }
    if family == "ipv4" && !prefix.Addr().Is4() || family == "ipv6" && !prefix.Addr().Is6() { return count, fmt.Errorf("unexpected address family: %s", prefix) }
    builder.AddPrefix(prefix)
    count++
  }
  return count, nil
}

// addTextRanges parses one text source and records invalid, duplicate, and normalized prefixes.
func addTextRanges(builder *netipx.IPSetBuilder, data []byte, family string) (rangeStats, error) {
  if family != "ipv4" && family != "ipv6" {
    return rangeStats{}, fmt.Errorf("unsupported IP family %q", family)
  }
  source := new(netipx.IPSetBuilder)
  stats := rangeStats{}
  seen := make(map[netip.Prefix]struct{})
  lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
  for _, line := range lines {
    line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
    if line == "" || strings.HasPrefix(line, "#") {
      continue
    }
    prefix, err := parsePrefix(line)
    if err != nil {
      stats.Invalid++
      continue
    }
    if family == "ipv4" && !prefix.Addr().Is4() || family == "ipv6" && !prefix.Addr().Is6() {
      stats.Invalid++
      continue
    }
    if _, exists := seen[prefix]; exists { stats.Duplicates++ } else { seen[prefix] = struct{}{} }
    source.AddPrefix(prefix)
    stats.Valid++
  }
  if stats.Valid == 0 {
    return stats, fmt.Errorf("no valid %s ranges", family)
  }
  set, err := source.IPSet()
  if err != nil {
    return stats, err
  }
  stats.Prefixes = set.Prefixes()
  stats.Unique = len(stats.Prefixes)
  if stats.Invalid > 3 && stats.Invalid*20 > stats.Valid {
    return stats, fmt.Errorf("too many invalid lines: %d valid, %d invalid", stats.Valid, stats.Invalid)
  }
  builder.AddSet(set)
  return stats, nil
}

func compareSourcePrefixes(current, previous []netip.Prefix) (int, int) {
  exact, overlap := 0, 0
  for _, prefix := range current {
    foundExact, foundOverlap := false, false
    for _, old := range previous {
      if !prefixOverlaps(prefix, old) { continue }
      if prefix == old { foundExact = true } else { foundOverlap = true }
    }
    if foundExact { exact++ } else if foundOverlap { overlap++ }
  }
  return exact, overlap
}

func maxInt(a, b int) int {
  if a > b { return a }
  return b
}

// parsePrefix accepts CIDRs or single IPs, normalizes mapped IPv4, and masks host bits.
func parsePrefix(line string) (netip.Prefix, error) {
  line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
  if i := strings.Index(line, "#"); i >= 0 { line = strings.TrimSpace(line[:i]) }
  if line == "" { return netip.Prefix{}, errors.New("empty prefix") }
  prefix, err := netip.ParsePrefix(line)
  if err != nil {
    address, addressErr := netip.ParseAddr(line)
    if addressErr != nil { return netip.Prefix{}, err }
    prefix = netip.PrefixFrom(address, address.BitLen())
  }
  // Convert IPv4-mapped IPv6 notation to native IPv4 so equivalent ranges deduplicate consistently.
  if prefix.Addr().Is4In6() {
    if prefix.Bits() < 96 { return netip.Prefix{}, errors.New("invalid IPv4-mapped prefix") }
    prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
  }
  return prefix.Masked(), nil
}

func collectCNStats(builder *netipx.IPSetBuilder, stats *cnBuildStats) (cnBuildStats, error) {
  return collectCNStatsWithPrivate(builder, stats, true)
}

// collectCNStatsWithPrivate measures merged ranges and optionally removes private/reserved ranges before final counts.
func collectCNStatsWithPrivate(builder *netipx.IPSetBuilder, stats *cnBuildStats, includePrivate bool) (cnBuildStats, error) {
  merged, err := builder.IPSet()
  if err != nil { return *stats, err }
  merged4, merged6 := countPrefixFamilies(merged.Prefixes())
  stats.MergedIPv4, stats.MergedIPv6 = merged4, merged6

  if includePrivate {
    private, err := privateIPSet()
    if err != nil { return *stats, err }
    privatePrefixes := private.Prefixes()
    stats.PrivateIPv4, stats.PrivateIPv6 = countPrefixFamilies(privatePrefixes)
    for _, prefix := range merged.Prefixes() {
      for _, reserved := range privatePrefixes {
        if prefixOverlaps(prefix, reserved) {
          if prefix.Addr().Is4() { stats.PrivateOverlapIPv4++ } else { stats.PrivateOverlapIPv6++ }
          break
        }
      }
    }
    builder.RemoveSet(private)
  }
  final, err := builder.IPSet()
  if err != nil { return *stats, err }
  stats.FinalIPv4, stats.FinalIPv6 = countPrefixFamilies(final.Prefixes())
  return *stats, nil
}

func privateIPSet() (*netipx.IPSet, error) {
  builder := new(netipx.IPSetBuilder)
  for _, value := range privateCIDRs {
    prefix, err := netip.ParsePrefix(value)
    if err != nil { return nil, err }
    builder.AddPrefix(prefix)
  }
  return builder.IPSet()
}

func countPrefixFamilies(prefixes []netip.Prefix) (int, int) {
  ipv4, ipv6 := 0, 0
  for _, prefix := range prefixes {
    if prefix.Addr().Is4() { ipv4++ } else { ipv6++ }
  }
  return ipv4, ipv6
}

func prefixOverlaps(a, b netip.Prefix) bool {
  return a.Contains(b.Addr()) || b.Contains(a.Addr())
}

// --- CN MMDB 写入与校验 ---
func buildCountryMMDB(sourcePath, outputPath string, cnBuilder *netipx.IPSetBuilder) error {
  return buildCountryMMDBWithPrivate(sourcePath, outputPath, cnBuilder, true)
}

// buildCountryMMDBWithPrivate copies the source database structure and replaces its network tree with the prepared CN ranges.
func buildCountryMMDBWithPrivate(sourcePath, outputPath string, cnBuilder *netipx.IPSetBuilder, includePrivate bool) error {
  source, err := maxminddb.Open(sourcePath)
  if err != nil { return err }
  defer source.Close()
  if err := source.Verify(); err != nil { return err }
  if source.Metadata.DatabaseType != "GeoLite2-Country" {
    return fmt.Errorf("unexpected source database type %q", source.Metadata.DatabaseType)
  }
  epoch := int64(source.Metadata.BuildEpoch)
  if epoch <= 0 { return errors.New("Country.mmdb has invalid build epoch") }
  record, err := findCNRecord(source)
  if err != nil { return err }

  privateSet, err := privateIPSet()
  if err != nil { return err }
  if includePrivate { cnBuilder.RemoveSet(privateSet) }
  cnSet, err := cnBuilder.IPSet()
  if err != nil { return err }
  cnPrefixes := cnSet.Prefixes()
  if len(cnPrefixes) == 0 { return errors.New("no CN prefixes remain after private exclusions") }

  writer, err := mmdbwriter.New(mmdbwriter.Options{
    DatabaseType:"GeoLite2-Country",
    Description:map[string]string{"en":"Customized GeoLite2 Country database"},
    Languages:[]string{"de","en","es","fr","ja","pt-BR","ru","zh-CN"},
    BuildEpoch:epoch,
    RecordSize:24,
    IncludeReservedNetworks:true,
  })
  if err != nil { return err }
  for _, prefix := range cnPrefixes {
    if err := writer.Insert(netipx.PrefixIPNet(prefix), record); err != nil { return err }
  }
  if includePrivate {
    privateRecord := mmdbtype.Map{"country":mmdbtype.Map{"iso_code":mmdbtype.String("PRIVATE")}}
    for _, prefix := range privateSet.Prefixes() {
      if err := writer.Insert(netipx.PrefixIPNet(prefix), privateRecord); err != nil { return err }
    }
  }
  if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil { return err }
  temp := outputPath + ".tmp"
  file, err := os.Create(temp)
  if err != nil { return err }
  _, writeErr := writer.WriteTo(file)
  closeErr := file.Close()
  if writeErr != nil { os.Remove(temp); return writeErr }
  if closeErr != nil { os.Remove(temp); return closeErr }
  return os.Rename(temp, outputPath)
}

func findCNRecord(source *maxminddb.Reader) (mmdbtype.Map, error) {
  for network := range source.Networks() {
    var record geoip2.Country
    if err := network.Decode(&record); err != nil { return nil, err }
    country := record.Country
    if country.ISOCode == "" { country = record.RegisteredCountry }
    if country.ISOCode == "" && record.RepresentedCountry.ISOCode != "" {
      country = geoip2.CountryRecord{
        Names:record.RepresentedCountry.Names,
        ISOCode:record.RepresentedCountry.ISOCode,
        GeoNameID:record.RepresentedCountry.GeoNameID,
        IsInEuropeanUnion:record.RepresentedCountry.IsInEuropeanUnion,
      }
    }
    if !strings.EqualFold(strings.TrimSpace(country.ISOCode), "CN") { continue }
    return mmdbtype.Map{
      "continent":mmdbtype.Map{
        "names":maxMindNames(record.Continent.Names),
        "code":mmdbtype.String(record.Continent.Code),
        "geoname_id":mmdbtype.Uint32(uint32(record.Continent.GeoNameID)),
      },
      "country":countryRecord(country),
      "registered_country":countryRecord(record.RegisteredCountry),
      "represented_country":representedCountryRecord(record.RepresentedCountry),
    }, nil
  }
  return nil, errors.New("Country.mmdb contains no CN record")
}

func countryRecord(country geoip2.CountryRecord) mmdbtype.Map {
  return mmdbtype.Map{
    "names":maxMindNames(country.Names),
    "iso_code":mmdbtype.String(country.ISOCode),
    "geoname_id":mmdbtype.Uint32(uint32(country.GeoNameID)),
    "is_in_european_union":mmdbtype.Bool(country.IsInEuropeanUnion),
  }
}

func representedCountryRecord(country geoip2.RepresentedCountry) mmdbtype.Map {
  record := countryRecord(geoip2.CountryRecord{
    Names:country.Names,
    ISOCode:country.ISOCode,
    GeoNameID:country.GeoNameID,
    IsInEuropeanUnion:country.IsInEuropeanUnion,
  })
  record["type"] = mmdbtype.String(country.Type)
  return record
}

func maxMindNames(names geoip2.Names) mmdbtype.Map {
  return mmdbtype.Map{
    "de":mmdbtype.String(names.German),
    "en":mmdbtype.String(names.English),
    "es":mmdbtype.String(names.Spanish),
    "fr":mmdbtype.String(names.French),
    "ja":mmdbtype.String(names.Japanese),
    "pt-BR":mmdbtype.String(names.BrazilianPortuguese),
    "ru":mmdbtype.String(names.Russian),
    "zh-CN":mmdbtype.String(names.SimplifiedChinese),
  }
}

var privateCIDRs = []string{
  "0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8",
  "169.254.0.0/16","172.16.0.0/12","192.0.0.0/24","192.0.2.0/24",
  "192.31.196.0/24","192.52.193.0/24","192.88.99.0/24","192.168.0.0/16",
  "198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/4",
  "240.0.0.0/4","255.255.255.255/32","::/127","64:ff9b::/96",
  "64:ff9b:1::/48","100::/64","2001::/23","2001:db8::/32",
  "2620:4f:8000::/48","3fff::/20","5f00::/16","fc00::/7","fe80::/10","ff00::/8",
}

func validateCountryMMDB(path string) error {
  return validateCountryMMDBWithPrivate(path, true)
}

// validateCountryMMDBWithPrivate checks database readability, required country records, and private-range policy.
func validateCountryMMDBWithPrivate(path string, includePrivate bool) error {
  reader, err := maxminddb.Open(path)
  if err != nil { return err }
  defer reader.Close()
  if err := reader.Verify(); err != nil { return err }
  if reader.Metadata.DatabaseType != "GeoLite2-Country" || reader.Metadata.BuildEpoch <= 0 {
    return errors.New("CN MMDB metadata is invalid")
  }
  hasCN, hasPrivate := false, false
  for network := range reader.Networks() {
    var record geoip2.Country
    if err := network.Decode(&record); err != nil { return err }
    code := strings.ToUpper(record.Country.ISOCode)
    switch code {
    case "CN":
      hasCN = true
    case "PRIVATE":
      hasPrivate = true
    default:
      return fmt.Errorf("unexpected country code %q in CN MMDB", code)
    }
  }
  if !hasCN || includePrivate && !hasPrivate || !includePrivate && hasPrivate {
    return fmt.Errorf("CN MMDB records are incomplete: CN=%t, PRIVATE=%t, expected PRIVATE=%t", hasCN, hasPrivate, includePrivate)
  }
  return nil
}

func validateMMDB(path string) error {
  reader, err := maxminddb.Open(path)
  if err != nil { return err }
  defer reader.Close()
  if err := reader.Verify(); err != nil { return err }
  if reader.Metadata.DatabaseType != "GeoLite2-ASN" || reader.Metadata.BuildEpoch <= 0 {
    return errors.New("ASN MMDB metadata is invalid")
  }
  count := 0
  for network := range reader.Networks() {
    var record geoip2.ASN
    if err := network.Decode(&record); err != nil {
      return fmt.Errorf("decode ASN network %s: %w", network.Prefix(), err)
    }
    if record.AutonomousSystemNumber == 0 {
      return fmt.Errorf("ASN network %s has no autonomous system number", network.Prefix())
    }
    count++
  }
  if count == 0 {
    return errors.New("MMDB contains no networks")
  }
  return nil
}

// --- ASN 数据构建与校验 ---
// buildASN downloads, verifies, and validates the ASN database independently of the CN build.
func buildASN() databaseResult {
  source := filepath.Join("private", "Maxmind", "ASN.mmdb")
  target := filepath.Join("output", "asn.mmdb")
  if err := verifyFile(source); err != nil {
    return databaseResult{Error: fmt.Sprintf("ASN.mmdb: %v", err)}
  }
  if err := copyFile(source, target); err != nil {
    return databaseResult{Error: err.Error()}
  }
  if err := validateMMDB(target); err != nil {
    return databaseResult{Error: fmt.Sprintf("asn.mmdb validation: %v", err)}
  }
  info, err := os.Stat(target)
  if err != nil {
    return databaseResult{Error: err.Error()}
  }
  hash, err := hashFile(target)
  if err != nil {
    return databaseResult{Error: err.Error()}
  }
  return databaseResult{Success: true, Path: target, SHA256: hash, Size: info.Size()}
}

// --- MaxMind Country CSV 解压与文件检查 ---
// extractCountryCSV safely extracts the required GeoLite2 CSV files from the downloaded archive.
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
    if file.UncompressedSize64 > 256<<20 {
      return fmt.Errorf("%s exceeds the 256 MiB limit", base)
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
    written, copyErr := io.Copy(target, io.LimitReader(reader, (256<<20)+1))
    closeErr := target.Close()
    reader.Close()
    if copyErr != nil {
      return copyErr
    }
    if closeErr != nil {
      return closeErr
    }
    if written > 256<<20 {
      return fmt.Errorf("%s exceeds the 256 MiB limit", base)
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

// --- 远程文本源下载与重试 ---
// fetchText downloads a bounded text source with retries and rejects unsuccessful HTTP responses.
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

// --- 通用文件操作与完整性辅助函数 ---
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

// --- 构建结果摘要输出 ---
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
  successful, skipped, disabled := 0, 0, 0
  for _, source := range result.Sources {
    switch source.Status {
    case "success":
      successful++
    case "disabled":
      disabled++
    default:
      skipped++
    }
  }
  fmt.Fprintf(file, "\nCN sources: %d successful, %d skipped, %d disabled\n", successful, skipped, disabled)
  if stats := result.CN.Stats; stats != nil {
    fmt.Fprintln(file, "\n### 中国 IP 网段统计")
    fmt.Fprintln(file, "| 统计项目 | IPv4 | IPv6 |")
    fmt.Fprintln(file, "|---|---:|---:|")
    fmt.Fprintf(file, "| MaxMind 原始网段数 | %d | %d |\n", stats.MaxMindIPv4, stats.MaxMindIPv6)
    fmt.Fprintf(file, "| 所有来源有效原始网段数 | %d | %d |\n", stats.InputIPv4, stats.InputIPv6)
    fmt.Fprintf(file, "| 排除特殊网段前合并数量 | %d | %d |\n", stats.MergedIPv4, stats.MergedIPv6)
    fmt.Fprintf(file, "| 跨来源完全重复网段 | %d | %d |\n", stats.CrossDuplicateIPv4, stats.CrossDuplicateIPv6)
    fmt.Fprintf(file, "| 跨来源部分重叠网段 | %d | %d |\n", stats.OverlapIPv4, stats.OverlapIPv6)
    fmt.Fprintf(file, "| 跨来源重叠及 CIDR 归并减少网段 | %d | %d |\n", stats.AggregationIPv4, stats.AggregationIPv6)
    fmt.Fprintf(file, "| Merged 与特殊网段重叠的中国网段数 | %d | %d |\n", stats.PrivateOverlapIPv4, stats.PrivateOverlapIPv6)
    fmt.Fprintf(file, "| 特殊网段数量 written | %d | %d |\n", stats.PrivateIPv4, stats.PrivateIPv6)
    fmt.Fprintf(file, "| 最终中国网段数 | %d | %d |\n", stats.FinalIPv4, stats.FinalIPv6)
    fmt.Fprintf(file, "\n最终 cn.mmdb 大小：%d 字节（%.1f KiB）\n", stats.FileSize, float64(stats.FileSize)/1024)
  }
  fmt.Fprintln(file, "\n### 数据来源明细")
  fmt.Fprintln(file, "| 数据来源 | 地址类型 | 状态 | 有效原始条目 | 归一化网段 | 来源内重复 | 跨来源重复 | 重叠网段 | 无效条目 |")
  fmt.Fprintln(file, "|---|---|---|---:|---:|---:|---:|---:|---:|")
  for _, source := range result.Sources {
    fmt.Fprintf(file, "| %s | %s | %s | %d | %d | %d | %d | %d | %d |\n", source.Name, source.Family, source.Status, source.Count, source.Unique, source.Duplicates, source.CrossDup, source.Overlap, source.Invalid)
    if source.Error != "" { fmt.Fprintf(file, "\n- %s: %s\n", source.Name, source.Error) }
  }
}

func renderBuildReport(result buildResult, repository, releaseTag string, updatedFiles []string, now time.Time) string {
  var report strings.Builder
  status := "成功"
  if !result.CN.Success && !result.ASN.Success {
    status = "失败"
  } else if !result.CN.Success || !result.ASN.Success {
    status = "部分成功"
  }

  trigger := result.Trigger
  switch trigger {
  case "workflow_dispatch":
    trigger = "手动触发"
  case "schedule":
    trigger = "定时触发"
  }

  now = now.In(time.FixedZone("CST", 8*60*60))
  fmt.Fprintln(&report, "# GeoDB 构建报告")
  fmt.Fprintf(&report, "\n- 构建时间：%s（北京时间）\n- 触发方式：`%s`\n- 构建状态：**%s**\n", now.Format("2006-01-02 15:04:05"), trigger, status)
  if runID := os.Getenv("GITHUB_RUN_ID"); runID != "" && repository != "" {
    server := os.Getenv("GITHUB_SERVER_URL")
    if server == "" {
      server = "https://github.com"
    }
    fmt.Fprintf(&report, "- 工作流运行：[%s](%s/%s/actions/runs/%s)\n", runID, server, repository, runID)
  }

  fmt.Fprintln(&report, "\n## 数据库结果")
  writeDatabaseReport(&report, "cn.mmdb", result.CN)
  writeDatabaseReport(&report, "asn.mmdb", result.ASN)
  if len(updatedFiles) > 0 {
    fmt.Fprintf(&report, "\n- 本次更新：%s\n", strings.Join(updatedFiles, ", "))
  } else {
    fmt.Fprintln(&report, "\n- 本次更新：无")
  }
  if releaseTag != "" {
    fmt.Fprintf(&report, "- Release 版本：[%s](https://github.com/%s/releases/tag/%s)\n", releaseTag, repository, releaseTag)
  } else {
    fmt.Fprintln(&report, "- Release 版本：无")
  }

  if stats := result.CN.Stats; stats != nil {
    fmt.Fprintln(&report, "\n## 中国 IP 网段统计")
    fmt.Fprintln(&report, "\n| 统计项目 | IPv4 | IPv6 |")
    fmt.Fprintln(&report, "|---|---:|---:|")
    fmt.Fprintf(&report, "| MaxMind 原始网段数 | %d | %d |\n", stats.MaxMindIPv4, stats.MaxMindIPv6)
    fmt.Fprintf(&report, "| 所有来源有效原始网段数 | %d | %d |\n", stats.InputIPv4, stats.InputIPv6)
    fmt.Fprintf(&report, "| 排除特殊网段前合并数量 | %d | %d |\n", stats.MergedIPv4, stats.MergedIPv6)
    fmt.Fprintf(&report, "| 跨来源完全重复网段 | %d | %d |\n", stats.CrossDuplicateIPv4, stats.CrossDuplicateIPv6)
    fmt.Fprintf(&report, "| 跨来源部分重叠网段 | %d | %d |\n", stats.OverlapIPv4, stats.OverlapIPv6)
    fmt.Fprintf(&report, "| CIDR 聚合减少网段 | %d | %d |\n", stats.AggregationIPv4, stats.AggregationIPv6)
    fmt.Fprintf(&report, "| 与特殊网段重叠的中国网段数 | %d | %d |\n", stats.PrivateOverlapIPv4, stats.PrivateOverlapIPv6)
    fmt.Fprintf(&report, "| 特殊网段数量 | %d | %d |\n", stats.PrivateIPv4, stats.PrivateIPv6)
    fmt.Fprintf(&report, "| 最终中国网段数 | %d | %d |\n", stats.FinalIPv4, stats.FinalIPv6)
  }

  fmt.Fprintln(&report, "\n## 数据来源明细")
  fmt.Fprintln(&report, "\n| 数据来源 | 地址类型 | 状态 | 有效原始条目 | 归一化网段 | 无效条目 |")
  fmt.Fprintln(&report, "|---|---|---|---:|---:|---:|")
  for _, source := range result.Sources {
    name := strings.ReplaceAll(source.Name, "|", "\\|")
    family := source.Family
    if family == "ipv4" {
      family = "IPv4"
    } else if family == "ipv6" {
      family = "IPv6"
    }
    sourceStatus := source.Status
    switch sourceStatus {
    case "success":
      sourceStatus = "成功"
    case "failed":
      sourceStatus = "失败"
    case "skipped":
      sourceStatus = "跳过"
    case "disabled":
      sourceStatus = "已禁用"
    }
    fmt.Fprintf(&report, "| %s | %s | %s | %d | %d | %d | %d | %d | %d |\n", name, family, sourceStatus, source.Count, source.Unique, source.Duplicates, source.CrossDup, source.Overlap, source.Invalid)
    if source.Error != "" {
      fmt.Fprintf(&report, "\n- %s：错误：%s\n", name, strings.ReplaceAll(source.Error, "\n", " "))
    }
  }
  return report.String()
}

func writeDatabaseReport(report *strings.Builder, name string, result databaseResult) {
  status := "失败"
  if result.Success {
    status = "成功"
  }
  fmt.Fprintf(report, "- **%s**：%s", name, status)
  if result.Size > 0 {
    fmt.Fprintf(report, " — 大小：%d 字节（%.1f KiB）", result.Size, float64(result.Size)/1024)
  }
  if result.SHA256 != "" {
    fmt.Fprintf(report, " — SHA-256：`%s`", result.SHA256)
  }
  if result.Error != "" {
    fmt.Fprintf(report, " — 错误：%s", strings.ReplaceAll(result.Error, "\n", " "))
  }
  fmt.Fprintln(report)
}

func writeDatabaseSummary(file *os.File, name string, result databaseResult) {
  status := "Failed"
  if result.Success {
    status = "Success"
  }
  fmt.Fprintf(file, "- **%s**: %s", name, status)
  if result.Size > 0 {
    fmt.Fprintf(file, " — Size: %d bytes (%.1f KiB)", result.Size, float64(result.Size)/1024)
  }
  if result.SHA256 != "" {
    fmt.Fprintf(file, " — SHA-256: `%s`", result.SHA256)
  }
  if result.Error != "" {
    fmt.Fprintf(file, " — %s", result.Error)
  }
  fmt.Fprintln(file)
}

// --- 数据库发布模块 ---
// --- GitHub Release 数据结构 ---
type releaseAsset struct {
  Name   string `json:"name"`
  Digest string `json:"digest"`
}

type githubRelease struct {
  ID      int64          `json:"id"`
  TagName string         `json:"tag_name"`
  Draft   bool           `json:"draft"`
  Assets  []releaseAsset `json:"assets"`
}

// --- 数据库发布总流程：比对、恢复、提交与发布 ---
// publishDatabases publishes only successful, changed databases and keeps the mmdb branch and Release consistent.
func publishDatabases(result buildResult) error {
  repository := os.Getenv("GITHUB_REPOSITORY")
  if repository == "" || os.Getenv("GH_TOKEN") == "" {
    return errors.New("GITHUB_REPOSITORY and GH_TOKEN are required")
  }

  branchSHA, branchExists, err := currentBranchSHA(repository)
  if err != nil {
    return err
  }

  published := make(map[string][]byte, 2)
  current := make(map[string][]byte, 2)
  oldHashes := make(map[string]string, 2)
  if branchExists {
    for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
      data, found, err := fetchPublishedDatabase(repository, branchSHA, name)
      if err != nil {
        return err
      }
      if found {
        published[name] = data
        current[name] = data
        oldHashes[name] = hashBytes(data)
      }
    }
  }

  built := map[string]databaseResult{
    "cn.mmdb": result.CN,
    "asn.mmdb": result.ASN,
  }
  force := os.Getenv("FORCE_PUBLISH") == "true"
  shouldPublish := make(map[string]bool, 2)
  releaseFiles := make([]string, 0, 2)
  for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
    item := built[name]
    if !item.Success {
      continue
    }
    data, err := os.ReadFile(item.Path)
    if err != nil {
      return err
    }
    if hashBytes(data) != item.SHA256 {
      return fmt.Errorf("%s changed after validation", name)
    }
    if force || item.SHA256 != oldHashes[name] {
      shouldPublish[name] = true
      releaseFiles = append(releaseFiles, name)
    }
    current[name] = data
  }

  releases, err := listReleases(repository)
  if err != nil {
    return err
  }

  recovered := 0
  for _, release := range releases {
    if !release.Draft || !releaseMatches(release, published) {
      continue
    }
    if err := publishRelease(repository, release.ID); err != nil {
      return err
    }
    recovered++
  }

  var releaseTag string
  var pendingRelease githubRelease
  hasPendingRelease := false
  if len(releaseFiles) > 0 {
    pendingRelease, hasPendingRelease = findMatchingDraft(releases, releaseFiles, built)
    if hasPendingRelease {
      releaseTag = pendingRelease.TagName
    } else {
      releaseTag, err = nextReleaseTag(releases)
      if err != nil {
        return err
      }
      notes := releaseNotes(result, releaseFiles)
      args := []string{"release", "create", releaseTag}
      for _, name := range releaseFiles {
        args = append(args, filepath.Join("output", name))
      }
      args = append(args, "--draft", "--title", releaseTag, "--notes", notes)
      if _, err := ghCommand(args...); err != nil {
        return err
      }
      releases, err = listReleases(repository)
      if err != nil {
        return err
      }
      pendingRelease, hasPendingRelease = findRelease(releases, releaseTag, true)
      if !hasPendingRelease {
        return fmt.Errorf("draft Release %s was not found after creation", releaseTag)
      }
    }
  }

  // Keep the report in sync with database publication, even when only one database changed.
  shouldCommit := shouldPublish["cn.mmdb"] || shouldPublish["asn.mmdb"]
  if shouldCommit {
    report := renderBuildReport(result, repository, releaseTag, releaseFiles, time.Now())
    commitSHA, err := createDatabaseCommit(repository, branchSHA, branchExists, current, []byte(report))
    if err != nil {
      return err
    }
    if err := updateDatabaseBranch(repository, branchExists, commitSHA); err != nil {
      return err
    }
  }

  if hasPendingRelease {
    if err := publishRelease(repository, pendingRelease.ID); err != nil {
      return err
    }
  }

  cdnFailed := false
  for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
    if !shouldPublish[name] {
      continue
    }
    url := "https://purge.jsdelivr.net/gh/" + repository + "@mmdb/" + name
    request, err := http.NewRequest(http.MethodGet, url, nil)
    if err != nil {
      cdnFailed = true
      continue
    }
    response, err := client.Do(request)
    if err != nil {
      cdnFailed = true
      continue
    }
    io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
    response.Body.Close()
    if response.StatusCode < 200 || response.StatusCode >= 300 {
      cdnFailed = true
    }
  }

  summaryPath := os.Getenv("GITHUB_STEP_SUMMARY")
  if summaryPath != "" {
    file, err := os.OpenFile(summaryPath, os.O_APPEND|os.O_WRONLY, 0644)
    if err == nil {
      branchStatus := "unchanged"
      if shouldCommit {
        branchStatus = "committed"
      }
      fmt.Fprintf(file, "\n## Publication\n\n- mmdb branch: %s\n- Recovered pending Releases: %d\n", branchStatus, recovered)
      if releaseTag != "" {
        fmt.Fprintf(file, "- Release 版本：[%s](https://github.com/%s/releases/tag/%s)\n", releaseTag, repository, releaseTag)
      } else {
        fmt.Fprintln(file, "- Release 版本： not created (no database selected for publication)")
      }
      if cdnFailed {
        fmt.Fprintln(file, "- jsDelivr purge: failed")
      } else {
        fmt.Fprintln(file, "- jsDelivr purge: success")
      }
      file.Close()
    }
  }
  if cdnFailed {
    fmt.Fprintln(os.Stderr, "jsDelivr purge failed; database publication remains valid")
  }
  return nil
}

// --- mmdb 分支读取与数据库文件获取 ---
func currentBranchSHA(repository string) (string, bool, error) {
  output, err := ghCommand("api", "repos/"+repository+"/git/ref/heads/mmdb")
  if err != nil {
    if strings.Contains(string(output), "Not Found") || strings.Contains(string(output), "404") {
      return "", false, nil
    }
    return "", false, err
  }
  var ref struct {
    Object struct {
      SHA string `json:"sha"`
    } `json:"object"`
  }
  if err := json.Unmarshal(output, &ref); err != nil {
    return "", false, err
  }
  if ref.Object.SHA == "" {
    return "", false, errors.New("mmdb branch response has no commit SHA")
  }
  return ref.Object.SHA, true, nil
}

func fetchPublishedDatabase(repository, branchSHA, name string) ([]byte, bool, error) {
  url := "https://raw.githubusercontent.com/" + repository + "/" + branchSHA + "/" + name
  request, err := http.NewRequest(http.MethodGet, url, nil)
  if err != nil {
    return nil, false, err
  }
  response, err := client.Do(request)
  if err != nil {
    return nil, false, err
  }
  defer response.Body.Close()
  if response.StatusCode == http.StatusNotFound {
    return nil, false, nil
  }
  if response.StatusCode != http.StatusOK {
    return nil, false, fmt.Errorf("fetch current %s: HTTP %d", name, response.StatusCode)
  }
  data, err := io.ReadAll(io.LimitReader(response.Body, 512<<20))
  if err != nil {
    return nil, false, err
  }
  if len(data) == 0 || len(data) >= 512<<20 {
    return nil, false, fmt.Errorf("current %s is empty or exceeds size limit", name)
  }
  return data, true, nil
}

// createDatabaseCommit creates blobs, a tree, and a commit containing selected databases plus the build report.
func createDatabaseCommit(repository, parent string, branchExists bool, databases map[string][]byte, report []byte) (string, error) {
  type treeEntry struct {
    Path string `json:"path"`
    Mode string `json:"mode"`
    Type string `json:"type"`
    SHA  string `json:"sha"`
  }
  entries := make([]treeEntry, 0, 3)
  addBlob := func(name string, data []byte) error {
    payload := map[string]string{
      "content": base64.StdEncoding.EncodeToString(data),
      "encoding": "base64",
    }
    output, err := ghAPI(http.MethodPost, "repos/"+repository+"/git/blobs", payload)
    if err != nil {
      return err
    }
    var blob struct {
      SHA string `json:"sha"`
    }
    if err := json.Unmarshal(output, &blob); err != nil {
      return err
    }
    if blob.SHA == "" {
      return fmt.Errorf("GitHub did not return the %s blob SHA", name)
    }
    entries = append(entries, treeEntry{Path: name, Mode: "100644", Type: "blob", SHA: blob.SHA})
    return nil
  }

  for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
    if data, ok := databases[name]; ok {
      if err := addBlob(name, data); err != nil {
        return "", err
      }
    }
  }
  if len(report) == 0 {
    return "", errors.New("build report is empty")
  }
  if err := addBlob("report.md", report); err != nil {
    return "", err
  }

  treeOutput, err := ghAPI(http.MethodPost, "repos/"+repository+"/git/trees", map[string]any{"tree": entries})
  if err != nil {
    return "", err
  }
  var tree struct {
    SHA string `json:"sha"`
  }
  if err := json.Unmarshal(treeOutput, &tree); err != nil {
    return "", err
  }
  if tree.SHA == "" {
    return "", errors.New("GitHub did not return the database tree SHA")
  }

  payload := map[string]any{
    "message": "Update MMDB databases and report",
    "tree": tree.SHA,
  }
  if branchExists {
    payload["parents"] = []string{parent}
  } else {
    payload["parents"] = []string{}
  }
  commitOutput, err := ghAPI(http.MethodPost, "repos/"+repository+"/git/commits", payload)
  if err != nil {
    return "", err
  }
  var commit struct {
    SHA string `json:"sha"`
  }
  if err := json.Unmarshal(commitOutput, &commit); err != nil {
    return "", err
  }
  if commit.SHA == "" {
    return "", errors.New("GitHub did not return the database commit SHA")
  }
  return commit.SHA, nil
}

func updateDatabaseBranch(repository string, exists bool, newSHA string) error {
  if exists {
    payload := map[string]any{"sha": newSHA, "force": false}
    _, err := ghAPI(http.MethodPatch, "repos/"+repository+"/git/refs/heads/mmdb", payload)
    return err
  }
  payload := map[string]string{"ref": "refs/heads/mmdb", "sha": newSHA}
  _, err := ghAPI(http.MethodPost, "repos/"+repository+"/git/refs", payload)
  return err
}

// --- Release 查询与版本标签管理 ---
func listReleases(repository string) ([]githubRelease, error) {
  output, err := ghCommand("api", "--paginate", "--slurp", "repos/"+repository+"/releases?per_page=100")
  if err != nil {
    return nil, err
  }
  var pages []json.RawMessage
  if err := json.Unmarshal(output, &pages); err != nil {
    return nil, err
  }
  releases := make([]githubRelease, 0)
  for _, page := range pages {
    var items []githubRelease
    if err := json.Unmarshal(page, &items); err != nil {
      return nil, err
    }
    releases = append(releases, items...)
  }
  return releases, nil
}

func nextReleaseTag(releases []githubRelease) (string, error) {
  now := time.Now().In(time.FixedZone("CST", 8*60*60))
  return nextReleaseTagAt(releases, now), nil
}

// nextReleaseTagAt generates cumulative and per-day sequence numbers while supporting legacy four-part tags.
func nextReleaseTagAt(releases []githubRelease, now time.Time) string {
  date := now.Format("2006.01.02")
  dailyMax := make(map[string]int)
  legacyDailyMax := make(map[string]int)
  cumulativeMax, cumulativeDate := 0, ""

  for _, release := range releases {
    releaseDate, cumulative, daily, ok := parseReleaseTag(release.TagName)
    if !ok {
      continue
    }
    if daily > dailyMax[releaseDate] {
      dailyMax[releaseDate] = daily
    }
    if cumulative == 0 && daily > legacyDailyMax[releaseDate] {
      legacyDailyMax[releaseDate] = daily
    }
    if cumulative > 0 && (cumulative > cumulativeMax || cumulative == cumulativeMax && releaseDate > cumulativeDate) {
      cumulativeMax, cumulativeDate = cumulative, releaseDate
    }
  }

  cumulativeTotal := cumulativeMax
  for releaseDate, daily := range legacyDailyMax {
    if releaseDate > cumulativeDate {
      cumulativeTotal += daily
    }
  }

  return fmt.Sprintf("%s.%d.%d", date, cumulativeTotal+1, dailyMax[date]+1)
}

func parseReleaseTag(tag string) (string, int, int, bool) {
  tag = strings.TrimPrefix(tag, "v")
  parts := strings.Split(tag, ".")
  if len(parts) != 4 && len(parts) != 5 {
    return "", 0, 0, false
  }

  date := strings.Join(parts[:3], ".")
  if _, err := time.Parse("2006.01.02", date); err != nil {
    return "", 0, 0, false
  }

  if len(parts) == 4 {
    daily, err := strconv.Atoi(parts[3])
    if err != nil || daily < 1 {
      return "", 0, 0, false
    }
    return date, 0, daily, true
  }

  cumulative, err := strconv.Atoi(parts[3])
  if err != nil || cumulative < 1 {
    return "", 0, 0, false
  }
  daily, err := strconv.Atoi(parts[4])
  if err != nil || daily < 1 {
    return "", 0, 0, false
  }
  return date, cumulative, daily, true
}

func releaseNotes(result buildResult, files []string) string {
  now := time.Now().In(time.FixedZone("CST", 8*60*60))
  notes := fmt.Sprintf("Build time: %s CST\nTrigger: %s\n", now.Format("2006-01-02 15:04:05"), result.Trigger)
  for _, name := range files {
    item := result.CN
    if name == "asn.mmdb" {
      item = result.ASN
    }
    notes += fmt.Sprintf("%s SHA-256: %s\n", name, item.SHA256)
  }
  return notes
}

func findRelease(releases []githubRelease, tag string, draft bool) (githubRelease, bool) {
  for _, release := range releases {
    if release.TagName == tag && release.Draft == draft {
      return release, true
    }
  }
  return githubRelease{}, false
}

func findMatchingDraft(releases []githubRelease, files []string, built map[string]databaseResult) (githubRelease, bool) {
  for _, release := range releases {
    if !release.Draft || len(release.Assets) != len(files) {
      continue
    }
    expected := make(map[string]string, len(files))
    for _, name := range files {
      expected[name] = "sha256:" + built[name].SHA256
    }
    for _, asset := range release.Assets {
      if expected[asset.Name] == "" || expected[asset.Name] != asset.Digest {
        break
      }
      delete(expected, asset.Name)
    }
    if len(expected) == 0 {
      return release, true
    }
  }
  return githubRelease{}, false
}

func releaseMatches(release githubRelease, databases map[string][]byte) bool {
  if len(release.Assets) == 0 || len(release.Assets) > 2 {
    return false
  }
  for _, asset := range release.Assets {
    data, ok := databases[asset.Name]
    if !ok || asset.Digest != "sha256:"+hashBytes(data) {
      return false
    }
  }
  return true
}

// --- Release 草稿发布与 GitHub API 请求 ---
func publishRelease(repository string, id int64) error {
  _, err := ghAPI(http.MethodPatch, fmt.Sprintf("repos/%s/releases/%d", repository, id), map[string]bool{"draft": false})
  return err
}

func ghAPI(method, endpoint string, payload any) ([]byte, error) {
  args := []string{"api", "--method", method, endpoint, "--input", "-"}
  data, err := json.Marshal(payload)
  if err != nil {
    return nil, err
  }
  return ghCommandInput(data, args...)
}

func ghCommand(args ...string) ([]byte, error) {
  return ghCommandInput(nil, args...)
}

func ghCommandInput(input []byte, args ...string) ([]byte, error) {
  command := exec.Command("gh", args...)
  if input != nil {
    command.Stdin = bytes.NewReader(input)
  }
  output, err := command.CombinedOutput()
  if err != nil {
    return output, fmt.Errorf("gh %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
  }
  return output, nil
}

// --- GitHub 命令封装与数据哈希 ---
func hashBytes(data []byte) string {
  sum := sha256.Sum256(data)
  return hex.EncodeToString(sum[:])
}


// --- 工具链管理模块 ---
// --- 工具链管理：Go 依赖与 Actions 版本更新 ---
// updateToolchain upgrades Go modules and workflow actions, tests the result, and restores module files on failure.
func updateToolchain() error {
  modules := []string{
    "github.com/maxmind/mmdbwriter",
    "github.com/oschwald/geoip2-golang/v2",
    "github.com/oschwald/maxminddb-golang/v2",
    "go4.org/netipx",
  }
  activeGo := runtimeVersion()
  oldVersions := make(map[string]string, len(modules))
  for _, module := range modules {
    oldVersions[module] = moduleVersion(module)
  }

  oldMod, err := os.ReadFile("go.mod")
  if err != nil {
    return err
  }
  oldSum, err := os.ReadFile("go.sum")
  if err != nil && !os.IsNotExist(err) {
    return err
  }

  if version := os.Getenv("GO_VERSION"); version != "" {
    if err := runCommand("go", "mod", "edit", "-go="+version); err != nil {
      return err
    }
  }

  var report strings.Builder
  fmt.Fprintln(&report, "### Go dependencies")
  var updateErr error
  if err := runCommand("go", "get", "-u", "all"); err != nil {
    updateErr = fmt.Errorf("update: %w", err)
  } else if err := runCommand("go", "mod", "tidy"); err != nil {
    updateErr = fmt.Errorf("tidy: %w", err)
  } else if err := runCommand("go", "test", "./..."); err != nil {
    updateErr = fmt.Errorf("tests: %w", err)
  }
  if updateErr != nil {
    restoreModuleFiles(oldMod, oldSum)
    fmt.Fprintf(&report, "- Status: failed; previous dependency files restored\n- Reason: %v\n", updateErr)
    if err := runCommand("go", "mod", "tidy"); err != nil {
      return err
    }
    if err := runCommand("go", "test", "./..."); err != nil {
      return err
    }
  } else {
    fmt.Fprintln(&report, "- Status: update check and tests passed")
  }

  fmt.Fprintln(&report, "\n| Module | Previous | Current | Result |")
  fmt.Fprintln(&report, "|---|---|---|---|")
  updatedModules := 0
  for _, module := range modules {
    current := moduleVersion(module)
    status := "unchanged"
    if oldVersions[module] != current {
      status = "updated"
      updatedModules++
    }
    fmt.Fprintf(&report, "| %s | %s | %s | %s |\n", module, oldVersions[module], current, status)
  }
  if updatedModules == 0 {
    fmt.Fprintln(&report, "\n- Dependency result: no version changes")
  } else {
    fmt.Fprintf(&report, "\n- Dependency result: %d module(s) updated\n", updatedModules)
  }

  if err := updateActionReferences(&report); err != nil {
    fmt.Fprintf(&report, "- Status: update failed; existing workflow references retained\n- Reason: %v\n", err)
  }
  fmt.Fprintf(&report, "\n### Go toolchain\n- Active: %s\n", activeGo)

  reportText := report.String()
  fmt.Printf("Toolchain update report:\n%s", reportText)
  if err := writeToolchainSummary(reportText); err != nil {
    return err
  }
  return commitToolchainUpdates()
}

// --- Go 模块版本与文件恢复辅助函数 ---
func moduleVersion(module string) string {
  output, err := exec.Command("go", "list", "-m", module).Output()
  if err != nil {
    return "unknown"
  }
  fields := strings.Fields(string(output))
  if len(fields) < 2 {
    return "unknown"
  }
  return fields[1]
}

func restoreModuleFiles(goMod, goSum []byte) {
  if len(goMod) > 0 {
    _ = os.WriteFile("go.mod", goMod, 0644)
  }
  if len(goSum) > 0 {
    _ = os.WriteFile("go.sum", goSum, 0644)
  } else {
    _ = os.Remove("go.sum")
  }
}

func runCommand(name string, args ...string) error {
  command := exec.Command(name, args...)
  command.Stdout = os.Stdout
  command.Stderr = os.Stderr
  return command.Run()
}

// --- GitHub Actions 版本自动更新 ---
// updateActionReferences replaces configured workflow action refs with their latest stable release tags.
func updateActionReferences(report *strings.Builder) error {
  path := filepath.Join(".github", "workflows", "build.yml")
  content, err := os.ReadFile(path)
  if err != nil {
    return err
  }
  updated := string(content)
  fmt.Fprintln(report, "\n### GitHub Actions")
  fmt.Fprintln(report, "| Action | Previous | Current | Result |")
  fmt.Fprintln(report, "|---|---|---|---|")
  for _, repository := range []string{"actions/checkout", "actions/setup-go"} {
    tag, err := latestStableRelease(repository)
    if err != nil {
      return err
    }
    expression := regexp.MustCompile("(uses:[[:space:]]+" + regexp.QuoteMeta(repository) + ")@([^[:space:]]+)")
    match := expression.FindStringSubmatch(updated)
    if len(match) != 3 {
      return fmt.Errorf("could not find %s reference", repository)
    }
    oldTag := match[2]
    updated = expression.ReplaceAllString(updated, "${1}@"+tag)
    status := "unchanged"
    if oldTag != tag {
      status = "updated"
    }
    fmt.Fprintf(report, "| %s | %s | %s | %s |\n", repository, oldTag, tag, status)
  }
  return os.WriteFile(path, []byte(updated), 0644)
}

func latestStableRelease(repository string) (string, error) {
  request, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/"+repository+"/releases/latest", nil)
  if err != nil {
    return "", err
  }
  request.Header.Set("Accept", "application/vnd.github+json")
  request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
  if token := os.Getenv("GH_TOKEN"); token != "" {
    request.Header.Set("Authorization", "Bearer "+token)
  }
  response, err := client.Do(request)
  if err != nil {
    return "", err
  }
  defer response.Body.Close()
  if response.StatusCode != http.StatusOK {
    return "", fmt.Errorf("%s latest release: HTTP %d", repository, response.StatusCode)
  }
  var release map[string]any
  if err := json.NewDecoder(response.Body).Decode(&release); err != nil {
    return "", err
  }
  tag, _ := release["tag_name"].(string)
  draft, _ := release["draft"].(bool)
  prerelease, _ := release["prerelease"].(bool)
  if draft || prerelease || !regexp.MustCompile("^v[0-9]+\\.[0-9]+\\.[0-9]+$").MatchString(tag) {
    return "", fmt.Errorf("%s latest release is not a stable semantic version", repository)
  }
  return tag, nil
}

// --- 工具链更新报告 ---
func writeToolchainSummary(report string) error {
  path := os.Getenv("GITHUB_STEP_SUMMARY")
  if path == "" {
    return nil
  }
  file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
  if err != nil {
    return err
  }
  defer file.Close()
  fmt.Fprintln(file, "## Toolchain update")
  fmt.Fprintln(file, report)
  return nil
}

func runtimeVersion() string {
  output, err := exec.Command("go", "version").Output()
  if err != nil {
    return "unknown"
  }
  return strings.TrimSpace(string(output))
}

// --- 工具链变更提交与推送 ---
// commitToolchainUpdates commits changed dependency/workflow files and retries pushes after rebasing main.
func commitToolchainUpdates() error {
  diff := exec.Command("git", "diff", "--quiet", "--", "go.mod", "go.sum", ".github/workflows/build.yml")
  if err := diff.Run(); err == nil {
    return nil
  }

  commands := [][]string{
    {"config", "user.name", "github-actions[bot]"},
    {"config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"},
    {"add", "go.mod", "go.sum", ".github/workflows/build.yml"},
    {"commit", "-m", "Update build tools"},
  }
  for _, args := range commands {
    if err := runCommand("git", args...); err != nil {
      return err
    }
  }

  for attempt := 1; attempt <= 3; attempt++ {
    if err := runCommand("git", "push", "origin", "HEAD:main"); err == nil {
      return nil
    }
    if attempt == 3 {
      break
    }
    if err := runCommand("git", "fetch", "origin", "main"); err != nil {
      return err
    }
    if err := runCommand("git", "rebase", "origin/main"); err != nil {
      return err
    }
  }
  return errors.New("could not push toolchain updates after three attempts")
}
