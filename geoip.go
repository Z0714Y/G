// geoip.go：构建、校验并发布定制的中国 IP 与 ASN MaxMind 数据库。
package main

import (
  "archive/zip"
  "bufio"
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
  "net/url"
  "os"
  "path/filepath"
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

// --- 构建结果数据结构 ---
type databaseResult struct {
  Success  bool          `json:"success"`
  Disabled bool          `json:"disabled,omitempty"`
  Path     string        `json:"path,omitempty"`
  SHA256  string        `json:"sha256,omitempty"`
  Error   string        `json:"error,omitempty"`
}

type buildResult struct {
  Trigger string         `json:"trigger"`
  CN      databaseResult `json:"cn"`
  ASN     databaseResult `json:"asn"`
}

func buildStatus(result buildResult) string {
  success, failed := 0, 0
  for _, item := range []databaseResult{result.CN, result.ASN} {
    if item.Success {
      success++
    } else if !item.Disabled {
      failed++
    }
  }
  switch {
  case success > 0 && failed > 0:
    return "partial"
  case success > 0:
    return "success"
  case failed > 0:
    return "failed"
  default:
    return "disabled"
  }
}

// --- 全局限制与公共客户端 ---
const (
  maxSourceBytes = 64 * 1024 * 1024
  maxPrivateSourceBytes = 256 * 1024 * 1024
  maxArchiveEntryBytes = 256 * 1024 * 1024
  maxArchiveBytes = 512 * 1024 * 1024
  maxDatabaseBytes = 512 * 1024 * 1024
  maxHTTPAttempts = 3
  maxSourceWorkers = 4
  minCNSourceCount = 2
  largeDownloadTimeout = 15 * time.Minute
)

var (
  client = &http.Client{Timeout: 45 * time.Second}
  errUnsafeRedirect = errors.New("unsafe HTTP redirect")
)

// --- 程序入口与整体流程调度 ---
func main() {
  if err := run(); err != nil {
    fmt.Fprintln(os.Stderr, err)
    os.Exit(1)
  }
}

// run 负责调度数据库构建、校验和发布。
func run() error {
  // CN 与 ASN 数据库分别构建和校验，互不依赖。
  if err := os.MkdirAll("output", 0755); err != nil {
    return err
  }

  trigger := os.Getenv("GITHUB_EVENT_NAME")
  if trigger == "" {
    trigger = "manual"
  }

  forceUpdate := os.Getenv("FORCE_UPDATE") == "true"
  result := buildResult{Trigger: trigger}
  config, configErr := readGeoIPConfig()
  // CN 与 ASN 并行执行；任意一个构建成功，即可继续发布成功的数据库。
  var wg sync.WaitGroup
  wg.Add(2)
  go func() {
    defer wg.Done()
    if configErr != nil {
      result.CN = databaseResult{Error: configErr.Error()}
      return
    }
    result.CN = cnBuild(config)
  }()
  go func() {
    defer wg.Done()
    if configErr != nil {
      result.ASN = databaseResult{Error: configErr.Error()}
      return
    }
    result.ASN = asnBuild(config)
  }()
  wg.Wait()

  if result.CN.Error != "" {
    fmt.Fprintf(os.Stderr, "CN build failed: %s\n", result.CN.Error)
  }
  if result.ASN.Error != "" {
    fmt.Fprintf(os.Stderr, "ASN build failed: %s\n", result.ASN.Error)
  }
  writeJobSummary(result)
  fmt.Printf("CN: %t, ASN: %t\n", result.CN.Success, result.ASN.Success)

  if !result.CN.Success && !result.ASN.Success {
    if result.CN.Disabled && result.ASN.Disabled {
      return nil
    }
    return errors.New("all enabled database builds failed")
  }
  if os.Getenv("GITHUB_ACTIONS") == "true" {
    if err := publish(result, forceUpdate); err != nil {
      return fmt.Errorf("publication: %w", err)
    }
  }
  return nil
}

// --- 数据库配置读取 ---
// readGeoIPConfig 读取并解析统一数据库配置。
func readGeoIPConfig() (map[string]any, error) {
  data, err := os.ReadFile("config.json")
  if err != nil {
    return nil, err
  }
  var config map[string]any
  if err := json.Unmarshal(data, &config); err != nil {
    return nil, err
  }
  if config == nil {
    return nil, errors.New("config.json: root must be an object")
  }
  inputs, ok := config["input"].([]any)
  if !ok || len(inputs) == 0 {
    return nil, errors.New("config.json: input must be a non-empty array")
  }
  for i, raw := range inputs {
    entry, ok := raw.(map[string]any)
    if !ok {
      return nil, fmt.Errorf("config.json: input %d must be an object", i)
    }
    database, _ := entry["database"].(string)
    inputType, _ := entry["type"].(string)
    action, _ := entry["action"].(string)
    if _, ok := entry["enabled"].(bool); !ok {
      return nil, fmt.Errorf("config.json: input %d enabled must be a boolean", i)
    }
    valid := false
    switch database {
    case "cn":
      valid = inputType == "maxmindCountryMMDB" && action == "use" ||
        inputType == "maxmindGeoLite2CountryCSV" && action == "add" ||
        inputType == "text" && action == "add" ||
        inputType == "apnic" && action == "add" ||
        inputType == "private" && action == "add"
    case "asn":
      valid = inputType == "maxmindMMDB" && action == "copy"
    }
    if !valid {
      return nil, fmt.Errorf("config.json: input %d has an unsupported database, type, or action", i)
    }
    if inputType != "private" {
      if _, ok := entry["args"].(map[string]any); !ok {
        return nil, fmt.Errorf("config.json: input %d args must be an object", i)
      }
    }
  }
  if _, err := validateOutputConfig(config, "cn"); err != nil {
    return nil, err
  }
  if _, err := validateOutputConfig(config, "asn"); err != nil {
    return nil, err
  }
  return config, nil
}

// --- CN 数据构建：数据源获取、筛选与转换 ---
// cnBuild 汇总已启用的中国 IP 数据源，并构建、校验最终数据库。
func cnBuild(config map[string]any) databaseResult {
  fail := func(err error) databaseResult { return databaseResult{Error: err.Error()} }
  inputs, ok := config["input"].([]any)
  if !ok {
    return fail(errors.New("config.json: input must be an array"))
  }
  paths := [3]string{
    "geolite2/GeoLite2-Country-Locations-en.csv",
    "geolite2/GeoLite2-Country-Blocks-IPv4.csv",
    "geolite2/GeoLite2-Country-Blocks-IPv6.csv",
  }
  texts := make([]map[string]any, 0, len(inputs))
  seenTextSources := make(map[string]struct{}, len(inputs))
  hasCSV, hasPriv, hasCountryDB := false, false, false
  hasEnabledInput := false
  cnDB, cnURL, csvArchive, csvURL := "", "", "", ""
  for i, raw := range inputs {
    entry, ok := raw.(map[string]any)
    if !ok { return fail(fmt.Errorf("config input %d is invalid", i)) }
    database, _ := entry["database"].(string)
    if database == "asn" {
      continue
    }
    if database != "cn" {
      return fail(fmt.Errorf("config input %d: database must be cn or asn", i))
    }
    enabled, ok := entry["enabled"].(bool)
    if !ok { return fail(fmt.Errorf("config input %d: enabled must be a boolean", i)) }
    if !enabled {
      switch entry["type"] {
      case "maxmindCountryMMDB", "text", "apnic", "maxmindGeoLite2CountryCSV", "private":
      default:
        return fail(fmt.Errorf("unsupported config input type %q", entry["type"]))
      }
      continue
    }
    hasEnabledInput = true
    args, _ := entry["args"].(map[string]any)
    switch entry["type"] {
    case "maxmindCountryMMDB":
      if entry["action"] != "use" {
        return fail(errors.New("MaxMind Country MMDB input action must be use"))
      }
      if hasCountryDB {
        return fail(errors.New("config.json: duplicate CN Country MMDB input"))
      }
      cnDB, _ = args["path"].(string)
      cnURL, _ = args["url"].(string)
      if cnDB == "" {
        return fail(errors.New("config.json: CN Country MMDB path is required"))
      }
      hasCountryDB = true
    case "maxmindGeoLite2CountryCSV":
      if entry["action"] != "add" { return fail(errors.New("MaxMind CSV input action must be add")) }
      if hasCSV {
        return fail(errors.New("config.json: duplicate CN CSV input"))
      }
      hasCSV = true
      csvArchive, _ = args["archive"].(string)
      csvURL, _ = args["url"].(string)
      for n, key := range []string{"country", "ipv4", "ipv6"} {
        if value, ok := args[key].(string); ok && value != "" { paths[n] = value }
      }
    case "text", "apnic":
      if entry["action"] != "add" { return fail(fmt.Errorf("%s input action must be add", entry["type"])) }
      uri, _ := args["uri"].(string)
      family, _ := args["onlyIPType"].(string)
      uri = strings.TrimSpace(uri)
      if uri == "" || entry["type"] == "text" && family != "ipv4" && family != "ipv6" {
        return fail(fmt.Errorf("config input %d: source uri or IP family is invalid", i))
      }
      key := entry["type"].(string) + "\x00" + family + "\x00" + uri
      if _, exists := seenTextSources[key]; exists {
        continue
      }
      seenTextSources[key] = struct{}{}
      texts = append(texts, entry)
    case "private":
      if entry["action"] != "add" { return fail(errors.New("private input action must be add")) }
      if hasPriv {
        return fail(errors.New("config.json: duplicate PRIVATE input"))
      }
      hasPriv = true
    default:
      return fail(fmt.Errorf("unsupported config input type %q", entry["type"]))
    }
  }
  if !hasEnabledInput {
    return databaseResult{Disabled:true}
  }
  if !hasCSV && len(texts) == 0 {
    return fail(errors.New("config.json has no enabled CN data sources"))
  }
  if hasCSV && csvArchive == "" {
    return fail(errors.New("config.json: CN CSV archive path is required"))
  }
  output, err := validateOutputConfig(config, "cn")
  if err != nil {
    return fail(err)
  }
  // Country.mmdb 仅作为国家记录模板，不再是 CN 网段构建的硬性依赖。
  // 下载或校验失败时清空路径，避免误用目录中残留的旧文件。
  if hasCountryDB && cnDB != "" {
    if cnURL != "" {
      if err := downloadPrivateFile(cnURL, cnDB, validateCountryMMDB); err != nil {
        fmt.Fprintf(os.Stderr, "CN Country MMDB skipped: download failed: %v\n", err)
        cnDB = ""
      }
    } else if err := validateCountryMMDB(cnDB); err != nil {
      fmt.Fprintf(os.Stderr, "CN Country MMDB skipped: validation failed: %v\n", err)
      cnDB = ""
    }
  } else {
    fmt.Fprintln(os.Stderr, "CN Country MMDB skipped: no usable template configured")
    cnDB = ""
  }
  if hasCSV {
    var csvErr error
    extract := func(path string) error {
      return extractCSVArchive(path, paths)
    }
    if csvURL != "" {
      csvErr = downloadPrivateFile(csvURL, csvArchive, extract)
    } else {
      csvErr = extract(csvArchive)
    }
    if csvErr != nil {
      fmt.Fprintf(os.Stderr, "CN CSV archive skipped: %v\n", csvErr)
      hasCSV = false
    }
  }
  bld := new(netipx.IPSetBuilder)
  sourceCount4, sourceCount6 := 0, 0
  if hasCSV {
    count4, count6, csvErr := parseMaxMindCountryCSV(paths, bld)
    if csvErr != nil {
      fmt.Fprintf(os.Stderr, "CN CSV source skipped: %v\n", csvErr)
    } else {
      if count4 > 0 {
        sourceCount4++
      }
      if count6 > 0 {
        sourceCount6++
      }
    }
  }

  type fetchedSource struct { body []byte; err error }
  // 分批并发获取文本源，处理完一批后释放响应体，限制峰值内存占用。
  for start := 0; start < len(texts); start += maxSourceWorkers {
    end := min(start+maxSourceWorkers, len(texts))
    fetched := make([]fetchedSource, end-start)
    var wg sync.WaitGroup
    for offset, entry := range texts[start:end] {
      args, _ := entry["args"].(map[string]any)
      uri, _ := args["uri"].(string)
      wg.Add(1)
      go func(offset int, uri string) {
        defer wg.Done()
        fetched[offset].body, fetched[offset].err = fetchSource(uri, "", maxSourceBytes)
      }(offset, uri)
    }
    wg.Wait()

    for offset, entry := range texts[start:end] {
      args, _ := entry["args"].(map[string]any)
      name, _ := args["mark"].(string)
      if name == "" {
        name = fmt.Sprintf("source-%d", start+offset+1)
      }
      family, _ := args["onlyIPType"].(string)
      if fetched[offset].err != nil {
        fmt.Fprintf(os.Stderr, "CN source %s skipped: %v\n", name, fetched[offset].err)
        continue
      }
      var count4, count6 int
      var err error
      if entry["type"] == "apnic" {
        count4, count6, err = parseAPNICIPRanges(bld, fetched[offset].body)
      } else {
        var count int
        count, err = parseTextIPRanges(bld, fetched[offset].body, family)
        if family == "ipv4" {
          count4 = count
        } else {
          count6 = count
        }
      }
      fetched[offset].body = nil
      if err != nil {
        fmt.Fprintf(os.Stderr, "CN source %s skipped: %v\n", name, err)
        continue
      }
      if count4 > 0 {
        sourceCount4++
      }
      if count6 > 0 {
        sourceCount6++
      }
    }
  }
  if sourceCount4 < minCNSourceCount || sourceCount6 < minCNSourceCount {
    return fail(fmt.Errorf("insufficient CN source coverage: IPv4 sources=%d, IPv6 sources=%d, minimum=%d", sourceCount4, sourceCount6, minCNSourceCount))
  }

  if err := processCNPrefixes(bld); err != nil {
    return fail(fmt.Errorf("CN range processing: %w", err))
  }
  out := filepath.Join(output.OutputDir, output.OutputName)
  if err := buildCNDatabase(cnDB, out, bld, hasPriv); err != nil { return fail(fmt.Errorf("CN conversion: %w", err)) }
  if err := validateCNDatabase(out, hasPriv); err != nil { return fail(fmt.Errorf("cn.mmdb validation: %w", err)) }
  hash, err := sha256File(out)
  if err != nil { return fail(err) }
  return databaseResult{Success:true, Path:out, SHA256:hash}
}

type databaseOutput struct {
  OutputDir string
  OutputName string
}

// validateOutputConfig 按数据库标识读取输出配置，并限制输出位置和文件名。
func validateOutputConfig(config map[string]any, database string) (databaseOutput, error) {
  outputs, ok := config["output"].([]any)
  if !ok || len(outputs) != 2 {
    return databaseOutput{}, errors.New("config.json: exactly two database outputs are required")
  }
  expected := map[string]string{"cn":"cn.mmdb", "asn":"asn.mmdb"}
  if expected[database] == "" {
    return databaseOutput{}, fmt.Errorf("unsupported database %q", database)
  }
  seen := make(map[string]bool, len(expected))
  for _, raw := range outputs {
    entry, ok := raw.(map[string]any)
    if !ok || entry["type"] != "maxmindMMDB" || entry["action"] != "output" {
      return databaseOutput{}, errors.New("config.json: each output must be maxmindMMDB")
    }
    name, _ := entry["database"].(string)
    if expected[name] == "" {
      return databaseOutput{}, fmt.Errorf("config.json: invalid output database %q", name)
    }
    if seen[name] {
      return databaseOutput{}, fmt.Errorf("config.json: duplicate %s output", name)
    }
    seen[name] = true
    args, ok := entry["args"].(map[string]any)
    if !ok {
      return databaseOutput{}, fmt.Errorf("config.json: %s output args are required", name)
    }
    dir, _ := args["outputDir"].(string)
    file, _ := args["outputName"].(string)
    if filepath.Clean(dir) != "output" || file != expected[name] {
      return databaseOutput{}, fmt.Errorf("config.json: %s output must target output/%s", name, expected[name])
    }
  }
  if !seen["cn"] || !seen["asn"] {
    return databaseOutput{}, errors.New("config.json: both cn and asn outputs are required")
  }
  return databaseOutput{OutputDir:"./output", OutputName:expected[database]}, nil
}

// --- MaxMind CSV 与 IP 网段解析 ---
// parseMaxMindCountryCSV 根据位置 ID 查找国家代码，仅将中国的 IPv4 和 IPv6 网段加入集合。
func parseMaxMindCountryCSV(paths [3]string, bld *netipx.IPSetBuilder) (int, int, error) {
  file, err := os.Open(paths[0])
  if err != nil { return 0, 0, err }
  reader := csv.NewReader(file)
  reader.FieldsPerRecord = -1
  header, err := reader.Read()
  if err != nil {
    file.Close()
    return 0, 0, err
  }
  if len(header) < 5 ||
    strings.TrimPrefix(strings.TrimSpace(header[0]), "\ufeff") != "geoname_id" ||
    strings.TrimSpace(header[4]) != "country_iso_code" {
    file.Close()
    return 0, 0, errors.New("invalid country locations CSV header")
  }
  countries := map[string]string{}
  for {
    row, err := reader.Read()
    if err == io.EOF { break }
    if err != nil { file.Close(); return 0, 0, err }
    if len(row) < 5 { file.Close(); return 0, 0, errors.New("invalid locations CSV row") }
    id, code := strings.TrimSpace(row[0]), strings.ToUpper(strings.TrimSpace(row[4]))
    if id != "" && code != "" { countries[id] = code }
  }
  if err := file.Close(); err != nil { return 0, 0, err }
  if len(countries) == 0 { return 0, 0, errors.New("empty country locations") }
  builder4, builder6 := new(netipx.IPSetBuilder), new(netipx.IPSetBuilder)
  count4, err := parseMaxMindBlocksCSV(paths[1], "ipv4", countries, builder4)
  if err != nil { return count4, 0, err }
  count6, err := parseMaxMindBlocksCSV(paths[2], "ipv6", countries, builder6)
  if err != nil { return count4, count6, err }
  if count4+count6 == 0 { return 0, 0, errors.New("no CN ranges in MaxMind CSV") }
  set4, err := builder4.IPSet()
  if err != nil { return count4, count6, err }
  set6, err := builder6.IPSet()
  if err != nil { return count4, count6, err }
  bld.AddSet(set4)
  bld.AddSet(set6)
  return count4, count6, nil
}

func parseMaxMindBlocksCSV(path, family string, countries map[string]string, bld *netipx.IPSetBuilder) (int, error) {
  file, err := os.Open(path)
  if err != nil { return 0, err }
  defer file.Close()
  reader := csv.NewReader(file)
  reader.FieldsPerRecord = -1
  header, err := reader.Read()
  if err != nil {
    return 0, err
  }
  expected := []string{
    "network",
    "geoname_id",
    "registered_country_geoname_id",
    "represented_country_geoname_id",
  }
  if len(header) < len(expected) {
    return 0, errors.New("invalid blocks CSV header")
  }
  for i, field := range expected {
    value := strings.TrimSpace(header[i])
    if i == 0 {
      value = strings.TrimPrefix(value, "\ufeff")
    }
    if value != field {
      return 0, errors.New("invalid blocks CSV header")
    }
  }
  count := 0
  for {
    row, err := reader.Read()
    if err == io.EOF { break }
    if err != nil { return count, err }
    if len(row) < 4 { return count, errors.New("invalid blocks CSV row") }
    code := ""
    for _, id := range row[1:4] { if value := countries[strings.TrimSpace(id)]; value != "" { code = value; break } }
    if code != "CN" { continue }
    pfx, err := parsePrefix(row[0])
    if err != nil { return count, fmt.Errorf("invalid %s prefix %q: %w", family, row[0], err) }
    if family == "ipv4" && !pfx.Addr().Is4() || family == "ipv6" && !pfx.Addr().Is6() { return count, fmt.Errorf("unexpected address family: %s", pfx) }
    bld.AddPrefix(pfx)
    count++
  }
  return count, nil
}

// parseAPNICIPRanges 解析 APNIC delegated 记录，只接纳 CN 的已分配和已委派网段。
func parseAPNICIPRanges(bld *netipx.IPSetBuilder, data []byte) (int, int, error) {
  source := new(netipx.IPSetBuilder)
  valid4, valid6, invalid := 0, 0, 0
  scanner := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})))
  scanner.Buffer(make([]byte, 64*1024), 1<<20)
  for scanner.Scan() {
    line := strings.TrimSpace(scanner.Text())
    if line == "" || strings.HasPrefix(line, "#") {
      continue
    }
    fields := strings.Split(line, "|")
    if len(fields) < 7 || fields[0] != "apnic" || fields[1] != "CN" {
      continue
    }
    if fields[6] != "allocated" && fields[6] != "assigned" {
      continue
    }
    switch fields[2] {
    case "ipv4":
      start, err := netip.ParseAddr(fields[3])
      count, countErr := strconv.ParseUint(fields[4], 10, 32)
      if err != nil || !start.Is4() || countErr != nil || count == 0 {
        invalid++
        continue
      }
      startBytes := start.As4()
      startValue := uint64(startBytes[0])<<24 | uint64(startBytes[1])<<16 | uint64(startBytes[2])<<8 | uint64(startBytes[3])
      endValue := startValue + count - 1
      if endValue > 1<<32-1 {
        invalid++
        continue
      }
      endBytes := [4]byte{byte(endValue >> 24), byte(endValue >> 16), byte(endValue >> 8), byte(endValue)}
      source.AddRange(netipx.IPRangeFrom(start, netip.AddrFrom4(endBytes)))
      valid4++
    case "ipv6":
      prefix, err := netip.ParsePrefix(fields[3] + "/" + fields[4])
      if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
        invalid++
        continue
      }
      prefix = prefix.Masked()
      if prefix.Bits() < 16 {
        invalid++
        continue
      }
      source.AddPrefix(prefix)
      valid6++
    }
  }
  if err := scanner.Err(); err != nil {
    return 0, 0, fmt.Errorf("read APNIC source: %w", err)
  }
  total := valid4 + valid6
  if total == 0 {
    return 0, 0, errors.New("no valid CN IPv4 or IPv6 allocations in APNIC source")
  }
  if invalid > 3 && invalid*20 > total {
    return valid4, valid6, fmt.Errorf("too many invalid APNIC records: %d valid, %d invalid", total, invalid)
  }
  set, err := source.IPSet()
  if err != nil {
    return 0, 0, err
  }
  bld.AddSet(set)
  return valid4, valid6, nil
}

// parseTextIPRanges 解析文本网段，并拒绝无效项比例过高的数据源。
func parseTextIPRanges(bld *netipx.IPSetBuilder, data []byte, family string) (int, error) {
  if family != "ipv4" && family != "ipv6" {
    return 0, fmt.Errorf("unsupported IP family %q", family)
  }
  source := new(netipx.IPSetBuilder)
  valid, invalid := 0, 0
  scanner := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})))
  scanner.Buffer(make([]byte, 64*1024), 1<<20)
  for scanner.Scan() {
    line := strings.TrimSpace(scanner.Text())
    if line == "" || strings.HasPrefix(line, "#") {
      continue
    }
    pfx, err := parsePrefix(line)
    if err != nil || family == "ipv4" && !pfx.Addr().Is4() || family == "ipv6" && !pfx.Addr().Is6() {
      invalid++
      continue
    }
    source.AddPrefix(pfx)
    valid++
  }
  if err := scanner.Err(); err != nil {
    return 0, fmt.Errorf("read %s source: %w", family, err)
  }
  if valid == 0 {
    return 0, fmt.Errorf("no valid %s ranges", family)
  }
  if invalid > 3 && invalid*20 > valid {
    return valid, fmt.Errorf("too many invalid lines: %d valid, %d invalid", valid, invalid)
  }
  set, err := source.IPSet()
  if err != nil {
    return valid, err
  }
  bld.AddSet(set)
  return valid, nil
}

func archiveEntrySizeAllowed(total, size uint64) bool {
  limit := uint64(maxArchiveBytes)
  return size <= uint64(maxArchiveEntryBytes) && total <= limit && size <= limit-total
}

// parsePrefix 支持 CIDR 和单个 IP 地址，并规范化映射 IPv4 地址、清除网段中的主机位。
func parsePrefix(line string) (netip.Prefix, error) {
  line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
  if i := strings.Index(line, "#"); i >= 0 { line = strings.TrimSpace(line[:i]) }
  if line == "" { return netip.Prefix{}, errors.New("empty prefix") }
  pfx, err := netip.ParsePrefix(line)
  if err != nil {
    address, addressErr := netip.ParseAddr(line)
    if addressErr != nil { return netip.Prefix{}, err }
    pfx = netip.PrefixFrom(address, address.BitLen())
  }
  // 将 IPv4 映射 IPv6 地址转换为原生 IPv4，确保相同网段能够正确去重。
  if pfx.Addr().Is4In6() {
    if pfx.Bits() < 96 { return netip.Prefix{}, errors.New("invalid IPv4-mapped prefix") }
    pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
  }
  pfx = pfx.Masked()
  if pfx.Addr().Is4() && pfx.Bits() < 8 || pfx.Addr().Is6() && pfx.Bits() < 16 {
    return netip.Prefix{}, fmt.Errorf("prefix %s is too broad", pfx)
  }
  return pfx, nil
}

func processCNPrefixes(bld *netipx.IPSetBuilder) error {
  private, err := reservedIPSet()
  if err != nil {
    return err
  }
  bld.RemoveSet(private)
  return nil
}

var reservedIPSet = sync.OnceValues(func() (*netipx.IPSet, error) {
  bld := new(netipx.IPSetBuilder)
  for _, value := range privateCIDRs {
    pfx, err := netip.ParsePrefix(value)
    if err != nil {
      return nil, err
    }
    bld.AddPrefix(pfx)
  }
  exceptions := new(netipx.IPSetBuilder)
  for _, value := range globallyReachableCIDRs {
    pfx, err := netip.ParsePrefix(value)
    if err != nil {
      return nil, err
    }
    exceptions.AddPrefix(pfx)
  }
  exceptionSet, err := exceptions.IPSet()
  if err != nil {
    return nil, err
  }
  bld.RemoveSet(exceptionSet)
  return bld.IPSet()
})

// writerPrivateIPSet 返回适合写入 MMDB 的 PRIVATE 网段，排除 mmdbwriter 内置别名网络。
func writerPrivateIPSet() (*netipx.IPSet, error) {
  reserved, err := reservedIPSet()
  if err != nil {
    return nil, err
  }
  aliases := new(netipx.IPSetBuilder)
  for _, value := range writerAliasedCIDRs {
    pfx, err := netip.ParsePrefix(value)
    if err != nil {
      return nil, err
    }
    aliases.AddPrefix(pfx)
  }
  aliasSet, err := aliases.IPSet()
  if err != nil {
    return nil, err
  }
  private := new(netipx.IPSetBuilder)
  private.AddSet(reserved)
  private.RemoveSet(aliasSet)
  return private.IPSet()
}


// --- CN MMDB 写入与校验 ---
// buildCNDatabase 将已完成 PRIVATE 排除处理的 CN 网段写入 MMDB，并追加 PRIVATE 分类。
func buildCNDatabase(sourcePath, out string, cnBuilder *netipx.IPSetBuilder, includePrivate bool) error {
  // 默认使用内置 CN 记录和当前时间；有效的 Country.mmdb 可覆盖这两个默认值。
  epoch := time.Now().Unix()
  record := fallbackChinaRecord()
  var err error
  if sourcePath != "" {
    source, err := maxminddb.Open(sourcePath)
    if err != nil {
      fmt.Fprintf(os.Stderr, "CN Country MMDB template ignored: %v\n", err)
    } else {
      epoch = int64(source.Metadata.BuildEpoch)
      sourceRecord, recordErr := findChinaRecord(source)
      closeErr := source.Close()
      if recordErr != nil {
        fmt.Fprintf(os.Stderr, "CN Country MMDB CN record ignored: %v\n", recordErr)
      } else if closeErr != nil {
        fmt.Fprintf(os.Stderr, "CN Country MMDB close warning: %v\n", closeErr)
      } else {
        record = sourceRecord
      }
    }
  }

  var privateSet *netipx.IPSet
  if includePrivate {
    privateSet, err = writerPrivateIPSet()
    if err != nil { return err }
  }
  cnSet, err := cnBuilder.IPSet()
  if err != nil { return err }
  cnPrefixes := cnSet.Prefixes()
  if len(cnPrefixes) == 0 {
    return errors.New("no CN prefixes remain after private exclusions")
  }
  has4, has6 := false, false
  for _, pfx := range cnPrefixes {
    if pfx.Addr().Is4() {
      has4 = true
    } else if pfx.Addr().Is6() {
      has6 = true
    }
  }
  if !has4 || !has6 {
    return fmt.Errorf("CN prefixes must include IPv4 and IPv6: IPv4=%t, IPv6=%t", has4, has6)
  }

  writer, err := mmdbwriter.New(mmdbwriter.Options{
    DatabaseType:"GeoLite2-Country",
    Description:map[string]string{"en":"Customized GeoLite2 Country database"},
    Languages:[]string{"de","en","es","fr","ja","pt-BR","ru","zh-CN"},
    BuildEpoch:epoch,
    RecordSize:24,
    IncludeReservedNetworks:true,
  })
  if err != nil { return err }
  for _, pfx := range cnPrefixes {
    if err := writer.Insert(netipx.PrefixIPNet(pfx), record); err != nil { return err }
  }
  if includePrivate {
    privateRecord := mmdbtype.Map{"country":mmdbtype.Map{"iso_code":mmdbtype.String("PRIVATE")}}
    for _, pfx := range privateSet.Prefixes() {
      if err := writer.Insert(netipx.PrefixIPNet(pfx), privateRecord); err != nil { return err }
    }
  }
  if err := os.MkdirAll(filepath.Dir(out), 0755); err != nil { return err }
  file, err := os.CreateTemp(filepath.Dir(out), "."+filepath.Base(out)+"-*.tmp")
  if err != nil { return err }
  temp := file.Name()
  defer os.Remove(temp)
  _, writeErr := writer.WriteTo(file)
  closeErr := file.Close()
  if writeErr != nil { return writeErr }
  if closeErr != nil { return closeErr }
  if err := os.Rename(temp, out); err != nil { return err }
  return nil
}

func fallbackChinaRecord() mmdbtype.Map {
  country := mmdbtype.Map{
    "names": mmdbtype.Map{
      "en": mmdbtype.String("China"),
      "zh-CN": mmdbtype.String("中国"),
    },
    "iso_code": mmdbtype.String("CN"),
  }
  return mmdbtype.Map{
    "continent": mmdbtype.Map{
      "code": mmdbtype.String("AS"),
      "names": mmdbtype.Map{
        "en": mmdbtype.String("Asia"),
        "zh-CN": mmdbtype.String("亚洲"),
      },
    },
    "country": country,
    "registered_country": country,
  }
}

func findChinaRecord(source *maxminddb.Reader) (mmdbtype.Map, error) {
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

// PRIVATE 是代理路由兼容分类，包含局域网、保留及其他特殊用途地址，不等同于 RFC 1918 私有地址。
var privateCIDRs = []string{
  "0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8",
  "169.254.0.0/16","172.16.0.0/12","192.0.0.0/24","192.0.2.0/24",
  "192.88.99.0/24","192.168.0.0/16",
  "198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/4",
  "240.0.0.0/4","255.255.255.255/32","::/127",
  "64:ff9b:1::/48","100::/64","100:0:0:1::/64","2001::/23","2001:db8::/32","2002::/16",
  "3fff::/20","5f00::/16","fc00::/7","fe80::/10","ff00::/8",
}

// mmdbwriter 内置 IPv4 别名网络，不能作为普通网段插入。
var writerAliasedCIDRs = []string{"2001::/32","2002::/16"}

// IANA 登记为全球可达的特殊用途例外网段。
var globallyReachableCIDRs = []string{
  "192.0.0.9/32","192.0.0.10/32",
  "2001:1::1/128","2001:1::2/128","2001:1::3/128",
  "2001:3::/32","2001:4:112::/48","2001:20::/28","2001:30::/28",
}

func openValidatedMMDB(path, databaseType string) (*maxminddb.Reader, error) {
  info, err := os.Stat(path)
  if err != nil {
    return nil, err
  }
  if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxDatabaseBytes {
    return nil, fmt.Errorf("%s MMDB file has an invalid size or type", databaseType)
  }
  reader, err := maxminddb.Open(path)
  if err != nil {
    return nil, err
  }
  if err := reader.Verify(); err != nil {
    reader.Close()
    return nil, err
  }
  if reader.Metadata.DatabaseType != databaseType || reader.Metadata.BuildEpoch <= 0 {
    reader.Close()
    return nil, fmt.Errorf("%s MMDB metadata is invalid", databaseType)
  }
  return reader, nil
}

func validateCNDatabase(path string, includePrivate bool) error {
  reader, err := openValidatedMMDB(path, "GeoLite2-Country")
  if err != nil {
    return err
  }
  defer reader.Close()
  hasCN, has4, has6 := false, false, false
  hasPriv4, hasPriv6 := false, false
  for network := range reader.Networks() {
    var record geoip2.Country
    if err := network.Decode(&record); err != nil { return err }
    code := strings.ToUpper(record.Country.ISOCode)
    isIPv4, isIPv6 := network.Prefix().Addr().Is4(), network.Prefix().Addr().Is6()
    switch code {
    case "CN":
      hasCN = true
      has4 = has4 || isIPv4
      has6 = has6 || isIPv6
    case "PRIVATE":
      hasPriv4 = hasPriv4 || isIPv4
      hasPriv6 = hasPriv6 || isIPv6
    default:
      return fmt.Errorf("unexpected country code %q in CN MMDB", code)
    }
  }
  if !hasCN || !has4 || !has6 || includePrivate && (!hasPriv4 || !hasPriv6) || !includePrivate && (hasPriv4 || hasPriv6) {
    return fmt.Errorf("CN MMDB records are incomplete: CN=%t, IPv4=%t, IPv6=%t, PRIVATE IPv4=%t, PRIVATE IPv6=%t, expected PRIVATE=%t", hasCN, has4, has6, hasPriv4, hasPriv6, includePrivate)
  }
  return nil
}

func validateASNDatabase(path string) error {
  reader, err := openValidatedMMDB(path, "GeoLite2-ASN")
  if err != nil {
    return err
  }
  defer reader.Close()
  hasNetwork := false
  for network := range reader.Networks() {
    var record geoip2.ASN
    if err := network.Decode(&record); err != nil {
      return fmt.Errorf("decode ASN network %s: %w", network.Prefix(), err)
    }
    if record.AutonomousSystemNumber == 0 {
      return fmt.Errorf("ASN network %s has no autonomous system number", network.Prefix())
    }
    hasNetwork = true
  }
  if !hasNetwork {
    return errors.New("MMDB contains no networks")
  }
  return nil
}

// --- ASN 数据构建与校验 ---
// asnBuild 独立获取、校验并生成 ASN 数据库，不依赖 CN 数据库构建结果。
func asnBuild(config map[string]any) databaseResult {
  fail := func(err error) databaseResult { return databaseResult{Error:err.Error()} }
  inputs, ok := config["input"].([]any)
  if !ok {
    return fail(errors.New("config.json: input must be an array"))
  }
  source, sourceURL := "", ""
  found, disabled := false, false
  for i, raw := range inputs {
    entry, ok := raw.(map[string]any)
    if !ok {
      return fail(fmt.Errorf("config input %d is invalid", i))
    }
    database, _ := entry["database"].(string)
    if database != "asn" {
      continue
    }
    if found {
      return fail(errors.New("config.json: duplicate ASN input"))
    }
    found = true
    enabled, ok := entry["enabled"].(bool)
    if !ok {
      return fail(errors.New("config.json: ASN input enabled must be a boolean"))
    }
    if !enabled {
      disabled = true
      continue
    }
    args, _ := entry["args"].(map[string]any)
    source, _ = args["path"].(string)
    sourceURL, _ = args["url"].(string)
    if entry["type"] != "maxmindMMDB" || entry["action"] != "copy" || source == "" {
      return fail(errors.New("config.json: ASN input must define a maxmindMMDB copy path"))
    }
  }
  if !found {
    return fail(errors.New("config.json: missing ASN input"))
  }
  if disabled {
    return databaseResult{Disabled: true}
  }
  output, err := validateOutputConfig(config, "asn")
  if err != nil {
    return fail(err)
  }
  if sourceURL != "" {
    if err := downloadPrivateFile(sourceURL, source, validateASNDatabase); err != nil {
      return fail(fmt.Errorf("ASN.mmdb download: %w", err))
    }
  } else if err := validateASNDatabase(source); err != nil {
    return fail(fmt.Errorf("ASN.mmdb: %w", err))
  }
  target := filepath.Join(output.OutputDir, output.OutputName)
  if err := copyFile(source, target); err != nil {
    return fail(err)
  }
  if err := validateASNDatabase(target); err != nil {
    return fail(fmt.Errorf("ASN output validation: %w", err))
  }
  hash, err := sha256File(target)
  if err != nil { return fail(err) }
  return databaseResult{Success:true, Path:target, SHA256:hash}
}

// --- MaxMind Country CSV 解压与文件检查 ---
// extractCSVArchive 从下载的压缩包中安全提取构建所需的 GeoLite2 CSV 文件。
func extractCSVArchive(archivePath string, paths [3]string) error {
  archive, err := zip.OpenReader(archivePath)
  if err != nil {
    return err
  }
  defer archive.Close()

  targets := map[string]string{
    "GeoLite2-Country-Locations-en.csv": paths[0],
    "GeoLite2-Country-Blocks-IPv4.csv": paths[1],
    "GeoLite2-Country-Blocks-IPv6.csv": paths[2],
  }
  extracted := make(map[string]bool, len(targets))
  for name, path := range targets {
    if path == "" || filepath.Base(path) != name {
      return fmt.Errorf("invalid extraction path for %s", name)
    }
    if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
      return err    }
  }

  var totalSize uint64
  for _, file := range archive.File {
    base := filepath.Base(file.Name)
    targetPath, ok := targets[base]
    if !ok {
      continue
    }
    if extracted[base] {
      return fmt.Errorf("duplicate %s in archive", base)
    }
    if !archiveEntrySizeAllowed(totalSize, file.UncompressedSize64) {
      return fmt.Errorf("%s exceeds the archive extraction size limit", base)
    }
    reader, err := file.Open()
    if err != nil {
      return err
    }
    target, err := os.Create(targetPath)
    if err != nil {
      reader.Close()
      return err
    }
    limit := uint64(maxArchiveBytes) - totalSize
    if limit > maxArchiveEntryBytes {
      limit = maxArchiveEntryBytes
    }
    written, copyErr := io.Copy(target, io.LimitReader(reader, int64(limit)+1))
    closeErr := target.Close()
    reader.Close()
    if copyErr != nil {
      return copyErr
    }
    if closeErr != nil {
      return closeErr
    }
    if uint64(written) > limit {
      return fmt.Errorf("%s exceeds the archive extraction size limit", base)
    }
    totalSize += uint64(written)
    extracted[base] = true
  }

  for name, path := range targets {
    if !extracted[name] {
      return fmt.Errorf("missing %s in archive", name)
    }
    info, err := os.Stat(path)
    if err != nil || info.Size() < 100 {
      return fmt.Errorf("%s is missing or too small", name)
    }
  }
  return nil
}

// validateCountryMMDB 验证 Country 数据库完整性及元数据。
func validateCountryMMDB(path string) error {
  reader, err := openValidatedMMDB(path, "GeoLite2-Country")
  if err != nil {
    return err
  }
  defer reader.Close()
  return nil
}

// --- 私有 MaxMind 文件下载 ---
// downloadPrivateFile 使用 TOKEN 下载私有文件，处理临时文件后再原子替换目标文件。
func validatePrivateSourceURL(uri string) error {
  parsedURL, err := url.Parse(uri)
  if err != nil || parsedURL.Scheme != "https" || !strings.EqualFold(parsedURL.Host, "raw.githubusercontent.com") || parsedURL.User != nil {
    return errors.New("private source URL must use raw.githubusercontent.com over HTTPS")
  }
  return nil
}

func downloadPrivateFile(uri, path string, prepare func(string) error) error {
  if err := validatePrivateSourceURL(uri); err != nil {
    return err
  }
  token := os.Getenv("TOKEN")
  if token == "" {
    return errors.New("TOKEN is not set")
  }
  body, err := fetchSource(uri, token, maxPrivateSourceBytes)
  if err != nil {
    return err
  }
  if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
    return err
  }
  temp, err := os.CreateTemp(filepath.Dir(path), ".geoip-download-*")
  if err != nil {
    return err
  }
  tempPath := temp.Name()
  defer os.Remove(tempPath)
  _, writeErr := temp.Write(body)
  syncErr := temp.Sync()
  closeErr := temp.Close()
  if writeErr != nil { return writeErr }
  if syncErr != nil { return syncErr }
  if closeErr != nil { return closeErr }
  if err := prepare(tempPath); err != nil {
    return fmt.Errorf("download validation: %w", err)
  }
  if err := os.Rename(tempPath, path); err != nil { return err }
  return nil
}

func fetchSource(uri, token string, maxBytes int64) ([]byte, error) {
  body, status, err := fetchHTTP(uri, token, nil, maxBytes)
  if err != nil {
    return nil, err
  }
  if status != http.StatusOK {
    return nil, fmt.Errorf("HTTP %d", status)
  }
  if len(body) == 0 {
    return nil, errors.New("empty response")
  }
  trimmed := bytes.ToLower(bytes.TrimSpace(body))
  if bytes.HasPrefix(trimmed, []byte("<!doctype html")) || bytes.HasPrefix(trimmed, []byte("<html")) {
    return nil, errors.New("HTML response")
  }
  return body, nil
}

// fetchHTTP 统一处理 HTTPS GET、鉴权、响应大小限制和临时错误重试。
func fetchHTTP(uri, token string, headers http.Header, maxBytes int64) ([]byte, int, error) {
  parsedURL, err := url.Parse(uri)
  if err != nil || parsedURL.Scheme != "https" || parsedURL.Hostname() == "" || parsedURL.User != nil {
    return nil, 0, errors.New("request URL must be a valid HTTPS URL without user information")
  }
  if maxBytes <= 0 {
    return nil, 0, errors.New("response size limit must be positive")
  }

  var lastErr error
  for attempt := 1; attempt <= maxHTTPAttempts; attempt++ {
    req, err := http.NewRequest(http.MethodGet, uri, nil)
    if err != nil {
      return nil, 0, err
    }
    req.Header.Set("User-Agent", "GeoIP/1.0")
    for key, values := range headers {
      for _, value := range values {
        req.Header.Add(key, value)
      }
    }
    if token != "" {
      req.Header.Set("Authorization", "Bearer "+token)
    }

    requestClient := *client
    if maxBytes > maxSourceBytes {
      requestClient.Timeout = largeDownloadTimeout
    }
    checkRedirect := requestClient.CheckRedirect
    requestClient.CheckRedirect = func(next *http.Request, via []*http.Request) error {
      if next.URL.Scheme != "https" {
        return fmt.Errorf("%w: HTTPS required", errUnsafeRedirect)
      }
      if token != "" && len(via) > 0 && next.URL.Host != via[0].URL.Host {
        return fmt.Errorf("%w: authenticated request cannot change host", errUnsafeRedirect)
      }
      if checkRedirect != nil {
        return checkRedirect(next, via)
      }
      if len(via) >= 10 {
        return errors.New("stopped after 10 redirects")
      }
      return nil
    }
    resp, err := requestClient.Do(req)
    if err != nil {
      if errors.Is(err, errUnsafeRedirect) {
        return nil, 0, err
      }
      lastErr = err
    } else {
      body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
      resp.Body.Close()
      if readErr != nil {
        lastErr = readErr
      } else if int64(len(body)) > maxBytes {
        return nil, resp.StatusCode, fmt.Errorf("response exceeds %d MiB", maxBytes/(1<<20))
      } else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
        return body, resp.StatusCode, nil
      } else {
        if !retryableHTTPStatus(resp.StatusCode) {
          return body, resp.StatusCode, nil
        }
        lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
        if attempt < maxHTTPAttempts {
          time.Sleep(httpRetryDelay(resp, attempt))
          continue
        }
      }
    }

    if attempt < maxHTTPAttempts {
      time.Sleep(time.Duration(attempt*2) * time.Second)
    }
  }
  return nil, 0, lastErr
}

func retryableHTTPStatus(status int) bool {
  return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500
}

func httpRetryDelay(resp *http.Response, attempt int) time.Duration {
  delay := time.Duration(attempt*2) * time.Second
  if value := resp.Header.Get("Retry-After"); value != "" {
    if seconds, err := strconv.Atoi(value); err == nil {
      switch {
      case seconds <= 0:
        delay = 0
      case seconds >= 60:
        delay = time.Minute
      default:
        delay = time.Duration(seconds) * time.Second
      }
    } else if numErr, ok := err.(*strconv.NumError); ok && numErr.Err == strconv.ErrRange {
      if strings.HasPrefix(value, "-") {
        delay = 0
      } else {
        delay = time.Minute
      }
    } else if retryTime, err := http.ParseTime(value); err == nil {
      delay = time.Until(retryTime)
    }
  }
  if delay < 0 {
    return 0
  }
  if delay > time.Minute {
    return time.Minute
  }
  return delay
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
  output, err := os.CreateTemp(filepath.Dir(target), ".geoip-copy-*")
  if err != nil {
    return err
  }
  temp := output.Name()
  defer os.Remove(temp)
  if _, err := io.Copy(output, input); err != nil {
    output.Close()
    return err
  }
  if err := output.Sync(); err != nil {
    output.Close()
    return err
  }
  if err := output.Chmod(0644); err != nil {
    output.Close()
    return err
  }
  if err := output.Close(); err != nil {
    return err
  }
  return os.Rename(temp, target)
}

func sha256File(path string) (string, error) {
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
func writeJobSummary(result buildResult) {
  path := os.Getenv("GITHUB_STEP_SUMMARY")
  if path == "" {
    return
  }
  file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
  if err != nil {
    return
  }
  defer file.Close()

  fmt.Fprintf(file, "## GeoIP\n\n- Status: `%s`\n- Trigger: `%s`\n", buildStatus(result), result.Trigger)
  for _, item := range []struct {
    name string
    data databaseResult
  }{
    {"cn.mmdb", result.CN},
    {"asn.mmdb", result.ASN},
  } {
    status := "failed"
    if item.data.Success {
      status = "success"    } else if item.data.Disabled {
      status = "disabled"
    }
    fmt.Fprintf(file, "- %s: %s", item.name, status)
    if item.data.Error != "" {
      fmt.Fprintf(file, " — %s", item.data.Error)
    }
    fmt.Fprintln(file)
  }
}

// --- 数据库发布总流程 ---
// publish 根据触发方式发布数据库，并更新 mmdb 分支。
func publish(result buildResult, forceUpdate bool) error {
  repo := os.Getenv("GITHUB_REPOSITORY")
  if repo == "" || os.Getenv("GH_TOKEN") == "" {
    return errors.New("GITHUB_REPOSITORY and GH_TOKEN are required")
  }

  branchSHA, branchExists, err := branchSHA(repo)
  if err != nil {
    return err
  }

  oldHashes := make(map[string]string, 2)
  oldDatabases := make(map[string][]byte, 2)
  if branchExists {
    for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
      data, found, err := downloadDatabase(repo, branchSHA, name)
      if err != nil {
        return err
      }
      if found {
        oldHashes[name] = sha256Bytes(data)
        oldDatabases[name] = data
      }
    }
  }

  built := map[string]databaseResult{
    "cn.mmdb": result.CN,
    "asn.mmdb": result.ASN,
  }
  shouldPublish := make(map[string]bool, 2)
  changed := make(map[string]bool, 2)
  successful := make(map[string][]byte, 2)
  rebuilt := make(map[string]bool, 2)
  for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
    item := built[name]
    if !item.Success {
      continue
    }
    data, err := os.ReadFile(item.Path)
    if err != nil {
      return err
    }
    if sha256Bytes(data) != item.SHA256 {
      return fmt.Errorf("%s changed after validation", name)
    }
    changed[name] = item.SHA256 != oldHashes[name]
    shouldPublish[name] = forceUpdate || changed[name]
    successful[name] = data
    rebuilt[name] = true
  }

  commitDatabases := make(map[string][]byte, 2)
  if forceUpdate {
    for name, data := range oldDatabases {
      commitDatabases[name] = data
    }
    for name, data := range successful {
      commitDatabases[name] = data
    }
  } else {
    for name, data := range successful {
      if changed[name] {
        commitDatabases[name] = data
      }
    }
  }
  shouldCommit := len(commitDatabases) > 0
  forceSnapshot := forceUpdate && len(commitDatabases) == 2
  if forceUpdate && !forceSnapshot {
    return errors.New("force update requires a complete CN and ASN snapshot; mmdb branch was not changed")
  }
  if shouldCommit {
    commitSHA, err := createDatabaseCommit(repo, branchSHA, branchExists, commitDatabases)
    if err != nil {
      return err
    }
    if err := pushDatabaseBranch(repo, branchExists, commitSHA); err != nil {
      return err
    }
  }

  if forceSnapshot {
    shouldPublish["cn.mmdb"] = true
    shouldPublish["asn.mmdb"] = true
  }
  cdnFailed := false
  for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
    if !shouldPublish[name] {
      continue
    }
    url := "https://purge.jsdelivr.net/gh/" + repo + "@mmdb/" + name
    _, status, err := fetchHTTP(url, "", nil, 1<<20)
    if err != nil || status < 200 || status >= 300 {
      cdnFailed = true
    }
  }

  releaseDatabases := make(map[string][]byte, 2)
  for name, data := range oldDatabases {
    releaseDatabases[name] = data
  }
  for name, data := range successful {
    releaseDatabases[name] = data
  }

  releaseStatus := "skipped: incomplete mmdb snapshot"
  var releaseErr error
  if len(releaseDatabases) == 2 {
    releaseStatus, releaseErr = publishRelease(repo, releaseDatabases, forceUpdate, rebuilt)
  } else {
    fmt.Fprintln(os.Stderr, "GitHub Release skipped: mmdb branch does not contain both databases")
  }

  summaryPath := os.Getenv("GITHUB_STEP_SUMMARY")
  if summaryPath != "" {
    file, err := os.OpenFile(summaryPath, os.O_APPEND|os.O_WRONLY, 0644)
    if err == nil {
      branchStatus := "unchanged"
      if shouldCommit {
        branchStatus = "committed"
      }
      fmt.Fprintf(file, "\n## Publication\n\n- Force update: %t\n- mmdb branch: %s\n", forceUpdate, branchStatus)
      if cdnFailed {
        fmt.Fprintln(file, "- jsDelivr purge: failed")
      } else {
        fmt.Fprintln(file, "- jsDelivr purge: success")
      }
      fmt.Fprintf(file, "- GitHub Release: %s\n", releaseStatus)
      if releaseErr != nil {
        fmt.Fprintf(file, "  - Error: %s\n", releaseErr)
      }
      file.Close()
    }
  }
  if cdnFailed {
    fmt.Fprintln(os.Stderr, "jsDelivr purge failed; database publication remains valid")
  }
  if releaseErr != nil {
    return fmt.Errorf("GitHub Release: %w", releaseErr)
  }
  return nil
}

type githubReleaseAsset struct {
  ID     int64  `json:"id"`
  Name   string `json:"name"`
  Digest string `json:"digest"`
}

type githubRelease struct {
  ID         int64                `json:"id"`
  TagName    string               `json:"tag_name"`
  Name       string               `json:"name"`
  Body       string               `json:"body"`
  UploadURL  string               `json:"upload_url"`
  Draft      bool                 `json:"draft"`
  Prerelease bool                 `json:"prerelease"`
  Assets     []githubReleaseAsset `json:"assets"`
}

// listGitHubReleases 获取全部发行版，避免历史编号超过单页限制后重复计数。
func listGitHubReleases(repo string) ([]githubRelease, error) {
  releases := make([]githubRelease, 0, 32)
  for page := 1; page <= 1000; page++ {
    endpoint := fmt.Sprintf("repos/%s/releases?per_page=100&page=%d", repo, page)
    output, err := githubAPIRequest(http.MethodGet, endpoint, nil)
    if err != nil {
      return nil, err
    }
    var batch []githubRelease
    if err := json.Unmarshal(output, &batch); err != nil {
      return nil, fmt.Errorf("decode GitHub Releases page %d: %w", page, err)
    }
    releases = append(releases, batch...)
    if len(batch) < 100 {
      return releases, nil
    }
  }
  return nil, errors.New("GitHub Releases pagination exceeded 1000 pages")
}

// releaseTagNumbers 解析新旧标签，旧版 vYYYY.MM.DD.N 仅提供累计编号。
func releaseTagNumbers(tag string) (string, int, int, bool) {
  legacy := strings.HasPrefix(tag, "v")
  tag = strings.TrimPrefix(tag, "v")
  parts := strings.Split(tag, ".")
  if len(parts) != 4 && len(parts) != 5 {
    return "", 0, 0, false
  }
  date := strings.Join(parts[:3], ".")
  if _, err := time.Parse("2006.01.02", date); err != nil {
    return "", 0, 0, false
  }
  total, err := strconv.Atoi(parts[3])
  if err != nil || total < 1 {
    return "", 0, 0, false
  }
  daily := 0
  if len(parts) == 5 && !legacy {
    daily, err = strconv.Atoi(parts[4])
    if err != nil || daily < 1 {
      return "", 0, 0, false
    }
  } else if len(parts) == 5 {
    return "", 0, 0, false
  }
  return date, total, daily, true
}

// nextReleaseTag 按 YYYY.MM.DD.累计数量.当日次数 生成下一个标签。
func nextReleaseTag(releases []githubRelease, now time.Time) string {
  date := now.Format("2006.01.02")
  total, daily := 0, 0
  for _, release := range releases {
    if release.Draft || release.Prerelease {
      continue
    }
    tagDate, tagTotal, tagDaily, ok := releaseTagNumbers(release.TagName)
    if !ok {
      continue
    }
    if tagTotal > total {
      total = tagTotal
    }
    if tagDate == date && tagDaily > daily {
      daily = tagDaily
    }
  }
  return fmt.Sprintf("%s.%d.%d", date, total+1, daily+1)
}

// releaseAssetsMatch 检查本次成功构建的数据库是否已存在于发行版。
func releaseAssetsMatch(repo string, release githubRelease, databases map[string][]byte) (bool, error) {
  assets := make(map[string]githubReleaseAsset, len(release.Assets))
  for _, asset := range release.Assets {
    assets[asset.Name] = asset
  }
  for name, data := range databases {
    asset, ok := assets[name]
    if !ok {
      return false, nil
    }
    expected := "sha256:" + sha256Bytes(data)
    if asset.Digest != "" {
      if asset.Digest != expected {
        return false, nil
      }
      continue
    }
    downloaded, err := downloadGitHubAsset(repo, asset.ID)
    if err != nil {
      return false, fmt.Errorf("verify previous Release asset %s: %w", name, err)
    }
    if sha256Bytes(downloaded) != sha256Bytes(data) {
      return false, nil
    }
  }
  return len(databases) > 0, nil
}

// downloadGitHubAsset 通过带鉴权的 API 下载附件，支持私有仓库及 GitHub 安全重定向。
func downloadGitHubAsset(repo string, assetID int64) ([]byte, error) {
  if assetID <= 0 {
    return nil, errors.New("Release asset has no valid ID")
  }
  req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("https://api.github.com/repos/%s/releases/assets/%d", repo, assetID), nil)
  if err != nil {
    return nil, err
  }
  req.Header.Set("Accept", "application/octet-stream")
  req.Header.Set("Authorization", "Bearer "+os.Getenv("GH_TOKEN"))
  req.Header.Set("User-Agent", "GeoIP/1.0")
  req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
  downloadClient := *client
  downloadClient.Timeout = 15 * time.Minute
  downloadClient.CheckRedirect = func(next *http.Request, via []*http.Request) error {
    if next.URL.Scheme != "https" || len(via) >= 10 {
      return errors.New("unsafe Release asset redirect")
    }
    return nil
  }
  resp, err := downloadClient.Do(req)
  if err != nil {
    return nil, err
  }
  defer resp.Body.Close()
  if resp.StatusCode != http.StatusOK {
    return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
  }
  data, err := io.ReadAll(io.LimitReader(resp.Body, maxDatabaseBytes+1))
  if err != nil {
    return nil, err
  }
  if int64(len(data)) > maxDatabaseBytes {
    return nil, errors.New("Release asset exceeds database size limit")
  }
  return data, nil
}

// createGitHubRelease 创建正式发行版，并将标签固定到 main 当前提交。
func createGitHubRelease(repo, tag, notes string) (githubRelease, bool, error) {
  payload := map[string]any{
    "tag_name": tag,    "name": tag,
    "body": notes,
    "target_commitish": "main",
    "draft": false,
    "prerelease": false,
  }
  output, err := githubAPIRequest(http.MethodPost, "repos/"+repo+"/releases", payload)
  created := err == nil
  if err != nil {
    recovered, lookupErr := githubAPIRequest(http.MethodGet, "repos/"+repo+"/releases/tags/"+url.PathEscape(tag), nil)
    if lookupErr != nil {
      return githubRelease{}, false, err
    }
    var existing githubRelease
    if decodeErr := json.Unmarshal(recovered, &existing); decodeErr != nil {
      return githubRelease{}, false, decodeErr
    }
    if existing.TagName != tag || existing.Name != tag || existing.Body != notes || existing.Draft || existing.Prerelease {
      return githubRelease{}, false, fmt.Errorf("Release tag %s exists but does not match this publication", tag)
    }
    output = recovered
    created = true
  }
  var release githubRelease
  if err := json.Unmarshal(output, &release); err != nil {
    return githubRelease{}, false, err
  }
  if release.TagName != tag || release.Name != tag || release.Body != notes || release.Draft || release.Prerelease {
    return githubRelease{}, false, errors.New("GitHub returned a Release that does not match this publication")
  }
  if release.ID == 0 || release.UploadURL == "" {
    return githubRelease{}, false, errors.New("GitHub returned an incomplete Release response")
  }
  return release, created, nil
}

// uploadReleaseAsset 上传附件；新发行版不允许存在重复文件。
func uploadReleaseAsset(release githubRelease, repo, name string, data []byte) error {
  expected := sha256Bytes(data)
  for _, asset := range release.Assets {
    if asset.Name != name {
      continue
    }
    if asset.Digest != "" {
      if asset.Digest == "sha256:"+expected {
        return nil
      }
      return fmt.Errorf("Release already contains an unexpected %s asset", name)
    }
    downloaded, err := downloadGitHubAsset(repo, asset.ID)
    if err != nil {
      return fmt.Errorf("verify existing Release asset %s: %w", name, err)
    }
    if sha256Bytes(downloaded) == expected {
      return nil
    }
    return fmt.Errorf("Release already contains an unexpected %s asset", name)
  }
  return uploadReleaseAssetData(release, repo, name, data)
}

// uploadReleaseAssetData 上传单个附件并校验内容哈希。
func uploadReleaseAssetData(release githubRelease, repo, name string, data []byte) error {
  expectedDigest := "sha256:" + sha256Bytes(data)
  uploadURL := strings.Split(release.UploadURL, "{")[0]
  parsed, err := url.Parse(uploadURL)
  if err != nil {
    return err
  }
  expectedPath := "/repos/" + repo + "/releases/" + strconv.FormatInt(release.ID, 10) + "/assets"
  if parsed.Scheme != "https" || parsed.Host != "uploads.github.com" || parsed.Path != expectedPath {
    return errors.New("GitHub returned an unexpected Release upload URL")
  }
  query := parsed.Query()
  query.Set("name", name)
  parsed.RawQuery = query.Encode()

  req, err := http.NewRequest(http.MethodPost, parsed.String(), bytes.NewReader(data))
  if err != nil {
    return err
  }
  req.Header.Set("Accept", "application/vnd.github+json")
  req.Header.Set("Authorization", "Bearer "+os.Getenv("GH_TOKEN"))
  req.Header.Set("Content-Type", "application/octet-stream")
  req.Header.Set("User-Agent", "GeoIP/1.0")
  req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

  uploadClient := *client
  uploadClient.Timeout = largeDownloadTimeout
  uploadClient.CheckRedirect = func(*http.Request, []*http.Request) error {
    return errors.New("unexpected redirect while uploading Release asset")
  }
  resp, err := uploadClient.Do(req)
  if err != nil {
    recovered, lookupErr := githubAPIRequest(http.MethodGet, fmt.Sprintf("repos/%s/releases/%d", repo, release.ID), nil)
    if lookupErr == nil {
      var latest githubRelease
      if json.Unmarshal(recovered, &latest) == nil {
        for _, existing := range latest.Assets {
          if existing.Name != name || existing.ID <= 0 {
            continue
          }
          if existing.Digest == expectedDigest {
            return nil
          }
          downloaded, downloadErr := downloadGitHubAsset(repo, existing.ID)
          if downloadErr == nil && sha256Bytes(downloaded) == sha256Bytes(data) {
            return nil
          }
          if _, deleteErr := githubAPIRequest(http.MethodDelete, fmt.Sprintf("repos/%s/releases/assets/%d", repo, existing.ID), nil); deleteErr != nil {
            return fmt.Errorf("upload %s outcome is uncertain and cleanup failed: %w", name, deleteErr)
          }
        }
      }
    }
    return fmt.Errorf("upload %s: %w", name, err)
  }
  response, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
  resp.Body.Close()
  if readErr != nil {
    return readErr
  }
  if resp.StatusCode < 200 || resp.StatusCode >= 300 {
    return fmt.Errorf("upload %s: HTTP %d: %s", name, resp.StatusCode, strings.TrimSpace(string(response)))
  }
  var asset githubReleaseAsset
  if err := json.Unmarshal(response, &asset); err != nil {
    return fmt.Errorf("decode uploaded %s asset: %w", name, err)
  }
  if asset.Name != name || asset.ID <= 0 {
    return fmt.Errorf("uploaded %s asset identity is invalid", name)
  }
  verifyErr := error(nil)
  if asset.Digest != "" {
    if asset.Digest != expectedDigest {
      verifyErr = errors.New("digest mismatch")
    }
  } else {
    downloaded, err := downloadGitHubAsset(repo, asset.ID)
    if err != nil {
      verifyErr = err
    } else if sha256Bytes(downloaded) != sha256Bytes(data) {
      verifyErr = errors.New("downloaded content mismatch")
    }
  }
  if verifyErr != nil {
    if _, err := githubAPIRequest(http.MethodDelete, fmt.Sprintf("repos/%s/releases/assets/%d", repo, asset.ID), nil); err != nil {
      return fmt.Errorf("verify uploaded %s asset: %v; cleanup failed: %w", name, verifyErr, err)
    }
    return fmt.Errorf("verify uploaded %s asset: %w", name, verifyErr)
  }
  return nil
}

// deleteGitHubRelease 清理上传失败的发行版及其标签。
func deleteGitHubRelease(repo string, release githubRelease, tag string) error {
  _, releaseErr := githubAPIRequest(http.MethodDelete, fmt.Sprintf("repos/%s/releases/%d", repo, release.ID), nil)
  endpoint := "repos/" + repo + "/git/refs/tags/" + url.PathEscape(tag)
  _, tagErr := githubAPIRequest(http.MethodDelete, endpoint, nil)
  if releaseErr != nil {
    releaseErr = fmt.Errorf("delete incomplete Release: %w", releaseErr)
  }
  if tagErr != nil {
    tagErr = fmt.Errorf("delete incomplete Release tag: %w", tagErr)
  }
  return errors.Join(releaseErr, tagErr)
}

// publishRelease 发布包含 CN 与 ASN 的完整数据库快照。
func publishRelease(repo string, databases map[string][]byte, forceUpdate bool, rebuilt map[string]bool) (string, error) {
  if len(databases) != 2 {
    return "failed", errors.New("Release snapshot must contain both databases")
  }
  for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
    data, ok := databases[name]
    if !ok {
      return "failed", fmt.Errorf("Release snapshot is missing %s", name)
    }
    if int64(len(data)) == 0 || int64(len(data)) > maxDatabaseBytes {
      return "failed", fmt.Errorf("%s has an invalid size", name)
    }
  }

  releases, err := listGitHubReleases(repo)
  if err != nil {
    return "failed", err
  }
  var latest *githubRelease
  for i := range releases {
    item := &releases[i]
    if !item.Draft && !item.Prerelease {
      latest = item
      break
    }
  }

  var release githubRelease
  tag := ""
  created := false
  if !forceUpdate && latest != nil {
    same, err := releaseAssetsMatch(repo, *latest, databases)
    if err != nil {
      return "failed", err
    }
    if same {
      return "skipped: complete database snapshot unchanged", nil
    }
  }

  now := time.Now().In(time.FixedZone("CST", 8*60*60))
  tag = nextReleaseTag(releases, now)
  notes := fmt.Sprintf("Build time: %s", now.Format("2006-01-02 15:04:05 CST"))
  for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
    data := databases[name]
    notes += fmt.Sprintf("\n%s SHA-256: %s", name, sha256Bytes(data))
    if rebuilt[name] {
      notes += "\n" + name + ": built in this run"
    } else {
      notes += "\n" + name + ": retained from previous mmdb snapshot"
    }
  }
  release, created, err = createGitHubRelease(repo, tag, notes)
  if err != nil {
    return "failed", fmt.Errorf("create Release %s: %w", tag, err)
  }
  if forceUpdate && !created {
    return "failed", fmt.Errorf("force update did not create a new Release: %s", tag)
  }
  for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
    if err := uploadReleaseAsset(release, repo, name, databases[name]); err != nil {
      if created {
        if cleanupErr := deleteGitHubRelease(repo, release, tag); cleanupErr != nil {
          return "failed: cleanup incomplete", fmt.Errorf("upload %s: %v; cleanup: %w", name, err, cleanupErr)
        }
      }
      return "failed", fmt.Errorf("upload %s to Release %s: %w", name, tag, err)
    }
  }
  return "published: " + tag, nil
}

// githubAPIRequest 统一处理 GitHub API 请求、鉴权、重试和响应检查。
func githubAPIRequest(method, endpoint string, payload any) ([]byte, error) {
  token := os.Getenv("GH_TOKEN")
  if token == "" {
    return nil, errors.New("GH_TOKEN is not set")
  }
  endpoint = strings.TrimLeft(endpoint, "/")
  if endpoint == "" {
    return nil, errors.New("GitHub API endpoint is empty")
  }

  var requestBody []byte
  var err error
  if payload != nil {
    requestBody, err = json.Marshal(payload)
    if err != nil {
      return nil, err
    }
  }

  url := "https://api.github.com/" + endpoint
  var lastErr error
  for attempt := 1; attempt <= maxHTTPAttempts; attempt++ {
    req, err := http.NewRequest(method, url, bytes.NewReader(requestBody))
    if err != nil {
      return nil, err
    }
    req.Header.Set("Accept", "application/vnd.github+json")
    req.Header.Set("Authorization", "Bearer "+token)
    req.Header.Set("User-Agent", "GeoIP/1.0")
    req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
    if payload != nil {
      req.Header.Set("Content-Type", "application/json")
    }

    resp, err := client.Do(req)
    if err != nil {
      lastErr = err
      if method != http.MethodPost && attempt < maxHTTPAttempts {
        time.Sleep(time.Duration(attempt*2) * time.Second)
        continue
      }
      break
    }

    const maxAPIResponseBytes = 4 * 1024 * 1024
    data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
    resp.Body.Close()
    if readErr != nil {
      lastErr = readErr
      if method != http.MethodPost && attempt < maxHTTPAttempts {
        time.Sleep(time.Duration(attempt*2) * time.Second)
        continue
      }
      break
    }
    if len(data) > maxAPIResponseBytes {
      return nil, errors.New("GitHub API response exceeds 4 MiB")
    }
    if method != http.MethodPost && retryableHTTPStatus(resp.StatusCode) && attempt < maxHTTPAttempts {
      lastErr = fmt.Errorf("GitHub API %s %s: HTTP %d: %s", method, endpoint, resp.StatusCode, strings.TrimSpace(string(data)))
      time.Sleep(httpRetryDelay(resp, attempt))
      continue
    }
    if resp.StatusCode < 200 || resp.StatusCode >= 300 {
      return nil, fmt.Errorf("GitHub API %s %s: HTTP %d: %s", method, endpoint, resp.StatusCode, strings.TrimSpace(string(data)))
    }
    return data, nil
  }
  return nil, fmt.Errorf("GitHub API %s %s failed after %d attempts: %w", method, endpoint, maxHTTPAttempts, lastErr)
}

// --- mmdb 分支读取与数据库文件获取 ---
func branchSHA(repo string) (string, bool, error) {
  output, err := githubAPIRequest(http.MethodGet, "repos/"+repo+"/git/ref/heads/mmdb", nil)
  if err != nil {
    if strings.Contains(err.Error(), "HTTP 404") || strings.Contains(err.Error(), "Not Found") {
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

func downloadDatabase(repo, branchSHA, name string) ([]byte, bool, error) {
  url := "https://raw.githubusercontent.com/" + repo + "/" + branchSHA + "/" + name
  data, status, err := fetchHTTP(url, "", nil, maxDatabaseBytes)
  if err != nil {
    return nil, false, err
  }
  if status == http.StatusNotFound {
    return nil, false, nil
  }
  if status != http.StatusOK {
    return nil, false, fmt.Errorf("fetch current %s: HTTP %d", name, status)
  }
  if len(data) == 0 {
    return nil, false, fmt.Errorf("current %s is empty", name)
  }
  return data, true, nil
}

// createDatabaseCommit 依次创建 Git Blob、Tree 和 Commit。
func createDatabaseCommit(repo, parent string, branchExists bool, databases map[string][]byte) (string, error) {
  type treeEntry struct {
    Path string `json:"path"`
    Mode string `json:"mode"`
    Type string `json:"type"`
    SHA  string `json:"sha"`
  }
  entries := make([]treeEntry, 0, 2)
  addBlob := func(name string, data []byte) error {
    payload := map[string]string{
      "content": base64.StdEncoding.EncodeToString(data),
      "encoding": "base64",
    }
    output, err := githubAPIRequest(http.MethodPost, "repos/"+repo+"/git/blobs", payload)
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
  if len(entries) == 0 {
    return "", errors.New("no database files to commit")
  }

  treePayload := map[string]any{"tree": entries}
  if branchExists {
    commitData, err := githubAPIRequest(http.MethodGet, "repos/"+repo+"/git/commits/"+parent, nil)
    if err != nil {
      return "", err
    }
    var parentCommit struct {
      Tree struct {
        SHA string `json:"sha"`
      } `json:"tree"`
    }
    if err := json.Unmarshal(commitData, &parentCommit); err != nil {
      return "", err
    }
    if parentCommit.Tree.SHA == "" {
      return "", errors.New("GitHub parent commit has no tree SHA")
    }
    treePayload["base_tree"] = parentCommit.Tree.SHA
  }
  treeOutput, err := githubAPIRequest(http.MethodPost, "repos/"+repo+"/git/trees", treePayload)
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
    "message": "Update MMDB databases",
    "tree": tree.SHA,
  }
  if branchExists {
    payload["parents"] = []string{parent}
  } else {
    payload["parents"] = []string{}
  }
  commitOutput, err := githubAPIRequest(http.MethodPost, "repos/"+repo+"/git/commits", payload)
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

func pushDatabaseBranch(repo string, exists bool, newSHA string) error {
  if exists {
    payload := map[string]string{"sha": newSHA}
    _, err := githubAPIRequest(http.MethodPatch, "repos/"+repo+"/git/refs/heads/mmdb", payload)
    return err
  }
  payload := map[string]string{"ref": "refs/heads/mmdb", "sha": newSHA}
  _, err := githubAPIRequest(http.MethodPost, "repos/"+repo+"/git/refs", payload)
  return err
}

// --- GitHub 命令封装与数据哈希 ---
func sha256Bytes(data []byte) string {
  sum := sha256.Sum256(data)
  return hex.EncodeToString(sum[:])
}