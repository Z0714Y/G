// geoip.go：构建、校验并发布定制的中国 IP 与 ASN MaxMind 数据库。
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
  "sort"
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
  Success  bool          `json:"success"`
  Disabled bool          `json:"disabled,omitempty"`
  Path     string        `json:"path,omitempty"`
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
const (
  maxSourceBytes = 64 * 1024 * 1024
  maxPrivateSourceBytes = 256 * 1024 * 1024
  maxArchiveEntryBytes = 256 * 1024 * 1024
  maxArchiveBytes = 512 * 1024 * 1024
  maxDatabaseBytes = 512 * 1024 * 1024
  maxHTTPAttempts = 3
  maxSourceWorkers = 4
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

// run 负责调度工具链维护、数据库独立构建、结果报告和发布流程。
func run() error {
  // CN 与 ASN 数据库分别构建和校验，互不依赖。
  if err := os.MkdirAll("output", 0755); err != nil {
    return err
  }
  if os.Getenv("GITHUB_ACTIONS") == "true" && os.Getenv("GEOIP_SKIP_TOOLCHAIN") != "true" {
    if err := updateToolchain(); err != nil {
      return err
    }
    if err := runCmd("go", "build", "-o", "output/geoip-runner", "."); err != nil {
      return err
    }
    cmd := exec.Command("./output/geoip-runner")
    cmd.Env = append(os.Environ(), "GEOIP_SKIP_TOOLCHAIN=true")
    cmd.Stdout = os.Stdout
    cmd.Stderr = os.Stderr
    return cmd.Run()
  }

  trigger := os.Getenv("GITHUB_EVENT_NAME")
  if trigger == "" {
    trigger = "manual"
  }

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
    result.CN = cnBuild(config, &result.Sources)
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

  data, err := json.MarshalIndent(result, "", "  ")
  if err != nil {
    return err
  }
  if err := os.WriteFile("output/build.json", data, 0644); err != nil {
    return err
  }

  writeJobSummary(result)
  fmt.Printf("CN: %t, ASN: %t\n", result.CN.Success, result.ASN.Success)

  if !result.CN.Success && !result.ASN.Success {
    return errors.New("both database builds failed")
  }
  if os.Getenv("GITHUB_ACTIONS") == "true" {
    if err := publish(result); err != nil {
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
  return config, nil
}

// --- CN 数据构建：数据源获取、筛选与转换 ---
// cnBuild 汇总已启用的中国 IP 数据源，统计网段并构建、校验最终数据库。
func cnBuild(config map[string]any, sources *[]sourceResult) databaseResult {
  stats := new(cnBuildStats)
  fail := func(err error) databaseResult { return databaseResult{Error: err.Error(), Stats:stats} }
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
  hasCSV, hasPriv, hasCountryDB := false, false, false
  cnDB, cnURL, csvArchive, csvURL := "", "", "", ""
  skipCSV := func(err error) {
    for _, family := range []string{"ipv4", "ipv6"} {
      *sources = append(*sources, sourceResult{Name:"MaxMind GeoLite2", Family:family, Status:"skipped", Error:err.Error()})
    }
  }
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
      args, _ := entry["args"].(map[string]any)
      switch entry["type"] {
      case "maxmindCountryMMDB":
        *sources = append(*sources, sourceResult{Name:"MaxMind Country metadata", Family:"all", Status:"disabled"})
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
    case "text":
      if entry["action"] != "add" { return fail(errors.New("text input action must be add")) }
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
  if !hasCountryDB || cnDB == "" {
    return fail(errors.New("config.json: CN Country MMDB input is required"))
  }
  if cnURL != "" {
    if err := downloadPrivateFile(cnURL, cnDB, validateCountryMMDB); err != nil {
      return fail(fmt.Errorf("Country.mmdb download: %w", err))
    }
  } else if err := validateCountryMMDB(cnDB); err != nil {
    return fail(fmt.Errorf("Country.mmdb: %w", err))
  }
  if !hasCSV && len(texts) == 0 {
    return fail(errors.New("config.json has no enabled CN data sources"))
  }
  if hasCSV {
    if csvArchive == "" {
      return fail(errors.New("config.json: CN CSV archive path is required"))
    }
    var csvErr error
    if csvURL != "" {
      csvErr = downloadPrivateFile(csvURL, csvArchive, extractCSVArchive)
    } else {
      csvErr = extractCSVArchive(csvArchive)
    }
    if csvErr != nil {
      skipCSV(fmt.Errorf("Country CSV: %w", csvErr))
      hasCSV = false
    }
  }
  output, err := validateOutputConfig(config, "cn")
  if err != nil { return fail(err) }

  bld := new(netipx.IPSetBuilder)
  has4, has6 := false, false
  prior4, prior6 := make([]netip.Prefix, 0), make([]netip.Prefix, 0)
  uniq4, uniq6 := 0, 0
  if hasCSV {
    count4, count6, unique4, unique6, csvErr := parseMaxMindCountryCSV(paths, bld)
    if csvErr != nil {
      skipCSV(fmt.Errorf("MaxMind CN CSV: %w", csvErr))
      hasCSV = false
    } else {
      stats.MaxMindIPv4, stats.MaxMindIPv6 = count4, count6
      stats.InputIPv4 += count4
      stats.InputIPv6 += count6
      has4, has6 = count4 > 0, count6 > 0
      maxSet, setErr := bld.IPSet()
      if setErr != nil { return fail(setErr) }
      for _, pfx := range maxSet.Prefixes() {
        if pfx.Addr().Is4() { prior4 = append(prior4, pfx) } else { prior6 = append(prior6, pfx) }
      }
      uniq4 += unique4
      uniq6 += unique6
      *sources = append(*sources,
        sourceResult{Name:"MaxMind GeoLite2", Family:"ipv4", Status:"success", Count:count4, Unique:unique4},
        sourceResult{Name:"MaxMind GeoLite2", Family:"ipv6", Status:"success", Count:count6, Unique:unique6},
      )
    }
  }

  type fetchedSource struct { body []byte; err error }
  // 并发获取文本源，同时限制并发数量，避免请求过多占用网络资源。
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
      fetched[i].body, fetched[i].err = fetchSource(uri, "", maxSourceBytes)
    }(i, uri)
  }
  wg.Wait()

  for i, entry := range texts {
    args, _ := entry["args"].(map[string]any)
    name, family := fmt.Sprintf("source-%d", i+1), ""
    if value, ok := args["mark"].(string); ok && value != "" { name = value }
    family, _ = args["onlyIPType"].(string)
    // 单个可选数据源获取失败时记录错误并跳过，不影响其他数据源继续处理。
    if fetched[i].err != nil {
      *sources = append(*sources, sourceResult{Name:name, Family:family, Status:"skipped", Error:fetched[i].err.Error()})
      continue
    }
    parsed, err := parseTextIPRanges(bld, fetched[i].body, family)
    if err == nil {
      prev := prior4
      if family == "ipv6" { prev = prior6 }
      parsed.CrossDup, parsed.Overlap = comparePrefixes(parsed.Prefixes, prev)
      if family == "ipv4" {
        stats.CrossDuplicateIPv4 += parsed.CrossDup
        stats.OverlapIPv4 += parsed.Overlap
        uniq4 += parsed.Unique
        prior4 = append(prior4, parsed.Prefixes...)
      } else {
        stats.CrossDuplicateIPv6 += parsed.CrossDup
        stats.OverlapIPv6 += parsed.Overlap
        uniq6 += parsed.Unique
        prior6 = append(prior6, parsed.Prefixes...)
      }
    }
    if err != nil {
      *sources = append(*sources, sourceResult{Name:name, Family:family, Status:"skipped", Count:parsed.Valid, Unique:parsed.Unique, Invalid:parsed.Invalid, Error:err.Error()})
      continue
    }
    *sources = append(*sources, sourceResult{Name:name, Family:family, Status:"success", Count:parsed.Valid, Unique:parsed.Unique, Invalid:parsed.Invalid, Duplicates:parsed.Duplicates, CrossDup:parsed.CrossDup, Overlap:parsed.Overlap})
    if family == "ipv4" {
      has4 = true
      stats.InputIPv4 += parsed.Valid
    } else if family == "ipv6" {
      has6 = true
      stats.InputIPv6 += parsed.Valid
    }
  }
  if !has4 || !has6 { return fail(fmt.Errorf("insufficient CN sources: IPv4=%t, IPv6=%t", has4, has6)) }

  var errStats error
  *stats, errStats = processCNPrefixes(bld, stats, hasPriv)
  stats.AggregationIPv4 = max(0, uniq4-stats.MergedIPv4-stats.CrossDuplicateIPv4)
  stats.AggregationIPv6 = max(0, uniq6-stats.MergedIPv6-stats.CrossDuplicateIPv6)
  if errStats != nil { return fail(fmt.Errorf("CN range statistics: %w", errStats)) }
  out := filepath.Join(output.OutputDir, output.OutputName)
  if err := buildCNDatabase(cnDB, out, bld, hasPriv); err != nil { return fail(fmt.Errorf("CN conversion: %w", err)) }
  if err := validateCNDatabase(out, hasPriv); err != nil { return fail(fmt.Errorf("cn.mmdb validation: %w", err)) }
  info, err := os.Stat(out)
  if err != nil { return fail(err) }
  hash, err := sha256File(out)
  if err != nil { return fail(err) }
  return databaseResult{Success:true, Path:out, SHA256:hash, Stats:stats, Size:info.Size()}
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
func parseMaxMindCountryCSV(paths [3]string, bld *netipx.IPSetBuilder) (int, int, int, int, error) {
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
  count4, err := parseMaxMindBlocksCSV(paths[1], "ipv4", countries, builder4)
  if err != nil { return count4, 0, 0, 0, err }
  count6, err := parseMaxMindBlocksCSV(paths[2], "ipv6", countries, builder6)
  if err != nil { return count4, count6, 0, 0, err }
  if count4+count6 == 0 { return 0, 0, 0, 0, errors.New("no CN ranges in MaxMind CSV") }
  set4, err := builder4.IPSet()
  if err != nil { return count4, count6, 0, 0, err }
  set6, err := builder6.IPSet()
  if err != nil { return count4, count6, 0, 0, err }
  bld.AddSet(set4)
  bld.AddSet(set6)
  return count4, count6, len(set4.Prefixes()), len(set6.Prefixes()), nil
}

func parseMaxMindBlocksCSV(path, family string, countries map[string]string, bld *netipx.IPSetBuilder) (int, error) {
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
    pfx, err := parsePrefix(row[0])
    if err != nil { return count, fmt.Errorf("invalid %s prefix %q: %w", family, row[0], err) }
    if family == "ipv4" && !pfx.Addr().Is4() || family == "ipv6" && !pfx.Addr().Is6() { return count, fmt.Errorf("unexpected address family: %s", pfx) }
    bld.AddPrefix(pfx)
    count++
  }
  return count, nil
}

// parseTextIPRanges 解析单个文本源，并统计无效项、重复项及规范化后的网段。
func parseTextIPRanges(bld *netipx.IPSetBuilder, data []byte, family string) (rangeStats, error) {
  if family != "ipv4" && family != "ipv6" {
    return rangeStats{}, fmt.Errorf("unsupported IP family %q", family)
  }
  source := new(netipx.IPSetBuilder)
  stats := rangeStats{}
  seen := make(map[netip.Prefix]struct{})
  data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
  lines := strings.Split(string(data), "\n")
  for _, line := range lines {
    line = strings.TrimSpace(line)
    if line == "" || strings.HasPrefix(line, "#") {
      continue
    }
    pfx, err := parsePrefix(line)
    if err != nil {
      stats.Invalid++
      continue
    }
    if family == "ipv4" && !pfx.Addr().Is4() || family == "ipv6" && !pfx.Addr().Is6() {
      stats.Invalid++
      continue
    }
    if _, exists := seen[pfx]; exists { stats.Duplicates++ } else { seen[pfx] = struct{}{} }
    source.AddPrefix(pfx)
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
  bld.AddSet(set)
  return stats, nil
}

func comparePrefixes(current, previous []netip.Prefix) (int, int) {
  exact, overlap := 0, 0
  seen := make(map[netip.Prefix]struct{}, len(previous))
  for _, pfx := range previous {
    seen[pfx] = struct{}{}
  }
  sort.Slice(previous, func(i, j int) bool {
    if cmp := previous[i].Addr().Compare(previous[j].Addr()); cmp != 0 {
      return cmp < 0
    }
    return previous[i].Bits() < previous[j].Bits()
  })

  for _, pfx := range current {
    if _, ok := seen[pfx]; ok {
      exact++
      continue
    }
    found := false
    for bits := pfx.Bits() - 1; bits >= 0; bits-- {
      if _, ok := seen[netip.PrefixFrom(pfx.Addr(), bits).Masked()]; ok {
        found = true
        break
      }
    }
    if !found {
      i := sort.Search(len(previous), func(i int) bool {
        return previous[i].Addr().Compare(pfx.Addr()) >= 0
      })
      for ; i < len(previous) && pfx.Contains(previous[i].Addr()); i++ {
        found = true
        break
      }
    }
    if found {
      overlap++
    }
  }
  return exact, overlap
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
  return pfx.Masked(), nil
}

func processCNPrefixes(bld *netipx.IPSetBuilder, stats *cnBuildStats, includePrivate bool) (cnBuildStats, error) {
  merged, err := bld.IPSet()
  if err != nil { return *stats, err }
  merged4, merged6 := countPrefixesByFamily(merged.Prefixes())
  stats.MergedIPv4, stats.MergedIPv6 = merged4, merged6

  if includePrivate {
    private, err := reservedIPSet()
    if err != nil { return *stats, err }
    privatePrefixes := private.Prefixes()
    stats.PrivateIPv4, stats.PrivateIPv6 = countPrefixesByFamily(privatePrefixes)
    for _, pfx := range merged.Prefixes() {
      for _, reserved := range privatePrefixes {
        if prefixesOverlap(pfx, reserved) {
          if pfx.Addr().Is4() { stats.PrivateOverlapIPv4++ } else { stats.PrivateOverlapIPv6++ }
          break
        }
      }
    }
    bld.RemoveSet(private)
  }
  final, err := bld.IPSet()
  if err != nil { return *stats, err }
  stats.FinalIPv4, stats.FinalIPv6 = countPrefixesByFamily(final.Prefixes())
  return *stats, nil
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
  return bld.IPSet()
})

func countPrefixesByFamily(prefixes []netip.Prefix) (int, int) {
  ipv4, ipv6 := 0, 0
  for _, pfx := range prefixes {
    if pfx.Addr().Is4() { ipv4++ } else { ipv6++ }
  }
  return ipv4, ipv6
}

func prefixesOverlap(first, second netip.Prefix) bool {
  return first.Contains(second.Addr()) || second.Contains(first.Addr())
}

// --- CN MMDB 写入与校验 ---
func buildCNDatabase(sourcePath, out string, cnBuilder *netipx.IPSetBuilder, includePrivate bool) error {
  source, err := maxminddb.Open(sourcePath)
  if err != nil { return err }
  defer source.Close()
  epoch := int64(source.Metadata.BuildEpoch)
  record, err := findChinaRecord(source)
  if err != nil { return err }

  privateSet, err := reservedIPSet()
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
  temp := out + ".tmp"
  file, err := os.Create(temp)
  if err != nil { return err }
  _, writeErr := writer.WriteTo(file)
  closeErr := file.Close()
  defer os.Remove(temp)
  if writeErr != nil { return writeErr }
  if closeErr != nil { return closeErr }
  if err := os.Rename(temp, out); err != nil { return err }
  return nil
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

var privateCIDRs = []string{
  "0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8",
  "169.254.0.0/16","172.16.0.0/12","192.0.0.0/24","192.0.2.0/24",
  "192.31.196.0/24","192.52.193.0/24","192.88.99.0/24","192.168.0.0/16",
  "198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/4",
  "240.0.0.0/4","255.255.255.255/32","::/127","64:ff9b::/96",
  "64:ff9b:1::/48","100::/64","2001::/23","2001:db8::/32",
  "2620:4f:8000::/48","3fff::/20","5f00::/16","fc00::/7","fe80::/10","ff00::/8",
}

func openValidatedMMDB(path, databaseType string) (*maxminddb.Reader, error) {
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
  hasCN, hasPriv := false, false
  for network := range reader.Networks() {
    var record geoip2.Country
    if err := network.Decode(&record); err != nil { return err }
    code := strings.ToUpper(record.Country.ISOCode)
    switch code {
    case "CN":
      hasCN = true
    case "PRIVATE":
      hasPriv = true
    default:
      return fmt.Errorf("unexpected country code %q in CN MMDB", code)
    }
  }
  if !hasCN || includePrivate && !hasPriv || !includePrivate && hasPriv {
    return fmt.Errorf("CN MMDB records are incomplete: CN=%t, PRIVATE=%t, expected PRIVATE=%t", hasCN, hasPriv, includePrivate)
  }
  return nil
}

func validateASNDatabase(path string) error {
  reader, err := openValidatedMMDB(path, "GeoLite2-ASN")
  if err != nil {
    return err
  }
  defer reader.Close()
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
  info, err := os.Stat(target)
  if err != nil { return fail(err) }
  hash, err := sha256File(target)
  if err != nil { return fail(err) }
  return databaseResult{Success: true, Path: target, SHA256: hash, Size: info.Size()}
}

// --- MaxMind Country CSV 解压与文件检查 ---
// extractCSVArchive 从下载的压缩包中安全提取构建所需的 GeoLite2 CSV 文件。
func extractCSVArchive(archivePath string) error {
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

  var totalSize uint64
  for _, file := range archive.File {
    base := filepath.Base(file.Name)
    if _, ok := wanted[base]; !ok {
      continue
    }
    if wanted[base] {
      return fmt.Errorf("duplicate %s in archive", base)
    }
    if !archiveEntrySizeAllowed(totalSize, file.UncompressedSize64) {
      return fmt.Errorf("%s exceeds the archive extraction size limit", base)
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
func downloadPrivateFile(uri, path string, prepare func(string) error) error {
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
  if !strings.HasPrefix(uri, "https://") {
    return nil, 0, errors.New("request URL must use HTTPS")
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

  status := "Success"
  cnFailed := !result.CN.Success && !result.CN.Disabled
  asnFailed := !result.ASN.Success && !result.ASN.Disabled
  if cnFailed && asnFailed {
    status = "Failed"
  } else if cnFailed || asnFailed {
    status = "Partial Success"
  } else if !result.CN.Success && !result.ASN.Success {
    status = "Disabled"
  }
  fmt.Fprintf(file, "## GeoIP build\n\nStatus: %s\nTrigger: `%s`\n\n", status, result.Trigger)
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
    fmt.Fprintf(file, "| 与特殊网段重叠的中国网段数 | %d | %d |\n", stats.PrivateOverlapIPv4, stats.PrivateOverlapIPv6)
    fmt.Fprintf(file, "| 特殊及保留网段数量 | %d | %d |\n", stats.PrivateIPv4, stats.PrivateIPv6)
    fmt.Fprintf(file, "| 最终中国网段数 | %d | %d |\n", stats.FinalIPv4, stats.FinalIPv6)
  }
  fmt.Fprintln(file, "\n### 数据来源明细")
  fmt.Fprintln(file, "| 数据来源 | 地址类型 | 状态 | 有效原始条目 | 归一化网段 | 来源内重复 | 跨来源重复 | 重叠网段 | 无效条目 |")
  fmt.Fprintln(file, "|---|---|---|---:|---:|---:|---:|---:|---:|")
  for _, source := range result.Sources {
    fmt.Fprintf(file, "| %s | %s | %s | %d | %d | %d | %d | %d | %d |\n", source.Name, source.Family, source.Status, source.Count, source.Unique, source.Duplicates, source.CrossDup, source.Overlap, source.Invalid)
    if source.Error != "" { fmt.Fprintf(file, "\n- %s: %s\n", source.Name, source.Error) }
  }
}

func mkReport(result buildResult, repo, releaseTag string, updatedFiles []string, now time.Time) string {
  var report strings.Builder
  status := "成功"
  cnFailed := !result.CN.Success && !result.CN.Disabled
  asnFailed := !result.ASN.Success && !result.ASN.Disabled
  if cnFailed && asnFailed {
    status = "失败"
  } else if cnFailed || asnFailed {
    status = "部分成功"
  } else if !result.CN.Success && !result.ASN.Success {
    status = "已禁用"
  }

  trigger := result.Trigger
  switch trigger {
  case "workflow_dispatch":
    trigger = "手动触发"
  case "schedule":
    trigger = "定时触发"
  }

  now = now.In(time.FixedZone("CST", 8*60*60))
  fmt.Fprintln(&report, "# GeoIP 构建报告")
  fmt.Fprintf(&report, "\n- 构建时间：%s（北京时间）\n- 触发方式：`%s`\n- 构建状态：**%s**\n", now.Format("2006-01-02 15:04:05"), trigger, status)
  if runID := os.Getenv("GITHUB_RUN_ID"); runID != "" && repo != "" {
    server := os.Getenv("GITHUB_SERVER_URL")
    if server == "" {
      server = "https://github.com"
    }
    fmt.Fprintf(&report, "- 工作流运行：[%s](%s/%s/actions/runs/%s)\n", runID, server, repo, runID)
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
    fmt.Fprintf(&report, "- Release 版本：[%s](https://github.com/%s/releases/tag/%s)\n", releaseTag, repo, releaseTag)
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
    fmt.Fprintf(&report, "| 网段重叠及 CIDR 归并减少网段 | %d | %d |\n", stats.AggregationIPv4, stats.AggregationIPv6)
    fmt.Fprintf(&report, "| 与特殊网段重叠的中国网段数 | %d | %d |\n", stats.PrivateOverlapIPv4, stats.PrivateOverlapIPv6)
    fmt.Fprintf(&report, "| 特殊及保留网段数量 | %d | %d |\n", stats.PrivateIPv4, stats.PrivateIPv6)
    fmt.Fprintf(&report, "| 最终中国网段数 | %d | %d |\n", stats.FinalIPv4, stats.FinalIPv6)
  }

  fmt.Fprintln(&report, "\n## 数据来源明细")
  fmt.Fprintln(&report, "\n| 数据来源 | 地址类型 | 状态 | 有效原始条目 | 归一化网段 | 来源内重复 | 跨来源重复 | 重叠网段 | 无效条目 |")
  fmt.Fprintln(&report, "|---|---|---|---:|---:|---:|---:|---:|---:|")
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
  } else if result.Disabled {
    status = "已禁用"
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
  } else if result.Disabled {
    status = "Disabled"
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
// publish 发布构建成功且内容发生变化或启用强制发布的数据库，并协调 mmdb 分支与 Release。
func publish(result buildResult) error {
  repo := os.Getenv("GITHUB_REPOSITORY")
  if repo == "" || os.Getenv("GH_TOKEN") == "" {
    return errors.New("GITHUB_REPOSITORY and GH_TOKEN are required")
  }

  branchSHA, branchExists, err := branchSHA(repo)
  if err != nil {
    return err
  }

  published := make(map[string][]byte, 2)
  curr := make(map[string][]byte, 2)
  oldHashes := make(map[string]string, 2)
  if branchExists {
    for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
      data, found, err := downloadDatabase(repo, branchSHA, name)
      if err != nil {
        return err
      }
      if found {
        published[name] = data
        curr[name] = data
        oldHashes[name] = sha256Bytes(data)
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
    if sha256Bytes(data) != item.SHA256 {
      return fmt.Errorf("%s changed after validation", name)
    }
    if force || item.SHA256 != oldHashes[name] {
      shouldPublish[name] = true
      releaseFiles = append(releaseFiles, name)
    }
    curr[name] = data
  }

  releaseList, err := fetchReleases(repo)
  if err != nil {
    return err
  }

  recovered := 0
  for _, rel := range releaseList {
    if !rel.Draft || !releaseAssetsMatch(rel, published) {
      continue
    }
    if err := publishRelease(repo, rel.ID); err != nil {
      return err
    }
    recovered++
  }

  var releaseTag string
  var pendingRelease githubRelease
  hasPendingRelease := false
  if len(releaseFiles) > 0 {
    pendingRelease, hasPendingRelease = findMatchingDraftRelease(releaseList, releaseFiles, built)
    if hasPendingRelease {
      releaseTag = pendingRelease.TagName
    } else {
      releaseTag = nextReleaseTag(releaseList)
      notes := buildReleaseNotes(result, releaseFiles)
      args := []string{"release", "create", releaseTag}
      for _, name := range releaseFiles {
        args = append(args, filepath.Join("output", name))
      }
      args = append(args, "--draft", "--title", releaseTag, "--notes", notes)
      if _, err := runGitHubCLI(args...); err != nil {
        return err
      }
      releaseList, err = fetchReleases(repo)
      if err != nil {
        return err
      }
      pendingRelease, hasPendingRelease = findRelease(releaseList, releaseTag, true)
      if !hasPendingRelease {
        return fmt.Errorf("draft Release %s was not found after creation", releaseTag)
      }
    }
  }

  // 只要有一个数据库需要发布，就同步更新报告，确保报告与本次发布内容一致。
  shouldCommit := shouldPublish["cn.mmdb"] || shouldPublish["asn.mmdb"]
  if shouldCommit {
    report := mkReport(result, repo, releaseTag, releaseFiles, time.Now())
    commitSHA, err := createDatabaseCommit(repo, branchSHA, branchExists, curr, []byte(report))
    if err != nil {
      return err
    }
    if err := pushDatabaseBranch(repo, branchExists, commitSHA); err != nil {
      return err
    }
  }

  if hasPendingRelease {
    if err := publishRelease(repo, pendingRelease.ID); err != nil {
      return err
    }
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
        fmt.Fprintf(file, "- Release 版本：[%s](https://github.com/%s/releases/tag/%s)\n", releaseTag, repo, releaseTag)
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
func branchSHA(repo string) (string, bool, error) {
  output, err := runGitHubCLI("api", "repos/"+repo+"/git/ref/heads/mmdb")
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

// createDatabaseCommit 依次创建 Git Blob、Tree 和 Commit，将本次选中的数据库及构建报告写入提交。
func createDatabaseCommit(repo, parent string, branchExists bool, databases map[string][]byte, report []byte) (string, error) {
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
  if len(report) == 0 {
    return "", errors.New("build report is empty")
  }
  if err := addBlob("report.md", report); err != nil {
    return "", err
  }

  treeOutput, err := githubAPIRequest(http.MethodPost, "repos/"+repo+"/git/trees", map[string]any{"tree": entries})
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
    payload := map[string]any{"sha": newSHA, "force": false}
    _, err := githubAPIRequest(http.MethodPatch, "repos/"+repo+"/git/refs/heads/mmdb", payload)
    return err
  }
  payload := map[string]string{"ref": "refs/heads/mmdb", "sha": newSHA}
  _, err := githubAPIRequest(http.MethodPost, "repos/"+repo+"/git/refs", payload)
  return err
}

// --- Release 查询与版本标签管理 ---
func fetchReleases(repo string) ([]githubRelease, error) {
  output, err := runGitHubCLI("api", "--paginate", "--slurp", "repos/"+repo+"/releases?per_page=100")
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

func nextReleaseTag(releases []githubRelease) string {
  now := time.Now().In(time.FixedZone("CST", 8*60*60))
  return nextReleaseTagAt(releases, now)
}

// nextReleaseTagAt 生成累计序号和当日序号，同时兼容旧版四段式标签。
func nextReleaseTagAt(releases []githubRelease, now time.Time) string {
  date := now.Format("2006.01.02")
  dailyMax := make(map[string]int)
  legacyDailyMax := make(map[string]int)
  cumulativeMax, cumulativeDate := 0, ""

  for _, rel := range releases {
    releaseDate, cumulative, daily, ok := parseReleaseTag(rel.TagName)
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

func buildReleaseNotes(result buildResult, files []string) string {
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
  for _, rel := range releases {
    if rel.TagName == tag && rel.Draft == draft {
      return rel, true
    }
  }
  return githubRelease{}, false
}

func findMatchingDraftRelease(releases []githubRelease, files []string, built map[string]databaseResult) (githubRelease, bool) {
  for _, rel := range releases {
    if !rel.Draft || len(rel.Assets) != len(files) {
      continue
    }
    expected := make(map[string]string, len(files))
    for _, name := range files {
      expected[name] = "sha256:" + built[name].SHA256
    }
    for _, asset := range rel.Assets {
      if expected[asset.Name] == "" || expected[asset.Name] != asset.Digest {
        break
      }
      delete(expected, asset.Name)
    }
    if len(expected) == 0 {
      return rel, true
    }
  }
  return githubRelease{}, false
}

func releaseAssetsMatch(rel githubRelease, databases map[string][]byte) bool {
  if len(rel.Assets) == 0 || len(rel.Assets) > 2 {
    return false
  }
  for _, asset := range rel.Assets {
    data, ok := databases[asset.Name]
    if !ok || asset.Digest != "sha256:"+sha256Bytes(data) {
      return false
    }
  }
  return true
}

// --- Release 草稿发布与 GitHub API 请求 ---
func publishRelease(repo string, id int64) error {
  _, err := githubAPIRequest(http.MethodPatch, fmt.Sprintf("repos/%s/releases/%d", repo, id), map[string]bool{"draft": false})
  return err
}

func githubAPIRequest(method, endpoint string, payload any) ([]byte, error) {
  args := []string{"api", "--method", method, endpoint, "--input", "-"}
  data, err := json.Marshal(payload)
  if err != nil {
    return nil, err
  }
  return runGitHubCLIWithInput(data, args...)
}

func runGitHubCLI(args ...string) ([]byte, error) {
  return runGitHubCLIWithInput(nil, args...)
}

func runGitHubCLIWithInput(input []byte, args ...string) ([]byte, error) {
  cmd := exec.Command("gh", args...)
  if input != nil {
    cmd.Stdin = bytes.NewReader(input)
  }
  output, err := cmd.CombinedOutput()
  if err != nil {
    return output, fmt.Errorf("gh %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
  }
  return output, nil
}

// --- GitHub 命令封装与数据哈希 ---
func sha256Bytes(data []byte) string {
  sum := sha256.Sum256(data)
  return hex.EncodeToString(sum[:])
}


// --- 工具链管理模块 ---
// --- 工具链管理：Go 依赖与 Actions 版本更新 ---
// updateToolchain 更新 Go 依赖和工作流 Action 版本；更新后执行测试，失败时恢复原依赖文件。
func updateToolchain() error {
  modules := []string{
    "github.com/maxmind/mmdbwriter",
    "github.com/oschwald/geoip2-golang/v2",
    "github.com/oschwald/maxminddb-golang/v2",
    "go4.org/netipx",
  }
  activeGo := goVersion()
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
    if err := runCmd("go", "mod", "edit", "-go="+version); err != nil {
      return err
    }
  }

  var report strings.Builder
  fmt.Fprintln(&report, "### Go dependencies")
  var updateErr error
  if err := runCmd("go", "get", "-u", "all"); err != nil {
    updateErr = fmt.Errorf("update: %w", err)
  } else if err := runCmd("go", "mod", "tidy"); err != nil {
    updateErr = fmt.Errorf("tidy: %w", err)
  } else if err := runCmd("go", "test", "./..."); err != nil {
    updateErr = fmt.Errorf("tests: %w", err)
  }
  if updateErr != nil {
    restoreModuleFiles(oldMod, oldSum)
    fmt.Fprintf(&report, "- Status: failed; previous dependency files restored\n- Reason: %v\n", updateErr)
    if err := runCmd("go", "mod", "tidy"); err != nil {
      return err
    }
    if err := runCmd("go", "test", "./..."); err != nil {
      return err
    }
  } else {
    fmt.Fprintln(&report, "- Status: update check and tests passed")
  }

  fmt.Fprintln(&report, "\n| Module | Previous | Current | Result |")
  fmt.Fprintln(&report, "|---|---|---|---|")
  updatedModules := 0
  for _, module := range modules {
    curr := moduleVersion(module)
    status := "unchanged"
    if oldVersions[module] != curr {
      status = "updated"
      updatedModules++
    }
    fmt.Fprintf(&report, "| %s | %s | %s | %s |\n", module, oldVersions[module], curr, status)
  }
  if updatedModules == 0 {
    fmt.Fprintln(&report, "\n- Dependency result: no version changes")
  } else {
    fmt.Fprintf(&report, "\n- Dependency result: %d module(s) updated\n", updatedModules)
  }

  if err := updateActionRefs(&report); err != nil {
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

func runCmd(name string, args ...string) error {
  cmd := exec.Command(name, args...)
  cmd.Stdout = os.Stdout
  cmd.Stderr = os.Stderr
  return cmd.Run()
}

// --- GitHub Actions 版本自动更新 ---
// updateActionRefs 查询指定 Action 的最新稳定版本，并更新工作流中的版本引用。
func updateActionRefs(report *strings.Builder) error {
  path := filepath.Join(".github", "workflows", "build.yml")
  content, err := os.ReadFile(path)
  if err != nil {
    return err
  }
  updated := string(content)
  fmt.Fprintln(report, "\n### GitHub Actions")
  fmt.Fprintln(report, "| Action | Previous | Current | Result |")
  fmt.Fprintln(report, "|---|---|---|---|")
  for _, repo := range []string{"actions/checkout", "actions/setup-go"} {
    tag, err := latestStableRelease(repo)
    if err != nil {
      return err
    }
    expression := regexp.MustCompile("(uses:[[:space:]]+" + regexp.QuoteMeta(repo) + ")@([^[:space:]]+)")
    match := expression.FindStringSubmatch(updated)
    if len(match) != 3 {
      return fmt.Errorf("could not find %s reference", repo)
    }
    oldTag := match[2]
    updated = expression.ReplaceAllString(updated, "${1}@"+tag)
    status := "unchanged"
    if oldTag != tag {
      status = "updated"
    }
    fmt.Fprintf(report, "| %s | %s | %s | %s |\n", repo, oldTag, tag, status)
  }
  return os.WriteFile(path, []byte(updated), 0644)
}

func latestStableRelease(repo string) (string, error) {
  headers := make(http.Header)
  headers.Set("Accept", "application/vnd.github+json")
  headers.Set("X-GitHub-Api-Version", "2022-11-28")
  body, status, err := fetchHTTP("https://api.github.com/repos/"+repo+"/releases/latest", "", headers, 1<<20)
  if err != nil {
    return "", err
  }
  if status != http.StatusOK {
    return "", fmt.Errorf("%s latest release: HTTP %d", repo, status)
  }
  var rel struct {
    TagName string `json:"tag_name"`
    Draft bool `json:"draft"`
    Prerelease bool `json:"prerelease"`
  }
  if err := json.Unmarshal(body, &rel); err != nil {
    return "", err
  }
  tag := rel.TagName
  if rel.Draft || rel.Prerelease || !regexp.MustCompile("^v[0-9]+\\.[0-9]+\\.[0-9]+$").MatchString(tag) {
    return "", fmt.Errorf("%s latest release is not a stable semantic version", repo)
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

func goVersion() string {
  output, err := exec.Command("go", "version").Output()
  if err != nil {
    return "unknown"
  }
  return strings.TrimSpace(string(output))
}

// --- 工具链变更提交与推送 ---
// commitToolchainUpdates 提交发生变化的依赖和工作流文件；推送失败时先变基 main，再重试推送。
func commitToolchainUpdates() error {
  diff := exec.Command("git", "diff", "--quiet", "--", "go.mod", "go.sum", ".github/workflows/build.yml")
  if err := diff.Run(); err == nil {
    return nil
  }

  cmds := [][]string{
    {"config", "user.name", "github-actions[bot]"},
    {"config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"},
    {"add", "go.mod", "go.sum", ".github/workflows/build.yml"},
    {"commit", "-m", "Update build tools"},
  }
  for _, args := range cmds {
    if err := runCmd("git", args...); err != nil {
      return err
    }
  }

  for try := 1; try <= 3; try++ {
    if err := runCmd("git", "push", "origin", "HEAD:main"); err == nil {
      return nil
    }
    if try == 3 {
      break
    }
    if err := runCmd("git", "fetch", "origin", "main"); err != nil {
      return err
    }
    if err := runCmd("git", "rebase", "origin/main"); err != nil {
      return err
    }
  }
  return errors.New("could not push toolchain updates after three attempts")
}
