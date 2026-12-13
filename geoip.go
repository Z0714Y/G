// geoip.go：构建、校验并发布定制的中国 IP 与 ASN MaxMind 数据库。
package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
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
	Success  bool   `json:"success"`
	Disabled bool   `json:"disabled,omitempty"`
	Path     string `json:"path,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Error    string `json:"error,omitempty"`
}

type buildResult struct {
	Trigger string         `json:"trigger"`
	CN      databaseResult `json:"cn"`
	ASN     databaseResult `json:"asn"`
}

// --- 全局限制与公共客户端 ---
const (
	maxSourceBytes        = 64 * 1024 * 1024
	maxPrivateSourceBytes = 256 * 1024 * 1024
	maxArchiveEntryBytes  = 256 * 1024 * 1024
	maxArchiveBytes       = 512 * 1024 * 1024
	maxDatabaseBytes      = 70 * 1024 * 1024
	maxHTTPAttempts       = 3
	minCNSourceCount      = 2
	largeDownloadTimeout  = 15 * time.Minute
)

var (
	client            = &http.Client{Timeout: 45 * time.Second}
	errUnsafeRedirect = errors.New("unsafe HTTP redirect")
)

// --- 程序入口与整体流程调度 ---
func main() {
	var err error
	switch {
	case os.Getenv("PREPARE_RELEASE_ONLY") == "true":
		err = publishReleaseOnly()
	case os.Getenv("PUBLISH_RELEASE_ONLY") == "true":
		err = finalizeReleaseOnly()
	case os.Getenv("CLEANUP_RELEASE_ONLY") == "true":
		err = cleanupReleaseOnly()
	default:
		err = run()
	}
	if err != nil {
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
// --- 数据库配置读取 ---
type geoIPConfig struct {
	Input  []geoIPInput  `json:"input"`
	Output []geoIPOutput `json:"output"`
}
type geoIPInput struct {
	Database string          `json:"database"`
	Type     string          `json:"type"`
	Action   string          `json:"action"`
	Enabled  *bool           `json:"enabled"`
	Args     *geoIPInputArgs `json:"args"`
}
type geoIPInputArgs struct {
	Path       string `json:"path"`
	Archive    string `json:"archive"`
	Country    string `json:"country"`
	IPv4       string `json:"ipv4"`
	IPv6       string `json:"ipv6"`
	URI        string `json:"uri"`
	OnlyIPType string `json:"onlyIPType"`
	Mark       string `json:"mark"`
}
type geoIPOutput struct {
	Database string           `json:"database"`
	Type     string           `json:"type"`
	Action   string           `json:"action"`
	Args     *geoIPOutputArgs `json:"args"`
}
type geoIPOutputArgs struct {
	OutputDir  string `json:"outputDir"`
	OutputName string `json:"outputName"`
}

func parseGeoIPConfig(data []byte) (geoIPConfig, error) {
	var config geoIPConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return geoIPConfig{}, fmt.Errorf("config.json: %w", err)
	}
	if len(config.Input) == 0 {
		return geoIPConfig{}, errors.New("config.json: input must be a non-empty array")
	}
	return config, nil
}
func readGeoIPConfig() (geoIPConfig, error) {
	data, err := os.ReadFile("config.json")
	if err != nil {
		return geoIPConfig{}, err
	}
	return parseGeoIPConfig(data)
}

// --- CN 数据构建：数据源获取、筛选与转换 ---
func cnBuild(config geoIPConfig) databaseResult {
	fail := func(err error) databaseResult { return databaseResult{Error: err.Error()} }
	paths := [3]string{"geolite2/GeoLite2-Country-Locations-en.csv", "geolite2/GeoLite2-Country-Blocks-IPv4.csv", "geolite2/GeoLite2-Country-Blocks-IPv6.csv"}
	texts := make([]geoIPInput, 0, len(config.Input))
	seen := make(map[string]struct{}, len(config.Input))
	hasCSV, hasPriv, hasCountryDB := false, false, false
	hasEnabled, hasInvalid := false, false
	cnDB, csvArchive := "", ""
	for i, entry := range config.Input {
		if entry.Database != "cn" {
			continue
		}
		if entry.Enabled == nil {
			hasInvalid = true
			fmt.Fprintf(os.Stderr, "CN config input %d skipped: enabled must be a boolean\n", i)
			continue
		}
		if !*entry.Enabled {
			continue
		}
		hasEnabled = true
		args := entry.Args
		if args == nil && entry.Type != "private" {
			fmt.Fprintf(os.Stderr, "CN config input %d skipped: args must be an object\n", i)
			continue
		}
		switch entry.Type {
		case "maxmindCountryMMDB":
			if entry.Action != "use" || hasCountryDB || args.Path == "" {
				fmt.Fprintln(os.Stderr, "CN Country MMDB config skipped: invalid or duplicate input")
				continue
			}
			cnDB, hasCountryDB = args.Path, true
		case "maxmindGeoLite2CountryCSV":
			if entry.Action != "add" || hasCSV || args.Archive == "" {
				fmt.Fprintln(os.Stderr, "CN CSV config skipped: invalid or duplicate input")
				continue
			}
			hasCSV, csvArchive = true, args.Archive
			for n, value := range []string{args.Country, args.IPv4, args.IPv6} {
				if value != "" {
					paths[n] = value
				}
			}
		case "text":
			uri, family := strings.TrimSpace(args.URI), args.OnlyIPType
			if entry.Action != "add" || uri == "" || family != "ipv4" && family != "ipv6" {
				fmt.Fprintf(os.Stderr, "CN source config %d skipped: invalid action, URI, or IP family\n", i)
				continue
			}
			key := entry.Type + "\x00" + family + "\x00" + uri
			if _, ok := seen[key]; ok {
				fmt.Fprintf(os.Stderr, "CN duplicate source config %d skipped\n", i)
				continue
			}
			seen[key] = struct{}{}
			texts = append(texts, entry)
		case "private":
			if entry.Action != "add" || hasPriv {
				fmt.Fprintln(os.Stderr, "CN PRIVATE config skipped: invalid or duplicate input")
				continue
			}
			hasPriv = true
		default:
			fmt.Fprintf(os.Stderr, "CN unsupported input type %q skipped\n", entry.Type)
		}
	}
	if !hasEnabled {
		if hasInvalid {
			return fail(errors.New("CN inputs are invalid; enabled state cannot be determined"))
		}
		return databaseResult{Disabled: true}
	}
	if !hasCSV && len(texts) == 0 {
		return fail(errors.New("config.json has no enabled CN data sources"))
	}
	output, err := validateOutputConfig(config, "cn")
	if err != nil {
		return fail(err)
	}
	if !hasCountryDB || cnDB == "" {
		return fail(errors.New("config.json: CN build requires an enabled Country.mmdb template"))
	}
	if err := validateStagedFile(cnDB, validateCountryMMDB); err != nil {
		return fail(fmt.Errorf("CN Country.mmdb validation: %w", err))
	}
	if hasCSV {
		if err := validateStagedFile(csvArchive, func(path string) error { return extractCSVArchive(path, paths) }); err != nil {
			fmt.Fprintf(os.Stderr, "CN CSV archive skipped: %v\n", err)
			hasCSV = false
		}
	}
	bld, err := collectCNPrefixes(paths, hasCSV, texts, cnDB)
	if err != nil {
		return fail(err)
	}
	out := filepath.Join(output.OutputDir, output.OutputName)
	if err := buildCNDatabase(cnDB, out, bld, hasPriv); err != nil {
		return fail(fmt.Errorf("CN conversion: %w", err))
	}
	if err := validateCNDatabase(out, hasPriv); err != nil {
		return fail(fmt.Errorf("cn.mmdb validation: %w", err))
	}
	hash, err := sha256File(out)
	if err != nil {
		return fail(err)
	}
	return databaseResult{Success: true, Path: out, SHA256: hash}
}

// collectCNPrefixes 获取并合并 CSV 与文本源中的中国 IP 网段。
func collectCNPrefixes(paths [3]string, hasCSV bool, texts []geoIPInput, cnDB string) (*netipx.IPSetBuilder, error) {
	bld, textBuilder := new(netipx.IPSetBuilder), new(netipx.IPSetBuilder)
	sourceCount4, sourceCount6 := 0, 0
	if hasCSV {
		count4, count6, err := parseMaxMindCountryCSV(paths, bld)
		if err != nil {
			fmt.Fprintf(os.Stderr, "CN CSV source skipped: %v\n", err)
		} else {
			if count4 > 0 {
				sourceCount4++
			}
			if count6 > 0 {
				sourceCount6++
			}
		}
	}
	for i, entry := range texts {
		args := entry.Args
		name := args.Mark
		if name == "" {
			name = fmt.Sprintf("source-%d", i+1)
		}
		body, err := fetchSource(args.URI, "", maxSourceBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "CN source %s skipped: %v\n", name, err)
			continue
		}
		count, err := parseTextIPRanges(textBuilder, body, args.OnlyIPType)
		if err != nil {
			fmt.Fprintf(os.Stderr, "CN source %s skipped: %v\n", name, err)
			continue
		}
		count4, count6 := 0, 0
		if args.OnlyIPType == "ipv4" {
			count4 = count
		} else {
			count6 = count
		}
		fmt.Printf("CN source %s: IPv4=%d, IPv6=%d\n", name, count4, count6)
		if count4 > 0 {
			sourceCount4++
		}
		if count6 > 0 {
			sourceCount6++
		}
	}
	if sourceCount4 < minCNSourceCount || sourceCount6 < minCNSourceCount {
		return nil, fmt.Errorf("insufficient CN source coverage: IPv4 sources=%d, IPv6 sources=%d, minimum=%d", sourceCount4, sourceCount6, minCNSourceCount)
	}
	textSet, err := textBuilder.IPSet()
	if err != nil {
		return nil, fmt.Errorf("CN text source set: %w", err)
	}
	before := len(textSet.Prefixes())
	textSet, err = filterNonChinaPrefixes(textSet, cnDB)
	if err != nil {
		return nil, fmt.Errorf("CN text source cross-check: %w", err)
	}
	fmt.Printf("CN text source cross-check: prefixes=%d, retained=%d\n", before, len(textSet.Prefixes()))
	bld.AddSet(textSet)
	if err := processCNPrefixes(bld); err != nil {
		return nil, fmt.Errorf("CN range processing: %w", err)
	}
	return bld, nil
}

type databaseOutput struct {
	OutputDir  string
	OutputName string
}

// validateOutputConfig 按数据库标识读取输出配置，并限制输出位置和文件名。
func validateOutputConfig(config geoIPConfig, database string) (databaseOutput, error) {
	filename := map[string]string{"cn": "cn.mmdb", "asn": "asn.mmdb"}[database]
	if filename == "" {
		return databaseOutput{}, fmt.Errorf("unsupported database %q", database)
	}
	var output *geoIPOutput
	for i := range config.Output {
		entry := &config.Output[i]
		if entry.Database != database {
			continue
		}
		if output != nil {
			return databaseOutput{}, fmt.Errorf("config.json: duplicate %s output", database)
		}
		output = entry
	}
	if output == nil {
		return databaseOutput{}, fmt.Errorf("config.json: missing %s output", database)
	}
	if output.Type != "maxmindMMDB" || output.Action != "output" || output.Args == nil {
		return databaseOutput{}, fmt.Errorf("config.json: %s output must define maxmindMMDB output args", database)
	}
	if filepath.Clean(output.Args.OutputDir) != "output" || output.Args.OutputName != filename {
		return databaseOutput{}, fmt.Errorf("config.json: %s output must target output/%s", database, filename)
	}
	return databaseOutput{OutputDir: "./output", OutputName: filename}, nil
}

// --- MaxMind CSV 与 IP 网段解析 ---
// parseMaxMindCountryCSV 根据位置 ID 查找国家代码，仅将中国的 IPv4 和 IPv6 网段加入集合。
func parseMaxMindCountryCSV(paths [3]string, bld *netipx.IPSetBuilder) (int, int, error) {
	file, err := os.Open(paths[0])
	if err != nil {
		return 0, 0, err
	}
	defer file.Close()
	reader := csv.NewReader(file)
	reader.FieldsPerRecord = -1
	header, err := reader.Read()
	if err != nil {
		return 0, 0, err
	}
	if len(header) < 5 ||
		strings.TrimPrefix(strings.TrimSpace(header[0]), "\ufeff") != "geoname_id" ||
		strings.TrimSpace(header[4]) != "country_iso_code" {
		return 0, 0, errors.New("invalid country locations CSV header")
	}
	countries := map[string]string{}
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, 0, err
		}
		if len(row) < 5 {
			return 0, 0, errors.New("invalid locations CSV row")
		}
		id, code := strings.TrimSpace(row[0]), strings.ToUpper(strings.TrimSpace(row[4]))
		if id != "" && code != "" {
			countries[id] = code
		}
	}
	if len(countries) == 0 {
		return 0, 0, errors.New("empty country locations")
	}
	builder4, builder6 := new(netipx.IPSetBuilder), new(netipx.IPSetBuilder)
	count4, err := parseMaxMindBlocksCSV(paths[1], "ipv4", countries, builder4)
	if err != nil {
		return count4, 0, err
	}
	count6, err := parseMaxMindBlocksCSV(paths[2], "ipv6", countries, builder6)
	if err != nil {
		return count4, count6, err
	}
	if count4+count6 == 0 {
		return 0, 0, errors.New("no CN ranges in MaxMind CSV")
	}
	set4, err := builder4.IPSet()
	if err != nil {
		return count4, count6, err
	}
	set6, err := builder6.IPSet()
	if err != nil {
		return count4, count6, err
	}
	bld.AddSet(set4)
	bld.AddSet(set6)
	return count4, count6, nil
}

func parseMaxMindBlocksCSV(path, family string, countries map[string]string, bld *netipx.IPSetBuilder) (int, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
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
		if err == io.EOF {
			break
		}
		if err != nil {
			return count, err
		}
		if len(row) < 4 {
			return count, errors.New("invalid blocks CSV row")
		}
		code := ""
		for _, id := range row[1:4] {
			if value := countries[strings.TrimSpace(id)]; value != "" {
				code = value
				break
			}
		}
		if code != "CN" {
			continue
		}
		pfx, err := parsePrefix(row[0])
		if err != nil {
			return count, fmt.Errorf("invalid %s prefix %q: %w", family, row[0], err)
		}
		if family == "ipv4" && !pfx.Addr().Is4() || family == "ipv6" && !pfx.Addr().Is6() {
			return count, fmt.Errorf("unexpected address family: %s", pfx)
		}
		bld.AddPrefix(pfx)
		count++
	}
	return count, nil
}

// filterNonChinaPrefixes 从第三方文本源中排除 MaxMind 明确标记为非中国的地址。
func filterNonChinaPrefixes(textSet *netipx.IPSet, countryDBPath string) (*netipx.IPSet, error) {
	source, err := openValidatedMMDB(countryDBPath, "GeoLite2-Country")
	if err != nil {
		return nil, err
	}
	defer source.Close()

	nonChina := new(netipx.IPSetBuilder)
	for network := range source.Networks() {
		var record geoip2.Country
		if err := network.Decode(&record); err != nil {
			return nil, err
		}
		country := countryOf(record)
		code := strings.ToUpper(strings.TrimSpace(country.ISOCode))
		if code != "" && code != "CN" {
			nonChina.AddPrefix(network.Prefix())
		}
	}
	nonChinaSet, err := nonChina.IPSet()
	if err != nil {
		return nil, err
	}
	filtered := new(netipx.IPSetBuilder)
	filtered.AddSet(textSet)
	filtered.RemoveSet(nonChinaSet)
	return filtered.IPSet()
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

// parsePrefix 支持 CIDR 和单个 IP 地址，并规范化映射 IPv4 地址、清除网段中的主机位。
func parsePrefix(line string) (netip.Prefix, error) {
	line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
	if i := strings.Index(line, "#"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if line == "" {
		return netip.Prefix{}, errors.New("empty prefix")
	}
	pfx, err := netip.ParsePrefix(line)
	if err != nil {
		address, addressErr := netip.ParseAddr(line)
		if addressErr != nil {
			return netip.Prefix{}, err
		}
		pfx = netip.PrefixFrom(address, address.BitLen())
	}
	// 将 IPv4 映射 IPv6 地址转换为原生 IPv4，确保相同网段能够正确去重。
	if pfx.Addr().Is4In6() {
		if pfx.Bits() < 96 {
			return netip.Prefix{}, errors.New("invalid IPv4-mapped prefix")
		}
		pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
	}
	pfx = pfx.Masked()
	if pfx.Addr().Is4() && pfx.Bits() < 8 || pfx.Addr().Is6() && pfx.Bits() < 16 {
		return netip.Prefix{}, fmt.Errorf("prefix %s is too broad", pfx)
	}
	return pfx, nil
}

func processCNPrefixes(bld *netipx.IPSetBuilder) error {
	sets, err := loadPrivateIPSets()
	if err != nil {
		return err
	}
	bld.RemoveSet(sets.reserved)
	return nil
}

type privateIPSets struct{ reserved, writer *netipx.IPSet }

var loadPrivateIPSets = sync.OnceValues(func() (privateIPSets, error) {
	reservedBuilder := new(netipx.IPSetBuilder)
	for _, value := range privateCIDRs {
		pfx, err := netip.ParsePrefix(value)
		if err != nil {
			return privateIPSets{}, err
		}
		reservedBuilder.AddPrefix(pfx)
	}
	for _, value := range globallyReachableCIDRs {
		pfx, err := netip.ParsePrefix(value)
		if err != nil {
			return privateIPSets{}, err
		}
		reservedBuilder.RemovePrefix(pfx)
	}
	reserved, err := reservedBuilder.IPSet()
	if err != nil {
		return privateIPSets{}, err
	}
	writerBuilder := new(netipx.IPSetBuilder)
	writerBuilder.AddSet(reserved)
	for _, value := range writerAliasedCIDRs {
		pfx, err := netip.ParsePrefix(value)
		if err != nil {
			return privateIPSets{}, err
		}
		writerBuilder.RemovePrefix(pfx)
	}
	writer, err := writerBuilder.IPSet()
	if err != nil {
		return privateIPSets{}, err
	}
	return privateIPSets{reserved: reserved, writer: writer}, nil
})

// --- CN MMDB 写入与校验 ---
// buildCNDatabase 将已完成 PRIVATE 排除处理的 CN 网段写入 MMDB，并追加 PRIVATE 分类。
func buildCNDatabase(sourcePath, out string, cnBuilder *netipx.IPSetBuilder, includePrivate bool) error {
	// 模板不可用时使用固定时间，避免无意义的数据库哈希变化。
	epoch := int64(1577836800)
	record := fallbackChinaRecord()
	var err error
	if sourcePath != "" {
		source, err := maxminddb.Open(sourcePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "CN Country MMDB template ignored: %v\n", err)
		} else {
			sourceRecord, recordErr := findChinaRecord(source)
			closeErr := source.Close()
			if recordErr != nil {
				fmt.Fprintf(os.Stderr, "CN Country MMDB CN record ignored: %v\n", recordErr)
			} else if closeErr != nil {
				fmt.Fprintf(os.Stderr, "CN Country MMDB close warning: %v\n", closeErr)
			} else {
				record = sourceRecord
				epoch = int64(source.Metadata.BuildEpoch)
			}
		}
	}

	var privateSet *netipx.IPSet
	if includePrivate {
		sets, err := loadPrivateIPSets()
		if err != nil {
			return err
		}
		privateSet = sets.writer
	}
	cnSet, err := cnBuilder.IPSet()
	if err != nil {
		return err
	}
	cnPrefixes := cnSet.Prefixes()
	if len(cnPrefixes) == 0 {
		return errors.New("no CN prefixes remain after private exclusions")
	}
	count4, count6 := 0, 0
	has4, has6 := false, false
	for _, pfx := range cnPrefixes {
		if pfx.Addr().Is4() {
			count4++
			has4 = true
		} else if pfx.Addr().Is6() {
			count6++
			has6 = true
		}
	}
	fmt.Printf("CN merged: IPv4=%d, IPv6=%d, Total=%d\n", count4, count6, len(cnPrefixes))
	if !has4 || !has6 {
		return fmt.Errorf("CN prefixes must include IPv4 and IPv6: IPv4=%t, IPv6=%t", has4, has6)
	}

	writer, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType:            "GeoLite2-Country",
		Description:             map[string]string{"en": "Customized GeoLite2 Country database"},
		Languages:               []string{"de", "en", "es", "fr", "ja", "pt-BR", "ru", "zh-CN"},
		BuildEpoch:              epoch,
		RecordSize:              24,
		IncludeReservedNetworks: true,
	})
	if err != nil {
		return err
	}
	for _, pfx := range cnPrefixes {
		if err := writer.Insert(netipx.PrefixIPNet(pfx), record); err != nil {
			return err
		}
	}
	if includePrivate {
		privateRecord := mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String("PRIVATE")}}
		for _, pfx := range privateSet.Prefixes() {
			if err := writer.Insert(netipx.PrefixIPNet(pfx), privateRecord); err != nil {
				return err
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(out), 0755); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(out), "."+filepath.Base(out)+"-*.tmp")
	if err != nil {
		return err
	}
	temp := file.Name()
	defer os.Remove(temp)
	_, writeErr := writer.WriteTo(file)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Rename(temp, out); err != nil {
		return err
	}
	return nil
}

func chinaRecord(country, registeredCountry, continent mmdbtype.Map) mmdbtype.Map {
	return mmdbtype.Map{
		"continent":          continent,
		"country":            country,
		"registered_country": registeredCountry,
	}
}

func asiaContinentRecord() mmdbtype.Map {
	return mmdbtype.Map{
		"code": mmdbtype.String("AS"),
		"names": mmdbtype.Map{
			"en":    mmdbtype.String("Asia"),
			"zh-CN": mmdbtype.String("亚洲"),
		},
	}
}

func fallbackChinaRecord() mmdbtype.Map {
	country := mmdbtype.Map{
		"names": mmdbtype.Map{
			"en":    mmdbtype.String("China"),
			"zh-CN": mmdbtype.String("中国"),
		},
		"iso_code": mmdbtype.String("CN"),
	}
	return chinaRecord(country, country, asiaContinentRecord())
}

func countryOf(record geoip2.Country) geoip2.CountryRecord {
	if record.Country.ISOCode != "" {
		return record.Country
	}
	if record.RegisteredCountry.ISOCode != "" {
		return record.RegisteredCountry
	}
	return geoip2.CountryRecord{
		Names:             record.RepresentedCountry.Names,
		ISOCode:           record.RepresentedCountry.ISOCode,
		GeoNameID:         record.RepresentedCountry.GeoNameID,
		IsInEuropeanUnion: record.RepresentedCountry.IsInEuropeanUnion,
	}
}

func findChinaRecord(source *maxminddb.Reader) (mmdbtype.Map, error) {
	for network := range source.Networks() {
		var record geoip2.Country
		if err := network.Decode(&record); err != nil {
			return nil, err
		}
		country := countryOf(record)
		if !strings.EqualFold(strings.TrimSpace(country.ISOCode), "CN") {
			continue
		}
		registeredCountry := record.RegisteredCountry
		if registeredCountry.ISOCode == "" {
			registeredCountry = country
		}
		continent := mmdbtype.Map{}
		if record.Continent.Code != "" {
			continent["code"] = mmdbtype.String(record.Continent.Code)
		}
		if names := maxMindNames(record.Continent.Names); len(names) > 0 {
			continent["names"] = names
		}
		if record.Continent.GeoNameID > 0 {
			continent["geoname_id"] = mmdbtype.Uint32(uint32(record.Continent.GeoNameID))
		}
		if len(continent) == 0 {
			continent = asiaContinentRecord()
		}
		return chinaRecord(countryRecord(country), countryRecord(registeredCountry), continent), nil
	}
	return nil, errors.New("Country.mmdb contains no CN record")
}

func countryRecord(country geoip2.CountryRecord) mmdbtype.Map {
	record := mmdbtype.Map{}
	if names := maxMindNames(country.Names); len(names) > 0 {
		record["names"] = names
	}
	if country.ISOCode != "" {
		record["iso_code"] = mmdbtype.String(country.ISOCode)
	}
	if country.GeoNameID > 0 {
		record["geoname_id"] = mmdbtype.Uint32(uint32(country.GeoNameID))
	}
	if country.IsInEuropeanUnion {
		record["is_in_european_union"] = mmdbtype.Bool(true)
	}
	return record
}

func maxMindNames(names geoip2.Names) mmdbtype.Map {
	result := mmdbtype.Map{}
	for key, value := range map[string]string{
		"de":    names.German,
		"en":    names.English,
		"es":    names.Spanish,
		"fr":    names.French,
		"ja":    names.Japanese,
		"pt-BR": names.BrazilianPortuguese,
		"ru":    names.Russian,
		"zh-CN": names.SimplifiedChinese,
	} {
		if value != "" {
			result[mmdbtype.String(key)] = mmdbtype.String(value)
		}
	}
	return result
}

// PRIVATE 是代理路由兼容分类，包含局域网、保留及其他特殊用途地址，不等同于 RFC 1918 私有地址。
var privateCIDRs = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
	"192.88.99.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
	"240.0.0.0/4", "255.255.255.255/32", "::/127",
	"64:ff9b:1::/48", "100::/64", "100:0:0:1::/64", "2001::/23", "2001:db8::/32", "2002::/16",
	"3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "ff00::/8",
}

// mmdbwriter 内置 IPv4 别名网络，不能作为普通网段插入。
var writerAliasedCIDRs = []string{"2001::/32", "2002::/16"}

// IANA 登记为全球可达的特殊用途例外网段。
var globallyReachableCIDRs = []string{
	"192.0.0.9/32", "192.0.0.10/32",
	"2001:1::1/128", "2001:1::2/128", "2001:1::3/128",
	"2001:3::/32", "2001:4:112::/48", "2001:20::/28", "2001:30::/28",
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

// inspectCNDatabase 检查 CN 数据库记录并统计地址族与 PRIVATE 状态。
type cnDatabaseStats struct {
	hasCN, hasIPv4, hasIPv6        bool
	hasPrivateIPv4, hasPrivateIPv6 bool
}

func inspectCNDatabase(path string) (cnDatabaseStats, error) {
	reader, err := openValidatedMMDB(path, "GeoLite2-Country")
	if err != nil {
		return cnDatabaseStats{}, err
	}
	defer reader.Close()
	var stats cnDatabaseStats
	for network := range reader.Networks() {
		var record geoip2.Country
		if err := network.Decode(&record); err != nil {
			return stats, err
		}
		code := strings.ToUpper(record.Country.ISOCode)
		is4, is6 := network.Prefix().Addr().Is4(), network.Prefix().Addr().Is6()
		switch code {
		case "CN":
			stats.hasCN, stats.hasIPv4, stats.hasIPv6 = true, stats.hasIPv4 || is4, stats.hasIPv6 || is6
		case "PRIVATE":
			stats.hasPrivateIPv4, stats.hasPrivateIPv6 = stats.hasPrivateIPv4 || is4, stats.hasPrivateIPv6 || is6
		default:
			return stats, fmt.Errorf("unexpected country code %q in CN MMDB", code)
		}
	}
	return stats, nil
}
func validateCNDatabase(path string, includePrivate bool) error {
	stats, err := inspectCNDatabase(path)
	if err != nil {
		return err
	}
	invalidPrivate := stats.hasPrivateIPv4 != stats.hasPrivateIPv6 ||
		includePrivate && (!stats.hasPrivateIPv4 || !stats.hasPrivateIPv6) ||
		!includePrivate && (stats.hasPrivateIPv4 || stats.hasPrivateIPv6)
	if !stats.hasCN || !stats.hasIPv4 || !stats.hasIPv6 || invalidPrivate {
		return fmt.Errorf("CN MMDB records are incomplete: CN=%t, IPv4=%t, IPv6=%t, PRIVATE IPv4=%t, PRIVATE IPv6=%t",
			stats.hasCN, stats.hasIPv4, stats.hasIPv6, stats.hasPrivateIPv4, stats.hasPrivateIPv6)
	}
	return nil
}

// validateHistoricalCNDatabase 接受历史版本中完整存在或完全不存在 PRIVATE 记录的数据库。
func validateHistoricalCNDatabase(path string) error {
	stats, err := inspectCNDatabase(path)
	if err != nil {
		return err
	}
	if !stats.hasCN || !stats.hasIPv4 || !stats.hasIPv6 || stats.hasPrivateIPv4 != stats.hasPrivateIPv6 {
		return fmt.Errorf("historical CN MMDB records are incomplete: CN=%t, IPv4=%t, IPv6=%t, PRIVATE IPv4=%t, PRIVATE IPv6=%t",
			stats.hasCN, stats.hasIPv4, stats.hasIPv6, stats.hasPrivateIPv4, stats.hasPrivateIPv6)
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
func asnBuild(config geoIPConfig) databaseResult {
	fail := func(err error) databaseResult { return databaseResult{Error: err.Error()} }
	var source string
	found, disabled := false, false
	for _, entry := range config.Input {
		if entry.Database != "asn" {
			continue
		}
		if found {
			return fail(errors.New("config.json: duplicate ASN input"))
		}
		found = true
		if entry.Enabled == nil {
			return fail(errors.New("config.json: ASN input enabled must be a boolean"))
		}
		if !*entry.Enabled {
			disabled = true
			continue
		}
		if entry.Type != "maxmindMMDB" || entry.Action != "copy" || entry.Args == nil || entry.Args.Path == "" {
			return fail(errors.New("config.json: ASN input must define a maxmindMMDB copy path"))
		}
		source = entry.Args.Path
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
	if err := validateStagedFile(source, validateASNDatabase); err != nil {
		return fail(fmt.Errorf("ASN.mmdb staged file validation: %w", err))
	}
	target := filepath.Join(output.OutputDir, output.OutputName)
	if err := copyFile(source, target); err != nil {
		return fail(err)
	}
	if err := validateASNDatabase(target); err != nil {
		return fail(fmt.Errorf("ASN output validation: %w", err))
	}
	hash, err := sha256File(target)
	if err != nil {
		return fail(err)
	}
	return databaseResult{Success: true, Path: target, SHA256: hash}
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
		"GeoLite2-Country-Blocks-IPv4.csv":  paths[1],
		"GeoLite2-Country-Blocks-IPv6.csv":  paths[2],
	}
	extracted := make(map[string]bool, len(targets))
	for name, path := range targets {
		if path == "" || filepath.Base(path) != name {
			return fmt.Errorf("invalid extraction path for %s", name)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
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
		if file.UncompressedSize64 > uint64(maxArchiveEntryBytes) ||
			totalSize > uint64(maxArchiveBytes) ||
			file.UncompressedSize64 > uint64(maxArchiveBytes)-totalSize {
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

// --- 工作流暂存文件校验 ---
// validateStagedFile 检查工作流暂存的私有 MaxMind 文件并执行内容校验。
func validateStagedFile(path string, prepare func(string) error) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("staged source %s is unavailable: %w", filepath.Base(path), err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxPrivateSourceBytes {
		return fmt.Errorf("staged source %s has an invalid size or type", filepath.Base(path))
	}
	if err := prepare(path); err != nil {
		return fmt.Errorf("staged source validation: %w", err)
	}
	return nil
}

func fetchSource(uri, token string, maxBytes int64) ([]byte, error) {
	headers := make(http.Header)
	headers.Set("User-Agent", "GeoIP/1.0")
	if token != "" {
		headers.Set("Authorization", "Bearer "+token)
	}
	body, status, err := requestHTTP(http.MethodGet, uri, nil, headers, maxBytes, true)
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

// requestHTTP 统一处理 HTTPS 请求、鉴权重定向、响应大小限制和可重试错误。
func requestHTTP(method, uri string, body []byte, headers http.Header, maxBytes int64, retry bool) ([]byte, int, error) {
	parsedURL, err := url.Parse(uri)
	if err != nil || parsedURL.Scheme != "https" || parsedURL.Hostname() == "" || parsedURL.User != nil {
		return nil, 0, errors.New("request URL must be a valid HTTPS URL without user information")
	}
	if maxBytes <= 0 {
		return nil, 0, errors.New("response size limit must be positive")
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
		if headers.Get("Authorization") != "" && len(via) > 0 && next.URL.Host != via[0].URL.Host {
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

	var lastErr error
	for attempt := 1; attempt <= maxHTTPAttempts; attempt++ {
		req, err := http.NewRequest(method, uri, bytes.NewReader(body))
		if err != nil {
			return nil, 0, err
		}
		req.Header = headers.Clone()
		resp, err := requestClient.Do(req)
		if err != nil {
			if errors.Is(err, errUnsafeRedirect) {
				return nil, 0, err
			}
			lastErr = err
		} else {
			data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
			resp.Body.Close()
			if readErr != nil {
				lastErr = readErr
			} else if int64(len(data)) > maxBytes {
				return nil, resp.StatusCode, fmt.Errorf("response exceeds %d MiB", maxBytes/(1<<20))
			} else if retry && retryableHTTPStatus(resp.StatusCode) && attempt < maxHTTPAttempts {
				lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
				time.Sleep(httpRetryDelay(resp, attempt))
				continue
			} else {
				return data, resp.StatusCode, nil
			}
		}

		if !retry || attempt == maxHTTPAttempts {
			break
		}
		time.Sleep(time.Duration(attempt*2) * time.Second)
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

	success, failed := 0, 0
	for _, item := range []databaseResult{result.CN, result.ASN} {
		if item.Success {
			success++
		} else if !item.Disabled {
			failed++
		}
	}
	status := "disabled"
	switch {
	case success > 0 && failed > 0:
		status = "partial"
	case success > 0:
		status = "success"
	case failed > 0:
		status = "failed"
	}
	fmt.Fprintf(file, "## GeoIP\n\n- Status: `%s`\n- Trigger: `%s`\n", status, result.Trigger)
	for _, item := range []struct {
		name string
		data databaseResult
	}{
		{"cn.mmdb", result.CN},
		{"asn.mmdb", result.ASN},
	} {
		status := "failed"
		if item.data.Success {
			status = "success"
		} else if item.data.Disabled {
			status = "disabled"
		}
		fmt.Fprintf(file, "- %s: %s", item.name, status)
		if item.data.Error != "" {
			fmt.Fprintf(file, " — %s", item.data.Error)
		}
		fmt.Fprintln(file)
	}
}

// cnAddressCounts 统计 CN 记录覆盖的 IPv4 和 IPv6 地址数量。
func cnAddressCounts(path string) (*big.Int, *big.Int, error) {
	reader, err := openValidatedMMDB(path, "GeoLite2-Country")
	if err != nil {
		return nil, nil, err
	}
	defer reader.Close()
	ipv4, ipv6 := new(big.Int), new(big.Int)
	for network := range reader.Networks() {
		var record geoip2.Country
		if err := network.Decode(&record); err != nil {
			return nil, nil, err
		}
		if !strings.EqualFold(record.Country.ISOCode, "CN") {
			continue
		}
		prefix := network.Prefix()
		count := new(big.Int).Lsh(big.NewInt(1), uint(prefix.Addr().BitLen()-prefix.Bits()))
		if prefix.Addr().Is4() {
			ipv4.Add(ipv4, count)
		} else {
			ipv6.Add(ipv6, count)
		}
	}
	return ipv4, ipv6, nil
}

// coverageDropped 判断地址覆盖量是否比上一版下降超过 20%。
func coverageDropped(current, previous *big.Int) bool {
	if previous.Sign() == 0 {
		return false
	}
	return new(big.Int).Mul(new(big.Int).Set(current), big.NewInt(100)).
		Cmp(new(big.Int).Mul(new(big.Int).Set(previous), big.NewInt(80))) < 0
}

// --- 数据库发布总流程 ---
// hasCompleteSnapshot 检查两个数据库是否都存在且非空。
func hasCompleteSnapshot(snapshot map[string][]byte) bool {
	return len(snapshot["cn.mmdb"]) > 0 && len(snapshot["asn.mmdb"]) > 0
}

// publish 根据触发方式发布数据库，并更新 mmdb 分支。
func readPreviousSnapshot(repo, branchSHA string, branchExists bool) (map[string]string, map[string][]byte) {
	hashes := make(map[string]string, 2)
	databases := make(map[string][]byte, 2)
	if !branchExists {
		return hashes, databases
	}
	for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
		data, found, err := downloadDatabase(repo, branchSHA, name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "previous %s skipped: %v\n", name, err)
			continue
		}
		if found {
			hashes[name] = sha256Bytes(data)
			databases[name] = data
		}
	}
	return hashes, databases
}

func prepareDatabasePublication(result buildResult, oldHashes map[string]string, oldDatabases map[string][]byte) (map[string]bool, map[string][]byte, map[string]bool, map[string]string) {
	built := map[string]databaseResult{"cn.mmdb": result.CN, "asn.mmdb": result.ASN}
	changed := make(map[string]bool, 2)
	successful := make(map[string][]byte, 2)
	rebuilt := make(map[string]bool, 2)
	status := make(map[string]string, 2)
	for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
		item := built[name]
		if !item.Success {
			status[name] = "disabled"
			if !item.Disabled {
				status[name] = "build failed"
			}
			continue
		}
		data, err := os.ReadFile(item.Path)
		if err != nil {
			status[name] = "skipped: cannot read build output"
			fmt.Fprintf(os.Stderr, "publication skipped for %s: cannot read build output: %v\n", name, err)
			continue
		}
		if sha256Bytes(data) != item.SHA256 {
			status[name] = "rejected: SHA-256 mismatch"
			fmt.Fprintf(os.Stderr, "publication skipped for %s: output hash changed after validation\n", name)
			continue
		}
		if name == "cn.mmdb" && len(oldDatabases[name]) > 0 {
			previous, err := os.CreateTemp("", "geoip-previous-cn-*.mmdb")
			if err != nil {
				status[name] = "skipped: cannot create previous database snapshot"
				fmt.Fprintf(os.Stderr, "CN coverage check skipped new database: %v\n", err)
				continue
			}
			previousPath := previous.Name()
			_, writeErr := previous.Write(oldDatabases[name])
			closeErr := previous.Close()
			if writeErr != nil || closeErr != nil {
				os.Remove(previousPath)
				status[name] = "skipped: cannot stage previous database"
				fmt.Fprintln(os.Stderr, "CN coverage check skipped new database: cannot stage previous database")
				continue
			}
			old4, old6, oldErr := cnAddressCounts(previousPath)
			os.Remove(previousPath)
			new4, new6, newErr := cnAddressCounts(item.Path)
			if oldErr != nil || newErr != nil {
				status[name] = "skipped: CN coverage could not be verified"
				fmt.Fprintf(os.Stderr, "CN coverage check skipped new database: previous=%v current=%v\n", oldErr, newErr)
				continue
			}
			if coverageDropped(new4, old4) || coverageDropped(new6, old6) {
				status[name] = "rejected: CN address coverage dropped by more than 20%"
				fmt.Fprintf(os.Stderr, "CN build rejected: address coverage dropped by more than 20%% (IPv4 %s -> %s, IPv6 %s -> %s)\n", old4, new4, old6, new6)
				continue
			}
		}
		changed[name] = item.SHA256 != oldHashes[name]
		successful[name] = data
		rebuilt[name] = true
		status[name] = "validated; unchanged"
		if changed[name] {
			status[name] = "validated; changed"
		}
	}
	return changed, successful, rebuilt, status
}

func writePublicationSnapshot(snapshot map[string][]byte, rebuilt map[string]bool) error {
	if err := os.MkdirAll("publish", 0755); err != nil {
		return err
	}
	for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
		path := filepath.Join("publish", name)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.WriteFile(path, snapshot[name], 0644); err != nil {
			return err
		}
	}
	if path := os.Getenv("GITHUB_ENV"); path != "" {
		file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		_, writeErr := fmt.Fprintf(file, "MMDB_PUBLISH=true\nRELEASE_PUBLISH=true\nCN_REBUILT=%t\nASN_REBUILT=%t\n", rebuilt["cn.mmdb"], rebuilt["asn.mmdb"])
		closeErr := file.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func publish(result buildResult, forceUpdate bool) error {
	repo := os.Getenv("GITHUB_REPOSITORY")
	if repo == "" || os.Getenv("GH_TOKEN") == "" {
		return errors.New("GITHUB_REPOSITORY and GH_TOKEN are required")
	}
	branchSHA, branchExists, err := branchSHA(repo)
	if err != nil {
		return err
	}
	if path := os.Getenv("GITHUB_ENV"); path != "" {
		file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		_, writeErr := fmt.Fprintf(file, "MMDB_OLD_SHA=%s\nMMDB_OLD_EXISTS=%t\n", branchSHA, branchExists)
		closeErr := file.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	oldHashes, oldDatabases := readPreviousSnapshot(repo, branchSHA, branchExists)
	changed, successful, rebuilt, status := prepareDatabasePublication(result, oldHashes, oldDatabases)
	snapshot := make(map[string][]byte, 2)
	for name, data := range oldDatabases {
		snapshot[name] = data
	}
	for name, data := range successful {
		snapshot[name] = data
	}
	snapshotComplete := hasCompleteSnapshot(snapshot)
	changedAny := changed["cn.mmdb"] || changed["asn.mmdb"]
	shouldCommit := snapshotComplete && (forceUpdate || changedAny)
	if !snapshotComplete {
		fmt.Fprintln(os.Stderr, "mmdb branch update skipped: snapshot must contain both cn.mmdb and asn.mmdb")
	}
	if shouldCommit {
		if err := writePublicationSnapshot(snapshot, rebuilt); err != nil {
			return err
		}
	}
	branchStatus := "unchanged"
	releaseStatus := "skipped: no database changes"
	if shouldCommit {
		branchStatus = "prepared for workflow push"
		releaseStatus = "pending: after successful mmdb branch push"
	} else if !snapshotComplete {
		branchStatus = "skipped: incomplete database snapshot"
		releaseStatus = "skipped: incomplete database snapshot"
	}
	if summaryPath := os.Getenv("GITHUB_STEP_SUMMARY"); summaryPath != "" {
		if file, err := os.OpenFile(summaryPath, os.O_APPEND|os.O_WRONLY, 0644); err == nil {
			fmt.Fprintf(file, "\n## Publication\n\n- Force update: %t\n- CN: %s\n- ASN: %s\n- mmdb branch: %s\n", forceUpdate, status["cn.mmdb"], status["asn.mmdb"], branchStatus)
			fmt.Fprintf(file, "- GitHub Release: %s\n", releaseStatus)
			file.Close()
		}
	}
	if !snapshotComplete {
		return errors.New("mmdb branch update skipped: snapshot must contain both cn.mmdb and asn.mmdb")
	}
	return nil
}

// publishReleaseOnly 创建草稿发行版并上传完整数据库快照。
func publishReleaseOnly() error {
	repo := os.Getenv("GITHUB_REPOSITORY")
	if repo == "" || os.Getenv("GH_TOKEN") == "" {
		return errors.New("GITHUB_REPOSITORY and GH_TOKEN are required")
	}
	databases := make(map[string][]byte, 2)
	for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
		path := filepath.Join("publish", name)
		if err := validateDatabaseFile(name, path); err != nil {
			return fmt.Errorf("validate %s for Release: %w", name, err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if len(data) == 0 || int64(len(data)) > maxDatabaseBytes {
			return fmt.Errorf("%s has an invalid size", name)
		}
		databases[name] = data
	}
	rebuilt := map[string]bool{
		"cn.mmdb":  os.Getenv("CN_REBUILT") == "true",
		"asn.mmdb": os.Getenv("ASN_REBUILT") == "true",
	}
	status, err := publishRelease(repo, databases, rebuilt)
	summaryPath := os.Getenv("GITHUB_STEP_SUMMARY")
	if summaryPath != "" {
		if file, openErr := os.OpenFile(summaryPath, os.O_APPEND|os.O_WRONLY, 0644); openErr == nil {
			fmt.Fprintf(file, "\n## GitHub Release\n\n- Status: %s\n", status)
			if err != nil {
				fmt.Fprintf(file, "- Error: %s\n", err)
			}
			file.Close()
		}
	}
	if err != nil {
		return fmt.Errorf("GitHub Release: %w", err)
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

// releaseTagNumbers 解析新旧格式的 Release 标签，返回日期和累计次数。
func releaseTagNumbers(tag string) (string, int, int, bool) {
	tag = strings.TrimPrefix(tag, "v")
	parts := strings.Split(tag, "-")
	if len(parts) == 3 {
		if _, err := time.Parse("2006.01.02", parts[0]); err != nil {
			return "", 0, 0, false
		}
		if _, err := time.Parse("15.04.05", parts[1]); err != nil {
			return "", 0, 0, false
		}
		total, err := strconv.Atoi(parts[2])
		if err != nil || total < 1 {
			return "", 0, 0, false
		}
		return parts[0], total, 0, true
	}

	parts = strings.Split(tag, ".")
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
	if len(parts) == 5 {
		daily, err = strconv.Atoi(parts[4])
		if err != nil || daily < 1 {
			return "", 0, 0, false
		}
	}
	return date, total, daily, true
}

// nextReleaseTag 按 YYYY.MM.DD-HH.MM.SS-累计次数 生成下一个标签。
func nextReleaseTag(releases []githubRelease, now time.Time) string {
	date := now.Format("2006.01.02")
	total := 0
	for _, release := range releases {
		if release.Prerelease {
			continue
		}
		_, tagTotal, _, ok := releaseTagNumbers(release.TagName)
		if ok && tagTotal > total {
			total = tagTotal
		}
	}
	return fmt.Sprintf("%s-%s-%d", date, now.Format("15.04.05"), total+1)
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

// githubTagExists 检查标签是否已存在，避免清理时误删旧标签。
func githubTagExists(repo, tag string) (bool, error) {
	_, err := githubAPIRequest(http.MethodGet, "repos/"+repo+"/git/ref/tags/"+url.PathEscape(tag), nil)
	if err == nil {
		return true, nil
	}
	if strings.Contains(err.Error(), "HTTP 404") {
		return false, nil
	}
	return false, err
}

// createGitHubRelease 创建草稿发行版，并将标签固定到 main 当前提交。
func createGitHubRelease(repo, tag, notes string) (githubRelease, error) {
	payload := map[string]any{
		"tag_name": tag, "name": tag,
		"body":             notes,
		"target_commitish": "main",
		"draft":            true,
		"prerelease":       false,
	}
	output, err := githubAPIRequest(http.MethodPost, "repos/"+repo+"/releases", payload)
	if err != nil {
		recovered, lookupErr := githubAPIRequest(http.MethodGet, "repos/"+repo+"/releases/tags/"+url.PathEscape(tag), nil)
		if lookupErr != nil {
			return githubRelease{}, err
		}
		var existing githubRelease
		if decodeErr := json.Unmarshal(recovered, &existing); decodeErr != nil {
			return githubRelease{}, decodeErr
		}
		if existing.TagName != tag || existing.Name != tag || existing.Body != notes || !existing.Draft || existing.Prerelease {
			return githubRelease{}, fmt.Errorf("Release tag %s exists but does not match this publication", tag)
		}
		output = recovered
	}
	var release githubRelease
	if err := json.Unmarshal(output, &release); err != nil {
		return githubRelease{}, err
	}
	if release.TagName != tag || release.Name != tag || release.Body != notes || !release.Draft || release.Prerelease {
		return githubRelease{}, errors.New("GitHub returned a Release that does not match this publication")
	}
	if release.ID == 0 || release.UploadURL == "" {
		return githubRelease{}, errors.New("GitHub returned an incomplete Release response")
	}
	return release, nil
}

// uploadReleaseAssetData 上传附件并验证 GitHub 返回的 SHA-256。
func uploadReleaseAssetData(release githubRelease, repo, name string, data []byte) error {
	expected := "sha256:" + sha256Bytes(data)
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
	if asset.Digest != "" && asset.Digest != expected {
		return fmt.Errorf("uploaded %s asset digest mismatch", name)
	}
	if asset.Digest == "" {
		downloaded, err := downloadGitHubAsset(repo, asset.ID)
		if err != nil {
			return fmt.Errorf("verify uploaded %s asset: %w", name, err)
		}
		if sha256Bytes(downloaded) != sha256Bytes(data) {
			return fmt.Errorf("uploaded %s asset content mismatch", name)
		}
	}
	return nil
}

// publishGitHubRelease 将完整草稿公开为正式发行版，并处理响应丢失。
func publishGitHubRelease(repo string, release githubRelease) error {
	output, err := githubAPIRequest(http.MethodPatch, fmt.Sprintf("repos/%s/releases/%d", repo, release.ID), map[string]any{"draft": false})
	if err != nil {
		recovered, lookupErr := githubAPIRequest(http.MethodGet, fmt.Sprintf("repos/%s/releases/%d", repo, release.ID), nil)
		if lookupErr == nil {
			var current githubRelease
			if json.Unmarshal(recovered, &current) == nil &&
				current.ID == release.ID && current.TagName == release.TagName && !current.Draft {
				return nil
			}
		}
		return errors.Join(err, lookupErr)
	}
	var published githubRelease
	if err := json.Unmarshal(output, &published); err != nil {
		return fmt.Errorf("decode published Release: %w", err)
	}
	if published.ID != release.ID || published.TagName != release.TagName || published.Draft {
		return errors.New("GitHub did not publish the expected Release")
	}
	return nil
}

// deleteGitHubRelease 删除失败的草稿及其新建标签。
func deleteGitHubRelease(repo string, release githubRelease, tag string) error {
	output, err := githubAPIRequest(http.MethodGet, fmt.Sprintf("repos/%s/releases/%d", repo, release.ID), nil)
	if err != nil {
		return fmt.Errorf("check incomplete Release before cleanup: %w", err)
	}
	var current githubRelease
	if err := json.Unmarshal(output, &current); err != nil {
		return fmt.Errorf("decode incomplete Release before cleanup: %w", err)
	}
	if current.ID != release.ID || current.TagName != tag || !current.Draft {
		return errors.New("refusing to delete a Release that is not the expected draft")
	}
	if _, err := githubAPIRequest(http.MethodDelete, fmt.Sprintf("repos/%s/releases/%d", repo, release.ID), nil); err != nil {
		return fmt.Errorf("delete incomplete Release: %w", err)
	}
	endpoint := "repos/" + repo + "/git/refs/tags/" + url.PathEscape(tag)
	if _, err := githubAPIRequest(http.MethodDelete, endpoint, nil); err != nil {
		return fmt.Errorf("delete incomplete Release tag: %w", err)
	}
	return nil
}

// publishRelease 创建草稿并上传包含 CN 与 ASN 的完整数据库快照。
func publishRelease(repo string, databases map[string][]byte, rebuilt map[string]bool) (string, error) {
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

	now := time.Now().In(time.FixedZone("CST", 8*60*60))
	tag := nextReleaseTag(releases, now)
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
	tagExists, err := githubTagExists(repo, tag)
	if err != nil {
		return "failed", fmt.Errorf("check Release tag %s: %w", tag, err)
	}
	if tagExists {
		return "failed", fmt.Errorf("Release tag %s already exists without a matching Release", tag)
	}
	release, err := createGitHubRelease(repo, tag, notes)
	if err != nil {
		return "failed", fmt.Errorf("create Release %s: %w", tag, err)
	}
	cleanup := func(err error) (string, error) {
		if cleanupErr := deleteGitHubRelease(repo, release, tag); cleanupErr != nil {
			return "failed: cleanup incomplete", errors.Join(err, cleanupErr)
		}
		return "failed", err
	}
	for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
		if err := uploadReleaseAssetData(release, repo, name, databases[name]); err != nil {
			return cleanup(fmt.Errorf("upload %s to Release %s: %w", name, tag, err))
		}
	}
	if path := os.Getenv("GITHUB_ENV"); path != "" {
		file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			return cleanup(err)
		}
		_, writeErr := fmt.Fprintf(file, "RELEASE_ID=%d\nRELEASE_TAG=%s\nRELEASE_PREPARED=true\n", release.ID, tag)
		closeErr := file.Close()
		if writeErr != nil {
			return cleanup(writeErr)
		}
		if closeErr != nil {
			return cleanup(closeErr)
		}
	}
	return "prepared: " + tag, nil
}

// finalizeReleaseOnly publishes the prepared draft after both branches are synchronized.
func finalizeReleaseOnly() error {
	repo := os.Getenv("GITHUB_REPOSITORY")
	id, err := strconv.ParseInt(os.Getenv("RELEASE_ID"), 10, 64)
	if repo == "" || os.Getenv("GH_TOKEN") == "" || err != nil || id <= 0 {
		return errors.New("GITHUB_REPOSITORY, GH_TOKEN, and a valid RELEASE_ID are required")
	}
	output, err := githubAPIRequest(http.MethodGet, fmt.Sprintf("repos/%s/releases/%d", repo, id), nil)
	if err != nil {
		return err
	}
	var release githubRelease
	if err := json.Unmarshal(output, &release); err != nil {
		return err
	}
	if release.ID != id || release.TagName != os.Getenv("RELEASE_TAG") || !release.Draft {
		return errors.New("prepared Release identity or draft state does not match")
	}
	if err := publishGitHubRelease(repo, release); err != nil {
		return fmt.Errorf("publish Release %s: %w", release.TagName, err)
	}
	if path := os.Getenv("GITHUB_ENV"); path != "" {
		file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		_, writeErr := file.WriteString("G_RELEASE_PUBLISHED=true\n")
		closeErr := file.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	fmt.Printf("Published Release: %s\n", release.TagName)
	return nil
}

// cleanupReleaseOnly removes the prepared draft after branch rollback.
func cleanupReleaseOnly() error {
	repo := os.Getenv("GITHUB_REPOSITORY")
	id, err := strconv.ParseInt(os.Getenv("RELEASE_ID"), 10, 64)
	if repo == "" || os.Getenv("GH_TOKEN") == "" || err != nil || id <= 0 {
		return errors.New("GITHUB_REPOSITORY, GH_TOKEN, and a valid RELEASE_ID are required")
	}
	output, err := githubAPIRequest(http.MethodGet, fmt.Sprintf("repos/%s/releases/%d", repo, id), nil)
	if err != nil {
		return err
	}
	var release githubRelease
	if err := json.Unmarshal(output, &release); err != nil {
		return err
	}
	if release.ID != id || release.TagName != os.Getenv("RELEASE_TAG") || !release.Draft {
		return errors.New("refusing to clean up a Release that is not the expected draft")
	}
	return deleteGitHubRelease(repo, release, release.TagName)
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
	if payload != nil {
		var err error
		requestBody, err = json.Marshal(payload)
		if err != nil {
			return nil, err
		}
	}

	headers := make(http.Header)
	headers.Set("Accept", "application/vnd.github+json")
	headers.Set("Authorization", "Bearer "+token)
	headers.Set("User-Agent", "GeoIP/1.0")
	headers.Set("X-GitHub-Api-Version", "2022-11-28")
	if payload != nil {
		headers.Set("Content-Type", "application/json")
	}
	const maxAPIResponseBytes = 4 * 1024 * 1024
	url := "https://api.github.com/" + endpoint
	data, status, err := requestHTTP(method, url, requestBody, headers, maxAPIResponseBytes, method != http.MethodPost)
	if err != nil {
		if strings.HasPrefix(err.Error(), "response exceeds ") {
			return nil, fmt.Errorf("GitHub API %s", err)
		}
		return nil, fmt.Errorf("GitHub API %s %s failed after %d attempts: %w", method, endpoint, maxHTTPAttempts, err)
	}
	if status < 200 || status >= 300 {
		message := fmt.Sprintf("GitHub API %s %s: HTTP %d: %s", method, endpoint, status, strings.TrimSpace(string(data)))
		if method != http.MethodPost && retryableHTTPStatus(status) {
			return nil, fmt.Errorf("GitHub API %s %s failed after %d attempts: %s", method, endpoint, maxHTTPAttempts, message)
		}
		return nil, errors.New(message)
	}
	return data, nil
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
	sourceURL := "https://raw.githubusercontent.com/" + repo + "/" + branchSHA + "/" + name
	headers := make(http.Header)
	headers.Set("User-Agent", "GeoIP/1.0")
	if token := os.Getenv("GH_TOKEN"); token != "" {
		headers.Set("Authorization", "Bearer "+token)
	}
	data, status, err := requestHTTP(http.MethodGet, sourceURL, nil, headers, maxDatabaseBytes, true)
	if err != nil {
		return nil, false, err
	}
	if status == http.StatusNotFound {
		return nil, false, nil
	}
	if retryableHTTPStatus(status) {
		return nil, false, fmt.Errorf("HTTP %d", status)
	}
	if status != http.StatusOK {
		return nil, false, fmt.Errorf("fetch current %s: HTTP %d", name, status)
	}
	if len(data) == 0 {
		return nil, false, fmt.Errorf("current %s is empty", name)
	}

	file, err := os.CreateTemp("", "geoip-previous-*.mmdb")
	if err != nil {
		return nil, false, err
	}
	path := file.Name()
	defer os.Remove(path)
	_, writeErr := file.Write(data)
	closeErr := file.Close()
	if writeErr != nil {
		return nil, false, writeErr
	}
	if closeErr != nil {
		return nil, false, closeErr
	}
	if err := validateDatabaseFile(name, path); err != nil {
		return nil, false, fmt.Errorf("previous %s failed validation: %w", name, err)
	}
	return data, true, nil
}

// validateDatabaseFile 验证历史数据库的类型、结构和必要记录。
func validateDatabaseFile(name, path string) error {
	switch name {
	case "cn.mmdb":
		return validateHistoricalCNDatabase(path)
	case "asn.mmdb":
		return validateASNDatabase(path)
	default:
		return fmt.Errorf("unsupported database file %q", name)
	}
}

// --- GitHub 命令封装与数据哈希 ---
func sha256Bytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
