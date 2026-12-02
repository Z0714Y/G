// geoip_test.go tests IP ranges, MMDB validation, Release versioning, and build reports.
package main

import (
  "errors"
  "net/http"
  "net/http/httptest"
  "net/netip"
  "os"
  "path/filepath"
  "strings"
  "testing"
  "time"

  "github.com/maxmind/mmdbwriter"
  "github.com/maxmind/mmdbwriter/mmdbtype"
  "github.com/oschwald/geoip2-golang/v2"
  "github.com/oschwald/maxminddb-golang/v2"
  "go4.org/netipx"
)

func TestRepresentedCountryRecord(t *testing.T) {
  represented := geoip2.RepresentedCountry{
    Names:geoip2.Names{English:"Test Country"},
    ISOCode:"TC",
    Type:"military",
    GeoNameID:12345,
    IsInEuropeanUnion:true,
  }
  record := representedCountryRecord(represented)
  if record["iso_code"] != mmdbtype.String("TC") {
    t.Fatalf("iso_code = %v, want TC", record["iso_code"])
  }
  if record["type"] != mmdbtype.String("military") {
    t.Fatalf("type = %v, want military", record["type"])
  }
  if record["geoname_id"] != mmdbtype.Uint32(12345) {
    t.Fatalf("geoname_id = %v, want 12345", record["geoname_id"])
  }
}

func TestParsePrefix(t *testing.T) {
  tests := []struct {
    input string
    want string
  }{
    {input:"1.2.3.4", want:"1.2.3.4/32"},
    {input:"2001:db8::1", want:"2001:db8::1/128"},
    {input:"::ffff:192.0.2.1/128", want:"192.0.2.1/32"},
    {input:"10.1.2.3/8", want:"10.0.0.0/8"},
  }
  for _, test := range tests {
    got, err := parsePrefix(test.input)
    if err != nil {
      t.Fatalf("parsePrefix(%q): %v", test.input, err)
    }
    if got.String() != test.want {
      t.Errorf("parsePrefix(%q) = %s, want %s", test.input, got, test.want)
    }
  }
}

func TestAddTextRangesMergesDuplicates(t *testing.T) {
  bld := new(netipx.IPSetBuilder)
  data := []byte("10.0.0.0/8\n10.1.0.0/16\n10.0.0.0/8\n")
  stats, err := parseTextIPRanges(bld, data, "ipv4")
  if err != nil {
    t.Fatal(err)
  }
  if stats.Valid != 3 || stats.Unique != 1 || stats.Invalid != 0 || stats.Duplicates != 1 {
    t.Fatalf("stats = %+v, want valid=3 unique=1 invalid=0 duplicates=1", stats)
  }
  set, err := bld.IPSet()
  if err != nil {
    t.Fatal(err)
  }
  prefixes := set.Prefixes()
  if len(prefixes) != 1 || prefixes[0].String() != "10.0.0.0/8" {
    t.Fatalf("merged prefixes = %v, want [10.0.0.0/8]", prefixes)
  }
}

func TestParseTextIPRangesHandlesBOMAndCRLF(t *testing.T) {
  bld := new(netipx.IPSetBuilder)
  data := []byte("\xef\xbb\xbf10.0.0.0/8\r\n10.1.0.0/16\r\n")
  stats, err := parseTextIPRanges(bld, data, "ipv4")
  if err != nil {
    t.Fatal(err)
  }
  if stats.Valid != 2 || stats.Unique != 1 {
    t.Fatalf("stats = %+v, want valid=2 unique=1", stats)
  }
  set, err := bld.IPSet()
  if err != nil {
    t.Fatal(err)
  }
  prefixes := set.Prefixes()
  if len(prefixes) != 1 || prefixes[0].String() != "10.0.0.0/8" {
    t.Fatalf("prefixes = %v, want [10.0.0.0/8]", prefixes)
  }
}

func TestAddTextRangesReportsRejectedSource(t *testing.T) {
  bld := new(netipx.IPSetBuilder)
  stats, err := parseTextIPRanges(bld, []byte("1.0.0.0/8\nbad\nbad\nbad\nbad\n"), "ipv4")
  if err == nil {
    t.Fatal("expected source to be rejected")
  }
  if stats.Valid != 1 || stats.Unique != 1 || stats.Invalid != 4 {
    t.Fatalf("stats = %+v, want valid=1 unique=1 invalid=4", stats)
  }
  set, err := bld.IPSet()
  if err != nil { t.Fatal(err) }
  if len(set.Prefixes()) != 0 {
    t.Fatalf("rejected source was added: %v", set.Prefixes())
  }
}

func TestAddTextRangesDeduplicatesAcrossSources(t *testing.T) {
  bld := new(netipx.IPSetBuilder)
  first, err := parseTextIPRanges(bld, []byte("10.0.0.0/9\n10.64.0.0/10\n10.0.0.0/9\n"), "ipv4")
  if err != nil { t.Fatal(err) }
  second, err := parseTextIPRanges(bld, []byte("10.128.0.0/9\n10.128.0.0/9\n"), "ipv4")
  if err != nil { t.Fatal(err) }
  if first.Valid != 3 || first.Unique != 1 || second.Valid != 2 || second.Unique != 1 {
    t.Fatalf("source stats = %+v / %+v", first, second)
  }
  set, err := bld.IPSet()
  if err != nil { t.Fatal(err) }
  prefixes := set.Prefixes()
  if len(prefixes) != 1 || prefixes[0].String() != "10.0.0.0/8" {
    t.Fatalf("merged prefixes = %v, want [10.0.0.0/8]", prefixes)
  }
}

func TestComparePrefixes(t *testing.T) {
  prev := []netip.Prefix{
    netip.MustParsePrefix("10.0.0.0/8"),
    netip.MustParsePrefix("2001:db8::/32"),
  }
  curr := []netip.Prefix{
    netip.MustParsePrefix("10.0.0.0/8"),
    netip.MustParsePrefix("10.1.0.0/16"),
    netip.MustParsePrefix("11.0.0.0/8"),
    netip.MustParsePrefix("2001:db8:1::/48"),
  }
  exact, overlap := comparePrefixes(curr, prev)
  if exact != 1 || overlap != 2 {
    t.Fatalf("comparePrefixes() = %d/%d, want 1/2", exact, overlap)
  }
}

func TestCollectCNStatsAndPrivateSubtraction(t *testing.T) {
  bld := new(netipx.IPSetBuilder)
  for _, value := range []string{"1.0.0.0/8", "10.0.0.0/7", "10.0.0.0/8", "240e::/16", "fc00::/7"} {
    bld.AddPrefix(netip.MustParsePrefix(value))
  }
  stats, err := processCNPrefixes(bld, new(cnBuildStats), true)
  if err != nil { t.Fatal(err) }
  if stats.MergedIPv4 != 2 || stats.MergedIPv6 != 2 {
    t.Fatalf("merged prefixes = %d/%d, want 2/2", stats.MergedIPv4, stats.MergedIPv6)
  }
  if stats.PrivateOverlapIPv4 != 1 || stats.PrivateOverlapIPv6 != 1 {
    t.Fatalf("private overlaps = %d/%d, want 1/1", stats.PrivateOverlapIPv4, stats.PrivateOverlapIPv6)
  }
  if stats.FinalIPv4 != 2 || stats.FinalIPv6 != 1 {
    t.Fatalf("final prefixes = %d/%d, want 2/1", stats.FinalIPv4, stats.FinalIPv6)
  }
  set, err := bld.IPSet()
  if err != nil { t.Fatal(err) }
  for _, value := range []string{"1.1.1.1", "11.1.1.1", "240e::1"} {
    if !set.Contains(netip.MustParseAddr(value)) {
      t.Errorf("final CN set does not contain %s", value)
    }
  }
  for _, value := range []string{"10.1.1.1", "fc00::1"} {
    if set.Contains(netip.MustParseAddr(value)) {
      t.Errorf("final CN set still contains private address %s", value)
    }
  }
}

func TestParseMaxMindCountryCSV(t *testing.T) {
  dir := t.TempDir()
  locations := "geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name\n100,en,AS,Asia,CN,China\n200,en,NA,North America,US,United States\n"
  ipv4 := "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id\n1.0.0.0/8,100,,\n2.0.0.0/8,200,,\n"
  ipv6 := "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id\n240e::/16,100,,\n"
  paths := [3]string{
    filepath.Join(dir, "locations.csv"),
    filepath.Join(dir, "ipv4.csv"),
    filepath.Join(dir, "ipv6.csv"),
  }
  for i, data := range []string{locations, ipv4, ipv6} {
    if err := os.WriteFile(paths[i], []byte(data), 0644); err != nil {
      t.Fatal(err)
    }
  }
  bld := new(netipx.IPSetBuilder)
  count4, count6, unique4, unique6, err := parseMaxMindCountryCSV(paths, bld)
  if err != nil {
    t.Fatal(err)
  }
  if count4 != 1 || count6 != 1 || unique4 != 1 || unique6 != 1 {
    t.Fatalf("counts = %d/%d, unique = %d/%d, want 1/1 and 1/1", count4, count6, unique4, unique6)
  }
  set, err := bld.IPSet()
  if err != nil {
    t.Fatal(err)
  }
  for _, address := range []string{"1.2.3.4", "240e::1"} {
    if !set.Contains(netip.MustParseAddr(address)) {
      t.Errorf("CN set does not contain %s", address)
    }
  }
  if set.Contains(netip.MustParseAddr("2.2.2.2")) {
    t.Error("US range was included in CN set")
  }
}

func writeTestMMDB(t *testing.T, path, databaseType string, record mmdbtype.Map) {
  t.Helper()
  writer, err := mmdbwriter.New(mmdbwriter.Options{
    DatabaseType:databaseType,
    Description:map[string]string{"en":"test"},
    Languages:[]string{"en"},
    BuildEpoch:1700000000,
    RecordSize:24,
    IncludeReservedNetworks:true,
  })
  if err != nil {
    t.Fatal(err)
  }
  if err := writer.Insert(netipx.PrefixIPNet(netip.MustParsePrefix("1.0.0.0/8")), record); err != nil {
    t.Fatal(err)
  }
  file, err := os.Create(path)
  if err != nil {
    t.Fatal(err)
  }
  if _, err := writer.WriteTo(file); err != nil {
    file.Close()
    t.Fatal(err)
  }
  if err := file.Close(); err != nil {
    t.Fatal(err)
  }
}

func TestValidateCountryMMDBRejectsUnexpectedCountryCode(t *testing.T) {
  path := filepath.Join(t.TempDir(), "cn.mmdb")
  record := mmdbtype.Map{
    "country":mmdbtype.Map{"iso_code":mmdbtype.String("US")},
  }
  writeTestMMDB(t, path, "GeoLite2-Country", record)
  if err := validateCNDatabase(path, true); err == nil {
    t.Fatal("expected unexpected country code to be rejected")
  }
}

func TestValidateMMDBAcceptsValidASNDatabase(t *testing.T) {
  path := filepath.Join(t.TempDir(), "asn.mmdb")
  record := mmdbtype.Map{
    "autonomous_system_number":mmdbtype.Uint32(64500),
    "autonomous_system_organization":mmdbtype.String("Example ASN"),
  }
  writeTestMMDB(t, path, "GeoLite2-ASN", record)
  if err := validateASNDatabase(path); err != nil {
    t.Fatalf("valid ASN database rejected: %v", err)
  }
}

func TestValidateMMDBRejectsASNRecordWithoutNumber(t *testing.T) {
  path := filepath.Join(t.TempDir(), "asn.mmdb")
  record := mmdbtype.Map{
    "autonomous_system_organization":mmdbtype.String("Example ASN"),
  }
  writeTestMMDB(t, path, "GeoLite2-ASN", record)
  if err := validateASNDatabase(path); err == nil {
    t.Fatal("expected ASN database without an ASN number to be rejected")
  }
}

func TestValidateMMDBRejectsWrongDatabaseType(t *testing.T) {
  dir := t.TempDir()
  path := filepath.Join(dir, "wrong.mmdb")
  writer, err := mmdbwriter.New(mmdbwriter.Options{
    DatabaseType:"GeoLite2-Country",
    Description:map[string]string{"en":"test"},
    Languages:[]string{"en"},
    BuildEpoch:1700000000,
    RecordSize:24,
    IncludeReservedNetworks:true,
  })
  if err != nil {
    t.Fatal(err)
  }
  record := mmdbtype.Map{"country":mmdbtype.Map{"iso_code":mmdbtype.String("CN")}}
  if err := writer.Insert(netipx.PrefixIPNet(netip.MustParsePrefix("1.0.0.0/8")), record); err != nil {
    t.Fatal(err)
  }
  file, err := os.Create(path)
  if err != nil {
    t.Fatal(err)
  }
  if _, err := writer.WriteTo(file); err != nil {
    file.Close()
    t.Fatal(err)
  }
  if err := file.Close(); err != nil {
    t.Fatal(err)
  }
  if err := validateASNDatabase(path); err == nil {
    t.Fatal("expected non-ASN database to be rejected")
  }
}

func TestBuildCountryMMDBPrivatePriority(t *testing.T) {
  dir := t.TempDir()
  sourcePath := filepath.Join(dir, "Country.mmdb")
  out := filepath.Join(dir, "cn.mmdb")
  source, err := mmdbwriter.New(mmdbwriter.Options{
    DatabaseType:"GeoLite2-Country",
    Description:map[string]string{"en":"test"},
    Languages:[]string{"en"},
    BuildEpoch:1700000000,
    RecordSize:24,
    IncludeReservedNetworks:true,
  })
  if err != nil {
    t.Fatal(err)
  }
  sourceRecord := mmdbtype.Map{
    "continent":mmdbtype.Map{
      "code":mmdbtype.String("AS"),
      "geoname_id":mmdbtype.Uint32(6255147),
      "names":mmdbtype.Map{"en":mmdbtype.String("Asia")},
    },
    "country":mmdbtype.Map{
      "iso_code":mmdbtype.String("CN"),
      "geoname_id":mmdbtype.Uint32(1814991),
      "is_in_european_union":mmdbtype.Bool(false),
      "names":mmdbtype.Map{"en":mmdbtype.String("China")},
    },
  }
  if err := source.Insert(netipx.PrefixIPNet(netip.MustParsePrefix("1.0.0.0/8")), sourceRecord); err != nil {
    t.Fatal(err)
  }
  file, err := os.Create(sourcePath)
  if err != nil {
    t.Fatal(err)
  }
  if _, err := source.WriteTo(file); err != nil {
    file.Close()
    t.Fatal(err)
  }
  if err := file.Close(); err != nil {
    t.Fatal(err)
  }

  if err := validateCountryMMDB(sourcePath); err != nil {
    t.Fatal(err)
  }
  bld := new(netipx.IPSetBuilder)
  bld.AddPrefix(netip.MustParsePrefix("1.0.0.0/8"))
  bld.AddPrefix(netip.MustParsePrefix("10.0.0.0/8"))
  bld.AddPrefix(netip.MustParsePrefix("10.1.0.0/16"))
  if _, err := processCNPrefixes(bld, new(cnBuildStats), true); err != nil {
    t.Fatal(err)
  }
  if err := buildCNDatabase(sourcePath, out, bld, true); err != nil {
    t.Fatal(err)
  }
  if err := validateCNDatabase(out, true); err != nil {
    t.Fatal(err)
  }

  reader, err := maxminddb.Open(out)
  if err != nil {
    t.Fatal(err)
  }
  defer reader.Close()
  checks := []struct {
    address string
    want string
  }{
    {address:"1.1.1.1", want:"CN"},
    {address:"10.1.1.1", want:"PRIVATE"},
  }
  for _, check := range checks {
    found := false
    for network := range reader.Networks() {
      if !network.Prefix().Contains(netip.MustParseAddr(check.address)) {
        continue
      }
      var record geoip2.Country
      if err := network.Decode(&record); err != nil {
        t.Fatal(err)
      }
      if record.Country.ISOCode != check.want {
        t.Errorf("%s resolved to %q, want %q", check.address, record.Country.ISOCode, check.want)
      }
      found = true
      break
    }
    if !found {
      t.Errorf("no network found for %s", check.address)
    }
  }
}


func TestNextReleaseTagCountsLegacyDailySequences(t *testing.T) {
  releases := []githubRelease{
    {TagName:"v2026.11.30.4"},
    {TagName:"v2026.12.01.1"},
    {TagName:"v2026.12.01.5"},
    {TagName:"v2026.12.01.9"},
  }
  got := nextReleaseTagAt(releases, time.Date(2026, 12, 1, 12, 0, 0, 0, time.FixedZone("CST", 8*60*60)))
  if got != "2026.12.01.14.10" {
    t.Fatalf("nextReleaseTagAt() = %q, want %q", got, "2026.12.01.14.10")
  }
}

func TestNextReleaseTagContinuesCumulativeAndDailySequences(t *testing.T) {
  releases := []githubRelease{
    {TagName:"v2026.12.01.9"},
    {TagName:"2026.12.01.1111.10"},
    {TagName:"2026.11.30.1110.8"},
  }
  got := nextReleaseTagAt(releases, time.Date(2026, 12, 1, 12, 0, 0, 0, time.FixedZone("CST", 8*60*60)))
  if got != "2026.12.01.1112.11" {
    t.Fatalf("nextReleaseTagAt() = %q, want %q", got, "2026.12.01.1112.11")
  }
}

func TestNextReleaseTagCountsLegacyReleasesAfterCumulativeTag(t *testing.T) {
  releases := []githubRelease{
    {TagName:"2026.12.01.1111.10"},
    {TagName:"v2026.12.02.3"},
  }
  got := nextReleaseTagAt(releases, time.Date(2026, 12, 3, 12, 0, 0, 0, time.FixedZone("CST", 8*60*60)))
  if got != "2026.12.03.1115.1" {
    t.Fatalf("nextReleaseTagAt() = %q, want %q", got, "2026.12.03.1115.1")
  }
}


func TestNextReleaseTagDoesNotDoubleCountNewFormatTags(t *testing.T) {
  releases := []githubRelease{
    {TagName:"2026.12.01.1111.10"},
    {TagName:"2026.12.02.1112.1"},
    {TagName:"v2026.12.03.3"},
  }
  got := nextReleaseTagAt(releases, time.Date(2026, 12, 4, 12, 0, 0, 0, time.FixedZone("CST", 8*60*60)))
  if got != "2026.12.04.1116.1" {
    t.Fatalf("nextReleaseTagAt() = %q, want %q", got, "2026.12.04.1116.1")
  }
}


func TestRenderBuildReportIncludesBuildAndPublicationDetails(t *testing.T) {
  now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
  result := buildResult{
    Trigger: "workflow_dispatch",
    CN: databaseResult{
      Success: true,
      SHA256: "cn-hash",
      Stats: &cnBuildStats{FinalIPv4: 12, FinalIPv6: 34},
      Size: 1024,
    },
    ASN: databaseResult{Success: true, SHA256: "asn-hash"},
    Sources: []sourceResult{
      {Name: "Source A", Family: "ipv4", Status: "success", Count: 10, Unique: 8},
    },
  }
  report := mkReport(result, "Z0714Y/GeoIP", "2026.12.01.1111.1", []string{"cn.mmdb", "asn.mmdb"}, now)
  for _, want := range []string{
    "# GeoIP 构建报告",
    "2026-12-01 18:00:00（北京时间）",
    "手动触发",
    "构建状态：**成功**",
    "cn-hash",
    "asn-hash",
    "2026.12.01.1111.1",
    "最终中国网段数",
    "网段重叠及 CIDR 归并减少网段",
    "与特殊网段重叠的中国网段数",
    "特殊及保留网段数量",
    "Source A",
    "数据来源 | 地址类型 | 状态 | 有效原始条目 | 归一化网段 | 来源内重复 | 跨来源重复 | 重叠网段 | 无效条目",
    "| Source A | IPv4 | 成功 | 10 | 8 | 0 | 0 | 0 | 0 |",
  } {
    if !strings.Contains(report, want) {
      t.Errorf("report does not contain %q", want)
    }
  }
}

func TestRenderBuildReportShowsPartialFailure(t *testing.T) {
  result := buildResult{
    Trigger: "schedule",
    CN: databaseResult{Success: true, SHA256: "cn-hash"},
    ASN: databaseResult{Error: "invalid ASN record"},
  }
  report := mkReport(result, "Z0714Y/GeoIP", "", []string{"cn.mmdb"}, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
  for _, want := range []string{"部分成功", "cn.mmdb", "失败", "invalid ASN record", "Release 版本：无"} {
    if !strings.Contains(report, want) {
      t.Errorf("report does not contain %q", want)
    }
  }
}

func TestReleaseAssetsMatchRequiresCompleteVerifiedAssets(t *testing.T) {
  cn := []byte("cn database")
  asn := []byte("asn database")
  cnHash := sha256Bytes(cn)
  asnHash := sha256Bytes(asn)
  databases := map[string][]byte{"cn.mmdb":cn, "asn.mmdb":asn}

  complete := githubRelease{
    TagName:"2026.12.02.1.1",
    Body:"Build time: 2026-12-02 10:00:00 CST\ncn.mmdb SHA-256: "+cnHash+"\nasn.mmdb SHA-256: "+asnHash,
    Assets:[]releaseAsset{
      {Name:"cn.mmdb", Digest:"sha256:"+cnHash},
      {Name:"asn.mmdb", Digest:"sha256:"+asnHash},
    },
  }
  if !releaseAssetsMatch(complete, databases) {
    t.Fatal("complete matching release should be recoverable")
  }

  partial := complete
  partial.Assets = complete.Assets[:1]
  if releaseAssetsMatch(partial, databases) {
    t.Fatal("partial upload must not be published")
  }

  single := githubRelease{
    TagName:"2026.12.02.2.2",
    Body:"asn.mmdb SHA-256: "+asnHash,
    Assets:[]releaseAsset{{Name:"asn.mmdb", Digest:"sha256:"+asnHash}},
  }
  if !releaseAssetsMatch(single, databases) {
    t.Fatal("complete single-database release should be recoverable")
  }

  mismatch := complete
  mismatch.Assets = append([]releaseAsset(nil), complete.Assets...)
  mismatch.Assets[0].Digest = "sha256:"+asnHash
  if releaseAssetsMatch(mismatch, databases) {
    t.Fatal("asset digest mismatch must not be recoverable")
  }

  invalidTag := complete
  invalidTag.TagName = "manual-release"
  if releaseAssetsMatch(invalidTag, databases) {
    t.Fatal("non-generated release tag must not be recovered")
  }
}

func TestHasPublishedDuplicate(t *testing.T) {
  draft := githubRelease{
    Draft:true,
    Assets:[]releaseAsset{
      {Name:"cn.mmdb", Digest:"sha256:cn"},
      {Name:"asn.mmdb", Digest:"sha256:asn"},
    },
  }
  published := githubRelease{
    Draft:false,
    Assets:[]releaseAsset{
      {Name:"asn.mmdb", Digest:"sha256:asn"},
      {Name:"cn.mmdb", Digest:"sha256:cn"},
    },
  }
  if !hasPublishedDuplicate(draft, []githubRelease{draft, published}) {
    t.Fatal("matching published release should prevent duplicate recovery")
  }
  published.Assets[0].Digest = "sha256:other"
  if hasPublishedDuplicate(draft, []githubRelease{draft, published}) {
    t.Fatal("different assets must not be treated as duplicates")
  }
}

func TestParseReleaseTag(t *testing.T) {
  tests := []struct {
    tag string
    date string
    cumulative int
    daily int
    ok bool
  }{
    {tag:"v2026.12.01.9", date:"2026.12.01", daily:9, ok:true},
    {tag:"2026.12.01.1111.3", date:"2026.12.01", cumulative:1111, daily:3, ok:true},
    {tag:"v2026.13.01.9", ok:false},
    {tag:"2026.12.01.0.3", ok:false},
    {tag:"2026.12.01.1111.0", ok:false},
  }
  for _, test := range tests {
    date, cumulative, daily, ok := parseReleaseTag(test.tag)
    if date != test.date || cumulative != test.cumulative || daily != test.daily || ok != test.ok {
      t.Errorf("parseReleaseTag(%q) = %q, %d, %d, %t", test.tag, date, cumulative, daily, ok)
    }
  }
}


func TestCNBuildContinuesWhenCSVSourceFails(t *testing.T) {
  dir := t.TempDir()
  t.Chdir(dir)
  countryPath := filepath.Join(dir, "Country.mmdb")
  writeTestMMDB(t, countryPath, "GeoLite2-Country", mmdbtype.Map{
    "country":mmdbtype.Map{"iso_code":mmdbtype.String("CN")},
  })

  server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    switch r.URL.Path {
    case "/ipv4":
      _, _ = w.Write([]byte("1.0.0.0/8\n"))
    case "/ipv6":
      _, _ = w.Write([]byte("2001:db8::/32\n"))
    default:
      http.NotFound(w, r)
    }
  }))
  defer server.Close()
  oldClient := client
  client = server.Client()
  defer func() { client = oldClient }()

  config := map[string]any{
    "input":[]any{
      map[string]any{"database":"cn", "type":"maxmindCountryMMDB", "action":"use", "enabled":true, "args":map[string]any{"path":countryPath}},
      map[string]any{"database":"cn", "type":"maxmindGeoLite2CountryCSV", "action":"add", "enabled":true, "args":map[string]any{"archive":"missing.zip"}},
      map[string]any{"database":"cn", "type":"text", "action":"add", "enabled":true, "args":map[string]any{"mark":"IPv4 source", "uri":server.URL+"/ipv4", "onlyIPType":"ipv4"}},
      map[string]any{"database":"cn", "type":"text", "action":"add", "enabled":true, "args":map[string]any{"mark":"IPv6 source", "uri":server.URL+"/ipv6", "onlyIPType":"ipv6"}},
      map[string]any{"database":"cn", "type":"text", "action":"add", "enabled":true, "args":map[string]any{"mark":"IPv4 source 2", "uri":server.URL+"/ipv4", "onlyIPType":"ipv4"}},
      map[string]any{"database":"cn", "type":"text", "action":"add", "enabled":true, "args":map[string]any{"mark":"IPv4 source 3", "uri":server.URL+"/ipv4", "onlyIPType":"ipv4"}},
      map[string]any{"database":"cn", "type":"text", "action":"add", "enabled":true, "args":map[string]any{"mark":"IPv4 source 4", "uri":server.URL+"/ipv4", "onlyIPType":"ipv4"}},
    },
    "output":[]any{
      map[string]any{"database":"cn", "type":"maxmindMMDB", "action":"output", "args":map[string]any{"outputDir":"./output", "outputName":"cn.mmdb"}},
      map[string]any{"database":"asn", "type":"maxmindMMDB", "action":"output", "args":map[string]any{"outputDir":"./output", "outputName":"asn.mmdb"}},
    },
  }

  var sources []sourceResult
  result := cnBuild(config, &sources)
  if !result.Success {
    t.Fatalf("CN build failed despite valid text sources: %s", result.Error)
  }
  if len(sources) != 7 || sources[0].Status != "skipped" || sources[1].Status != "skipped" {
    t.Fatalf("source results = %+v, want CSV skipped and five text sources processed", sources)
  }
  for _, source := range sources[2:] {
    if source.Status != "success" {
      t.Fatalf("text source was not processed: %+v", sources)
    }
  }
}

func TestCNBuildRejectsDuplicateInputs(t *testing.T) {
  tests := []struct {
    name string
    input []any
    want string
  }{
    {
      name: "CSV",
      input: []any{
        map[string]any{"database":"cn", "type":"maxmindCountryMMDB", "action":"use", "enabled":true, "args":map[string]any{"path":"Country.mmdb"}},
        map[string]any{"database":"cn", "type":"maxmindGeoLite2CountryCSV", "action":"add", "enabled":true},
        map[string]any{"database":"cn", "type":"maxmindGeoLite2CountryCSV", "action":"add", "enabled":true},
      },
      want: "duplicate CN CSV input",
    },
    {
      name: "PRIVATE",
      input: []any{
        map[string]any{"database":"cn", "type":"maxmindCountryMMDB", "action":"use", "enabled":true, "args":map[string]any{"path":"Country.mmdb"}},
        map[string]any{"database":"cn", "type":"private", "action":"add", "enabled":true},
        map[string]any{"database":"cn", "type":"private", "action":"add", "enabled":true},
      },
      want: "duplicate PRIVATE input",
    },
  }
  for _, test := range tests {
    t.Run(test.name, func(t *testing.T) {
      var sources []sourceResult
      result := cnBuild(map[string]any{"input":test.input}, &sources)
      if result.Error == "" || !strings.Contains(result.Error, test.want) {
        t.Fatalf("error = %q, want %q", result.Error, test.want)
      }
    })
  }
}

func TestValidateOutputConfigByDatabase(t *testing.T) {
  config := map[string]any{
    "output": []any{
      map[string]any{"database":"cn", "type":"maxmindMMDB", "action":"output", "args":map[string]any{"outputDir":"./output", "outputName":"cn.mmdb"}},
      map[string]any{"database":"asn", "type":"maxmindMMDB", "action":"output", "args":map[string]any{"outputDir":"./output", "outputName":"asn.mmdb"}},
    },
  }
  for _, database := range []string{"cn", "asn"} {
    output, err := validateOutputConfig(config, database)
    if err != nil {
      t.Fatalf("validateOutputConfig(%q): %v", database, err)
    }
    if output.OutputDir != "./output" || output.OutputName != database+".mmdb" {
      t.Errorf("output for %s = %+v", database, output)
    }
  }
  invalid := map[string]any{
    "output": []any{
      map[string]any{"database":"cn", "type":"maxmindMMDB", "action":"output", "args":map[string]any{"outputDir":"./output", "outputName":"cn.mmdb"}},
      map[string]any{"database":"cn", "type":"maxmindMMDB", "action":"output", "args":map[string]any{"outputDir":"./output", "outputName":"cn.mmdb"}},
    },
  }
  if _, err := validateOutputConfig(invalid, "cn"); err == nil {
    t.Fatal("duplicate database output was accepted")
  }
}


func TestHTTPRetryDelayCapsRetryAfter(t *testing.T) {
  tests := []struct {
    value string
    want time.Duration
  }{
    {value:"30", want:30 * time.Second},
    {value:"999999999999999999999999999999999999", want:time.Minute},
    {value:"-999999999999999999999999999999999999", want:0},
  }
  for _, test := range tests {
    response := &http.Response{Header:make(http.Header)}
    response.Header.Set("Retry-After", test.value)
    if got := httpRetryDelay(response, 1); got != test.want {
      t.Errorf("httpRetryDelay(%q) = %s, want %s", test.value, got, test.want)
    }
  }
}

func TestFetchHTTPRetriesTransientStatus(t *testing.T) {
  attempts := 0
  server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    attempts++
    if attempts < 2 {
      http.Error(w, "temporary failure", http.StatusBadGateway)
      return
    }
    _, _ = w.Write([]byte("ok"))
  }))
  defer server.Close()

  oldClient := client
  client = server.Client()
  defer func() { client = oldClient }()

  body, status, err := fetchHTTP(server.URL, "", nil, 1024)
  if err != nil {
    t.Fatal(err)
  }
  if status != http.StatusOK || string(body) != "ok" || attempts != 2 {
    t.Fatalf("status=%d body=%q attempts=%d", status, body, attempts)
  }
}

func TestFetchHTTPRejectsHTTPSDowngrade(t *testing.T) {
  hits := 0
  target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    hits++
    _, _ = w.Write([]byte("insecure"))
  }))
  defer target.Close()
  origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    http.Redirect(w, r, target.URL, http.StatusFound)
  }))
  defer origin.Close()

  oldClient := client
  client = origin.Client()
  defer func() { client = oldClient }()

  if _, _, err := fetchHTTP(origin.URL, "", nil, 1024); err == nil {
    t.Fatal("expected HTTPS downgrade redirect to be rejected")
  }
  if hits != 0 {
    t.Fatalf("insecure target received %d requests", hits)
  }
}

func TestFetchHTTPDoesNotForwardTokenAcrossHosts(t *testing.T) {
  hits := 0
  target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    hits++
    if r.Header.Get("Authorization") != "" {
      t.Error("Authorization header reached a different host")
    }
  }))
  defer target.Close()
  origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    http.Redirect(w, r, target.URL, http.StatusFound)
  }))
  defer origin.Close()

  oldClient := client
  client = origin.Client()
  defer func() { client = oldClient }()

  if _, _, err := fetchHTTP(origin.URL, "test-token", nil, 1024); err == nil {
    t.Fatal("expected authenticated cross-host redirect to be rejected")
  }
  if hits != 0 {
    t.Fatalf("different host received %d requests", hits)
  }
}

func TestFetchHTTPDoesNotRetryClientError(t *testing.T) {
  attempts := 0
  server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    attempts++
    http.Error(w, "not found", http.StatusNotFound)
  }))
  defer server.Close()

  oldClient := client
  client = server.Client()
  defer func() { client = oldClient }()

  _, status, err := fetchHTTP(server.URL, "", nil, 1024)
  if err != nil {
    t.Fatal(err)
  }
  if status != http.StatusNotFound || attempts != 1 {
    t.Fatalf("status=%d attempts=%d", status, attempts)
  }
}

func TestDownloadPrivateFile(t *testing.T) {
  const token = "test-token"
  server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    if r.Header.Get("Authorization") != "Bearer "+token {
      http.Error(w, "unauthorized", http.StatusUnauthorized)
      return
    }
    _, _ = w.Write([]byte("validated test payload"))
  }))
  defer server.Close()

  oldClient := client
  client = server.Client()
  defer func() { client = oldClient }()
  t.Setenv("TOKEN", token)

  path := filepath.Join(t.TempDir(), "private.mmdb")
  err := downloadPrivateFile(server.URL, path, func(file string) error {
    data, err := os.ReadFile(file)
    if err != nil {
      return err
    }
    if string(data) != "validated test payload" {
      return errors.New("unexpected downloaded content")
    }
    return nil
  })
  if err != nil {
    t.Fatal(err)
  }
  data, err := os.ReadFile(path)
  if err != nil {
    t.Fatal(err)
  }
  if string(data) != "validated test payload" {
    t.Fatalf("downloaded content = %q", data)
  }
}


func TestComparePrefixesFindsNestedAndExactRanges(t *testing.T) {
  previous := []netip.Prefix{
    netip.MustParsePrefix("10.0.0.0/8"),
    netip.MustParsePrefix("10.1.0.0/16"),
    netip.MustParsePrefix("2001:db8::/32"),
  }
  current := []netip.Prefix{
    netip.MustParsePrefix("10.0.0.0/8"),
    netip.MustParsePrefix("10.2.0.0/16"),
    netip.MustParsePrefix("10.2.1.0/24"),
    netip.MustParsePrefix("11.0.0.0/8"),
    netip.MustParsePrefix("2001:db8:1::/48"),
    netip.MustParsePrefix("2001:db9::/32"),
  }
  exact, overlap := comparePrefixes(current, previous)
  if exact != 1 || overlap != 3 {
    t.Fatalf("comparePrefixes() = %d/%d, want 1/3", exact, overlap)
  }
}

func TestArchiveEntrySizeAllowed(t *testing.T) {
  limit := uint64(maxArchiveBytes)
  entryLimit := uint64(maxArchiveEntryBytes)
  tests := []struct {
    total uint64
    size uint64
    want bool
  }{
    {total:0, size:entryLimit, want:true},
    {total:limit-entryLimit, size:entryLimit, want:true},
    {total:limit-entryLimit+1, size:entryLimit, want:false},
    {total:0, size:entryLimit+1, want:false},
    {total:limit+1, size:0, want:false},
  }
  for _, test := range tests {
    if got := archiveEntrySizeAllowed(test.total, test.size); got != test.want {
      t.Errorf("archiveEntrySizeAllowed(%d, %d) = %t, want %t", test.total, test.size, got, test.want)
    }
  }
}

func TestASNBuildSkipsDisabledInput(t *testing.T) {
  config := map[string]any{
    "input": []any{
      map[string]any{
        "database":"asn",
        "type":"maxmindMMDB",
        "action":"copy",
        "enabled":false,
        "args":map[string]any{"path":"./private/ASN.mmdb"},
      },
    },
  }
  result := asnBuild(config)
  if !result.Disabled || result.Success || result.Error != "" {
    t.Fatalf("asnBuild() = %+v, want disabled result", result)
  }
}


func TestBuildStatus(t *testing.T) {
  tests := []struct {
    name string
    cn databaseResult
    asn databaseResult
    want string
  }{
    {name:"both succeed", cn:databaseResult{Success:true}, asn:databaseResult{Success:true}, want:"success"},
    {name:"one succeeds and one is disabled", cn:databaseResult{Success:true}, asn:databaseResult{Disabled:true}, want:"success"},
    {name:"partial failure", cn:databaseResult{Success:true}, asn:databaseResult{Error:"failed"}, want:"partial"},
    {name:"disabled and failed", cn:databaseResult{Disabled:true}, asn:databaseResult{Error:"failed"}, want:"failed"},
    {name:"both fail", cn:databaseResult{Error:"failed"}, asn:databaseResult{Error:"failed"}, want:"failed"},
    {name:"both disabled", cn:databaseResult{Disabled:true}, asn:databaseResult{Disabled:true}, want:"disabled"},
  }
  for _, test := range tests {
    t.Run(test.name, func(t *testing.T) {
      got := buildStatus(buildResult{CN:test.cn, ASN:test.asn})
      if got != test.want {
        t.Fatalf("buildStatus() = %q, want %q", got, test.want)
      }
    })
  }
}


func TestCopyFileReplacesTargetAtomically(t *testing.T) {
  dir := t.TempDir()
  source := filepath.Join(dir, "source.mmdb")
  target := filepath.Join(dir, "output", "asn.mmdb")
  if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
    t.Fatal(err)
  }
  if err := os.WriteFile(source, []byte("new database"), 0644); err != nil {
    t.Fatal(err)
  }
  if err := os.WriteFile(target, []byte("old database"), 0644); err != nil {
    t.Fatal(err)
  }
  if err := copyFile(source, target); err != nil {
    t.Fatal(err)
  }
  data, err := os.ReadFile(target)
  if err != nil {
    t.Fatal(err)
  }
  if string(data) != "new database" {
    t.Fatalf("target = %q, want new database", data)
  }
}


func TestCNBuildSkipsFullyDisabledInputs(t *testing.T) {
  config := map[string]any{
    "input": []any{
      map[string]any{
        "database":"cn",
        "type":"maxmindCountryMMDB",
        "action":"use",
        "enabled":false,
        "args":map[string]any{"path":"./private/Country.mmdb"},
      },
      map[string]any{
        "database":"cn",
        "type":"maxmindGeoLite2CountryCSV",
        "action":"add",
        "enabled":false,
        "args":map[string]any{"archive":"./private/Country.zip"},
      },
    },
  }
  var sources []sourceResult
  result := cnBuild(config, &sources)
  if !result.Disabled || result.Success || result.Error != "" {
    t.Fatalf("cnBuild() = %+v, want disabled result", result)
  }
  if len(sources) != 3 {
    t.Fatalf("source results = %+v, want three disabled entries", sources)
  }
  for _, source := range sources {
    if source.Status != "disabled" {
      t.Errorf("source %q status = %q, want disabled", source.Name, source.Status)
    }
  }
}
