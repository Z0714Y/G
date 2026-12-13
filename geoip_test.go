package main

import (
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
	"github.com/oschwald/maxminddb-golang/v2"
	"go4.org/netipx"
)

func TestRequestHTTPValidatesHTTPSAndResponseSize(t *testing.T) {
	if _, _, err := requestHTTP(http.MethodGet, "http://example.com", nil, nil, 16, false); err == nil {
		t.Fatal("insecure URL was accepted")
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("authorization header was not forwarded")
		}
		_, _ = w.Write([]byte("response"))
	}))
	defer server.Close()

	previousClient := client
	client = server.Client()
	defer func() { client = previousClient }()

	headers := make(http.Header)
	headers.Set("Authorization", "Bearer test-token")
	body, status, err := requestHTTP(http.MethodGet, server.URL, nil, headers, 16, false)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || string(body) != "response" {
		t.Fatalf("requestHTTP() = (%q, %d), want (%q, %d)", body, status, "response", http.StatusOK)
	}

	if _, _, err := requestHTTP(http.MethodGet, server.URL, nil, headers, 4, false); err == nil {
		t.Fatal("oversized response was accepted")
	}
}

func TestReadGeoIPConfigRejectsWrongFieldTypes(t *testing.T) {
	if _, err := parseGeoIPConfig([]byte(`{"input":[{"database":"cn","enabled":"true"}]}`)); err == nil {
		t.Fatal("string enabled passed typed decoding")
	}
	if _, err := parseGeoIPConfig([]byte(`{"input":[]}`)); err == nil {
		t.Fatal("empty input passed validation")
	}
}

func TestValidateOutputConfigIsolatesDatabaseOutputs(t *testing.T) {
	config := geoIPConfig{Output: []geoIPOutput{
		{Database: "cn", Type: "maxmindMMDB", Action: "output", Args: &geoIPOutputArgs{OutputDir: "./output", OutputName: "cn.mmdb"}},
		{Database: "asn", Type: "invalid", Action: "output", Args: &geoIPOutputArgs{OutputDir: "./wrong", OutputName: "wrong.mmdb"}},
	}}

	if _, err := validateOutputConfig(config, "cn"); err != nil {
		t.Fatalf("valid CN output was blocked by invalid ASN output: %v", err)
	}
	if _, err := validateOutputConfig(config, "asn"); err == nil {
		t.Fatal("invalid ASN output unexpectedly passed validation")
	}

	config.Output = []geoIPOutput{
		{Database: "cn", Type: "invalid", Action: "output", Args: &geoIPOutputArgs{OutputDir: "./wrong", OutputName: "wrong.mmdb"}},
		{Database: "asn", Type: "maxmindMMDB", Action: "output", Args: &geoIPOutputArgs{OutputDir: "./output", OutputName: "asn.mmdb"}},
	}

	if _, err := validateOutputConfig(config, "asn"); err != nil {
		t.Fatalf("valid ASN output was blocked by invalid CN output: %v", err)
	}
	if _, err := validateOutputConfig(config, "cn"); err == nil {
		t.Fatal("invalid CN output unexpectedly passed validation")
	}
}

func TestBuildCNDatabaseWithoutCountryMMDB(t *testing.T) {
	builder := new(netipx.IPSetBuilder)
	builder.AddPrefix(netip.MustParsePrefix("1.0.0.0/24"))
	builder.AddPrefix(netip.MustParsePrefix("2400:1000::/32"))

	output := t.TempDir() + "/cn.mmdb"
	if err := buildCNDatabase("", output, builder, false); err != nil {
		t.Fatalf("buildCNDatabase without Country.mmdb: %v", err)
	}
	includePrivate := false
	if err := validateCNDatabase(output, includePrivate); err != nil {
		t.Fatalf("validateCNDatabaseMode without Country.mmdb: %v", err)
	}
}

func TestCNBuildRequiresValidCountryMMDBForCrossCheck(t *testing.T) {
	invalidPath := t.TempDir() + "/Country.mmdb"
	if err := os.WriteFile(invalidPath, []byte("not an MMDB"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, countryDB, wantErr string
	}{
		{"missing template", "", "requires an enabled Country.mmdb template"},
		{"invalid template", invalidPath, "Country.mmdb validation"},
	} {
		t.Run(test.name, func(t *testing.T) {
			enabled := true
			inputs := []geoIPInput{
				{Database: "cn", Type: "text", Action: "add", Enabled: &enabled, Args: &geoIPInputArgs{URI: "https://example.com/cn.txt", OnlyIPType: "ipv4"}},
			}
			if test.countryDB != "" {
				inputs = append([]geoIPInput{
					{Database: "cn", Type: "maxmindCountryMMDB", Action: "use", Enabled: &enabled, Args: &geoIPInputArgs{Path: test.countryDB}},
				}, inputs...)
			}
			config := geoIPConfig{
				Input: inputs,
				Output: []geoIPOutput{
					{Database: "cn", Type: "maxmindMMDB", Action: "output", Args: &geoIPOutputArgs{OutputDir: "./output", OutputName: "cn.mmdb"}},
				},
			}
			result := cnBuild(config)
			if result.Success || !strings.Contains(result.Error, test.wantErr) {
				t.Fatalf("cnBuild() = %+v, want error containing %q", result, test.wantErr)
			}
		})
	}
}
func TestValidateHistoricalCNDatabaseAcceptsPrivateVariants(t *testing.T) {
	for _, includePrivate := range []bool{false, true} {
		t.Run(map[bool]string{false: "without-private", true: "with-private"}[includePrivate], func(t *testing.T) {
			builder := new(netipx.IPSetBuilder)
			builder.AddPrefix(netip.MustParsePrefix("1.0.0.0/24"))
			builder.AddPrefix(netip.MustParsePrefix("2400:1000::/32"))
			path := t.TempDir() + "/cn.mmdb"
			if err := buildCNDatabase("", path, builder, includePrivate); err != nil {
				t.Fatal(err)
			}
			if err := validateHistoricalCNDatabase(path); err != nil {
				t.Fatalf("historical database validation failed: %v", err)
			}
			if err := validateCNDatabase(path, !includePrivate); err == nil {
				t.Fatal("strict validation accepted the wrong PRIVATE state")
			}
		})
	}
}

func TestParsePrefix(t *testing.T) {
	tests := []struct {
		input string
		want  string
		valid bool
	}{
		{"192.0.2.1", "192.0.2.1/32", true},
		{"192.0.2.129/24", "192.0.2.0/24", true},
		{"::ffff:192.0.2.1", "192.0.2.1/32", true},
		{"::ffff:192.0.2.0/120", "192.0.2.0/24", true},
		{"1.0.0.0/8", "1.0.0.0/8", true},
		{"2400::/16", "2400::/16", true},
		{"0.0.0.0/0", "", false},
		{"::/0", "", false},
		{"::ffff:0:0/96", "", false},
		{"::ffff:192.0.2.0/95", "", false},
		{"not-an-ip", "", false},
	}

	for _, test := range tests {
		got, err := parsePrefix(test.input)
		if test.valid {
			if err != nil {
				t.Errorf("parsePrefix(%q): %v", test.input, err)
				continue
			}
			if got.String() != test.want {
				t.Errorf("parsePrefix(%q) = %s, want %s", test.input, got, test.want)
			}
		} else if err == nil {
			t.Errorf("parsePrefix(%q) unexpectedly succeeded: %s", test.input, got)
		}
	}
}

func TestParseTextIPRanges(t *testing.T) {
	builder := new(netipx.IPSetBuilder)
	data := []byte("\ufeff192.0.2.0/24\n# comment\n198.51.100.1\ninvalid\n")

	count, err := parseTextIPRanges(builder, data, "ipv4")
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("valid count = %d, want 2", count)
	}

	set, err := builder.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"192.0.2.1", "198.51.100.1"} {
		if !set.Contains(netip.MustParseAddr(address)) {
			t.Errorf("result does not contain %s", address)
		}
	}

	empty := new(netipx.IPSetBuilder)
	if _, err := parseTextIPRanges(empty, []byte("2001:db8::/32\n"), "ipv4"); err == nil {
		t.Fatal("expected address-family mismatch to fail")
	}
	if _, err := parseTextIPRanges(empty, []byte("::/0\n"), "ipv6"); err == nil {
		t.Fatal("expected overly broad IPv6 prefix to fail")
	}
	emptySet, err := empty.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	if len(emptySet.Prefixes()) != 0 {
		t.Fatal("failed source modified the destination set")
	}
}

func TestProcessCNPrefixesAlwaysExcludesReservedRanges(t *testing.T) {
	builder := new(netipx.IPSetBuilder)
	builder.AddPrefix(netip.MustParsePrefix("10.0.0.0/8"))
	builder.AddPrefix(netip.MustParsePrefix("2001::/32"))
	builder.AddPrefix(netip.MustParsePrefix("2002::/16"))
	builder.AddPrefix(netip.MustParsePrefix("1.1.1.0/24"))

	if err := processCNPrefixes(builder); err != nil {
		t.Fatal(err)
	}
	set, err := builder.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	if set.Contains(netip.MustParseAddr("10.1.2.3")) {
		t.Error("reserved address remained in CN set")
	}
	if set.Contains(netip.MustParseAddr("2001::1")) {
		t.Error("Teredo alias range remained in CN set")
	}
	if set.Contains(netip.MustParseAddr("2002::1")) {
		t.Error("6to4 alias range remained in CN set")
	}
	if !set.Contains(netip.MustParseAddr("1.1.1.1")) {
		t.Error("public address was removed")
	}
}

func TestValidateDatabaseFileRejectsCorruptHistory(t *testing.T) {
	path := t.TempDir() + "/corrupt.mmdb"
	if err := os.WriteFile(path, []byte("not an MMDB database"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
		if err := validateDatabaseFile(name, path); err == nil {
			t.Errorf("validateDatabaseFile(%q) accepted corrupt data", name)
		}
	}
}

func TestOpenValidatedMMDBRejectsOversizedFile(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "oversized-*.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxDatabaseBytes + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	path := file.Name()
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := openValidatedMMDB(path, "GeoLite2-Country"); err == nil {
		t.Fatal("expected oversized MMDB file to be rejected")
	}
}

func TestReservedIPSetExcludesGloballyReachableExceptions(t *testing.T) {
	sets, err := loadPrivateIPSets()
	if err != nil {
		t.Fatal(err)
	}
	set := sets.reserved
	for _, address := range []string{
		"192.0.0.9",
		"192.0.0.10",
		"192.31.196.1",
		"192.52.193.1",
		"64:ff9b::1",
		"2001:1::1",
		"2001:3::1",
		"2001:4:112::1",
		"2001:20::1",
		"2001:30::1",
		"2620:4f:8000::1",
	} {
		if set.Contains(netip.MustParseAddr(address)) {
			t.Errorf("globally reachable exception %s was classified as PRIVATE", address)
		}
	}
	for _, address := range []string{
		"10.0.0.1",
		"192.0.0.8",
		"2001::1",
		"2002::1",
		"2001:2::1",
		"2001:db8::1",
		"64:ff9b:1::1",
		"100:0:0:1::1",
		"3fff::1",
	} {
		if !set.Contains(netip.MustParseAddr(address)) {
			t.Errorf("special-purpose address %s was not classified as PRIVATE", address)
		}
	}
}

func TestWriterPrivateIPSetExcludesAliasedNetworks(t *testing.T) {
	sets, err := loadPrivateIPSets()
	if err != nil {
		t.Fatal(err)
	}
	set := sets.writer
	for _, address := range []string{"2001::1", "2002::1"} {
		if set.Contains(netip.MustParseAddr(address)) {
			t.Errorf("IPv4 alias range %s must not be inserted as PRIVATE", address)
		}
	}
	if !set.Contains(netip.MustParseAddr("2001:2::1")) {
		t.Fatal("non-aliased special-purpose range was unexpectedly removed")
	}
}

func TestHasCompleteSnapshot(t *testing.T) {
	tests := []struct {
		name     string
		snapshot map[string][]byte
		want     bool
	}{
		{"both databases", map[string][]byte{"cn.mmdb": {1}, "asn.mmdb": {1}}, true},
		{"missing CN", map[string][]byte{"asn.mmdb": {1}}, false},
		{"missing ASN", map[string][]byte{"cn.mmdb": {1}}, false},
		{"empty CN", map[string][]byte{"cn.mmdb": {}, "asn.mmdb": {1}}, false},
		{"empty ASN", map[string][]byte{"cn.mmdb": {1}, "asn.mmdb": {}}, false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hasCompleteSnapshot(test.snapshot); got != test.want {
				t.Fatalf("hasCompleteSnapshot() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestCoverageDropped(t *testing.T) {
	tests := []struct {
		current  int64
		previous int64
		want     bool
	}{
		{100, 100, false},
		{80, 100, false},
		{79, 100, true},
		{0, 100, true},
		{0, 0, false},
	}
	for _, test := range tests {
		if got := coverageDropped(big.NewInt(test.current), big.NewInt(test.previous)); got != test.want {
			t.Errorf("coverageDropped(%d, %d) = %t, want %t", test.current, test.previous, got, test.want)
		}
	}
}

func TestBuildCNDatabaseUsesStableFallbackEpoch(t *testing.T) {
	builder := new(netipx.IPSetBuilder)
	builder.AddPrefix(netip.MustParsePrefix("1.0.0.0/24"))
	builder.AddPrefix(netip.MustParsePrefix("2400:1000::/32"))
	path := t.TempDir() + "/cn.mmdb"
	if err := buildCNDatabase("", path, builder, false); err != nil {
		t.Fatal(err)
	}
	reader, err := openValidatedMMDB(path, "GeoLite2-Country")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if reader.Metadata.BuildEpoch != 1577836800 {
		t.Fatalf("fallback BuildEpoch = %d, want 1577836800", reader.Metadata.BuildEpoch)
	}
	ipv4, ipv6, err := cnAddressCounts(path)
	if err != nil {
		t.Fatal(err)
	}
	if ipv4.Cmp(big.NewInt(256)) != 0 {
		t.Fatalf("IPv4 coverage = %s, want 256", ipv4)
	}
	expectedIPv6 := new(big.Int).Lsh(big.NewInt(1), 96)
	if ipv6.Cmp(expectedIPv6) != 0 {
		t.Fatalf("IPv6 coverage = %s, want %s", ipv6, expectedIPv6)
	}
}

func TestValidateStagedFile(t *testing.T) {
	path := t.TempDir() + "/source.bin"
	if err := os.WriteFile(path, []byte("private source"), 0600); err != nil {
		t.Fatal(err)
	}
	called := false
	err := validateStagedFile(path, func(got string) error {
		called = got == path
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("staged file was not passed to validator")
	}
}

func TestSHA256Consistency(t *testing.T) {
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := sha256Bytes([]byte("abc")); got != want {
		t.Fatalf("sha256Bytes() = %s, want %s", got, want)
	}

	path := t.TempDir() + "/data"
	if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := sha256File(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("sha256File() = %s, want %s", got, want)
	}
}

func TestBuildCNDatabaseUsesFallbackEpochWithoutChinaTemplateRecord(t *testing.T) {
	template := t.TempDir() + "/template.mmdb"
	writer, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType:            "GeoLite2-Country",
		Description:             map[string]string{"en": "Test Country database"},
		Languages:               []string{"en"},
		BuildEpoch:              1700000000,
		RecordSize:              24,
		IncludeReservedNetworks: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	record := mmdbtype.Map{
		"country": mmdbtype.Map{"iso_code": mmdbtype.String("US")},
	}
	if err := writer.Insert(netipx.PrefixIPNet(netip.MustParsePrefix("1.0.0.0/24")), record); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(template)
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

	builder := new(netipx.IPSetBuilder)
	builder.AddPrefix(netip.MustParsePrefix("2.0.0.0/24"))
	builder.AddPrefix(netip.MustParsePrefix("2400:1000::/32"))
	output := t.TempDir() + "/cn.mmdb"
	if err := buildCNDatabase(template, output, builder, false); err != nil {
		t.Fatal(err)
	}

	reader, err := openValidatedMMDB(output, "GeoLite2-Country")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if reader.Metadata.BuildEpoch != 1577836800 {
		t.Fatalf("fallback BuildEpoch = %d, want 1577836800", reader.Metadata.BuildEpoch)
	}
}

func TestFindChinaRecordIncludesRegisteredCountry(t *testing.T) {
	template := t.TempDir() + "/template.mmdb"
	writer, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType:            "GeoLite2-Country",
		Description:             map[string]string{"en": "Test Country database"},
		Languages:               []string{"en"},
		BuildEpoch:              1700000000,
		RecordSize:              24,
		IncludeReservedNetworks: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	record := mmdbtype.Map{
		"continent": mmdbtype.Map{
			"code": mmdbtype.String("AS"),
		},
		"country": mmdbtype.Map{
			"iso_code": mmdbtype.String("CN"),
		},
		"registered_country": mmdbtype.Map{
			"iso_code": mmdbtype.String("US"),
		},
	}
	if err := writer.Insert(netipx.PrefixIPNet(netip.MustParsePrefix("1.0.0.0/24")), record); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(template)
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

	source, err := maxminddb.Open(template)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()

	got, err := findChinaRecord(source)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"continent", "country", "registered_country"} {
		if _, ok := got[mmdbtype.String(field)]; !ok {
			t.Errorf("CN record is missing %q", field)
		}
	}
	registeredCountry, ok := got[mmdbtype.String("registered_country")].(mmdbtype.Map)
	if !ok || registeredCountry[mmdbtype.String("iso_code")] != mmdbtype.String("US") {
		t.Fatalf("registered_country = %#v, want US", got[mmdbtype.String("registered_country")])
	}
	if len(fallbackChinaRecord()) != len(got) {
		t.Fatalf("template record has %d fields, fallback has %d", len(got), len(fallbackChinaRecord()))
	}
}

func TestFilterNonChinaPrefixes(t *testing.T) {
	template := t.TempDir() + "/country.mmdb"
	writer, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType:            "GeoLite2-Country",
		Description:             map[string]string{"en": "Test Country database"},
		Languages:               []string{"en"},
		BuildEpoch:              1700000000,
		RecordSize:              24,
		IncludeReservedNetworks: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		prefix  string
		country string
	}{
		{"1.0.0.0/24", "CN"},
		{"2.0.0.0/24", "US"},
	} {
		record := mmdbtype.Map{
			"country": mmdbtype.Map{
				"iso_code": mmdbtype.String(item.country),
			},
		}
		if err := writer.Insert(netipx.PrefixIPNet(netip.MustParsePrefix(item.prefix)), record); err != nil {
			t.Fatal(err)
		}
	}
	file, err := os.Create(template)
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

	builder := new(netipx.IPSetBuilder)
	builder.AddPrefix(netip.MustParsePrefix("1.0.0.0/24"))
	builder.AddPrefix(netip.MustParsePrefix("2.0.0.0/23"))
	candidate, err := builder.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	filtered, err := filterNonChinaPrefixes(candidate, template)
	if err != nil {
		t.Fatal(err)
	}
	if !filtered.Contains(netip.MustParseAddr("1.0.0.1")) {
		t.Fatal("CN range was removed")
	}
	if filtered.Contains(netip.MustParseAddr("2.0.0.1")) {
		t.Fatal("range classified as non-CN was retained")
	}
	if !filtered.Contains(netip.MustParseAddr("2.0.1.1")) {
		t.Fatal("unclassified part of a partially overlapping range was removed")
	}
}


type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestReadPreviousSnapshot(t *testing.T) {
	tests := []struct {
		name         string
		branchExists bool
		status       int
		wantErr      bool
		wantCalls    int
	}{
		{"missing branch", false, 0, false, 0},
		{"missing historical files", true, http.StatusNotFound, false, 2},
		{"historical source unavailable", true, http.StatusServiceUnavailable, true, maxHTTPAttempts},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			previousClient := client
			client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
				calls++
				header := make(http.Header)
				if test.status == http.StatusServiceUnavailable {
					header.Set("Retry-After", "0")
				}
				return &http.Response{
					StatusCode: test.status,
					Header:     header,
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    request,
				}, nil
			})}
			defer func() { client = previousClient }()

			hashes, databases, err := readPreviousSnapshot("owner/repo", "commit-sha", test.branchExists)
			if (err != nil) != test.wantErr {
				t.Fatalf("readPreviousSnapshot() error = %v, wantErr %t", err, test.wantErr)
			}
			if calls != test.wantCalls {
				t.Fatalf("HTTP calls = %d, want %d", calls, test.wantCalls)
			}
			if err == nil && (len(hashes) != 0 || len(databases) != 0) {
				t.Fatalf("missing snapshot returned data: hashes=%v databases=%v", hashes, databases)
			}
		})
	}
}
