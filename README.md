# GeoDB

Automatically builds and publishes two MaxMind databases:

- `cn.mmdb`: GeoLite2 Country data with validated China IPv4 and IPv6 ranges.
- `asn.mmdb`: the ASN database from the private source repository.

## Download links

| Item | File | GitHub RAW | CDN |
| :--: | :--: | :--: | :--: |
| GeoIP | cn.mmdb | [Download](https://raw.githubusercontent.com/Z0714Y/GeoDB/mmdb/cn.mmdb) | [Download](https://cdn.jsdelivr.net/gh/Z0714Y/GeoDB@mmdb/cn.mmdb) |
| ASN | asn.mmdb | [Download](https://raw.githubusercontent.com/Z0714Y/GeoDB/mmdb/asn.mmdb) | [Download](https://cdn.jsdelivr.net/gh/Z0714Y/GeoDB@mmdb/asn.mmdb) |

## URL configuration

```ini
geoip-url = https://raw.githubusercontent.com/Z0714Y/GeoDB/mmdb/cn.mmdb
ipasn-url = https://raw.githubusercontent.com/Z0714Y/GeoDB/mmdb/asn.mmdb
```

## Automation

The workflow runs daily at 05:00 China Standard Time and can also be started manually.

- Scheduled runs publish changed databases only.
- Manual runs force-commit and publish every database that builds and passes validation, even when its contents are unchanged.
- A failed database never replaces its previous valid version.
- Successful databases are published to the `mmdb` branch and GitHub Releases.
- `report.md` is committed to the `mmdb` branch with each database publication; it is not included in Release assets. Scheduled runs with no database changes do not create a report-only commit.
- Historical Releases are retained.
- Go tool dependencies and GitHub Actions references are checked for stable updates on every run. Validated updates are committed directly to `main`.
- Publication and recovery are handled by the Go program; the workflow only prepares the environment and private inputs.

## Data sources

The workflow checks out these files from the private `Z0714Y/Y` repository:

- `Maxmind/Country.mmdb`
- `Maxmind/ASN.mmdb`
- `Maxmind/GeoLite2-Country-CSV.zip`

The private checkout uses the `TOKEN` repository secret. No MaxMind database is downloaded from a public mirror.

## Project files

- `config.json`: CN input sources and conversion settings.
- `geoip.go`: all Go modules, clearly separated by section headers, covering CN and ASN processing, MMDB conversion, validation, publication, Release management, CDN refresh, toolchain updates, and reporting.
- `geoip_test.go`: tests for CIDR parsing, source filtering, deduplication, private-range priority, database metadata, Release tags, and build reports.
- `config.json`: each input source has an independent `enabled` switch. Disabled sources are skipped; private-range handling is controlled by the PRIVATE input.
- `go.mod` and `go.sum`: Go module dependencies.
- `.github/workflows/build.yml`: triggers, private checkout, and Go environment.
