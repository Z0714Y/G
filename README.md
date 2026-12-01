# GeoDB

Automatically builds and publishes two MaxMind databases:

- `cn.mmdb`: GeoLite2 Country data with validated China IPv4 and IPv6 ranges.
- `asn.mmdb`: the ASN database from the private source repository.

## Automation

The workflow runs daily at 05:00 China Standard Time and can also be started manually.

- Scheduled runs publish changed databases only.
- Manual runs force-commit and publish every database that builds and passes validation, even when its contents are unchanged.
- A failed database never replaces its previous valid version.
- Successful databases are published to the `mmdb` branch and GitHub Releases.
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
- `geoip.go`: CN and ASN source processing, native MMDB conversion, validation, and build reporting.
- `publish.go`: `mmdb` branch commits, Release management, and CDN refresh.
- `toolchain.go`: Go dependency and GitHub Actions version updates.
- `geoip_test.go`: tests for CIDR parsing, source filtering, deduplication, private-range priority, database metadata, and Release tags.
- `config.json` → `mergeMaxMindCN`: `true` merges CN ranges from MaxMind CSV and all configured text sources; `false` uses only text sources. The default is `true`. Duplicate and overlapping CN ranges are merged, with private ranges taking priority.
- `go.mod` and `go.sum`: Go module dependencies.
- `.github/workflows/build.yml`: triggers, private checkout, and Go environment.
