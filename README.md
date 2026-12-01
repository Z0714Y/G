# GeoDB

Automatically builds and publishes two MaxMind databases:

- `cn.mmdb`: GeoLite2 Country data with validated China IPv4 and IPv6 ranges.
- `asn.mmdb`: the ASN database from the private source repository.

## Automation

The workflow runs daily at 05:00 China Standard Time and can also be started manually.

- Scheduled runs publish changed databases only.
- Manual runs force publication of every database that builds and passes validation.
- A failed database never replaces its previous valid version.
- Successful databases are published to the `mmdb` branch and GitHub Releases.
- Historical Releases are retained.
- Tool dependencies and GitHub Actions references are checked for stable updates on every run.

## Data sources

The workflow checks out these files from the private `Z0714Y/Y` repository:

- `Maxmind/Country.mmdb`
- `Maxmind/ASN.mmdb`
- `Maxmind/GeoLite2-Country-CSV.zip`

The private checkout uses the `TOKEN` repository secret. No MaxMind database is downloaded from a public mirror.

## Project files

- `config.json`: CN input sources and conversion settings.
- `geoip.go`: source validation, conversion, database verification, and build reporting.
- `go.mod` and `go.sum`: tracked Go tool dependencies.
- `.github/workflows/build.yml`: scheduled builds, tool updates, and publication.
