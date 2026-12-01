# GeoDB

Automatically builds and publishes two MaxMind databases:

- `cn.mmdb`: GeoLite2 Country data with validated China IPv4 and IPv6 ranges.
- `asn.mmdb`: GeoLite2 ASN database.

## Automation

The workflow runs daily at 05:00 China Standard Time and can also be started manually.

- Scheduled runs publish changed databases only.
- Manual runs force publication of every database that builds and passes validation.
- A failed database never replaces its previous valid version.
- Successful databases are published to the `mmdb` branch and GitHub Releases.
- Historical Releases are retained.

## Configuration

- `config.json`: CN database input sources and conversion settings.
- `geoip.go`: download, validation, conversion, and build reporting.
- `.github/workflows/build.yml`: scheduled builds, tool updates, and publication.

The workflow reads private MaxMind archives from `Z0714Y/Y/Maxmind` using the repository secret `TOKEN`.
