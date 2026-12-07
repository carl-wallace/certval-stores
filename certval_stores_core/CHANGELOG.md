# Changelog
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), except that
an increase to the minimum supported Rust version is not treated as a breaking change.

## [0.1.0-rc.2] - 2026-12-07

### Changed
- `prepare_certval_environment` puts the CA certificates of the store it prepares into the
  environment's one certificate source (`PkiEnvironment::set_certificate_source`), merged with any
  that source already holds, rather than adding one certificate source per store entry. certval's
  dynamic building fetches into that source and needs it to be the only one. Requires certval
  0.2.0-rc.5 and `certval_stores_provider_core` 1.0.0-rc.2.

## [0.1.0-rc.1] - 2026-10-29

Initial release: composes `certval_stores_*` providers into a certval `PkiEnvironment`
(`prepare_certval_environment`), serialized stores (`serialize_environment`), trust anchors
(`get_roots`) and `reqwest` clients trusting the stores a caller names by id (the
`reqwest-rustls` and `reqwest-native` features, one TLS stack each), with conformance checks for
provider crates (`test-util` feature).
