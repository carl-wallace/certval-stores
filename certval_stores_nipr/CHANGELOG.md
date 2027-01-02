# Changelog
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), except that
an increase to the minimum supported Rust version is not treated as a breaking change.
See the README's "Versioning" section for what each level means for the trust material.

## [1.0.0-rc.3] - 2027-01-02

### Added
- US DoD CCEB Interoperability Root CA 3 (serial `01`, valid 2026-12-15 to 2046-12-15) is a trust
  anchor of the `nipr_cceb_interop` store, beside root CA 2. It publishes no subordinate CAs yet, so
  the intermediates and partial paths are unchanged.

## [1.0.0-rc.2] - 2026-12-07

### Changed
- Released alongside certval 0.2.0-rc.5, which the tests now build against, and requires
  `certval_stores_provider_core` 1.0.0-rc.2. The trust material is unchanged.

## [1.0.0-rc.1] - 2026-10-29

Initial release, with a store behind each of the `nipr`, `om_nipr`, `nipr_interop` and `nipr_cceb_interop` features.
