# Changelog
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), except that
an increase to the minimum supported Rust version is not treated as a breaking change.
See the README's "Versioning" section for what each level means for the trust material.

## [1.0.0-rc.2] - 2026-12-07

### Changed
- Requires webpki-root-certs 1.0.12, from 1.0.11. Its trust anchors change: Buypass Class 2 Root
  CA, Buypass Class 3 Root CA, Certigna Root CA, DigiCert Trusted Root G4, QuoVadis Root CA 1 G3
  and QuoVadis Root CA 3 G3 are removed, and none is added. The store carries 112 roots, from 118.
- Released alongside certval 0.2.0-rc.5, which the tests now build against, and requires
  `certval_stores_provider_core` 1.0.0-rc.2.

## [1.0.0-rc.1] - 2026-10-29

Initial release, with the `webpki_root_certs` store.
