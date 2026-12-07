# Changelog
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), except that
an increase to the minimum supported Rust version is not treated as a breaking change.
See the README's "Versioning" section for what each level means for the trust material.

## [1.0.0-rc.3] - 2026-12-07

### Changed
- Released alongside certval 0.2.0-rc.5, which the tests now build against, and requires
  `certval_stores_provider_core` 1.0.0-rc.2. The trust material is unchanged.

## [1.0.0-rc.2] - 2026-12-01

### Changed
- The store follows Microsoft's `TrustedTpm.cab` published 2026-11-17, from 2026-10-23. Its trust
  anchors change:
  - Added: AMD fTPM EK Root E3 and AMD fTPM EK Root R2.
  - Added intermediates: AMD fTPM EK MDS-02 CA E3 and CA R2, issued by the two new roots, and four
    AMD-KEYID CAs (1E027842… and F2E51B78…, each with a -V2) issued by Microsoft TPM Root
    Certificate Authority 2014.
  - Roots 51 (from 49), intermediates 2117 (from 2111); 417 of the cabinet's intermediates are
    still left out, as before (`provenance/tpm/dropped.txt`).

## [1.0.0-rc.1] - 2026-10-29

Initial release, with a store behind the `tpm` feature.
