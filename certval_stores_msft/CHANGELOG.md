# Changelog
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), except that
an increase to the minimum supported Rust version is not treated as a breaking change.
See the README's "Versioning" section for what each level means for the trust material.

## [1.0.0-rc.4] - 2026-12-07

### Changed
- Released alongside certval 0.2.0-rc.5, which the tests now build against, and requires
  `certval_stores_provider_core` 1.0.0-rc.2. The trust material is unchanged.

## [1.0.0-rc.3] - 2026-12-01

### Changed
- The stores follow Microsoft's root program list published 2026-11-07, from 2026-10-23. Their trust
  anchors change:
  - Removed from every store, the program no longer listing them: ten eMudhra roots,
    emSign Root CA - G1, emSign Root CA - G2, emSign Root CS CA - G2, emSign Root TLS CA - G1,
    emSign Root SMIME CA - G1, emSign Root TSA CA - G2, emSign Root Client Auth CA - G1,
    emSign ECC Root CA - C3, emSign Root CA - C1 and emSign Root CA - C2. With the six removed in
    rc.2, no eMudhra root remains.
  - Roots per store: `msft_all` 340 (from 350), `msft_tls` 225 (229), `msft_client_auth` 260 (264),
    `msft_email` 208 (212), `msft_code_signing` 136 (140), `msft_timestamping` 155 (159).

## [1.0.0-rc.2] - 2026-11-06

### Changed
- The stores follow Microsoft's root program list published 2026-10-23, from 2026-08-25. Their trust
  anchors change:
  - Removed from every store, the program no longer listing them: emSign Root CS CA - G3, emSign ECC
    Root CA - G3, emSign Root TLS CA - G3, emSign Root Client Auth CA - G3, emSign Root TSA CA - G3,
    emSign Root SMIME CA - G3 and Sectigo (AAA).
  - ANCERT Certificados CGN V2 and Saudi National Root CA are no longer trusted for server
    authentication, so `msft_tls` leaves them out; the other stores keep them.
  - Roots per store: `msft_all` 350 (from 357), `msft_tls` 229 (234), `msft_client_auth` 264 (267),
    `msft_email` 212 (215), `msft_code_signing` 140 (143), `msft_timestamping` 159 (162).
- The minimum supported Rust version is 1.89.

## [1.0.0-rc.1] - 2026-10-29

Initial release, with a store behind each of the `msft_all`, `msft_tls`, `msft_client_auth`, `msft_email`, `msft_code_signing` and `msft_timestamping` features.
