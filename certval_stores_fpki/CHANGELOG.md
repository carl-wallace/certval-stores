# Changelog
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), except that
an increase to the minimum supported Rust version is not treated as a breaking change.
See the README's "Versioning" section for what each level means for the trust material.

## [1.0.0-rc.8] - 2027-01-02

### Changed
- US Treasury Root CA is in the store: two certificates from Federal Common Policy CA G2 (serials
  `008951F3A1AEB470B7AAF2776FD1832868` and `7951B699337381484E0E2ECF12A2A6DF`) and one it issued to
  itself (serial `67068232`).
- Federal Bridge CA G4's certificates for DigiCert Federated ID CA - G2 (serial
  `1399EE3C0E7BBCEB5A4E681DBDB83B8F0F42271D`), DigiCert Federated ID L3 CA (serial
  `1635DC8D8E9BD33E6A47E695057332C3CEC447A5`) and IdenTrust Global Common Root CA 1 (serial
  `13B9FD4CFBAC0CCA393C7F4960C0857A460C2820`) are no longer in the store.
- The store still holds 148 certificates; its partial paths go from 405 to 454.

## [1.0.0-rc.7] - 2026-12-07

### Changed
- Released alongside certval 0.2.0-rc.5, which the tests now build against, and requires
  `certval_stores_provider_core` 1.0.0-rc.2. The trust material is unchanged.

## [1.0.0-rc.6] - 2026-12-02

### Changed
- Federal Bridge CA G4's certificates for CertiPath Bridge CA - G3 (serial
  `00A42E8D882AB6F61E88588C49A40CD36B`, valid to 2028-12-15) and XTec NFI SSP Root CA 1 (serial
  `008CAB4C1C080FE463A0F2A4C710EE89F0`, valid to 2029-06-29) are no longer in the store. G4 revoked
  both on 2026-11-02 as superseded, but its repository served them until 2026-11-30, so 1.0.0-rc.3
  through 1.0.0-rc.5 carried them. Both CAs are still reached through Federal Bridge CA G5, whose
  certificates for them the store already carried, so no CA lost its path; the store's partial
  paths fall from 510 to 405 as the routes through G4 go.
- CertiPath Bridge CA - G3's certificate for Federal Bridge CA G5 (serial
  `08078BF74593B93D16C3AFBF195FDD15`) is no longer in the store: with G4's certificate for
  CertiPath gone, its only route runs through G5 itself, which no path takes.
- XTec SSP Root CA 1, certified by Federal Common Policy CA G2 on 2026-11-30 (serial
  `562D882FBEFC16BD86FCEA334BA93D17`, valid to 2036-11-30), and XTec SSP CA 1, which it issued
  (serial `0100150400000002`, valid to 2036-07-03), are in the store.
- The store carries 148 intermediate CA certificates, from 149, and was collected on 2026-12-02.
  Its trust anchors are unchanged.

## [1.0.0-rc.5] - 2026-12-01

### Changed
- The IdenTrust Global Common Root CA 1 certificate for Leidos FBCA Cloud PKI CA-1 that expired on
  2026-11-16 (serial `0A014280000001586E24116700000002`) is no longer in the store. The one for
  Leidos FBCA Cloud PKI CA-2 (serial `40018FE9FEAC71C939BD35A0005C8B90`, valid to 2034-01-16)
  remains. The store carries 149 intermediate CA certificates, from 150, and was collected on
  2026-11-24. Its trust anchors are unchanged.

## [1.0.0-rc.4] - 2026-11-12

### Changed
- The Federal Common Policy CA G2 certificate for the U.S. Department of State AD Root CA that
  expired on 2026-11-08 (serial `23D03CB4DF4C43D5AB11CE630F41EF9D38DA7FA1`) is no longer in the
  store. The one issued on 2026-10-29 (serial `2EFB491BD42A8998CD2B0AA123138776`, valid to
  2029-10-29) remains, so paths to the State PKI are still found. The store carries 150 intermediate
  CA certificates, from 151, and was collected on 2026-11-10. Its trust anchors are unchanged.

## [1.0.0-rc.3] - 2026-11-06

### Changed
- The Federal Common Policy CA G2 certificate for the U.S. Department of State AD Root CA issued on
  2026-10-29 (serial `2EFB491BD42A8998CD2B0AA123138776`, valid to 2029-10-29) is in the store,
  alongside the one that expires on 2026-11-08 (serial `23D03CB4DF4C43D5AB11CE630F41EF9D38DA7FA1`).
  The store carries 151 intermediate CA certificates, from 150, and was collected on 2026-11-05.
  Its trust anchors are unchanged.
- The minimum supported Rust version is 1.89.

## [1.0.0-rc.2] - 2026-10-30

### Changed
- The Entrust NFI Medium Assurance SSP CA certificate for the CA's newer key (issued 2021, serial
  `4AA96994`) is back in the store, so paths to certificates that CA signs with that key can be found.
  One of the servers behind Entrust's SIA URL serves a copy of the bundle last modified in 2020, without
  this certificate; the 2026-10-29 refresh, which 1.0.0-rc.1 shipped, happened to be answered by that one.

## [1.0.0-rc.1] - 2026-10-29

Initial release, with a store behind each of the `fpki` and `fpki_legacy` features.
