//! Tests for the FPKI provider.
//!
//! These assert the shape of the embedded material and that it actually
//! deserializes — a corrupted or truncated `fpki.cbor` fails here rather than at
//! a consumer's first path build. The shared checks in
//! `certval_stores_core::conformance` cover the rest of what every provider owes
//! its consumers.
//!
//! The store is checked against the walk it was generated from: the bundles
//! committed under `inputs/crawl/` and the walk date in `provenance/fpki/`. See
//! `README.md` for the refresh procedure.

#[cfg(any(feature = "fpki", feature = "fpki_legacy"))]
use std::path::Path;

#[cfg(feature = "fpki")]
use certval::{CertFile, CertSource, CertVector, TimeOfInterest};
use certval::{Error, PkiEnvironment};
use certval_stores_core::{conformance, prepare_certval_environment, TrustStoreProvider};

/// The anchors an environment advertises, for the checks that take them
/// alongside the directory they were loaded from.
#[cfg(any(feature = "fpki", feature = "fpki_legacy"))]
fn roots_for(id: &str) -> &'static [&'static [u8]] {
    certval_stores_fpki::provider()
        .entries()
        .iter()
        .find(|e| e.id == id)
        .map(|e| e.roots)
        .unwrap_or_else(|| panic!("the enabled features must yield a {id} entry"))
}

/// Number of intermediate CA certificates in the embedded FPKI CA store. Update
/// this with the store; see README.md for the refresh procedure.
#[cfg(feature = "fpki")]
const EXPECTED_INTERMEDIATES: usize = 148;
/// Digest over the intermediate set, which the count above cannot see. The FPKI crawler
/// republishes whenever any participant's cross-certificates change, so a refresh that swaps one
/// cross-certificate for another leaves the count identical and the mesh materially different.
///
/// To update: `UPDATE_PINS=1 cargo test --workspace --all-features` (see `conformance::check_pin`).
#[cfg(feature = "fpki")]
const EXPECTED_INTERMEDIATE_SET: &str =
    "5da2f72d4a01745480199f65a71eeae6d2e6f414ab7a1fcf0d529e88d96dfd09";

/// The gate the count is not. See [`EXPECTED_INTERMEDIATE_SET`].
#[test]
#[cfg(feature = "fpki")]
fn the_intermediate_set_is_what_was_reviewed() {
    let entries = certval_stores_fpki::provider().entries();
    let cbor = entries
        .iter()
        .find(|e| e.id == certval_stores_fpki::FPKI)
        .and_then(|e| e.cert_store_cbor)
        .expect("FPKI entry must carry a CA store");
    let mut cert_source = CertSource::new_from_cbor(cbor).expect("fpki.cbor must deserialize");
    cert_source
        .initialize(&Default::default())
        .expect("fpki.cbor must initialize");
    let buffers = cert_source.get_buffers();
    let actual = conformance::set_digest(buffers.iter().map(|cf| cf.bytes.as_slice()));
    certval_stores_core::pin!(EXPECTED_INTERMEDIATE_SET, actual);
}

fn providers() -> Vec<&'static dyn TrustStoreProvider> {
    vec![certval_stores_fpki::provider()]
}

#[test]
fn provider_is_conformant() {
    conformance::assert_conformant(certval_stores_fpki::provider());
}

#[test]
#[cfg(feature = "fpki")]
fn fpki_entry_has_one_anchor_and_a_ca_store() {
    let entries = certval_stores_fpki::provider().entries();
    let fpki = entries
        .iter()
        .find(|e| e.id == certval_stores_fpki::FPKI)
        .expect("the fpki feature must yield an FPKI entry");

    // The FPKI is anchored at a single root by design, not by omission.
    assert_eq!(fpki.roots.len(), 1);
    assert!(!fpki.roots[0].is_empty());
    assert!(fpki.cert_store_cbor.is_some());
}

#[test]
#[cfg(feature = "fpki")]
fn embedded_ca_store_deserializes_and_initializes() {
    let entries = certval_stores_fpki::provider().entries();
    let cbor = entries
        .iter()
        .find(|e| e.id == certval_stores_fpki::FPKI)
        .and_then(|e| e.cert_store_cbor)
        .expect("FPKI entry must carry a CA store");

    let mut cert_source = CertSource::new_from_cbor(cbor).expect("fpki.cbor must deserialize");
    cert_source
        .initialize(&Default::default())
        .expect("fpki.cbor must initialize");
    certval_stores_core::pin!(EXPECTED_INTERMEDIATES, cert_source.len());
}

#[test]
#[cfg(feature = "fpki")]
fn prepare_environment_accepts_fpki() {
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    prepare_certval_environment(&providers(), &mut pe, certval_stores_fpki::FPKI)
        .expect("FPKI must be a recognized store id");
    assert_eq!(pe.get_trust_anchors().len(), 1);
}

/// The CA store goes into the environment's one certificate source, the one dynamic building
/// fetches into, and paths are built from it to every CA it holds.
#[test]
#[cfg(feature = "fpki")]
fn prepare_environment_sets_the_certificate_source() {
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    prepare_certval_environment(&providers(), &mut pe, certval_stores_fpki::FPKI)
        .expect("FPKI must be a recognized store id");

    let source = pe
        .certificate_source()
        .expect("the CA store must be the certificate source");
    assert_eq!(source.len(), EXPECTED_INTERMEDIATES);
    assert_paths_to_every_ca(&pe);
}

/// Preparing an environment that already has a certificate source merges the CA store into it,
/// keeping what it held, and finds the partial paths again over everything.
#[test]
#[cfg(feature = "fpki")]
fn prepare_environment_merges_into_the_certificate_source() {
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    // Any certificate the CA store does not hold will do; the anchor is one.
    let mut existing = CertSource::new();
    existing.push(CertFile {
        filename: "already held".to_string(),
        bytes: roots_for(certval_stores_fpki::FPKI)[0].to_vec(),
    });
    existing
        .initialize(&Default::default())
        .expect("the anchor must initialize as a certificate");
    pe.set_certificate_source(existing);

    prepare_certval_environment(&providers(), &mut pe, certval_stores_fpki::FPKI)
        .expect("FPKI must be a recognized store id");

    let source = pe
        .certificate_source()
        .expect("the merged store must be the certificate source");
    assert_eq!(source.len(), EXPECTED_INTERMEDIATES + 1);
    assert_paths_to_every_ca(&pe);
}

/// Asserts that `pe` builds at least one path to every certificate in its certificate source
/// other than its anchors.
#[cfg(feature = "fpki")]
fn assert_paths_to_every_ca(pe: &PkiEnvironment) {
    let source = pe.certificate_source().expect("a certificate source");
    let anchors = roots_for(certval_stores_fpki::FPKI);
    for cert in source.certs().iter().flatten() {
        if anchors.contains(&cert.as_bytes()) {
            continue;
        }
        let mut paths = vec![];
        pe.get_paths_for_target(cert, &mut paths, 0, TimeOfInterest::disabled())
            .expect("path building must not fail");
        assert!(!paths.is_empty(), "no path to a CA in the store");
    }
}

#[test]
fn prepare_environment_rejects_unknown_environment() {
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    let r = prepare_certval_environment(&providers(), &mut pe, "NOT_AN_ENV");
    assert!(matches!(r, Err(Error::Unrecognized)));
}

#[test]
#[cfg(feature = "fpki_legacy")]
fn legacy_entry_is_anchors_only() {
    let entries = certval_stores_fpki::provider().entries();
    let legacy = entries
        .iter()
        .find(|e| e.id == certval_stores_fpki::FPKI_LEGACY)
        .expect("the fpki_legacy feature must yield an FPKI_LEGACY entry");

    assert_eq!(legacy.roots.len(), 1);
    // The G1 mesh is no longer published, so there is deliberately no CA store.
    assert!(legacy.cert_store_cbor.is_none());
}

/// The store has no generator inputs to check, but the anchors do have files on
/// disk, and they reach the crate through the `include_bytes!` list in
/// `src/lib.rs`, which the compiler only half-checks: remove a file and the
/// build breaks, add one and it ships looking like an anchor without being one.
/// Both environments here are single-anchor, so a second `.der` appearing in
/// either directory is the drift this catches.
#[test]
#[cfg(feature = "fpki")]
fn fpki_root_inputs_match_the_embedded_anchors() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("roots/fpki");
    let failures = conformance::check_root_inputs(&dir, roots_for(certval_stores_fpki::FPKI));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
#[cfg(feature = "fpki_legacy")]
fn legacy_root_inputs_match_the_embedded_anchors() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("roots/legacy");
    let failures =
        conformance::check_root_inputs(&dir, roots_for(certval_stores_fpki::FPKI_LEGACY));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Path *validation*, not just path building: signatures verified from the
/// anchor down. The environment comes from here rather than from the harness
/// because the crypto a store needs is the provider's business — this crate's
/// dev-dependency on certval enables `rsa` for that reason, and without it
/// certval reports every RSA-signed CA as unverifiable rather than failing
/// loudly. Settings are time-independent so this asks whether the material is
/// sound, not whether it is current.
#[test]
#[cfg(feature = "fpki")]
fn paths_validate_under_the_embedded_anchors() {
    conformance::assert_paths_validate(
        certval_stores_fpki::provider(),
        conformance::default_environment,
        &conformance::structural_validation_settings(),
    );
}

/// What ships is what the committed walk generates.
///
/// The bundles carry no signature to check before taking them, so the committed copies are the
/// record of what was taken, and this is what ties the store to them: a store regenerated from a
/// different walk, edited by hand, or produced differently by a changed generator fails here even
/// when the pinned count and set digest were updated to match it. Pruned at the recorded walk
/// date, as the refresh prunes, so the check gives the same answer on any later day.
#[test]
#[cfg(feature = "fpki")]
fn the_store_is_what_the_committed_walk_generates() {
    use certval_store_gen::build_check::{crawl_store, Verdict};
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    match crawl_store(dir, &dir.join("cas/fpki/fpki.cbor")) {
        Verdict::Match { .. } => {}
        other => panic!("the committed store does not match what the walk generates: {other:?}"),
    }
}
