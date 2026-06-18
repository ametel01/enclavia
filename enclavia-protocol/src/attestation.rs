//! Nitro NSM attestation verification.
//!
//! Two entry points share the same parse-and-verify core:
//!
//! - [`verify_against`] — "is this document from the enclave I expected?"
//!   The SDK's call path: a client knows what PCRs the target enclave is
//!   supposed to have and wants the document to confirm it.
//!
//! - [`verify_and_extract`] — "what enclave produced this document?" The
//!   synchronizer's call path: it does not pre-commit to a specific
//!   identity; the document's verified PCRs *are* the identity, and the
//!   caller hashes them into its own key. The doc must also carry the
//!   enclave's raw 32-byte Ed25519 control pubkey in `user_data` — the
//!   synchronizer registers it alongside the key and uses it to verify
//!   `Transition` signatures later.
//!
//! Both check that the doc's nonce equals `base64(handshake_hash)`,
//! binding the document to the live Noise session. In `debug_mode` the
//! COSE_Sign1 certificate chain is skipped (the in-enclave NSM
//! self-signs when run under QEMU) — production validates the full
//! chain.

use attestation_doc_validation::{
    PCRProvider, attestation_doc::decode_attestation_document,
    attestation_doc::get_pcrs as att_get_pcrs, validate_and_parse_attestation_doc,
    validate_expected_nonce, validate_expected_pcrs,
};
use aws_nitro_enclaves_nsm_api::api::AttestationDoc;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sev::{
    certs::snp::{Chain as SevSnpChain, Verifiable as SevSnpVerifiable},
    firmware::guest::AttestationReport as SevSnpAttestationReport,
    parser::ByteParser,
};
use sha2::{Digest, Sha256, Sha512};

/// PCR (Platform Configuration Register) measurements that identify a
/// specific enclave image and configuration:
///
/// - `pcr0` — Enclave Image File (EIF) measurement.
/// - `pcr1` — Enclave OS measurement.
/// - `pcr2` — Application configuration measurement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pcrs {
    /// EIF measurement.
    pub pcr0: Vec<u8>,
    /// Enclave OS measurement.
    pub pcr1: Vec<u8>,
    /// Application configuration measurement.
    pub pcr2: Vec<u8>,
}

impl Pcrs {
    /// SHA-256 over `PCR0 || PCR1 || PCR2`. The synchronizer uses this
    /// 32-byte digest as the per-enclave session key.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&self.pcr0);
        hasher.update(&self.pcr1);
        hasher.update(&self.pcr2);
        hasher.finalize().into()
    }
}

/// Domain-separated bytes that an attestation document must bind to.
///
/// Nitro currently places the Noise handshake hash in the NSM document nonce.
/// SEV-SNP will use a domain-separated digest in `REPORT_DATA`. Keeping the
/// domain next to the raw material makes the intended binding explicit before
/// each backend maps it into its substrate-specific report field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationBinding {
    /// Human-readable domain string, versioned by the caller.
    pub domain: String,
    /// Backend-specific binding input before final report-field encoding.
    #[serde(with = "serde_bytes")]
    pub material: Vec<u8>,
}

impl AttestationBinding {
    /// Build a binding from a domain and raw material.
    pub fn new(domain: impl Into<String>, material: impl Into<Vec<u8>>) -> Self {
        Self {
            domain: domain.into(),
            material: material.into(),
        }
    }
}

/// Versioned SEV-SNP binding domain for Noise-session reports.
pub const SEV_SNP_SESSION_BINDING_DOMAIN: &str = "enclavia/sev-snp/session/v1";

/// Compute the canonical SEV-SNP `REPORT_DATA` binding for a Noise session.
///
/// The 64-byte result is `SHA-512("enclavia/sev-snp/session/v1" ||
/// noise_handshake_hash)`.
pub fn sev_snp_session_report_data(noise_handshake_hash: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(SEV_SNP_SESSION_BINDING_DOMAIN.as_bytes());
    hasher.update(noise_handshake_hash);
    hasher.finalize().into()
}

/// Versioned Nitro binding domain for Noise-session NSM document nonces.
pub const NITRO_NSM_HANDSHAKE_BINDING_DOMAIN: &str = "enclavia/nitro-nsm/handshake/v1";

/// Attestation evidence bytes before verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Evidence {
    /// AWS Nitro NSM attestation document bytes.
    NitroNsm {
        /// Raw COSE/CBOR NSM document.
        #[serde(with = "serde_bytes")]
        document: Vec<u8>,
    },
    /// AMD SEV-SNP report bytes plus certificate material.
    SevSnp {
        /// Raw SEV-SNP attestation report.
        #[serde(with = "serde_bytes")]
        report: Vec<u8>,
        /// Certificate material needed by the verifier.
        cert_chain: SevSnpCertChain,
    },
}

/// Certificate material accompanying an SEV-SNP report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SevSnpCertChain {
    /// AMD Root Key certificate.
    #[serde(with = "serde_bytes")]
    pub ark: Vec<u8>,
    /// AMD Signing Key certificate.
    #[serde(with = "serde_bytes")]
    pub ask: Vec<u8>,
    /// Versioned Chip Endorsement Key certificate.
    #[serde(with = "serde_bytes")]
    pub vcek: Vec<u8>,
}

/// SEV-SNP platform TCB components used for minimum-TCB policy checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SevSnpTcb {
    pub boot_loader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}

/// Expected enclave identity policy for a TEE backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExpectedIdentity {
    /// Existing Nitro PCR identity.
    Nitro { pcrs: Pcrs },
    /// SEV-SNP launch identity and platform policy.
    SevSnp {
        /// Expected launch measurement.
        #[serde(with = "serde_bytes")]
        measurement: Vec<u8>,
        /// Required guest policy bits.
        guest_policy: u64,
        /// Minimum acceptable platform TCB.
        minimum_tcb: SevSnpTcb,
        /// Optional expected ID key digest.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_bytes_opt"
        )]
        id_key_digest: Option<Vec<u8>>,
        /// Optional expected author key digest.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_bytes_opt"
        )]
        author_key_digest: Option<Vec<u8>>,
    },
}

/// Identity extracted after backend-specific verification succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VerifiedIdentity {
    /// Verified Nitro PCR identity.
    Nitro { pcrs: Pcrs },
    /// Verified SEV-SNP launch identity and platform state.
    SevSnp {
        /// Verified launch measurement.
        #[serde(with = "serde_bytes")]
        measurement: Vec<u8>,
        /// Verified guest policy bits.
        guest_policy: u64,
        /// Verified platform TCB.
        tcb: SevSnpTcb,
        /// Verified ID key digest, if present.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_bytes_opt"
        )]
        id_key_digest: Option<Vec<u8>>,
        /// Verified author key digest, if present.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_bytes_opt"
        )]
        author_key_digest: Option<Vec<u8>>,
    },
}

/// `serde_bytes`-style adapter for optional byte vectors.
mod serde_bytes_opt {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(v: &Option<Vec<u8>>, ser: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match v {
            Some(bytes) => serde_bytes::Bytes::new(bytes).serialize(ser),
            None => ser.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(de: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<serde_bytes::ByteBuf>::deserialize(de).map(|o| o.map(|b| b.into_vec()))
    }
}

/// Errors from attestation verification.
#[derive(Debug, thiserror::Error)]
pub enum AttestationError {
    /// Parse/structure/signature/PCR/nonce validation failed in the
    /// upstream `attestation-doc-validation` crate. Carries the original
    /// error rendered to a string — the upstream type is non-exhaustive
    /// and not worth re-exporting.
    #[error("attestation document validation failed: {0}")]
    Validation(String),
    /// A PCR value coming out of the validated document hex-decoded to
    /// something other than 32/48/64 bytes, which would break PcrKey
    /// derivation. Should be unreachable for real Nitro docs.
    #[error("attestation document PCR {idx} has unexpected length {len}")]
    InvalidPcrLength {
        /// The PCR index (0, 1, or 2).
        idx: usize,
        /// The decoded length in bytes.
        len: usize,
    },
    /// A PCR slot was not hex-encoded. Should be unreachable: the
    /// upstream crate is the one that hex-encodes them on the way out.
    #[error("attestation document PCR {0} is not valid hex")]
    InvalidPcrHex(usize),
    /// The doc's `user_data` field is missing or not a 65-byte
    /// uncompressed SEC1 ECDSA P-256 verifying key (#47). Required by
    /// [`verify_and_extract`] — the synchronizer needs the control
    /// pubkey to verify `Transition` signatures later in the session.
    #[error(
        "attestation document user_data is missing or not a 65-byte uncompressed SEC1 P-256 pubkey"
    )]
    InvalidControlPubkey,
    /// The doc's `user_data` field is missing or not the 32-byte
    /// SHA-256 hash of the chain link's `payload`. Required by
    /// [`verify_chain_attestation`] — every chain link binds its
    /// `attestation.user_data` to `sha256(payload)`, so any mismatch
    /// means either the payload or the attestation has been swapped.
    #[error("attestation document user_data does not match sha256(payload)")]
    PayloadBindingMismatch,
    /// The doc's `user_data` field is missing or not exactly 32 bytes
    /// where a control nonce was expected. Returned by
    /// [`verify_control_nonce_attestation`]: the in-enclave server's
    /// `RequestAttestation` reply always embeds the current 32-byte
    /// control nonce as `user_data`, so any other shape means the
    /// document was produced for a different purpose (or tampered with).
    #[error("attestation document user_data is not a 32-byte control nonce")]
    InvalidControlNonce,
    /// The document verified (structure, signature, nonce binding) but
    /// its PCR0/1/2 equal NONE of the caller's expected triples.
    /// Returned by [`verify_and_extract_pcrs`]: the presenting enclave
    /// is genuine but is not the identity the caller trusts (#208
    /// server authentication).
    #[error("attestation document PCRs match none of the expected values")]
    PcrsNotExpected,
}

/// Length of an ECDSA P-256 verifying key in uncompressed SEC1 form
/// (`0x04 || X(32) || Y(32)`). Locked at the protocol layer because
/// every caller — synchronizer node, in-enclave server, attestation
/// emitter — needs to agree on the shape carried in
/// `AttestationDoc::user_data`. See EnclaviaIO/enclavia-crates#47.
pub const CONTROL_PUBKEY_LEN: usize = 65;

/// Domain-separation string the canonical non-upgradable control key is
/// derived from. Public and fixed: it is the audit anchor that lets
/// anyone reproduce [`NON_UPGRADABLE_CONTROL_KEY`] and confirm the
/// construction.
pub const NON_UPGRADABLE_CONTROL_KEY_DST: &[u8] =
    b"enclavia/synchronizer/non-upgradable-control-key/v1";

/// The canonical "provably un-signable" control key for enclaves that
/// have no #47 upgrade chain.
///
/// ## What it is for
///
/// The synchronizer freezes a key's control pubkey at first pin and uses
/// it for exactly one thing: verifying the ECDSA signature on a future
/// `Transition` (the PCR re-key that an upgrade performs). An enclave
/// with no upgrade chain has no control key, so the storage-pinning
/// client registers with THIS value instead. Because no private key for
/// it is known to anyone, no `Transition` signature can ever verify, so
/// the pinned storage history is permanently bound to that one image,
/// which is exactly the correct semantic for a non-upgradable enclave.
/// It only disables `Transition`; `Pin`/`Get` are gated by the attested
/// PCR key, not by this pubkey, so storage pinning works normally.
///
/// ## Why it is provably un-signable (nothing-up-my-sleeve)
///
/// The point's x-coordinate is a SHA-256 hash output over the public
/// [`NON_UPGRADABLE_CONTROL_KEY_DST`] (try-and-increment to the first
/// valid curve point). Recovering a private key would mean solving the
/// discrete log for a point whose x nobody chose, so by construction no
/// party knows (or could have arranged to know) the scalar. This is
/// strictly safer than minting a throwaway real key and trusting that
/// its private half was destroyed: here no usable private half ever
/// existed.
///
/// Baked as a compile-time constant (uncompressed SEC1, `0x04 || X || Y`)
/// so it costs nothing at runtime and is usable in const contexts. The
/// bytes are the output of try-and-increment over
/// [`NON_UPGRADABLE_CONTROL_KEY_DST`] (hash the DST with a 1-byte
/// counter to a candidate x-coordinate, take the first that decompresses
/// to a valid P-256 point). `derive_non_upgradable_control_key` in the
/// tests re-runs that derivation and asserts it equals this constant, so
/// the literal can never silently drift from its construction.
pub const NON_UPGRADABLE_CONTROL_KEY: [u8; CONTROL_PUBKEY_LEN] = [
    0x04, 0x22, 0x18, 0xad, 0x29, 0x17, 0x7d, 0x9a, 0x5c, 0xb3, 0x52, 0xc4, 0x78, 0x64, 0x06, 0xfa,
    0x76, 0x57, 0xaa, 0xc1, 0x6c, 0xe4, 0xb2, 0xe8, 0x19, 0xcd, 0xbd, 0x7f, 0x6e, 0xbd, 0xfa, 0x5a,
    0x8e, 0xb1, 0x1a, 0xf7, 0x68, 0x69, 0x3a, 0xd6, 0x5f, 0xc5, 0xb2, 0x21, 0x10, 0x3f, 0x10, 0x8a,
    0xe9, 0x50, 0x87, 0xb3, 0x1d, 0x68, 0x54, 0xe8, 0x13, 0x51, 0x60, 0x6d, 0xc4, 0xe2, 0xd4, 0xf7,
    0xda,
];

/// Verified enclave identity extracted from an NSM attestation document.
///
/// Returned by [`verify_and_extract`] when the document validates and the
/// caller wants both the PCRs (for deriving a session key) and the
/// enclave's ECDSA P-256 control pubkey (for verifying future
/// `Transition` signatures from this key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestedIdentity {
    /// PCR0/1/2 from the validated document.
    pub pcrs: Pcrs,
    /// 65-byte uncompressed SEC1 ECDSA P-256 verifying key extracted
    /// from the doc's `user_data` field. The synchronizer registers
    /// this alongside the [`Pcrs::digest`]-derived key on first
    /// attestation, and uses it to verify raw r||s signatures on
    /// subsequent `Transition` RPCs.
    pub control_pubkey: [u8; CONTROL_PUBKEY_LEN],
}

/// Verifier interface for attestation evidence backends.
pub trait AttestationVerifier {
    /// Verify `evidence` against an expected identity and binding policy.
    fn verify(
        &self,
        evidence: &Evidence,
        expected_identity: &ExpectedIdentity,
        binding: &AttestationBinding,
    ) -> Result<VerifiedIdentity, AttestationError>;
}

/// AWS Nitro NSM attestation verifier.
///
/// This is the compatibility backend for the existing SDK, server,
/// synchronizer, and chain verification paths. It preserves the current
/// production-vs-debug semantics: production validates the Nitro CA chain and
/// COSE signature; debug/QEMU/test mode structurally decodes the NSM document.
#[derive(Debug, Clone, Copy)]
pub struct NitroVerifier {
    debug_mode: bool,
}

impl NitroVerifier {
    /// Build a Nitro verifier with the current debug-mode selection.
    pub fn new(debug_mode: bool) -> Self {
        Self { debug_mode }
    }

    fn verify_expected_pcrs(
        &self,
        attestation_data: &[u8],
        binding: &AttestationBinding,
        expected_pcrs: &Pcrs,
    ) -> Result<Pcrs, AttestationError> {
        let pcrs_hex = PcrsHex::from_pcrs(expected_pcrs);
        let doc = parse_and_validate(attestation_data, self.debug_mode)?;

        check_nitro_binding(&doc, binding)?;

        validate_expected_pcrs(&doc, &pcrs_hex)
            .map_err(|e| AttestationError::Validation(e.to_string()))?;

        Ok(expected_pcrs.clone())
    }

    fn verify_control_nonce(
        &self,
        attestation_data: &[u8],
        binding: &AttestationBinding,
        expected_pcrs: &Pcrs,
    ) -> Result<[u8; 32], AttestationError> {
        let pcrs_hex = PcrsHex::from_pcrs(expected_pcrs);
        let doc = parse_and_validate(attestation_data, self.debug_mode)?;

        check_nitro_binding(&doc, binding)?;

        validate_expected_pcrs(&doc, &pcrs_hex)
            .map_err(|e| AttestationError::Validation(e.to_string()))?;

        let user_data = doc
            .user_data
            .as_ref()
            .ok_or(AttestationError::InvalidControlNonce)?;
        user_data
            .as_slice()
            .try_into()
            .map_err(|_| AttestationError::InvalidControlNonce)
    }

    fn verify_and_extract_identity(
        &self,
        attestation_data: &[u8],
        binding: &AttestationBinding,
    ) -> Result<AttestedIdentity, AttestationError> {
        let doc = parse_and_validate(attestation_data, self.debug_mode)?;

        check_nitro_binding(&doc, binding)?;

        let pcrs = pcrs_from_doc(&doc)?;

        let user_data = doc
            .user_data
            .as_ref()
            .ok_or(AttestationError::InvalidControlPubkey)?;
        let control_pubkey: [u8; CONTROL_PUBKEY_LEN] = user_data
            .as_slice()
            .try_into()
            .map_err(|_| AttestationError::InvalidControlPubkey)?;
        // SEC1 uncompressed-form prefix must be 0x04. Anything else (0x02 /
        // 0x03 compressed, or random bytes that happen to fit) is rejected
        // here so the in-enclave verifier doesn't have to handle the
        // compressed-form decompression path.
        if control_pubkey[0] != 0x04 {
            return Err(AttestationError::InvalidControlPubkey);
        }

        Ok(AttestedIdentity {
            pcrs,
            control_pubkey,
        })
    }

    fn verify_expected_pcrs_set(
        &self,
        attestation_data: &[u8],
        binding: &AttestationBinding,
        expected: &[Pcrs],
    ) -> Result<Pcrs, AttestationError> {
        let doc = parse_and_validate(attestation_data, self.debug_mode)?;

        check_nitro_binding(&doc, binding)?;

        let pcrs = pcrs_from_doc(&doc)?;
        if !expected.iter().any(|e| e == &pcrs) {
            return Err(AttestationError::PcrsNotExpected);
        }
        Ok(pcrs)
    }

    fn extract_own_pcrs(attestation_data: &[u8]) -> Result<Pcrs, AttestationError> {
        let doc = parse_and_validate(attestation_data, true)?;
        pcrs_from_doc(&doc)
    }

    fn verify_chain_attestation(
        &self,
        attestation_data: &[u8],
        payload: &[u8],
        expected_pcrs: &Pcrs,
    ) -> Result<(), AttestationError> {
        let pcrs_hex = PcrsHex::from_pcrs(expected_pcrs);
        let doc = parse_and_validate(attestation_data, self.debug_mode)?;

        let user_data = doc
            .user_data
            .as_ref()
            .ok_or(AttestationError::PayloadBindingMismatch)?;
        let expected: [u8; 32] = {
            let mut hasher = Sha256::new();
            hasher.update(payload);
            hasher.finalize().into()
        };
        if user_data.as_slice() != expected {
            return Err(AttestationError::PayloadBindingMismatch);
        }

        validate_expected_pcrs(&doc, &pcrs_hex)
            .map_err(|e| AttestationError::Validation(e.to_string()))?;

        Ok(())
    }
}

impl AttestationVerifier for NitroVerifier {
    fn verify(
        &self,
        evidence: &Evidence,
        expected_identity: &ExpectedIdentity,
        binding: &AttestationBinding,
    ) -> Result<VerifiedIdentity, AttestationError> {
        let Evidence::NitroNsm { document } = evidence else {
            return Err(AttestationError::Validation(
                "attestation evidence is not Nitro NSM".into(),
            ));
        };
        let ExpectedIdentity::Nitro { pcrs } = expected_identity else {
            return Err(AttestationError::Validation(
                "expected identity is not Nitro PCRs".into(),
            ));
        };

        let verified_pcrs = self.verify_expected_pcrs(document, binding, pcrs)?;
        Ok(VerifiedIdentity::Nitro {
            pcrs: verified_pcrs,
        })
    }
}

/// Production AMD SEV-SNP attestation verifier.
///
/// This verifier expects raw SNP attestation report bytes and caller-supplied
/// AMD ARK/ASK/VCEK certificate material. It verifies the certificate chain and
/// report signature before applying Enclavia's identity and session-binding
/// policy checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct SevSnpVerifier;

impl SevSnpVerifier {
    /// Build a production SEV-SNP verifier.
    pub fn new() -> Self {
        Self
    }
}

impl AttestationVerifier for SevSnpVerifier {
    fn verify(
        &self,
        evidence: &Evidence,
        expected_identity: &ExpectedIdentity,
        binding: &AttestationBinding,
    ) -> Result<VerifiedIdentity, AttestationError> {
        let Evidence::SevSnp { report, cert_chain } = evidence else {
            return Err(AttestationError::Validation(
                "attestation evidence is not SEV-SNP".into(),
            ));
        };
        let ExpectedIdentity::SevSnp { .. } = expected_identity else {
            return Err(AttestationError::Validation(
                "expected identity is not SEV-SNP".into(),
            ));
        };
        if binding.domain != SEV_SNP_SESSION_BINDING_DOMAIN {
            return Err(AttestationError::Validation(format!(
                "attestation binding domain `{}` does not match expected `{}`",
                binding.domain, SEV_SNP_SESSION_BINDING_DOMAIN
            )));
        }

        let report = SevSnpAttestationReport::from_bytes(report.as_slice()).map_err(|e| {
            AttestationError::Validation(format!("real SEV-SNP report parse failed: {e}"))
        })?;
        let chain = parse_sev_snp_cert_chain(cert_chain)?;
        (&chain, &report).verify().map_err(|e| {
            AttestationError::Validation(format!(
                "real SEV-SNP certificate chain or report signature verification failed: {e}"
            ))
        })?;

        verify_sev_snp_report_fields(
            &SevSnpReportFields::from_report(&report),
            expected_identity,
            binding,
        )
    }
}

/// Debug/test verifier for locally generated SEV-SNP-shaped evidence.
///
/// This verifier is only compiled for tests or the explicit `test-utils`
/// feature. It validates policy semantics against a local CBOR report fixture;
/// it is not a real AMD SEV-SNP report verifier and cannot be reached from
/// normal production builds.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone, Copy)]
pub struct FakeSevSnpVerifier {
    allow_fake: bool,
}

#[cfg(any(test, feature = "test-utils"))]
impl FakeSevSnpVerifier {
    /// Build a verifier that accepts fake SEV-SNP evidence.
    pub fn debug() -> Self {
        Self { allow_fake: true }
    }

    /// Build a verifier that rejects fake evidence. Used by tests to prove the
    /// fake path must be selected deliberately.
    pub fn rejecting() -> Self {
        Self { allow_fake: false }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl AttestationVerifier for FakeSevSnpVerifier {
    fn verify(
        &self,
        evidence: &Evidence,
        expected_identity: &ExpectedIdentity,
        binding: &AttestationBinding,
    ) -> Result<VerifiedIdentity, AttestationError> {
        if !self.allow_fake {
            return Err(AttestationError::Validation(
                "fake SEV-SNP evidence is disabled".into(),
            ));
        }
        let Evidence::SevSnp { report, cert_chain } = evidence else {
            return Err(AttestationError::Validation(
                "attestation evidence is not SEV-SNP".into(),
            ));
        };
        if !matches!(expected_identity, ExpectedIdentity::SevSnp { .. }) {
            return Err(AttestationError::Validation(
                "expected identity is not SEV-SNP".into(),
            ));
        }
        if binding.domain != SEV_SNP_SESSION_BINDING_DOMAIN {
            return Err(AttestationError::Validation(format!(
                "attestation binding domain `{}` does not match expected `{}`",
                binding.domain, SEV_SNP_SESSION_BINDING_DOMAIN
            )));
        }

        if cert_chain.ark.is_empty() || cert_chain.ask.is_empty() || cert_chain.vcek.is_empty() {
            return Err(AttestationError::Validation(
                "SEV-SNP certificate material is missing".into(),
            ));
        }

        let parsed: FakeSevSnpReport = ciborium::from_reader(report.as_slice())
            .map_err(|e| AttestationError::Validation(format!("fake SEV-SNP report: {e}")))?;
        verify_sev_snp_report_fields(
            &SevSnpReportFields::from_fake(&parsed),
            expected_identity,
            binding,
        )
    }
}

#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FakeSevSnpReport {
    #[serde(with = "serde_bytes")]
    measurement: Vec<u8>,
    #[serde(with = "serde_bytes")]
    report_data: Vec<u8>,
    guest_policy: u64,
    tcb: SevSnpTcb,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_bytes_opt"
    )]
    id_key_digest: Option<Vec<u8>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_bytes_opt"
    )]
    author_key_digest: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy)]
struct SevSnpReportFields<'a> {
    measurement: &'a [u8],
    report_data: &'a [u8],
    guest_policy: u64,
    tcb: SevSnpTcb,
    id_key_digest: &'a [u8],
    author_key_digest: &'a [u8],
}

impl<'a> SevSnpReportFields<'a> {
    fn from_report(report: &'a SevSnpAttestationReport) -> Self {
        Self {
            measurement: &report.measurement,
            report_data: &report.report_data,
            guest_policy: u64::from(report.policy),
            tcb: SevSnpTcb {
                boot_loader: report.reported_tcb.bootloader,
                tee: report.reported_tcb.tee,
                snp: report.reported_tcb.snp,
                microcode: report.reported_tcb.microcode,
            },
            id_key_digest: &report.id_key_digest,
            author_key_digest: &report.author_key_digest,
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn from_fake(report: &'a FakeSevSnpReport) -> Self {
        Self {
            measurement: &report.measurement,
            report_data: &report.report_data,
            guest_policy: report.guest_policy,
            tcb: report.tcb,
            id_key_digest: report.id_key_digest.as_deref().unwrap_or(&[]),
            author_key_digest: report.author_key_digest.as_deref().unwrap_or(&[]),
        }
    }
}

fn verify_sev_snp_report_fields(
    fields: &SevSnpReportFields<'_>,
    expected_identity: &ExpectedIdentity,
    binding: &AttestationBinding,
) -> Result<VerifiedIdentity, AttestationError> {
    let ExpectedIdentity::SevSnp {
        measurement,
        guest_policy,
        minimum_tcb,
        id_key_digest,
        author_key_digest,
    } = expected_identity
    else {
        return Err(AttestationError::Validation(
            "expected identity is not SEV-SNP".into(),
        ));
    };

    if binding.domain != SEV_SNP_SESSION_BINDING_DOMAIN {
        return Err(AttestationError::Validation(format!(
            "attestation binding domain `{}` does not match expected `{}`",
            binding.domain, SEV_SNP_SESSION_BINDING_DOMAIN
        )));
    }
    let expected_report_data = sev_snp_session_report_data(&binding.material);
    if fields.report_data != expected_report_data {
        return Err(AttestationError::Validation(
            "SEV-SNP REPORT_DATA does not match binding".into(),
        ));
    }
    if fields.measurement != measurement.as_slice() {
        return Err(AttestationError::Validation(
            "SEV-SNP measurement does not match expected identity".into(),
        ));
    }
    if fields.guest_policy != *guest_policy {
        return Err(AttestationError::Validation(
            "SEV-SNP guest policy does not match expected policy".into(),
        ));
    }
    if !tcb_at_least(fields.tcb, *minimum_tcb) {
        return Err(AttestationError::Validation(
            "SEV-SNP TCB is below minimum policy".into(),
        ));
    }
    if let Some(expected) = id_key_digest
        && fields.id_key_digest != expected.as_slice()
    {
        return Err(AttestationError::Validation(
            "SEV-SNP ID key digest does not match expected identity".into(),
        ));
    }
    if let Some(expected) = author_key_digest
        && fields.author_key_digest != expected.as_slice()
    {
        return Err(AttestationError::Validation(
            "SEV-SNP author key digest does not match expected identity".into(),
        ));
    }

    Ok(VerifiedIdentity::SevSnp {
        measurement: fields.measurement.to_vec(),
        guest_policy: fields.guest_policy,
        tcb: fields.tcb,
        id_key_digest: nonzero_digest(fields.id_key_digest),
        author_key_digest: nonzero_digest(fields.author_key_digest),
    })
}

fn tcb_at_least(actual: SevSnpTcb, minimum: SevSnpTcb) -> bool {
    actual.boot_loader >= minimum.boot_loader
        && actual.tee >= minimum.tee
        && actual.snp >= minimum.snp
        && actual.microcode >= minimum.microcode
}

fn nonzero_digest(digest: &[u8]) -> Option<Vec<u8>> {
    if digest.is_empty() || digest.iter().all(|b| *b == 0) {
        None
    } else {
        Some(digest.to_vec())
    }
}

fn parse_sev_snp_cert_chain(cert_chain: &SevSnpCertChain) -> Result<SevSnpChain, AttestationError> {
    if cert_chain.ark.is_empty() || cert_chain.ask.is_empty() || cert_chain.vcek.is_empty() {
        return Err(AttestationError::Validation(
            "SEV-SNP certificate material is missing".into(),
        ));
    }

    SevSnpChain::from_der(&cert_chain.ark, &cert_chain.ask, &cert_chain.vcek).or_else(|der_err| {
        SevSnpChain::from_pem(&cert_chain.ark, &cert_chain.ask, &cert_chain.vcek).map_err(
            |pem_err| {
                AttestationError::Validation(format!(
                    "SEV-SNP certificate chain parse failed as DER ({der_err}) and PEM ({pem_err})"
                ))
            },
        )
    })
}

/// Verify an attestation document against expected PCRs.
///
/// SDK entry point. The caller has pinned the enclave's identity at
/// configure-time and wants `Ok(())` on a match or an error otherwise.
///
/// Checks performed (in order, in both `debug_mode` and production):
///
/// 1. Parse + structural validation of the COSE_Sign1 wrapper.
/// 2. Nonce equals `base64(handshake_hash)`.
/// 3. PCR0/1/2 in the doc equal the caller-supplied `expected_pcrs`.
///
/// Additionally, in production mode (`debug_mode = false`), the AWS
/// Nitro CA chain is validated and the COSE signature is verified.
pub fn verify_against(
    attestation_data: &[u8],
    handshake_hash: &[u8],
    expected_pcrs: &Pcrs,
    debug_mode: bool,
) -> Result<(), AttestationError> {
    let binding = nitro_handshake_binding(handshake_hash);
    NitroVerifier::new(debug_mode)
        .verify_expected_pcrs(attestation_data, &binding, expected_pcrs)
        .map(|_| ())
}

/// Verify a control-nonce attestation and return the attested nonce.
///
/// Backend control-dispatch entry point (#47 hardening). Before signing
/// and sending a control command, the dispatcher requests an attestation
/// over the control channel; the in-enclave server's reply binds the
/// live Noise session (doc `nonce` = `base64(handshake_hash)`) and
/// carries the current 32-byte control nonce in `user_data`. Verifying
/// the document before dispatch gives the caller two guarantees a bare
/// `GetControlNonce` round-trip cannot:
///
/// 1. The Noise session terminates inside the enclave whose PCRs the
///    caller expected, with no host in the middle, so the eventual
///    `ControlResult` is authentic rather than the relay's word.
/// 2. The nonce embedded in the signed command was minted by that
///    enclave, not substituted on the way through the host.
///
/// Verification is [`verify_against`] (COSE chain in production mode,
/// session-nonce binding, PCR equality) plus a requirement that
/// `user_data` is exactly 32 bytes, returned as the attested control
/// nonce.
pub fn verify_control_nonce_attestation(
    attestation_data: &[u8],
    handshake_hash: &[u8],
    expected_pcrs: &Pcrs,
    debug_mode: bool,
) -> Result<[u8; 32], AttestationError> {
    let binding = nitro_handshake_binding(handshake_hash);
    NitroVerifier::new(debug_mode).verify_control_nonce(attestation_data, &binding, expected_pcrs)
}

/// Verify an attestation document and return the enclave identity it
/// embeds.
///
/// Synchronizer entry point. The caller does not know in advance which
/// enclave is connecting — the verified document's PCRs *are* the
/// identity, and the doc's `user_data` carries the enclave's Ed25519
/// control pubkey. The caller typically passes the returned
/// [`AttestedIdentity::pcrs`] through [`Pcrs::digest`] to derive a stable
/// session key, and registers
/// [`AttestedIdentity::control_pubkey`] for verifying future
/// `Transition` RPCs from this key.
///
/// Verification is identical to [`verify_against`] minus the
/// `expected_pcrs` equality check (there are no expected PCRs at this
/// layer — the doc's nonce binding to the handshake hash is what
/// authenticates the document's origin to the live session), plus a
/// requirement that `user_data` is exactly [`CONTROL_PUBKEY_LEN`]
/// bytes — the uncompressed SEC1 ECDSA P-256 verifying key.
pub fn verify_and_extract(
    attestation_data: &[u8],
    handshake_hash: &[u8],
    debug_mode: bool,
) -> Result<AttestedIdentity, AttestationError> {
    let binding = nitro_handshake_binding(handshake_hash);
    NitroVerifier::new(debug_mode).verify_and_extract_identity(attestation_data, &binding)
}

/// Verify an attestation document's session binding AND that its PCRs
/// equal one of the caller's `expected` triples, with no `user_data`
/// requirement. Returns the verified PCRs (which of the expected set
/// matched).
///
/// Server-authentication entry point (EnclaviaIO/enclavia-crates#208).
/// The synchronizer's CUSTOMER client uses this to authenticate the
/// ORACLE back to itself: the synchronizer sends its own NSM document
/// bound to the live Noise session and the client validates it here
/// against the synchronizer measurements it trusts.
///
/// Checks performed:
///
/// 1. Parse + structural validation of the COSE_Sign1 wrapper; in
///    production mode (`debug_mode = false`) the AWS Nitro CA chain is
///    validated and the COSE signature verified, exactly like
///    [`verify_against`] / [`verify_and_extract`].
/// 2. Nonce equals `base64(handshake_hash)`: the document is bound to
///    *this* Noise session, so a document captured from any other
///    session (including the mesh and other customers' sessions) is
///    rejected.
/// 3. The document's PCR0/1/2 equal one of `expected` EXACTLY. An empty
///    `expected` admits nothing. The comparison is mandatory and lives
///    here (not at the caller) so no public API exists that verifies a
///    document without committing to an identity; a bare
///    verify-and-return-PCRs form would be passable by ANY enclave,
///    including a reflection of the caller's own document.
///
/// Differs from [`verify_against`] in accepting a SET of valid triples
/// (a deployment may roll between two cluster images), and from
/// [`verify_and_extract`] in not requiring (or reading) `user_data`:
/// the server side of the customer protocol carries no control pubkey,
/// so demanding one would force the server to stuff a meaningless value
/// into the document.
pub fn verify_and_extract_pcrs(
    attestation_data: &[u8],
    handshake_hash: &[u8],
    expected: &[Pcrs],
    debug_mode: bool,
) -> Result<Pcrs, AttestationError> {
    let binding = nitro_handshake_binding(handshake_hash);
    NitroVerifier::new(debug_mode).verify_expected_pcrs_set(attestation_data, &binding, expected)
}

/// Extract PCR0/1/2 from an attestation document the caller JUST obtained from
/// its OWN `/dev/nsm`, WITHOUT verifying the certificate chain or the nonce.
///
/// # This is NOT a verification function. Read before using.
///
/// Every other entry point in this module (`verify_against`,
/// `verify_and_extract`, `verify_control_nonce_attestation`,
/// `verify_chain_attestation`) authenticates a document that came from SOMEONE
/// ELSE: in production it validates the AWS Nitro CA chain and the COSE
/// signature, and it binds the document to a live Noise session via the nonce.
/// This function does NONE of that. It only structurally decodes the COSE_Sign1
/// envelope and pulls out the PCRs. A document fed to it could be a forgery and
/// it would happily return whatever PCRs the forgery claims.
///
/// That is acceptable for, and ONLY for, one caller: a node deriving its OWN
/// self-PCR digest from a document it just requested from its OWN local
/// `/dev/nsm`. The local NSM device is inside the node's trusted computing base
/// (on real Nitro it is the hardware module measuring this very VM; under
/// QEMU's nitro-enclave machine it is the emulated module measuring the same),
/// so there is no cert chain to trust (the node is reading its own hardware
/// measurements, not authenticating a remote party) and there is no Noise
/// session to bind to (the node generated the request itself, with an arbitrary
/// nonce). This replaces a host-supplied PCR allowlist, which the host (the
/// adversary) could otherwise choose to admit a rogue image into the mesh.
///
/// Do NOT use this on a document received over the network, ever: use
/// [`verify_and_extract`] (peer attestation) or [`verify_against`] (pinned
/// identity) for that.
pub fn extract_own_pcrs(attestation_data: &[u8]) -> Result<Pcrs, AttestationError> {
    // Structural decode only: no cert chain, no signature, no nonce. The Nitro
    // helper uses the same debug-mode parser, and it is correct here on BOTH
    // QEMU and real Nitro because the caller is reading its own local device,
    // not authenticating a remote party.
    NitroVerifier::extract_own_pcrs(attestation_data)
}

/// Verify a chain-link attestation document.
///
/// Used by the backend's `POST /enclaves/{id}/chain-links` ingest path
/// (#47): each chain link (`boot`, `upgrade`, `revocation`) carries a
/// hardware-signed `attestation` whose `user_data` field commits to the
/// link's `payload` via `sha256(payload)`. This function performs the
/// minimum-trust check required at ingest:
///
/// 1. Parse + structural validation of the COSE_Sign1 wrapper (same as
///    [`verify_against`] / [`verify_and_extract`]).
/// 2. `attestation.user_data == sha256(payload)` — the binding that
///    makes the chain entry tamper-evident.
/// 3. PCR0/1/2 in the doc equal `expected_pcrs` (the backend's recorded
///    PCRs for this enclave, post-build).
///
/// In production mode (`debug_mode = false`), the AWS Nitro CA chain is
/// validated and the COSE signature is verified by the upstream
/// `attestation-doc-validation` crate, same as the existing entry
/// points. In `debug_mode`, only structural validity is required —
/// matching QEMU's emulated NSM device, which signs documents with its
/// own key instead of the AWS CA (and the `test-utils` doc builders,
/// which carry placeholder signatures).
///
/// The doc's `nonce` field is **not** checked here. The chain-link
/// attestations are not produced in the context of a Noise session, so
/// there is no handshake hash to bind against; the binding lives in
/// `user_data` instead. Any value in `nonce` is accepted.
pub fn verify_chain_attestation(
    attestation_data: &[u8],
    payload: &[u8],
    expected_pcrs: &Pcrs,
    debug_mode: bool,
) -> Result<(), AttestationError> {
    NitroVerifier::new(debug_mode).verify_chain_attestation(
        attestation_data,
        payload,
        expected_pcrs,
    )
}

fn nitro_handshake_binding(handshake_hash: &[u8]) -> AttestationBinding {
    AttestationBinding::new(NITRO_NSM_HANDSHAKE_BINDING_DOMAIN, handshake_hash.to_vec())
}

fn parse_and_validate(
    attestation_data: &[u8],
    debug_mode: bool,
) -> Result<AttestationDoc, AttestationError> {
    if debug_mode {
        let (_, doc) = decode_attestation_document(attestation_data)
            .map_err(|e| AttestationError::Validation(e.to_string()))?;
        Ok(doc)
    } else {
        validate_and_parse_attestation_doc(attestation_data)
            .map_err(|e| AttestationError::Validation(e.to_string()))
    }
}

fn check_nitro_binding(
    doc: &AttestationDoc,
    binding: &AttestationBinding,
) -> Result<(), AttestationError> {
    if binding.domain != NITRO_NSM_HANDSHAKE_BINDING_DOMAIN {
        return Err(AttestationError::Validation(format!(
            "attestation binding domain `{}` does not match expected `{}`",
            binding.domain, NITRO_NSM_HANDSHAKE_BINDING_DOMAIN
        )));
    }
    check_nonce(doc, &binding.material)
}

fn check_nonce(doc: &AttestationDoc, handshake_hash: &[u8]) -> Result<(), AttestationError> {
    let nonce_b64 = base64::engine::general_purpose::STANDARD.encode(handshake_hash);
    validate_expected_nonce(doc, &nonce_b64)
        .map_err(|e| AttestationError::Validation(e.to_string()))
}

fn pcrs_from_doc(doc: &AttestationDoc) -> Result<Pcrs, AttestationError> {
    let hex_pcrs = att_get_pcrs(doc).map_err(|e| AttestationError::Validation(e.to_string()))?;
    Ok(Pcrs {
        pcr0: decode_pcr(&hex_pcrs.pcr_0, 0)?,
        pcr1: decode_pcr(&hex_pcrs.pcr_1, 1)?,
        pcr2: decode_pcr(&hex_pcrs.pcr_2, 2)?,
    })
}

fn decode_pcr(hex_str: &str, idx: usize) -> Result<Vec<u8>, AttestationError> {
    let bytes = hex::decode(hex_str).map_err(|_| AttestationError::InvalidPcrHex(idx))?;
    if ![32usize, 48, 64].contains(&bytes.len()) {
        return Err(AttestationError::InvalidPcrLength {
            idx,
            len: bytes.len(),
        });
    }
    Ok(bytes)
}

/// Internal hex-encoded view of a [`Pcrs`] for the `PCRProvider` trait.
/// The upstream crate compares PCRs by string equality on hex
/// representations, so we encode once at the entry point.
struct PcrsHex {
    pcr0: String,
    pcr1: String,
    pcr2: String,
}

impl PcrsHex {
    fn from_pcrs(pcrs: &Pcrs) -> Self {
        Self {
            pcr0: hex::encode(&pcrs.pcr0),
            pcr1: hex::encode(&pcrs.pcr1),
            pcr2: hex::encode(&pcrs.pcr2),
        }
    }
}

impl PCRProvider for PcrsHex {
    fn pcr_0(&self) -> Option<&str> {
        Some(&self.pcr0)
    }
    fn pcr_1(&self) -> Option<&str> {
        Some(&self.pcr1)
    }
    fn pcr_2(&self) -> Option<&str> {
        Some(&self.pcr2)
    }
    fn pcr_8(&self) -> Option<&str> {
        None
    }
}

/// Test-only helpers for constructing attestation documents with known
/// PCRs and nonces. Behind the `test-utils` feature so downstream test
/// suites can build doc fixtures without spinning up real Nitro
/// hardware. Production builds cannot reach this module.
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils {
    use std::collections::BTreeMap;

    use aws_nitro_enclaves_nsm_api::api::{AttestationDoc, Digest};
    use ciborium::value::Value as CborValue;

    use super::{
        Evidence, ExpectedIdentity, FakeSevSnpReport, SevSnpCertChain, SevSnpTcb,
        sev_snp_session_report_data,
    };

    /// Builder for synthetic attestation documents accepted by
    /// [`verify_against`](super::verify_against) /
    /// [`verify_and_extract`](super::verify_and_extract) in debug mode.
    ///
    /// In debug mode the COSE signature is not validated, so any
    /// well-formed COSE_Sign1 envelope around a well-formed
    /// [`AttestationDoc`] is accepted. PCR0/1/2 are 48-byte SHA-384
    /// values (matches what real Nitro hardware emits).
    pub struct FakeAttestation {
        pub pcr0: Vec<u8>,
        pub pcr1: Vec<u8>,
        pub pcr2: Vec<u8>,
        /// Raw Noise handshake hash. The encoded doc's `nonce` field is
        /// set to these bytes verbatim — the verifier base64-encodes
        /// before comparing, so it works out.
        pub handshake_hash: Vec<u8>,
        /// 65-byte uncompressed SEC1 ECDSA P-256 verifying key. Encoded
        /// into the doc's `user_data` field — [`super::verify_and_extract`]
        /// requires this to be a 65-byte pubkey with the SEC1 prefix
        /// `0x04` (#47).
        pub control_pubkey: [u8; super::CONTROL_PUBKEY_LEN],
    }

    impl FakeAttestation {
        /// Build a fixture with all three PCRs derived from `seed` and a
        /// synthetic but structurally-valid SEC1 control pubkey (prefix
        /// `0x04`, the remaining 64 bytes filled with `seed | 0x80`).
        /// The synthetic pubkey will NOT decode as a valid P-256 point,
        /// so tests that only need to exercise the verifier's
        /// length-and-prefix check can use this directly; tests that
        /// need a *real* P-256 keypair (to actually sign) should use
        /// [`Self::with_seed_and_pubkey`] with bytes from a
        /// `p256::ecdsa::SigningKey`.
        pub fn with_seed(seed: u8, handshake_hash: Vec<u8>) -> Self {
            let mut control_pubkey = [seed.wrapping_add(0x80); super::CONTROL_PUBKEY_LEN];
            control_pubkey[0] = 0x04;
            Self {
                pcr0: vec![seed; 48],
                pcr1: vec![seed.wrapping_add(1); 48],
                pcr2: vec![seed.wrapping_add(2); 48],
                handshake_hash,
                control_pubkey,
            }
        }

        /// Like [`Self::with_seed`] but with a caller-supplied control
        /// pubkey (typically `VerifyingKey::to_encoded_point(false)` from
        /// a real `p256::ecdsa::SigningKey` the test holds for signing).
        pub fn with_seed_and_pubkey(
            seed: u8,
            handshake_hash: Vec<u8>,
            control_pubkey: [u8; super::CONTROL_PUBKEY_LEN],
        ) -> Self {
            let mut fake = Self::with_seed(seed, handshake_hash);
            fake.control_pubkey = control_pubkey;
            fake
        }

        /// CBOR-encoded COSE_Sign1 bytes ready to pass through the
        /// `debug_mode` verify path.
        pub fn encode(&self) -> Vec<u8> {
            assert_eq!(self.pcr0.len(), 48, "test PCRs must be 48 bytes (SHA-384)");
            assert_eq!(self.pcr1.len(), 48, "test PCRs must be 48 bytes (SHA-384)");
            assert_eq!(self.pcr2.len(), 48, "test PCRs must be 48 bytes (SHA-384)");

            let mut pcrs = BTreeMap::new();
            pcrs.insert(0usize, self.pcr0.clone());
            pcrs.insert(1usize, self.pcr1.clone());
            pcrs.insert(2usize, self.pcr2.clone());
            // The upstream `get_pcrs` is hard-coded to require PCR8
            // (signing-cert measurement). Synchronizer doesn't use it,
            // but the doc has to include it to deserialize.
            pcrs.insert(8usize, vec![0u8; 48]);

            let doc = AttestationDoc::new(
                "test-module".to_string(),
                Digest::SHA384,
                0,
                pcrs,
                // certificate / cabundle: not validated in debug mode,
                // but `validate_attestation_document_structure` does
                // require each cert byte slice to be 1..=1024 bytes.
                vec![0u8; 64],
                vec![vec![0u8; 64]],
                Some(self.control_pubkey.to_vec()),
                Some(self.handshake_hash.clone()),
                None,
            );

            let mut payload = Vec::new();
            ciborium::into_writer(&doc, &mut payload).expect("ciborium encode AttestationDoc");

            // COSE_Sign1, untagged: [protected: bstr, unprotected: map, payload: bstr, signature: bstr].
            // - protected is a *byte string* whose contents are a serialized HeaderMap.
            //   An empty CBOR map is one byte: 0xa0.
            let cose = CborValue::Array(vec![
                CborValue::Bytes(vec![0xa0]),
                CborValue::Map(Vec::new()),
                CborValue::Bytes(payload),
                // Signature: junk. The debug-mode verify path does not
                // touch it (and even production verify only fails if the
                // cert chain is wrong, which it always will be for
                // synthetic docs).
                CborValue::Bytes(vec![0u8; 96]),
            ]);

            let mut out = Vec::new();
            ciborium::into_writer(&cose, &mut out).expect("ciborium encode COSE_Sign1");
            out
        }
    }

    /// Builder for synthetic control-nonce attestation documents
    /// accepted by
    /// [`verify_control_nonce_attestation`](super::verify_control_nonce_attestation)
    /// in debug mode. Mirrors the in-enclave server's
    /// `RequestAttestation` reply shape: `nonce` carries the Noise
    /// handshake hash, `user_data` carries the 32-byte control nonce.
    pub struct FakeControlNonceAttestation {
        pub pcr0: Vec<u8>,
        pub pcr1: Vec<u8>,
        pub pcr2: Vec<u8>,
        /// Raw Noise handshake hash, encoded verbatim into the doc's
        /// `nonce` field (the verifier base64-encodes before comparing).
        pub handshake_hash: Vec<u8>,
        /// Encoded into the doc's `user_data` field. 32 bytes on the
        /// happy path; tests exercising the length check can override.
        pub control_nonce: Vec<u8>,
    }

    impl FakeControlNonceAttestation {
        /// Build a fixture with all three PCRs derived from `seed`.
        pub fn with_seed(seed: u8, handshake_hash: Vec<u8>, control_nonce: [u8; 32]) -> Self {
            Self {
                pcr0: vec![seed; 48],
                pcr1: vec![seed.wrapping_add(1); 48],
                pcr2: vec![seed.wrapping_add(2); 48],
                handshake_hash,
                control_nonce: control_nonce.to_vec(),
            }
        }

        /// CBOR-encoded COSE_Sign1 bytes ready to pass through the
        /// `debug_mode` verify path.
        pub fn encode(&self) -> Vec<u8> {
            assert_eq!(self.pcr0.len(), 48, "test PCRs must be 48 bytes (SHA-384)");
            assert_eq!(self.pcr1.len(), 48, "test PCRs must be 48 bytes (SHA-384)");
            assert_eq!(self.pcr2.len(), 48, "test PCRs must be 48 bytes (SHA-384)");

            let mut pcrs = BTreeMap::new();
            pcrs.insert(0usize, self.pcr0.clone());
            pcrs.insert(1usize, self.pcr1.clone());
            pcrs.insert(2usize, self.pcr2.clone());
            pcrs.insert(8usize, vec![0u8; 48]);

            let doc = AttestationDoc::new(
                "test-module".to_string(),
                Digest::SHA384,
                0,
                pcrs,
                vec![0u8; 64],
                vec![vec![0u8; 64]],
                Some(self.control_nonce.clone()),
                Some(self.handshake_hash.clone()),
                None,
            );

            let mut payload = Vec::new();
            ciborium::into_writer(&doc, &mut payload).expect("ciborium encode AttestationDoc");

            let cose = CborValue::Array(vec![
                CborValue::Bytes(vec![0xa0]),
                CborValue::Map(Vec::new()),
                CborValue::Bytes(payload),
                CborValue::Bytes(vec![0u8; 96]),
            ]);

            let mut out = Vec::new();
            ciborium::into_writer(&cose, &mut out).expect("ciborium encode COSE_Sign1");
            out
        }
    }

    /// Builder for synthetic chain-link attestation documents accepted
    /// by [`verify_chain_attestation`](super::verify_chain_attestation)
    /// in debug mode. Differs from [`FakeAttestation`] in two ways:
    ///   * `user_data` carries the SHA-256 of a caller-supplied
    ///     `payload` (not the control pubkey, which the chain ingest
    ///     path doesn't read).
    ///   * `nonce` is irrelevant to the chain ingest verifier and is
    ///     populated with a fixed zero-padded value so the doc still
    ///     serialises.
    pub struct FakeChainAttestation {
        pub pcr0: Vec<u8>,
        pub pcr1: Vec<u8>,
        pub pcr2: Vec<u8>,
        /// 32-byte SHA-256 of the chain link's payload. Set by
        /// [`Self::for_payload`]; tests that want to exercise a
        /// `user_data` mismatch can override after construction.
        pub user_data: Vec<u8>,
    }

    impl FakeChainAttestation {
        /// Build a fixture with all three PCRs derived from `seed` and
        /// `user_data` set to `sha256(payload)`. Drop-in for the chain
        /// ingest verifier's happy path.
        pub fn for_payload(seed: u8, payload: &[u8]) -> Self {
            use sha2::Digest as _;
            let mut hasher = sha2::Sha256::new();
            hasher.update(payload);
            let user_data: Vec<u8> = hasher.finalize().to_vec();
            Self {
                pcr0: vec![seed; 48],
                pcr1: vec![seed.wrapping_add(1); 48],
                pcr2: vec![seed.wrapping_add(2); 48],
                user_data,
            }
        }

        /// CBOR-encoded COSE_Sign1 bytes ready to pass through the
        /// `debug_mode` chain-attestation verify path.
        pub fn encode(&self) -> Vec<u8> {
            assert_eq!(self.pcr0.len(), 48, "test PCRs must be 48 bytes (SHA-384)");
            assert_eq!(self.pcr1.len(), 48, "test PCRs must be 48 bytes (SHA-384)");
            assert_eq!(self.pcr2.len(), 48, "test PCRs must be 48 bytes (SHA-384)");

            let mut pcrs = BTreeMap::new();
            pcrs.insert(0usize, self.pcr0.clone());
            pcrs.insert(1usize, self.pcr1.clone());
            pcrs.insert(2usize, self.pcr2.clone());
            pcrs.insert(8usize, vec![0u8; 48]);

            let doc = AttestationDoc::new(
                "test-module".to_string(),
                Digest::SHA384,
                0,
                pcrs,
                vec![0u8; 64],
                vec![vec![0u8; 64]],
                Some(self.user_data.clone()),
                // Nonce is not consulted by `verify_chain_attestation`,
                // but the doc has to carry one to serialise. Zero-padded
                // to a length the structure-validator accepts.
                Some(vec![0u8; 32]),
                None,
            );

            let mut payload = Vec::new();
            ciborium::into_writer(&doc, &mut payload).expect("ciborium encode AttestationDoc");

            let cose = CborValue::Array(vec![
                CborValue::Bytes(vec![0xa0]),
                CborValue::Map(Vec::new()),
                CborValue::Bytes(payload),
                CborValue::Bytes(vec![0u8; 96]),
            ]);

            let mut out = Vec::new();
            ciborium::into_writer(&cose, &mut out).expect("ciborium encode COSE_Sign1");
            out
        }
    }

    /// Builder for fake SEV-SNP evidence used by the debug/test verifier.
    pub struct FakeSevSnpEvidence {
        pub measurement: Vec<u8>,
        pub report_data: Vec<u8>,
        pub guest_policy: u64,
        pub tcb: SevSnpTcb,
        pub id_key_digest: Option<Vec<u8>>,
        pub author_key_digest: Option<Vec<u8>>,
        pub cert_chain: SevSnpCertChain,
    }

    impl FakeSevSnpEvidence {
        /// Build fake evidence whose `REPORT_DATA` is bound to the supplied
        /// Noise handshake hash with the canonical SEV-SNP session rule.
        pub fn for_session(measurement: Vec<u8>, handshake_hash: &[u8]) -> Self {
            Self {
                measurement,
                report_data: sev_snp_session_report_data(handshake_hash).to_vec(),
                guest_policy: 0x30000,
                tcb: SevSnpTcb {
                    boot_loader: 3,
                    tee: 3,
                    snp: 3,
                    microcode: 3,
                },
                id_key_digest: None,
                author_key_digest: None,
                cert_chain: SevSnpCertChain {
                    ark: b"fake-ark".to_vec(),
                    ask: b"fake-ask".to_vec(),
                    vcek: b"fake-vcek".to_vec(),
                },
            }
        }

        /// Expected identity matching this fake report.
        pub fn expected_identity(&self) -> ExpectedIdentity {
            ExpectedIdentity::SevSnp {
                measurement: self.measurement.clone(),
                guest_policy: self.guest_policy,
                minimum_tcb: self.tcb,
                id_key_digest: self.id_key_digest.clone(),
                author_key_digest: self.author_key_digest.clone(),
            }
        }

        /// Encode the fake report as SEV-SNP-shaped evidence.
        pub fn evidence(&self) -> Evidence {
            let report = FakeSevSnpReport {
                measurement: self.measurement.clone(),
                report_data: self.report_data.clone(),
                guest_policy: self.guest_policy,
                tcb: self.tcb,
                id_key_digest: self.id_key_digest.clone(),
                author_key_digest: self.author_key_digest.clone(),
            };
            let mut bytes = Vec::new();
            ciborium::into_writer(&report, &mut bytes)
                .expect("ciborium encode fake SEV-SNP report");
            Evidence::SevSnp {
                report: bytes,
                cert_chain: self.cert_chain.clone(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hh() -> Vec<u8> {
        // 32-byte BLAKE2s-shaped handshake hash for tests.
        (0u8..32).collect()
    }

    fn nitro_binding() -> AttestationBinding {
        AttestationBinding::new(NITRO_NSM_HANDSHAKE_BINDING_DOMAIN, hh())
    }

    fn sev_binding(handshake_hash: &[u8]) -> AttestationBinding {
        AttestationBinding::new(SEV_SNP_SESSION_BINDING_DOMAIN, handshake_hash.to_vec())
    }

    fn cbor_roundtrip<T>(value: &T) -> T
    where
        T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug,
    {
        let mut buf = Vec::new();
        ciborium::into_writer(value, &mut buf).expect("encode");
        let decoded: T = ciborium::from_reader(&buf[..]).expect("decode");
        assert_eq!(&decoded, value);
        decoded
    }

    #[test]
    fn attestation_binding_round_trips_through_cbor() {
        let binding = AttestationBinding::new(SEV_SNP_SESSION_BINDING_DOMAIN, hh());
        cbor_roundtrip(&binding);
    }

    #[test]
    fn evidence_round_trips_through_cbor() {
        cbor_roundtrip(&Evidence::NitroNsm {
            document: vec![0xa1, 0x01, 0x02],
        });

        cbor_roundtrip(&Evidence::SevSnp {
            report: vec![0x51; 1184],
            cert_chain: SevSnpCertChain {
                ark: b"ark".to_vec(),
                ask: b"ask".to_vec(),
                vcek: b"vcek".to_vec(),
            },
        });
    }

    #[test]
    fn expected_identity_round_trips_through_cbor() {
        cbor_roundtrip(&ExpectedIdentity::Nitro {
            pcrs: seed_pcrs(0x41),
        });

        cbor_roundtrip(&ExpectedIdentity::SevSnp {
            measurement: vec![0x22; 48],
            guest_policy: 0x30000,
            minimum_tcb: SevSnpTcb {
                boot_loader: 3,
                tee: 2,
                snp: 1,
                microcode: 9,
            },
            id_key_digest: Some(vec![0x33; 48]),
            author_key_digest: None,
        });
    }

    #[test]
    fn verified_identity_round_trips_through_cbor() {
        cbor_roundtrip(&VerifiedIdentity::Nitro {
            pcrs: seed_pcrs(0x42),
        });

        cbor_roundtrip(&VerifiedIdentity::SevSnp {
            measurement: vec![0x44; 48],
            guest_policy: 0x30000,
            tcb: SevSnpTcb {
                boot_loader: 4,
                tee: 3,
                snp: 2,
                microcode: 10,
            },
            id_key_digest: None,
            author_key_digest: Some(vec![0x55; 48]),
        });
    }

    #[test]
    fn nitro_verifier_accepts_matching_evidence_and_identity() {
        let fake = test_utils::FakeAttestation::with_seed(0x43, hh());
        let verifier = NitroVerifier::new(true);

        let verified = verifier
            .verify(
                &Evidence::NitroNsm {
                    document: fake.encode(),
                },
                &ExpectedIdentity::Nitro {
                    pcrs: seed_pcrs(0x43),
                },
                &nitro_binding(),
            )
            .expect("verify");

        assert_eq!(
            verified,
            VerifiedIdentity::Nitro {
                pcrs: seed_pcrs(0x43)
            }
        );
    }

    #[test]
    fn nitro_verifier_rejects_wrong_pcrs() {
        let fake = test_utils::FakeAttestation::with_seed(0x44, hh());
        let verifier = NitroVerifier::new(true);

        let err = verifier
            .verify(
                &Evidence::NitroNsm {
                    document: fake.encode(),
                },
                &ExpectedIdentity::Nitro {
                    pcrs: seed_pcrs(0x45),
                },
                &nitro_binding(),
            )
            .unwrap_err();

        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn nitro_verifier_rejects_wrong_binding_domain() {
        let fake = test_utils::FakeAttestation::with_seed(0x46, hh());
        let verifier = NitroVerifier::new(true);
        let wrong_binding = AttestationBinding::new(SEV_SNP_SESSION_BINDING_DOMAIN, hh());

        let err = verifier
            .verify(
                &Evidence::NitroNsm {
                    document: fake.encode(),
                },
                &ExpectedIdentity::Nitro {
                    pcrs: seed_pcrs(0x46),
                },
                &wrong_binding,
            )
            .unwrap_err();

        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn nitro_verifier_rejects_non_nitro_inputs() {
        let verifier = NitroVerifier::new(true);
        let tcb = SevSnpTcb {
            boot_loader: 1,
            tee: 1,
            snp: 1,
            microcode: 1,
        };

        let err = verifier
            .verify(
                &Evidence::SevSnp {
                    report: vec![0; 1184],
                    cert_chain: SevSnpCertChain {
                        ark: Vec::new(),
                        ask: Vec::new(),
                        vcek: Vec::new(),
                    },
                },
                &ExpectedIdentity::Nitro {
                    pcrs: seed_pcrs(0x47),
                },
                &nitro_binding(),
            )
            .unwrap_err();
        assert!(matches!(err, AttestationError::Validation(_)), "{err}");

        let fake = test_utils::FakeAttestation::with_seed(0x47, hh());
        let err = verifier
            .verify(
                &Evidence::NitroNsm {
                    document: fake.encode(),
                },
                &ExpectedIdentity::SevSnp {
                    measurement: vec![0; 48],
                    guest_policy: 0,
                    minimum_tcb: tcb,
                    id_key_digest: None,
                    author_key_digest: None,
                },
                &nitro_binding(),
            )
            .unwrap_err();
        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn sev_snp_session_report_data_is_sha512_domain_separated() {
        let report_data = sev_snp_session_report_data(&hh());
        assert_eq!(report_data.len(), 64);

        let mut hasher = Sha512::new();
        hasher.update(SEV_SNP_SESSION_BINDING_DOMAIN.as_bytes());
        hasher.update(hh());
        let expected: [u8; 64] = hasher.finalize().into();
        assert_eq!(report_data, expected);
    }

    #[test]
    fn fake_sev_snp_verifier_accepts_matching_policy() {
        let fake = test_utils::FakeSevSnpEvidence::for_session(vec![0x61; 48], &hh());
        let verified = FakeSevSnpVerifier::debug()
            .verify(
                &fake.evidence(),
                &fake.expected_identity(),
                &sev_binding(&hh()),
            )
            .expect("verify");

        assert_eq!(
            verified,
            VerifiedIdentity::SevSnp {
                measurement: vec![0x61; 48],
                guest_policy: fake.guest_policy,
                tcb: fake.tcb,
                id_key_digest: None,
                author_key_digest: None,
            }
        );
    }

    #[test]
    fn fake_sev_snp_verifier_rejects_mismatched_measurement() {
        let fake = test_utils::FakeSevSnpEvidence::for_session(vec![0x62; 48], &hh());
        let expected = ExpectedIdentity::SevSnp {
            measurement: vec![0xff; 48],
            guest_policy: fake.guest_policy,
            minimum_tcb: fake.tcb,
            id_key_digest: None,
            author_key_digest: None,
        };

        let err = FakeSevSnpVerifier::debug()
            .verify(&fake.evidence(), &expected, &sev_binding(&hh()))
            .unwrap_err();
        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn fake_sev_snp_verifier_rejects_mismatched_report_data() {
        let mut fake = test_utils::FakeSevSnpEvidence::for_session(vec![0x63; 48], &hh());
        fake.report_data = vec![0xcd; 64];

        let err = FakeSevSnpVerifier::debug()
            .verify(
                &fake.evidence(),
                &fake.expected_identity(),
                &sev_binding(&hh()),
            )
            .unwrap_err();
        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn fake_sev_snp_verifier_rejects_replayed_session_binding() {
        let fake = test_utils::FakeSevSnpEvidence::for_session(vec![0x64; 48], &hh());
        let other_hh: Vec<u8> = (100u8..132).collect();

        let err = FakeSevSnpVerifier::debug()
            .verify(
                &fake.evidence(),
                &fake.expected_identity(),
                &sev_binding(&other_hh),
            )
            .unwrap_err();
        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn fake_sev_snp_verifier_rejects_guest_policy_mismatch() {
        let fake = test_utils::FakeSevSnpEvidence::for_session(vec![0x65; 48], &hh());
        let expected = ExpectedIdentity::SevSnp {
            measurement: fake.measurement.clone(),
            guest_policy: fake.guest_policy | 0x01,
            minimum_tcb: fake.tcb,
            id_key_digest: None,
            author_key_digest: None,
        };

        let err = FakeSevSnpVerifier::debug()
            .verify(&fake.evidence(), &expected, &sev_binding(&hh()))
            .unwrap_err();
        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn fake_sev_snp_verifier_rejects_stale_tcb() {
        let fake = test_utils::FakeSevSnpEvidence::for_session(vec![0x66; 48], &hh());
        let expected = ExpectedIdentity::SevSnp {
            measurement: fake.measurement.clone(),
            guest_policy: fake.guest_policy,
            minimum_tcb: SevSnpTcb {
                boot_loader: fake.tcb.boot_loader + 1,
                tee: fake.tcb.tee,
                snp: fake.tcb.snp,
                microcode: fake.tcb.microcode,
            },
            id_key_digest: None,
            author_key_digest: None,
        };

        let err = FakeSevSnpVerifier::debug()
            .verify(&fake.evidence(), &expected, &sev_binding(&hh()))
            .unwrap_err();
        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn fake_sev_snp_verifier_rejects_digest_mismatch() {
        let mut fake = test_utils::FakeSevSnpEvidence::for_session(vec![0x67; 48], &hh());
        fake.id_key_digest = Some(vec![0x11; 48]);
        fake.author_key_digest = Some(vec![0x22; 48]);
        let expected = ExpectedIdentity::SevSnp {
            measurement: fake.measurement.clone(),
            guest_policy: fake.guest_policy,
            minimum_tcb: fake.tcb,
            id_key_digest: Some(vec![0xff; 48]),
            author_key_digest: fake.author_key_digest.clone(),
        };

        let err = FakeSevSnpVerifier::debug()
            .verify(&fake.evidence(), &expected, &sev_binding(&hh()))
            .unwrap_err();
        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn fake_sev_snp_verifier_rejects_malformed_report() {
        let expected =
            test_utils::FakeSevSnpEvidence::for_session(vec![0x68; 48], &hh()).expected_identity();
        let evidence = Evidence::SevSnp {
            report: b"not-cbor".to_vec(),
            cert_chain: SevSnpCertChain {
                ark: b"ark".to_vec(),
                ask: b"ask".to_vec(),
                vcek: b"vcek".to_vec(),
            },
        };

        let err = FakeSevSnpVerifier::debug()
            .verify(&evidence, &expected, &sev_binding(&hh()))
            .unwrap_err();
        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn fake_sev_snp_verifier_rejects_missing_cert_material() {
        let mut fake = test_utils::FakeSevSnpEvidence::for_session(vec![0x69; 48], &hh());
        fake.cert_chain.vcek.clear();

        let err = FakeSevSnpVerifier::debug()
            .verify(
                &fake.evidence(),
                &fake.expected_identity(),
                &sev_binding(&hh()),
            )
            .unwrap_err();
        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn fake_sev_snp_verifier_rejects_when_not_explicitly_enabled() {
        let fake = test_utils::FakeSevSnpEvidence::for_session(vec![0x6a; 48], &hh());

        let err = FakeSevSnpVerifier::rejecting()
            .verify(
                &fake.evidence(),
                &fake.expected_identity(),
                &sev_binding(&hh()),
            )
            .unwrap_err();
        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn real_sev_snp_verifier_rejects_fake_cbor_report() {
        let fake = test_utils::FakeSevSnpEvidence::for_session(vec![0x6b; 48], &hh());

        let err = SevSnpVerifier::new()
            .verify(
                &fake.evidence(),
                &fake.expected_identity(),
                &sev_binding(&hh()),
            )
            .unwrap_err();

        assert!(
            matches!(err, AttestationError::Validation(ref message) if message.contains("real SEV-SNP report parse failed")),
            "{err}"
        );
    }

    #[test]
    fn real_sev_snp_verifier_rejects_non_sev_inputs() {
        let fake = test_utils::FakeAttestation::with_seed(0x6c, hh());

        let err = SevSnpVerifier::new()
            .verify(
                &Evidence::NitroNsm {
                    document: fake.encode(),
                },
                &ExpectedIdentity::SevSnp {
                    measurement: vec![0x6c; 48],
                    guest_policy: 0x30000,
                    minimum_tcb: SevSnpTcb {
                        boot_loader: 1,
                        tee: 1,
                        snp: 1,
                        microcode: 1,
                    },
                    id_key_digest: None,
                    author_key_digest: None,
                },
                &sev_binding(&hh()),
            )
            .unwrap_err();

        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn real_sev_snp_verifier_rejects_bad_certificate_chain() {
        let mut chip_id = [0u8; 64];
        chip_id[0] = 1;
        let report = SevSnpAttestationReport {
            version: 2,
            chip_id,
            report_data: sev_snp_session_report_data(&hh()),
            measurement: [0x6d; 48],
            policy: 0x30000u64.into(),
            reported_tcb: sev::firmware::host::TcbVersion {
                fmc: None,
                bootloader: 2,
                tee: 2,
                snp: 2,
                microcode: 2,
            },
            ..Default::default()
        };
        let report = report.to_bytes().expect("encode synthetic report");

        let err = SevSnpVerifier::new()
            .verify(
                &Evidence::SevSnp {
                    report: report.to_vec(),
                    cert_chain: SevSnpCertChain {
                        ark: b"not-a-cert".to_vec(),
                        ask: b"not-a-cert".to_vec(),
                        vcek: b"not-a-cert".to_vec(),
                    },
                },
                &ExpectedIdentity::SevSnp {
                    measurement: vec![0x6d; 48],
                    guest_policy: 0x30000,
                    minimum_tcb: SevSnpTcb {
                        boot_loader: 1,
                        tee: 1,
                        snp: 1,
                        microcode: 1,
                    },
                    id_key_digest: None,
                    author_key_digest: None,
                },
                &sev_binding(&hh()),
            )
            .unwrap_err();

        assert!(
            matches!(err, AttestationError::Validation(ref message) if message.contains("certificate chain parse failed")),
            "{err}"
        );
    }

    #[test]
    fn sev_snp_policy_rejects_mismatched_real_report_fields() {
        let report_data = sev_snp_session_report_data(&hh());
        let id_key_digest = [0x11; 48];
        let author_key_digest = [0x22; 48];
        let tcb = SevSnpTcb {
            boot_loader: 4,
            tee: 4,
            snp: 4,
            microcode: 4,
        };
        let fields = SevSnpReportFields {
            measurement: &[0x70; 48],
            report_data: &report_data,
            guest_policy: 0x30000,
            tcb,
            id_key_digest: &id_key_digest,
            author_key_digest: &author_key_digest,
        };
        let expected = ExpectedIdentity::SevSnp {
            measurement: vec![0x70; 48],
            guest_policy: 0x30000,
            minimum_tcb: tcb,
            id_key_digest: Some(id_key_digest.to_vec()),
            author_key_digest: Some(author_key_digest.to_vec()),
        };

        verify_sev_snp_report_fields(&fields, &expected, &sev_binding(&hh())).expect("baseline");

        let mut wrong_measurement = expected.clone();
        if let ExpectedIdentity::SevSnp { measurement, .. } = &mut wrong_measurement {
            measurement[0] ^= 0xff;
        }
        assert!(matches!(
            verify_sev_snp_report_fields(&fields, &wrong_measurement, &sev_binding(&hh())),
            Err(AttestationError::Validation(_))
        ));

        let wrong_binding = sev_binding(&(100u8..132).collect::<Vec<_>>());
        assert!(matches!(
            verify_sev_snp_report_fields(&fields, &expected, &wrong_binding),
            Err(AttestationError::Validation(_))
        ));

        let weak_policy = ExpectedIdentity::SevSnp {
            measurement: vec![0x70; 48],
            guest_policy: 0x30001,
            minimum_tcb: tcb,
            id_key_digest: Some(id_key_digest.to_vec()),
            author_key_digest: Some(author_key_digest.to_vec()),
        };
        assert!(matches!(
            verify_sev_snp_report_fields(&fields, &weak_policy, &sev_binding(&hh())),
            Err(AttestationError::Validation(_))
        ));

        let stale_tcb = ExpectedIdentity::SevSnp {
            measurement: vec![0x70; 48],
            guest_policy: 0x30000,
            minimum_tcb: SevSnpTcb {
                boot_loader: 5,
                ..tcb
            },
            id_key_digest: Some(id_key_digest.to_vec()),
            author_key_digest: Some(author_key_digest.to_vec()),
        };
        assert!(matches!(
            verify_sev_snp_report_fields(&fields, &stale_tcb, &sev_binding(&hh())),
            Err(AttestationError::Validation(_))
        ));

        let bad_digest = ExpectedIdentity::SevSnp {
            measurement: vec![0x70; 48],
            guest_policy: 0x30000,
            minimum_tcb: tcb,
            id_key_digest: Some(vec![0xff; 48]),
            author_key_digest: Some(author_key_digest.to_vec()),
        };
        assert!(matches!(
            verify_sev_snp_report_fields(&fields, &bad_digest, &sev_binding(&hh())),
            Err(AttestationError::Validation(_))
        ));
    }

    #[test]
    #[ignore = "requires local SEV-SNP report/certificate fixtures; see docs/sev-snp-verifier.md"]
    fn real_sev_snp_verifier_accepts_local_fixture() {
        let report = std::fs::read(required_env("ENCLAVIA_SEV_SNP_REPORT"))
            .expect("read ENCLAVIA_SEV_SNP_REPORT");
        let ark =
            std::fs::read(required_env("ENCLAVIA_SEV_SNP_ARK")).expect("read ENCLAVIA_SEV_SNP_ARK");
        let ask =
            std::fs::read(required_env("ENCLAVIA_SEV_SNP_ASK")).expect("read ENCLAVIA_SEV_SNP_ASK");
        let vcek = std::fs::read(required_env("ENCLAVIA_SEV_SNP_VCEK"))
            .expect("read ENCLAVIA_SEV_SNP_VCEK");
        let handshake_hash = decode_hex_env("ENCLAVIA_SEV_SNP_HANDSHAKE_HASH_HEX");
        let measurement = decode_hex_env("ENCLAVIA_SEV_SNP_MEASUREMENT_HEX");
        let guest_policy = parse_u64_env("ENCLAVIA_SEV_SNP_GUEST_POLICY");
        let minimum_tcb = parse_tcb_env("ENCLAVIA_SEV_SNP_MIN_TCB");

        let verified = SevSnpVerifier::new()
            .verify(
                &Evidence::SevSnp {
                    report,
                    cert_chain: SevSnpCertChain { ark, ask, vcek },
                },
                &ExpectedIdentity::SevSnp {
                    measurement,
                    guest_policy,
                    minimum_tcb,
                    id_key_digest: optional_hex_env("ENCLAVIA_SEV_SNP_ID_KEY_DIGEST_HEX"),
                    author_key_digest: optional_hex_env("ENCLAVIA_SEV_SNP_AUTHOR_KEY_DIGEST_HEX"),
                },
                &sev_binding(&handshake_hash),
            )
            .expect("verify fixture");

        assert!(matches!(verified, VerifiedIdentity::SevSnp { .. }));
    }

    #[test]
    fn verify_and_extract_returns_doc_identity_in_debug_mode() {
        let fake = test_utils::FakeAttestation::with_seed(0x11, hh());
        let bytes = fake.encode();

        let identity = verify_and_extract(&bytes, &hh(), true).expect("verify");
        assert_eq!(identity.pcrs.pcr0, fake.pcr0);
        assert_eq!(identity.pcrs.pcr1, fake.pcr1);
        assert_eq!(identity.pcrs.pcr2, fake.pcr2);
        assert_eq!(identity.control_pubkey, fake.control_pubkey);
    }

    #[test]
    fn extract_own_pcrs_returns_doc_pcrs_without_nonce_or_chain() {
        // A document the node "just got from its own /dev/nsm" (here a
        // FakeAttestation fixture). extract_own_pcrs must return its PCR0/1/2
        // verbatim with no nonce/cert-chain check, so the node can derive its
        // own self-PCR digest regardless of the throwaway/self-signed key.
        let fake = test_utils::FakeAttestation::with_seed(0x5a, hh());
        let bytes = fake.encode();

        let pcrs = extract_own_pcrs(&bytes).expect("extract own pcrs");
        assert_eq!(pcrs.pcr0, fake.pcr0);
        assert_eq!(pcrs.pcr1, fake.pcr1);
        assert_eq!(pcrs.pcr2, fake.pcr2);

        // The digest matches what verify_and_extract derives for the same doc,
        // i.e. it is the SAME identity a peer would compute, just without the
        // verification a peer document requires.
        let verified = verify_and_extract(&bytes, &hh(), true).expect("verify");
        assert_eq!(pcrs.digest(), verified.pcrs.digest());
    }

    #[test]
    fn extract_own_pcrs_ignores_the_nonce_entirely() {
        // Unlike verify_and_extract, extract_own_pcrs takes no handshake hash
        // and never inspects the nonce: a doc minted with one nonce still
        // yields its PCRs. (The node mints the request itself with an arbitrary
        // nonce; there is no session to bind to.)
        let fake = test_utils::FakeAttestation::with_seed(0x77, vec![0xde; 32]);
        let pcrs = extract_own_pcrs(&fake.encode()).expect("extract own pcrs");
        assert_eq!(pcrs.pcr0, fake.pcr0);
    }

    #[test]
    fn extract_own_pcrs_rejects_garbage_bytes() {
        let err = extract_own_pcrs(b"not a cose document").unwrap_err();
        assert!(
            matches!(err, AttestationError::Validation(_)),
            "expected Validation, got {err:?}"
        );
    }

    #[test]
    fn verify_control_nonce_attestation_returns_attested_nonce() {
        let nonce = [0xab; 32];
        let fake = test_utils::FakeControlNonceAttestation::with_seed(0x21, hh(), nonce);
        let expected = Pcrs {
            pcr0: fake.pcr0.clone(),
            pcr1: fake.pcr1.clone(),
            pcr2: fake.pcr2.clone(),
        };

        let got = verify_control_nonce_attestation(&fake.encode(), &hh(), &expected, true)
            .expect("verify");
        assert_eq!(got, nonce);
    }

    #[test]
    fn verify_control_nonce_attestation_rejects_wrong_pcrs() {
        let fake = test_utils::FakeControlNonceAttestation::with_seed(0x21, hh(), [0xab; 32]);
        let wrong = Pcrs {
            pcr0: vec![0xff; 48],
            pcr1: fake.pcr1.clone(),
            pcr2: fake.pcr2.clone(),
        };

        let err =
            verify_control_nonce_attestation(&fake.encode(), &hh(), &wrong, true).unwrap_err();
        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn verify_control_nonce_attestation_rejects_wrong_handshake_hash() {
        let fake = test_utils::FakeControlNonceAttestation::with_seed(0x21, hh(), [0xab; 32]);
        let expected = Pcrs {
            pcr0: fake.pcr0.clone(),
            pcr1: fake.pcr1.clone(),
            pcr2: fake.pcr2.clone(),
        };
        let other_hh: Vec<u8> = (100u8..132).collect();

        let err = verify_control_nonce_attestation(&fake.encode(), &other_hh, &expected, true)
            .unwrap_err();
        assert!(matches!(err, AttestationError::Validation(_)), "{err}");
    }

    #[test]
    fn verify_control_nonce_attestation_rejects_non_32_byte_user_data() {
        let mut fake = test_utils::FakeControlNonceAttestation::with_seed(0x21, hh(), [0xab; 32]);
        fake.control_nonce = vec![0xab; 16]; // wrong length
        let expected = Pcrs {
            pcr0: fake.pcr0.clone(),
            pcr1: fake.pcr1.clone(),
            pcr2: fake.pcr2.clone(),
        };

        let err =
            verify_control_nonce_attestation(&fake.encode(), &hh(), &expected, true).unwrap_err();
        assert!(
            matches!(err, AttestationError::InvalidControlNonce),
            "{err}"
        );
    }

    #[test]
    fn verify_and_extract_rejects_doc_without_user_data() {
        // Build a doc with `user_data: None` by constructing it directly,
        // since `FakeAttestation::encode` always populates user_data.
        use aws_nitro_enclaves_nsm_api::api::{AttestationDoc, Digest};
        use ciborium::value::Value as CborValue;
        use std::collections::BTreeMap;

        let mut pcrs = BTreeMap::new();
        pcrs.insert(0usize, vec![0x11u8; 48]);
        pcrs.insert(1usize, vec![0x12u8; 48]);
        pcrs.insert(2usize, vec![0x13u8; 48]);
        pcrs.insert(8usize, vec![0u8; 48]);

        let doc = AttestationDoc::new(
            "test-module".to_string(),
            Digest::SHA384,
            0,
            pcrs,
            vec![0u8; 64],
            vec![vec![0u8; 64]],
            None, // user_data missing — the case under test.
            Some(hh()),
            None,
        );

        let mut payload = Vec::new();
        ciborium::into_writer(&doc, &mut payload).unwrap();
        let cose = CborValue::Array(vec![
            CborValue::Bytes(vec![0xa0]),
            CborValue::Map(Vec::new()),
            CborValue::Bytes(payload),
            CborValue::Bytes(vec![0u8; 96]),
        ]);
        let mut bytes = Vec::new();
        ciborium::into_writer(&cose, &mut bytes).unwrap();

        let err = verify_and_extract(&bytes, &hh(), true).unwrap_err();
        assert!(
            matches!(err, AttestationError::InvalidControlPubkey),
            "expected InvalidControlPubkey, got {err:?}"
        );
    }

    #[test]
    fn verify_and_extract_rejects_doc_with_wrong_size_user_data() {
        let mut fake = test_utils::FakeAttestation::with_seed(0x22, hh());
        // Override user_data via the `control_pubkey` field by encoding
        // a longer payload — done by reaching directly into the struct
        // and re-encoding manually. Easier: build the doc inline with a
        // 16-byte user_data.
        use aws_nitro_enclaves_nsm_api::api::{AttestationDoc, Digest};
        use ciborium::value::Value as CborValue;
        use std::collections::BTreeMap;
        let _ = &mut fake;

        let mut pcrs = BTreeMap::new();
        pcrs.insert(0usize, vec![0x22u8; 48]);
        pcrs.insert(1usize, vec![0x23u8; 48]);
        pcrs.insert(2usize, vec![0x24u8; 48]);
        pcrs.insert(8usize, vec![0u8; 48]);

        let doc = AttestationDoc::new(
            "test-module".to_string(),
            Digest::SHA384,
            0,
            pcrs,
            vec![0u8; 64],
            vec![vec![0u8; 64]],
            Some(vec![0u8; 16]), // 16 bytes is the wrong size.
            Some(hh()),
            None,
        );

        let mut payload = Vec::new();
        ciborium::into_writer(&doc, &mut payload).unwrap();
        let cose = CborValue::Array(vec![
            CborValue::Bytes(vec![0xa0]),
            CborValue::Map(Vec::new()),
            CborValue::Bytes(payload),
            CborValue::Bytes(vec![0u8; 96]),
        ]);
        let mut bytes = Vec::new();
        ciborium::into_writer(&cose, &mut bytes).unwrap();

        let err = verify_and_extract(&bytes, &hh(), true).unwrap_err();
        assert!(
            matches!(err, AttestationError::InvalidControlPubkey),
            "expected InvalidControlPubkey, got {err:?}"
        );
    }

    /// The expected-PCR triple matching `FakeAttestation::with_seed(seed)`.
    fn seed_pcrs(seed: u8) -> Pcrs {
        Pcrs {
            pcr0: vec![seed; 48],
            pcr1: vec![seed.wrapping_add(1); 48],
            pcr2: vec![seed.wrapping_add(2); 48],
        }
    }

    fn required_env(name: &str) -> String {
        std::env::var(name).unwrap_or_else(|_| panic!("{name} is required"))
    }

    fn decode_hex_env(name: &str) -> Vec<u8> {
        let value = required_env(name);
        hex::decode(value.strip_prefix("0x").unwrap_or(&value))
            .unwrap_or_else(|e| panic!("{name} must be hex: {e}"))
    }

    fn optional_hex_env(name: &str) -> Option<Vec<u8>> {
        std::env::var(name).ok().map(|value| {
            hex::decode(value.strip_prefix("0x").unwrap_or(&value))
                .unwrap_or_else(|e| panic!("{name} must be hex: {e}"))
        })
    }

    fn parse_u64_env(name: &str) -> u64 {
        let value = required_env(name);
        if let Some(hex) = value.strip_prefix("0x") {
            u64::from_str_radix(hex, 16).unwrap_or_else(|e| panic!("{name} must be u64: {e}"))
        } else {
            value
                .parse()
                .unwrap_or_else(|e| panic!("{name} must be u64: {e}"))
        }
    }

    fn parse_tcb_env(name: &str) -> SevSnpTcb {
        let value = required_env(name);
        let parts: Vec<u8> = value
            .split(',')
            .map(|part| {
                part.parse()
                    .unwrap_or_else(|e| panic!("{name} has invalid TCB component: {e}"))
            })
            .collect();
        assert_eq!(
            parts.len(),
            4,
            "{name} must be boot_loader,tee,snp,microcode"
        );
        SevSnpTcb {
            boot_loader: parts[0],
            tee: parts[1],
            snp: parts[2],
            microcode: parts[3],
        }
    }

    #[test]
    fn verify_and_extract_pcrs_returns_doc_pcrs_in_debug_mode() {
        let fake = test_utils::FakeAttestation::with_seed(0x66, hh());
        let pcrs = verify_and_extract_pcrs(&fake.encode(), &hh(), &[seed_pcrs(0x66)], true)
            .expect("verify");
        assert_eq!(pcrs.pcr0, fake.pcr0);
        assert_eq!(pcrs.pcr1, fake.pcr1);
        assert_eq!(pcrs.pcr2, fake.pcr2);
    }

    #[test]
    fn verify_and_extract_pcrs_rejects_unexpected_pcrs() {
        let fake = test_utils::FakeAttestation::with_seed(0x66, hh());
        let err =
            verify_and_extract_pcrs(&fake.encode(), &hh(), &[seed_pcrs(0x99)], true).unwrap_err();
        assert!(
            matches!(err, AttestationError::PcrsNotExpected),
            "expected PcrsNotExpected, got {err:?}"
        );
        // An empty expected set admits nothing.
        let err = verify_and_extract_pcrs(&fake.encode(), &hh(), &[], true).unwrap_err();
        assert!(
            matches!(err, AttestationError::PcrsNotExpected),
            "expected PcrsNotExpected, got {err:?}"
        );
    }

    #[test]
    fn verify_and_extract_pcrs_rejects_wrong_handshake_hash() {
        let fake = test_utils::FakeAttestation::with_seed(0x67, hh());
        let wrong: Vec<u8> = vec![0xab; 32];
        let err =
            verify_and_extract_pcrs(&fake.encode(), &wrong, &[seed_pcrs(0x67)], true).unwrap_err();
        assert!(
            matches!(err, AttestationError::Validation(_)),
            "expected Validation, got {err:?}"
        );
    }

    #[test]
    fn verify_and_extract_pcrs_rejects_garbage_bytes() {
        let err = verify_and_extract_pcrs(b"not a cose document", &hh(), &[seed_pcrs(0x66)], true)
            .unwrap_err();
        assert!(
            matches!(err, AttestationError::Validation(_)),
            "expected Validation, got {err:?}"
        );
    }

    #[test]
    fn verify_and_extract_pcrs_accepts_doc_without_user_data() {
        // The server side of the customer protocol carries no control
        // pubkey, so the doc may legitimately omit user_data (a real
        // /dev/nsm request with user_data = None). Build one inline,
        // since FakeAttestation always populates user_data.
        use aws_nitro_enclaves_nsm_api::api::{AttestationDoc, Digest};
        use ciborium::value::Value as CborValue;
        use std::collections::BTreeMap;

        let mut pcrs = BTreeMap::new();
        pcrs.insert(0usize, vec![0x68u8; 48]);
        pcrs.insert(1usize, vec![0x69u8; 48]);
        pcrs.insert(2usize, vec![0x6au8; 48]);
        pcrs.insert(8usize, vec![0u8; 48]);

        let doc = AttestationDoc::new(
            "test-module".to_string(),
            Digest::SHA384,
            0,
            pcrs,
            vec![0u8; 64],
            vec![vec![0u8; 64]],
            None, // no user_data: must still verify.
            Some(hh()),
            None,
        );

        let mut payload = Vec::new();
        ciborium::into_writer(&doc, &mut payload).unwrap();
        let cose = CborValue::Array(vec![
            CborValue::Bytes(vec![0xa0]),
            CborValue::Map(Vec::new()),
            CborValue::Bytes(payload),
            CborValue::Bytes(vec![0u8; 96]),
        ]);
        let mut bytes = Vec::new();
        ciborium::into_writer(&cose, &mut bytes).unwrap();

        let pcrs =
            verify_and_extract_pcrs(&bytes, &hh(), &[seed_pcrs(0x68)], true).expect("verify");
        assert_eq!(pcrs.pcr0, vec![0x68u8; 48]);
    }

    #[test]
    fn verify_against_accepts_matching_pcrs_in_debug_mode() {
        let fake = test_utils::FakeAttestation::with_seed(0x22, hh());
        let bytes = fake.encode();
        let expected = Pcrs {
            pcr0: fake.pcr0.clone(),
            pcr1: fake.pcr1.clone(),
            pcr2: fake.pcr2.clone(),
        };
        verify_against(&bytes, &hh(), &expected, true).expect("verify");
    }

    #[test]
    fn verify_against_rejects_mismatched_pcrs() {
        let fake = test_utils::FakeAttestation::with_seed(0x33, hh());
        let bytes = fake.encode();
        let expected = Pcrs {
            pcr0: vec![0xff; 48],
            pcr1: fake.pcr1.clone(),
            pcr2: fake.pcr2.clone(),
        };
        let err = verify_against(&bytes, &hh(), &expected, true).unwrap_err();
        assert!(
            matches!(err, AttestationError::Validation(_)),
            "expected Validation, got {err:?}"
        );
    }

    #[test]
    fn verify_rejects_wrong_handshake_hash() {
        let fake = test_utils::FakeAttestation::with_seed(0x44, hh());
        let bytes = fake.encode();
        let wrong: Vec<u8> = vec![0xab; 32];
        let err = verify_and_extract(&bytes, &wrong, true).unwrap_err();
        assert!(
            matches!(err, AttestationError::Validation(_)),
            "expected Validation, got {err:?}"
        );
    }

    #[test]
    fn digest_is_sha256_of_concatenated_pcrs() {
        let pcrs = Pcrs {
            pcr0: vec![0x01; 48],
            pcr1: vec![0x02; 48],
            pcr2: vec![0x03; 48],
        };
        let mut hasher = Sha256::new();
        hasher.update(&pcrs.pcr0);
        hasher.update(&pcrs.pcr1);
        hasher.update(&pcrs.pcr2);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(pcrs.digest(), expected);
    }

    fn pcrs_from_seed(seed: u8) -> Pcrs {
        Pcrs {
            pcr0: vec![seed; 48],
            pcr1: vec![seed.wrapping_add(1); 48],
            pcr2: vec![seed.wrapping_add(2); 48],
        }
    }

    #[test]
    fn verify_chain_attestation_accepts_well_formed_link_in_debug_mode() {
        let payload = b"chain-link-payload-canary".to_vec();
        let fake = test_utils::FakeChainAttestation::for_payload(0x33, &payload);
        let bytes = fake.encode();
        let expected_pcrs = pcrs_from_seed(0x33);

        verify_chain_attestation(&bytes, &payload, &expected_pcrs, true)
            .expect("valid chain attestation must pass");
    }

    #[test]
    fn verify_chain_attestation_rejects_mismatched_payload_binding() {
        let payload = b"chain-link-payload-canary".to_vec();
        let fake = test_utils::FakeChainAttestation::for_payload(0x44, &payload);
        let bytes = fake.encode();
        let expected_pcrs = pcrs_from_seed(0x44);

        // Same attestation, different payload — user_data binds to the
        // original, so the verifier must reject the substitution.
        let err = verify_chain_attestation(&bytes, b"DIFFERENT", &expected_pcrs, true)
            .expect_err("payload swap must fail the binding check");
        assert!(
            matches!(err, AttestationError::PayloadBindingMismatch),
            "expected PayloadBindingMismatch, got {err:?}"
        );
    }

    #[test]
    fn verify_chain_attestation_rejects_pcr_mismatch() {
        let payload = b"chain-link-payload-canary".to_vec();
        let fake = test_utils::FakeChainAttestation::for_payload(0x55, &payload);
        let bytes = fake.encode();
        // Wrong expected PCRs — the caller's recorded PCRs disagree with
        // what the doc carries. Verifier must reject.
        let mismatched_pcrs = pcrs_from_seed(0x99);

        let err = verify_chain_attestation(&bytes, &payload, &mismatched_pcrs, true)
            .expect_err("PCR mismatch must fail");
        assert!(
            matches!(err, AttestationError::Validation(_)),
            "expected Validation error, got {err:?}"
        );
    }

    #[test]
    fn verify_chain_attestation_rejects_doc_without_user_data() {
        use aws_nitro_enclaves_nsm_api::api::{AttestationDoc, Digest};
        use ciborium::value::Value as CborValue;
        use std::collections::BTreeMap;

        let payload = b"any-payload".to_vec();
        let pcrs = pcrs_from_seed(0x77);

        let mut pcr_map = BTreeMap::new();
        pcr_map.insert(0usize, pcrs.pcr0.clone());
        pcr_map.insert(1usize, pcrs.pcr1.clone());
        pcr_map.insert(2usize, pcrs.pcr2.clone());
        pcr_map.insert(8usize, vec![0u8; 48]);

        let doc = AttestationDoc::new(
            "test-module".to_string(),
            Digest::SHA384,
            0,
            pcr_map,
            vec![0u8; 64],
            vec![vec![0u8; 64]],
            None, // user_data missing — the case under test.
            Some(vec![0u8; 32]),
            None,
        );

        let mut doc_bytes = Vec::new();
        ciborium::into_writer(&doc, &mut doc_bytes).unwrap();
        let cose = CborValue::Array(vec![
            CborValue::Bytes(vec![0xa0]),
            CborValue::Map(Vec::new()),
            CborValue::Bytes(doc_bytes),
            CborValue::Bytes(vec![0u8; 96]),
        ]);
        let mut bytes = Vec::new();
        ciborium::into_writer(&cose, &mut bytes).unwrap();

        let err = verify_chain_attestation(&bytes, &payload, &pcrs, true)
            .expect_err("missing user_data must be rejected");
        assert!(
            matches!(err, AttestationError::PayloadBindingMismatch),
            "expected PayloadBindingMismatch, got {err:?}"
        );
    }
}

#[cfg(test)]
mod non_upgradable_control_key_tests {
    use super::{CONTROL_PUBKEY_LEN, NON_UPGRADABLE_CONTROL_KEY, NON_UPGRADABLE_CONTROL_KEY_DST};
    use sha2::{Digest, Sha256};

    /// Re-run the try-and-increment derivation the baked constant came
    /// from: hash the DST with a 1-byte counter to a candidate
    /// x-coordinate and take the first that decompresses to a valid
    /// P-256 point. Test-only; the production value is the
    /// [`NON_UPGRADABLE_CONTROL_KEY`] constant, this just proves the
    /// constant equals its construction so the literal cannot drift.
    fn derive_non_upgradable_control_key() -> [u8; CONTROL_PUBKEY_LEN] {
        use p256::EncodedPoint;
        use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};

        for counter in 0u16..=255 {
            let mut hasher = Sha256::new();
            hasher.update(NON_UPGRADABLE_CONTROL_KEY_DST);
            hasher.update([counter as u8]);
            let x = hasher.finalize();
            let mut compressed = [0u8; 33];
            compressed[0] = 0x02; // even-y compressed SEC1
            compressed[1..].copy_from_slice(&x);
            let Ok(encoded) = EncodedPoint::from_bytes(compressed) else {
                continue;
            };
            let maybe_point = p256::AffinePoint::from_encoded_point(&encoded);
            if maybe_point.is_some().into() {
                let uncompressed = maybe_point.unwrap().to_encoded_point(false);
                let mut out = [0u8; CONTROL_PUBKEY_LEN];
                out.copy_from_slice(uncompressed.as_bytes());
                return out;
            }
        }
        panic!("no valid P-256 point found deriving the non-upgradable control key");
    }

    /// The baked constant must equal the live derivation. This is the
    /// audit anchor: a change to the DST or the derivation that is not
    /// mirrored into the constant trips here, forcing a deliberate
    /// review (changing the value would orphan every already-pinned
    /// non-upgradable enclave).
    #[test]
    fn constant_matches_derivation() {
        assert_eq!(
            NON_UPGRADABLE_CONTROL_KEY,
            derive_non_upgradable_control_key(),
            "baked non-upgradable control key drifted from its DST derivation"
        );
    }

    #[test]
    fn is_uncompressed_sec1_shape() {
        assert_eq!(NON_UPGRADABLE_CONTROL_KEY.len(), CONTROL_PUBKEY_LEN);
        assert_eq!(NON_UPGRADABLE_CONTROL_KEY[0], 0x04);
    }

    /// It must parse as a real P-256 verifying key, so `Register` and the
    /// `verify_transition_link` decode step accept it (the un-signability
    /// bites at the signature check, not at decode: a Transition cannot
    /// be rejected merely because the key looks malformed, it must be a
    /// well-formed key that simply no signature verifies against).
    #[test]
    fn parses_as_a_valid_verifying_key() {
        p256::ecdsa::VerifyingKey::from_sec1_bytes(NON_UPGRADABLE_CONTROL_KEY.as_slice())
            .expect("canonical non-upgradable control key must be a valid P-256 point");
    }
}
