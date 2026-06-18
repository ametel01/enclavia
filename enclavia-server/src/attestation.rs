#[cfg(any(feature = "sev-snp", test, feature = "test-utils"))]
use enclavia_protocol::attestation::SEV_SNP_SESSION_BINDING_DOMAIN;
#[cfg(feature = "sev-snp")]
use enclavia_protocol::attestation::SevSnpCertChain;
#[cfg(any(test, feature = "test-utils"))]
use enclavia_protocol::attestation::SevSnpTcb;
#[cfg(any(all(feature = "sev-snp", target_os = "linux"), test))]
use enclavia_protocol::attestation::sev_snp_session_report_data;
use enclavia_protocol::attestation::{
    AttestationBinding, Evidence, NITRO_NSM_HANDSHAKE_BINDING_DOMAIN,
};
#[cfg(any(
    all(feature = "sev-snp", target_os = "linux"),
    test,
    feature = "test-utils"
))]
use enclavia_protocol::encode_attestation_evidence_envelope;

/// RAII guard that ensures `nsm_exit(fd)` is called when dropped.
struct NsmGuard(i32);

impl Drop for NsmGuard {
    fn drop(&mut self) {
        aws_nitro_enclaves_nsm_api::driver::nsm_exit(self.0);
    }
}

/// Local evidence-generation request shared by TEE attestation providers.
pub struct AttestationRequest<'a> {
    /// Versioned, domain-separated bytes to bind into the TEE report.
    pub binding: &'a AttestationBinding,
    /// Extra caller bytes for substrates that have a separate attestation
    /// payload slot. Nitro maps this to NSM `user_data`; SEV-SNP has no
    /// equivalent report field and ignores it.
    pub user_data: &'a [u8],
}

/// Produces local attestation evidence from the current enclave/guest.
pub trait AttestationProvider {
    /// Return typed evidence for the selected TEE backend.
    fn evidence(
        &self,
        request: AttestationRequest<'_>,
    ) -> Result<Evidence, AttestationProviderError>;
}

/// Errors while producing local attestation evidence.
#[derive(Debug, thiserror::Error)]
pub enum AttestationProviderError {
    /// Runtime attestation backend selection is invalid for this build.
    #[error("attestation provider configuration failed: {0}")]
    Configuration(String),
    /// The evidence envelope could not be encoded for the wire.
    #[cfg(any(
        all(feature = "sev-snp", target_os = "linux"),
        test,
        feature = "test-utils"
    ))]
    #[error("attestation evidence envelope encoding failed: {0}")]
    Encoding(String),
    /// The caller passed a binding domain that this provider does not support.
    #[error("attestation binding domain `{actual}` does not match expected `{expected}`")]
    WrongBindingDomain { actual: String, expected: String },
    /// The Nitro NSM driver failed or returned an unexpected response.
    #[error("Nitro NSM attestation failed: {0}")]
    Nitro(String),
    /// The SEV-SNP guest driver failed or returned unusable evidence.
    #[cfg(feature = "sev-snp")]
    #[error("SEV-SNP guest attestation failed: {0}")]
    SevSnp(String),
}

/// Server attestation backend selected for runtime `RequestAttestation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeAttestationBackend {
    /// Existing compatibility mode: return raw Nitro NSM bytes.
    Nitro,
    /// Return a versioned evidence envelope with real `/dev/sev-guest` output.
    #[cfg(feature = "sev-snp")]
    SevSnp,
    /// Return a versioned evidence envelope with deterministic fake SEV-SNP
    /// evidence for local demo/test runs.
    #[cfg(any(test, feature = "test-utils"))]
    FakeSevSnp { measurement: Vec<u8> },
}

impl RuntimeAttestationBackend {
    /// Parse the backend name used by `ENCLAVIA_ATTESTATION_BACKEND`.
    pub fn parse(name: &str) -> Result<Self, AttestationProviderError> {
        match name {
            "nitro" => Ok(Self::Nitro),
            #[cfg(feature = "sev-snp")]
            "sev-snp" => Ok(Self::SevSnp),
            #[cfg(not(feature = "sev-snp"))]
            "sev-snp" => Err(AttestationProviderError::Configuration(
                "`sev-snp` backend requires building enclavia-server with --features sev-snp"
                    .into(),
            )),
            #[cfg(any(test, feature = "test-utils"))]
            "fake-sev-snp" => Ok(Self::FakeSevSnp {
                measurement: fake_sev_snp_measurement_from_env()?,
            }),
            #[cfg(not(any(test, feature = "test-utils")))]
            "fake-sev-snp" => Err(AttestationProviderError::Configuration(
                "`fake-sev-snp` backend requires --features test-utils".into(),
            )),
            other => Err(AttestationProviderError::Configuration(format!(
                "unknown backend `{other}`; expected nitro, sev-snp, or fake-sev-snp"
            ))),
        }
    }

    /// Parse `ENCLAVIA_ATTESTATION_BACKEND`, defaulting to Nitro compatibility.
    pub fn from_env() -> Result<Self, AttestationProviderError> {
        let value =
            std::env::var("ENCLAVIA_ATTESTATION_BACKEND").unwrap_or_else(|_| "nitro".to_string());
        Self::parse(value.as_str())
    }

    /// Stable label for logs and docs.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Nitro => "nitro",
            #[cfg(feature = "sev-snp")]
            Self::SevSnp => "sev-snp",
            #[cfg(any(test, feature = "test-utils"))]
            Self::FakeSevSnp { .. } => "fake-sev-snp",
        }
    }
}

/// Production Nitro provider backed by `/dev/nsm`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NitroNsmProvider;

impl AttestationProvider for NitroNsmProvider {
    fn evidence(
        &self,
        request: AttestationRequest<'_>,
    ) -> Result<Evidence, AttestationProviderError> {
        ensure_binding_domain(request.binding, NITRO_NSM_HANDSHAKE_BINDING_DOMAIN)?;
        Ok(Evidence::NitroNsm {
            document: request_nsm_attestation(&request.binding.material, request.user_data)?,
        })
    }
}

/// Production SEV-SNP provider backed by `/dev/sev-guest`.
#[cfg(all(feature = "sev-snp", target_os = "linux"))]
#[derive(Debug, Clone, Copy)]
pub struct SevSnpGuestProvider {
    message_version: Option<u32>,
    vmpl: Option<u32>,
}

#[cfg(all(feature = "sev-snp", target_os = "linux"))]
impl Default for SevSnpGuestProvider {
    fn default() -> Self {
        Self {
            message_version: Some(1),
            vmpl: Some(1),
        }
    }
}

#[cfg(all(feature = "sev-snp", target_os = "linux"))]
impl SevSnpGuestProvider {
    /// Build a provider using SNP guest message version 1 and VMPL 1.
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(all(feature = "sev-snp", target_os = "linux"))]
impl AttestationProvider for SevSnpGuestProvider {
    fn evidence(
        &self,
        request: AttestationRequest<'_>,
    ) -> Result<Evidence, AttestationProviderError> {
        let report_data = sev_snp_report_data_for_binding(request.binding)?;
        let mut firmware = sev::firmware::guest::Firmware::open()
            .map_err(|e| AttestationProviderError::SevSnp(format!("open /dev/sev-guest: {e}")))?;
        let (report, certs) = firmware
            .get_ext_report(self.message_version, Some(report_data), self.vmpl)
            .map_err(|e| AttestationProviderError::SevSnp(format!("get_ext_report: {e}")))?;
        let cert_chain = certs
            .ok_or_else(|| {
                AttestationProviderError::SevSnp(
                    "extended report did not include certificate material".into(),
                )
            })
            .and_then(sev_snp_cert_chain_from_table)?;
        Ok(Evidence::SevSnp { report, cert_chain })
    }
}

/// Test/debug SEV-SNP provider backed by protocol fake evidence.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone)]
pub struct FakeSevSnpProvider {
    measurement: Vec<u8>,
    guest_policy: u64,
    tcb: SevSnpTcb,
}

#[cfg(any(test, feature = "test-utils"))]
impl FakeSevSnpProvider {
    /// Build fake SEV-SNP evidence with stable placeholder policy fields.
    pub fn new(measurement: Vec<u8>) -> Self {
        Self {
            measurement,
            guest_policy: 0x30000,
            tcb: SevSnpTcb {
                boot_loader: 3,
                tee: 3,
                snp: 3,
                microcode: 3,
            },
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl AttestationProvider for FakeSevSnpProvider {
    fn evidence(
        &self,
        request: AttestationRequest<'_>,
    ) -> Result<Evidence, AttestationProviderError> {
        ensure_binding_domain(request.binding, SEV_SNP_SESSION_BINDING_DOMAIN)?;
        let mut fake = enclavia_protocol::attestation::test_utils::FakeSevSnpEvidence::for_session(
            self.measurement.clone(),
            &request.binding.material,
        );
        fake.guest_policy = self.guest_policy;
        fake.tcb = self.tcb;
        Ok(fake.evidence())
    }
}

pub fn get_attestation_with_data(
    handshake_hash: &[u8],
    user_data: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    get_attestation_for_backend(&RuntimeAttestationBackend::Nitro, handshake_hash, user_data)
        .map_err(Into::into)
}

/// Build the runtime attestation response payload for the selected backend.
///
/// Nitro intentionally preserves the legacy wire shape by returning raw NSM
/// document bytes. SEV-SNP backends return the versioned evidence envelope
/// already understood by the SDK.
pub fn get_attestation_for_backend(
    backend: &RuntimeAttestationBackend,
    handshake_hash: &[u8],
    user_data: &[u8],
) -> Result<Vec<u8>, AttestationProviderError> {
    match backend {
        RuntimeAttestationBackend::Nitro => {
            get_nitro_attestation_with_data(handshake_hash, user_data)
        }
        #[cfg(feature = "sev-snp")]
        RuntimeAttestationBackend::SevSnp => {
            get_sev_snp_attestation_with_data(handshake_hash, user_data)
        }
        #[cfg(any(test, feature = "test-utils"))]
        RuntimeAttestationBackend::FakeSevSnp { measurement } => {
            get_fake_sev_snp_attestation_with_data(measurement.clone(), handshake_hash, user_data)
        }
    }
}

fn get_nitro_attestation_with_data(
    handshake_hash: &[u8],
    user_data: &[u8],
) -> Result<Vec<u8>, AttestationProviderError> {
    let binding = AttestationBinding::new(NITRO_NSM_HANDSHAKE_BINDING_DOMAIN, handshake_hash);
    match NitroNsmProvider.evidence(AttestationRequest {
        binding: &binding,
        user_data,
    })? {
        Evidence::NitroNsm { document } => Ok(document),
        Evidence::SevSnp { .. } => Err(AttestationProviderError::Nitro(
            "Nitro provider returned SEV-SNP evidence".into(),
        )),
    }
}

#[cfg(all(feature = "sev-snp", target_os = "linux"))]
fn get_sev_snp_attestation_with_data(
    handshake_hash: &[u8],
    user_data: &[u8],
) -> Result<Vec<u8>, AttestationProviderError> {
    let binding = AttestationBinding::new(SEV_SNP_SESSION_BINDING_DOMAIN, handshake_hash);
    let evidence = SevSnpGuestProvider::new().evidence(AttestationRequest {
        binding: &binding,
        user_data,
    })?;
    encode_runtime_evidence(evidence)
}

#[cfg(all(feature = "sev-snp", not(target_os = "linux")))]
fn get_sev_snp_attestation_with_data(
    _handshake_hash: &[u8],
    _user_data: &[u8],
) -> Result<Vec<u8>, AttestationProviderError> {
    Err(AttestationProviderError::SevSnp(
        "`sev-snp` backend requires a Linux SEV-SNP guest with /dev/sev-guest".into(),
    ))
}

#[cfg(any(test, feature = "test-utils"))]
fn get_fake_sev_snp_attestation_with_data(
    measurement: Vec<u8>,
    handshake_hash: &[u8],
    user_data: &[u8],
) -> Result<Vec<u8>, AttestationProviderError> {
    let binding = AttestationBinding::new(SEV_SNP_SESSION_BINDING_DOMAIN, handshake_hash);
    let evidence = FakeSevSnpProvider::new(measurement).evidence(AttestationRequest {
        binding: &binding,
        user_data,
    })?;
    encode_runtime_evidence(evidence)
}

#[cfg(any(
    all(feature = "sev-snp", target_os = "linux"),
    test,
    feature = "test-utils"
))]
fn encode_runtime_evidence(evidence: Evidence) -> Result<Vec<u8>, AttestationProviderError> {
    encode_attestation_evidence_envelope(evidence)
        .map_err(|e| AttestationProviderError::Encoding(e.to_string()))
}

#[cfg(any(test, feature = "test-utils"))]
fn fake_sev_snp_measurement_from_env() -> Result<Vec<u8>, AttestationProviderError> {
    let value =
        std::env::var("ENCLAVIA_FAKE_SEV_SNP_MEASUREMENT_HEX").unwrap_or_else(|_| "42".repeat(48));
    let value = value.strip_prefix("0x").unwrap_or(&value);
    let measurement = hex::decode(value).map_err(|e| {
        AttestationProviderError::Configuration(format!(
            "ENCLAVIA_FAKE_SEV_SNP_MEASUREMENT_HEX is not valid hex: {e}"
        ))
    })?;
    if measurement.len() != 48 {
        return Err(AttestationProviderError::Configuration(format!(
            "ENCLAVIA_FAKE_SEV_SNP_MEASUREMENT_HEX must decode to 48 bytes, got {}",
            measurement.len()
        )));
    }
    Ok(measurement)
}

fn request_nsm_attestation(
    nonce: &[u8],
    user_data: &[u8],
) -> Result<Vec<u8>, AttestationProviderError> {
    use aws_nitro_enclaves_nsm_api::api::{Request, Response};
    use aws_nitro_enclaves_nsm_api::driver::{nsm_init, nsm_process_request};

    let fd = nsm_init();
    if fd == -1 {
        return Err(AttestationProviderError::Nitro(
            "failed to initialize NSM".into(),
        ));
    }
    let _guard = NsmGuard(fd);

    let request = Request::Attestation {
        user_data: Some(From::from(user_data.to_vec())),
        nonce: Some(From::from(nonce.to_vec())),
        public_key: None,
    };

    let response = match nsm_process_request(fd, request) {
        Response::Attestation { document } => document,
        Response::Error(error) => {
            return Err(AttestationProviderError::Nitro(format!(
                "unexpected response from NSM: {error:?}"
            )));
        }
        _ => {
            return Err(AttestationProviderError::Nitro(
                "unexpected response from NSM".into(),
            ));
        }
    };

    Ok(response)
}

fn ensure_binding_domain(
    binding: &AttestationBinding,
    expected: &'static str,
) -> Result<(), AttestationProviderError> {
    if binding.domain != expected {
        return Err(AttestationProviderError::WrongBindingDomain {
            actual: binding.domain.clone(),
            expected: expected.to_string(),
        });
    }
    Ok(())
}

/// Canonical SEV-SNP `REPORT_DATA` request bytes for local attestation.
#[cfg(any(all(feature = "sev-snp", target_os = "linux"), test))]
pub fn sev_snp_report_data_for_binding(
    binding: &AttestationBinding,
) -> Result<[u8; 64], AttestationProviderError> {
    ensure_binding_domain(binding, SEV_SNP_SESSION_BINDING_DOMAIN)?;
    Ok(sev_snp_session_report_data(&binding.material))
}

#[cfg(feature = "sev-snp")]
fn sev_snp_cert_chain_from_table(
    entries: Vec<sev::firmware::host::CertTableEntry>,
) -> Result<SevSnpCertChain, AttestationProviderError> {
    use sev::firmware::host::CertType;

    let mut ark = None;
    let mut ask = None;
    let mut vcek = None;

    for entry in entries {
        match entry.cert_type {
            CertType::ARK => ark = Some(entry.data),
            CertType::ASK => ask = Some(entry.data),
            CertType::VCEK => vcek = Some(entry.data),
            _ => {}
        }
    }

    Ok(SevSnpCertChain {
        ark: ark.ok_or_else(|| missing_sev_snp_cert("ARK"))?,
        ask: ask.ok_or_else(|| missing_sev_snp_cert("ASK"))?,
        vcek: vcek.ok_or_else(|| missing_sev_snp_cert("VCEK"))?,
    })
}

#[cfg(feature = "sev-snp")]
fn missing_sev_snp_cert(name: &str) -> AttestationProviderError {
    AttestationProviderError::SevSnp(format!(
        "extended report did not include {name} certificate"
    ))
}

/// Produce a chain-link attestation document.
///
/// `user_data` must be 32-byte `sha256(payload)`, the chain ingest verifier
/// (`verify_chain_attestation`) checks this binding. `nonce` populates the
/// document's nonce slot; the chain ingest verifier does not check it (there
/// is no Noise session at chain-link emission time), but we pass a random
/// value to avoid a deterministic placeholder.
///
/// This is a thin wrapper over `get_attestation_with_data` with clearly named
/// parameters so call sites in `handle_control` are self-documenting.
pub fn get_chain_attestation(
    user_data: &[u8; 32],
    nonce: &[u8; 32],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    get_attestation_with_data(nonce, user_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use enclavia_protocol::attestation::{
        AttestationVerifier, ExpectedIdentity, FakeSevSnpVerifier, VerifiedIdentity,
    };

    fn hh() -> Vec<u8> {
        (0u8..32).collect()
    }

    #[test]
    fn sev_snp_report_data_for_binding_uses_canonical_rule() {
        let binding = AttestationBinding::new(SEV_SNP_SESSION_BINDING_DOMAIN, hh());
        assert_eq!(
            sev_snp_report_data_for_binding(&binding).unwrap(),
            sev_snp_session_report_data(&hh())
        );
    }

    #[test]
    fn sev_snp_report_data_for_binding_rejects_wrong_domain() {
        let binding = AttestationBinding::new(NITRO_NSM_HANDSHAKE_BINDING_DOMAIN, hh());
        let err = sev_snp_report_data_for_binding(&binding).unwrap_err();
        assert!(
            matches!(err, AttestationProviderError::WrongBindingDomain { .. }),
            "{err}"
        );
    }

    #[test]
    fn nitro_provider_rejects_wrong_binding_domain_before_opening_device() {
        let binding = AttestationBinding::new(SEV_SNP_SESSION_BINDING_DOMAIN, hh());
        let err = NitroNsmProvider
            .evidence(AttestationRequest {
                binding: &binding,
                user_data: &[0u8; 32],
            })
            .unwrap_err();
        assert!(
            matches!(err, AttestationProviderError::WrongBindingDomain { .. }),
            "{err}"
        );
    }

    #[test]
    fn fake_sev_snp_provider_builds_verifiable_bound_evidence() {
        let binding = AttestationBinding::new(SEV_SNP_SESSION_BINDING_DOMAIN, hh());
        let provider = FakeSevSnpProvider::new(vec![0x51; 48]);
        let evidence = provider
            .evidence(AttestationRequest {
                binding: &binding,
                user_data: &[0u8; 32],
            })
            .expect("fake evidence");
        let expected = ExpectedIdentity::SevSnp {
            measurement: vec![0x51; 48],
            guest_policy: 0x30000,
            minimum_tcb: SevSnpTcb {
                boot_loader: 3,
                tee: 3,
                snp: 3,
                microcode: 3,
            },
            id_key_digest: None,
            author_key_digest: None,
        };

        let verified = FakeSevSnpVerifier::debug()
            .verify(&evidence, &expected, &binding)
            .expect("verify fake evidence");

        assert!(matches!(verified, VerifiedIdentity::SevSnp { .. }));
    }

    #[test]
    fn fake_sev_snp_runtime_backend_returns_evidence_envelope() {
        let measurement = vec![0x61; 48];
        let backend = RuntimeAttestationBackend::FakeSevSnp {
            measurement: measurement.clone(),
        };
        let bytes =
            get_attestation_for_backend(&backend, &hh(), &[0x10; 32]).expect("fake evidence");
        let evidence = enclavia_protocol::decode_attestation_evidence_envelope(&bytes)
            .expect("decode envelope")
            .expect("typed evidence");
        let expected = enclavia_protocol::attestation::test_utils::FakeSevSnpEvidence::for_session(
            measurement,
            &hh(),
        )
        .expected_identity();
        FakeSevSnpVerifier::debug()
            .verify(
                &evidence,
                &expected,
                &AttestationBinding::new(SEV_SNP_SESSION_BINDING_DOMAIN, hh()),
            )
            .expect("fake runtime evidence verifies");
    }

    #[test]
    fn runtime_backend_parses_nitro_name() {
        assert_eq!(
            RuntimeAttestationBackend::parse("nitro").unwrap(),
            RuntimeAttestationBackend::Nitro
        );
    }

    #[cfg(all(feature = "sev-snp", target_os = "linux"))]
    #[test]
    #[ignore = "requires /dev/sev-guest in an SEV-SNP guest"]
    fn real_sev_snp_provider_fetches_report_when_device_exists() {
        let binding = AttestationBinding::new(SEV_SNP_SESSION_BINDING_DOMAIN, hh());
        let evidence = SevSnpGuestProvider::new()
            .evidence(AttestationRequest {
                binding: &binding,
                user_data: &[],
            })
            .expect("fetch SEV-SNP evidence");
        assert!(matches!(evidence, Evidence::SevSnp { .. }));
    }
}
