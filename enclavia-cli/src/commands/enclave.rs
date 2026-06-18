//! Enclave-management commands.
//!
//! Each function returns a typed result. The CLI binary wraps these in
//! human-readable output; the MCP server hands the same structs straight
//! back to the model as JSON.

use serde::Serialize;

use crate::api::{ApiClient, EnclaveSummary, NitroPcrPolicy, SevSnpTcbPolicy, TeeIdentityPolicy};
use crate::error::CliError;

const SNP_MEASUREMENT_LEN: usize = 48;
const SNP_DIGEST_LEN: usize = 48;
const NITRO_PCR_LEN: usize = 48;
const SUPPORTED_SEV_SNP_GUEST_POLICY_MASK: u64 = (1 << 25) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeeBackend {
    Nitro,
    SevSnp,
}

/// Result of `enclave create`. `next_step` carries the same hint the CLI
/// used to print after creation, so MCP clients can surface it too.
#[derive(Debug, Clone, Serialize)]
pub struct EnclaveCreated {
    pub id: String,
    pub status: String,
    /// Human-readable hint describing what to do next ("push the image"
    /// vs "wait for the build").
    pub next_step: String,
    /// Full backend response, for callers that want fields we don't model.
    pub raw: serde_json::Value,
}

/// Egress allowlist inputs collected from the CLI flags. The three
/// shapes are mutually exclusive — see [`build_egress_allowlist`].
#[derive(Debug, Default, Clone)]
pub struct EgressInputs {
    /// `--egress-allow HOST:PORT[/PROTO]`, repeatable.
    pub allows: Vec<String>,
    /// `--egress-resolver IP`, repeatable.
    pub resolvers: Vec<String>,
    /// `--egress-config <path>` to a pre-written JSON file.
    pub config_path: Option<std::path::PathBuf>,
}

#[derive(Debug, Default, Clone)]
pub struct TeeIdentityInputs {
    pub backend: Option<TeeBackend>,
    pub nitro_pcr0: Option<String>,
    pub nitro_pcr1: Option<String>,
    pub nitro_pcr2: Option<String>,
    pub sev_snp_measurement: Option<String>,
    pub sev_snp_guest_policy: Option<String>,
    pub sev_snp_min_boot_loader: Option<u8>,
    pub sev_snp_min_tee: Option<u8>,
    pub sev_snp_min_snp: Option<u8>,
    pub sev_snp_min_microcode: Option<u8>,
    pub sev_snp_id_key_digest: Option<String>,
    pub sev_snp_author_key_digest: Option<String>,
}

impl EgressInputs {
    fn is_empty(&self) -> bool {
        self.allows.is_empty() && self.resolvers.is_empty() && self.config_path.is_none()
    }

    fn has_flags(&self) -> bool {
        !self.allows.is_empty() || !self.resolvers.is_empty()
    }
}

/// Resolve the three CLI shapes into a single JSON document, or `None`
/// when the user passed no egress flags at all. Flag-form and file-form
/// are mutually exclusive — combining them would just be confusing,
/// and the wire format is the same either way.
pub fn build_egress_allowlist(
    inputs: &EgressInputs,
) -> Result<Option<serde_json::Value>, CliError> {
    if inputs.is_empty() {
        return Ok(None);
    }
    if inputs.config_path.is_some() && inputs.has_flags() {
        return Err(CliError::Other(
            "--egress-config is mutually exclusive with --egress-allow / --egress-resolver".into(),
        ));
    }
    if let Some(path) = &inputs.config_path {
        let bytes = std::fs::read(path)
            .map_err(|e| CliError::Other(format!("reading {}: {e}", path.display())))?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| CliError::Other(format!("parsing {} as JSON: {e}", path.display())))?;
        enclavia_egress::validate_json(&value)
            .map_err(|e| CliError::Other(format!("invalid egress allowlist: {e}")))?;
        return Ok(Some(value));
    }
    let allow_refs: Vec<&str> = inputs.allows.iter().map(String::as_str).collect();
    let resolver_refs: Vec<&str> = inputs.resolvers.iter().map(String::as_str).collect();
    let raw = enclavia_egress::assemble_from_cli(&allow_refs, &resolver_refs)
        .map_err(|e| CliError::Other(format!("invalid egress flags: {e}")))?;
    let value = serde_json::to_value(&raw)
        .map_err(|e| CliError::Other(format!("serialising allowlist: {e}")))?;
    Ok(Some(value))
}

pub fn build_tee_identity_policy(
    inputs: &TeeIdentityInputs,
) -> Result<Option<TeeIdentityPolicy>, CliError> {
    if inputs.backend.is_none() && inputs.has_any_policy_flag() {
        return Err(CliError::Other(
            "TEE identity flags require `--tee nitro` or `--tee sev-snp`".into(),
        ));
    }

    match inputs.backend {
        None => Ok(None),
        Some(TeeBackend::Nitro) => build_nitro_policy(inputs).map(Some),
        Some(TeeBackend::SevSnp) => build_sev_snp_policy(inputs).map(Some),
    }
}

fn build_nitro_policy(inputs: &TeeIdentityInputs) -> Result<TeeIdentityPolicy, CliError> {
    if inputs.has_any_sev_snp_flag() {
        return Err(CliError::Other(
            "SEV-SNP identity flags require `--tee sev-snp`".into(),
        ));
    }
    let any_pcr =
        inputs.nitro_pcr0.is_some() || inputs.nitro_pcr1.is_some() || inputs.nitro_pcr2.is_some();
    let pcrs = if any_pcr {
        Some(NitroPcrPolicy {
            pcr0: require_hex_field("nitro-pcr0", inputs.nitro_pcr0.as_deref(), NITRO_PCR_LEN)?,
            pcr1: require_hex_field("nitro-pcr1", inputs.nitro_pcr1.as_deref(), NITRO_PCR_LEN)?,
            pcr2: require_hex_field("nitro-pcr2", inputs.nitro_pcr2.as_deref(), NITRO_PCR_LEN)?,
        })
    } else {
        None
    };
    Ok(TeeIdentityPolicy::Nitro { pcrs })
}

fn build_sev_snp_policy(inputs: &TeeIdentityInputs) -> Result<TeeIdentityPolicy, CliError> {
    if inputs.has_any_nitro_flag() {
        return Err(CliError::Other(
            "Nitro PCR identity flags require `--tee nitro`".into(),
        ));
    }
    let measurement = require_hex_field(
        "sev-snp-measurement",
        inputs.sev_snp_measurement.as_deref(),
        SNP_MEASUREMENT_LEN,
    )?;
    let guest_policy = parse_guest_policy(required(
        "sev-snp-guest-policy",
        inputs.sev_snp_guest_policy.as_deref(),
    )?)?;
    let minimum_tcb = SevSnpTcbPolicy {
        boot_loader: required_copy("sev-snp-min-boot-loader", inputs.sev_snp_min_boot_loader)?,
        tee: required_copy("sev-snp-min-tee", inputs.sev_snp_min_tee)?,
        snp: required_copy("sev-snp-min-snp", inputs.sev_snp_min_snp)?,
        microcode: required_copy("sev-snp-min-microcode", inputs.sev_snp_min_microcode)?,
    };
    let id_key_digest = optional_hex_field(
        "sev-snp-id-key-digest",
        inputs.sev_snp_id_key_digest.as_deref(),
        SNP_DIGEST_LEN,
    )?;
    let author_key_digest = optional_hex_field(
        "sev-snp-author-key-digest",
        inputs.sev_snp_author_key_digest.as_deref(),
        SNP_DIGEST_LEN,
    )?;

    Ok(TeeIdentityPolicy::SevSnp {
        measurement,
        guest_policy,
        minimum_tcb,
        id_key_digest,
        author_key_digest,
    })
}

impl TeeIdentityInputs {
    fn has_any_policy_flag(&self) -> bool {
        self.has_any_nitro_flag() || self.has_any_sev_snp_flag()
    }

    fn has_any_nitro_flag(&self) -> bool {
        self.nitro_pcr0.is_some() || self.nitro_pcr1.is_some() || self.nitro_pcr2.is_some()
    }

    fn has_any_sev_snp_flag(&self) -> bool {
        self.sev_snp_measurement.is_some()
            || self.sev_snp_guest_policy.is_some()
            || self.sev_snp_min_boot_loader.is_some()
            || self.sev_snp_min_tee.is_some()
            || self.sev_snp_min_snp.is_some()
            || self.sev_snp_min_microcode.is_some()
            || self.sev_snp_id_key_digest.is_some()
            || self.sev_snp_author_key_digest.is_some()
    }
}

fn required<'a>(name: &str, value: Option<&'a str>) -> Result<&'a str, CliError> {
    value.ok_or_else(|| CliError::Other(format!("--{name} is required for `--tee sev-snp`")))
}

fn required_copy<T: Copy>(name: &str, value: Option<T>) -> Result<T, CliError> {
    value.ok_or_else(|| CliError::Other(format!("--{name} is required for `--tee sev-snp`")))
}

fn require_hex_field(
    name: &str,
    value: Option<&str>,
    expected_len: usize,
) -> Result<String, CliError> {
    let value = value.ok_or_else(|| CliError::Other(format!("--{name} is required")))?;
    validate_hex_field(name, value, expected_len)
}

fn optional_hex_field(
    name: &str,
    value: Option<&str>,
    expected_len: usize,
) -> Result<Option<String>, CliError> {
    value
        .map(|v| validate_hex_field(name, v, expected_len))
        .transpose()
}

fn validate_hex_field(name: &str, value: &str, expected_len: usize) -> Result<String, CliError> {
    let normalized = value.strip_prefix("0x").unwrap_or(value);
    let bytes = hex::decode(normalized)
        .map_err(|e| CliError::Other(format!("--{name} must be valid hex: {e}")))?;
    if bytes.len() != expected_len {
        return Err(CliError::Other(format!(
            "--{name} must decode to {expected_len} bytes, got {}",
            bytes.len()
        )));
    }
    Ok(normalized.to_ascii_lowercase())
}

fn parse_guest_policy(value: &str) -> Result<u64, CliError> {
    let policy = if let Some(hex) = value.strip_prefix("0x") {
        u64::from_str_radix(hex, 16)
    } else {
        value.parse()
    }
    .map_err(|e| CliError::Other(format!("--sev-snp-guest-policy is invalid: {e}")))?;

    let unsupported = policy & !SUPPORTED_SEV_SNP_GUEST_POLICY_MASK;
    if unsupported != 0 {
        return Err(CliError::Other(format!(
            "--sev-snp-guest-policy sets unsupported bits: 0x{unsupported:x}"
        )));
    }
    Ok(policy)
}

#[allow(clippy::too_many_arguments)]
pub async fn create(
    client: &ApiClient,
    instance_type: crate::InstanceTypeArg,
    container_port: Option<u16>,
    storage_size_bytes: Option<u64>,
    name: Option<&str>,
    visibility: Option<&str>,
    egress_allowlist: Option<serde_json::Value>,
    upgradable: bool,
) -> Result<EnclaveCreated, CliError> {
    create_with_identity(
        client,
        instance_type,
        container_port,
        storage_size_bytes,
        name,
        visibility,
        egress_allowlist,
        upgradable,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn create_with_identity(
    client: &ApiClient,
    instance_type: crate::InstanceTypeArg,
    container_port: Option<u16>,
    storage_size_bytes: Option<u64>,
    name: Option<&str>,
    visibility: Option<&str>,
    egress_allowlist: Option<serde_json::Value>,
    upgradable: bool,
    expected_identity: Option<TeeIdentityPolicy>,
) -> Result<EnclaveCreated, CliError> {
    let enclave = client
        .create_enclave_with_identity(
            instance_type,
            container_port,
            storage_size_bytes,
            name,
            visibility,
            egress_allowlist.as_ref(),
            upgradable,
            expected_identity.as_ref(),
        )
        .await?;

    let id = enclave["id"].as_str().unwrap_or("unknown").to_string();
    let status = enclave["status"].as_str().unwrap_or("unknown").to_string();
    // Every successful create lands the enclave in `waiting_for_image`. The
    // build is gated on a fresh push to this enclave's repo (#82.4 / #97),
    // so the next step is always "push to start". Under per-enclave repos
    // (#46 phase 2) the destination is the enclave id itself — we surface
    // an id-prefix that's unambiguous in the user's namespace today.
    let prefix = id.get(..8).unwrap_or(&id);
    let next_step = format!(
        "Push your image to start the build:\n  enclavia push <local-image> {prefix}\n\n\
         Check status with `enclavia enclave status {id}`."
    );

    Ok(EnclaveCreated {
        id,
        status,
        next_step,
        raw: enclave,
    })
}

pub async fn list(
    client: &ApiClient,
    include_archived: bool,
) -> Result<Vec<EnclaveSummary>, CliError> {
    client.list_enclaves(include_archived).await
}

pub async fn status(client: &ApiClient, id: &str) -> Result<serde_json::Value, CliError> {
    client.get_enclave(id).await
}

pub async fn logs(client: &ApiClient, id: &str) -> Result<serde_json::Value, CliError> {
    client.get_enclave_logs(id).await
}

pub async fn stop(client: &ApiClient, id: &str) -> Result<(), CliError> {
    client.stop_enclave(id).await
}

pub async fn start(client: &ApiClient, id: &str) -> Result<(), CliError> {
    client.start_enclave(id).await
}

pub async fn destroy(client: &ApiClient, id: &str) -> Result<(), CliError> {
    client.destroy_enclave(id).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_egress_allowlist_returns_none_when_empty() {
        let out = build_egress_allowlist(&EgressInputs::default()).unwrap();
        assert!(out.is_none());
    }

    #[test]
    fn build_egress_allowlist_assembles_from_flags() {
        let inputs = EgressInputs {
            allows: vec!["1.2.3.4:443".into(), "api.example.com:443/tcp".into()],
            resolvers: vec!["1.1.1.1".into()],
            config_path: None,
        };
        let out = build_egress_allowlist(&inputs).unwrap().expect("present");
        assert_eq!(out["version"], 1);
        assert_eq!(out["resolvers"][0], "1.1.1.1");
        assert_eq!(out["egress"][0]["host"], "1.2.3.4");
        assert_eq!(out["egress"][1]["host"], "api.example.com");
    }

    #[test]
    fn build_egress_allowlist_rejects_mixed_flag_and_config() {
        let inputs = EgressInputs {
            allows: vec!["1.2.3.4:443".into()],
            resolvers: vec![],
            config_path: Some(std::path::PathBuf::from("/dev/null")),
        };
        assert!(build_egress_allowlist(&inputs).is_err());
    }

    #[test]
    fn build_egress_allowlist_surfaces_parse_error() {
        let inputs = EgressInputs {
            allows: vec!["bogus".into()],
            resolvers: vec![],
            config_path: None,
        };
        assert!(build_egress_allowlist(&inputs).is_err());
    }

    fn hex48(seed: u8) -> String {
        hex::encode(vec![seed; 48])
    }

    #[test]
    fn tee_identity_returns_none_without_flags() {
        assert_eq!(
            build_tee_identity_policy(&TeeIdentityInputs::default()).unwrap(),
            None
        );
    }

    #[test]
    fn tee_identity_parses_nitro_pcr_policy() {
        let inputs = TeeIdentityInputs {
            backend: Some(TeeBackend::Nitro),
            nitro_pcr0: Some(hex48(0x10)),
            nitro_pcr1: Some(hex48(0x11)),
            nitro_pcr2: Some(hex48(0x12)),
            ..Default::default()
        };
        let policy = build_tee_identity_policy(&inputs).unwrap().unwrap();
        assert_eq!(
            policy,
            TeeIdentityPolicy::Nitro {
                pcrs: Some(NitroPcrPolicy {
                    pcr0: hex48(0x10),
                    pcr1: hex48(0x11),
                    pcr2: hex48(0x12),
                })
            }
        );
    }

    #[test]
    fn tee_identity_rejects_partial_nitro_pcr_policy() {
        let inputs = TeeIdentityInputs {
            backend: Some(TeeBackend::Nitro),
            nitro_pcr0: Some(hex48(0x10)),
            ..Default::default()
        };
        let err = build_tee_identity_policy(&inputs).unwrap_err();
        assert!(err.to_string().contains("nitro-pcr1"), "{err}");
    }

    #[test]
    fn tee_identity_parses_sev_snp_policy() {
        let inputs = TeeIdentityInputs {
            backend: Some(TeeBackend::SevSnp),
            sev_snp_measurement: Some(format!("0x{}", hex48(0x20))),
            sev_snp_guest_policy: Some("0x30000".into()),
            sev_snp_min_boot_loader: Some(3),
            sev_snp_min_tee: Some(4),
            sev_snp_min_snp: Some(5),
            sev_snp_min_microcode: Some(6),
            sev_snp_id_key_digest: Some(hex48(0x21)),
            ..Default::default()
        };
        let policy = build_tee_identity_policy(&inputs).unwrap().unwrap();
        assert_eq!(
            policy,
            TeeIdentityPolicy::SevSnp {
                measurement: hex48(0x20),
                guest_policy: 0x30000,
                minimum_tcb: SevSnpTcbPolicy {
                    boot_loader: 3,
                    tee: 4,
                    snp: 5,
                    microcode: 6,
                },
                id_key_digest: Some(hex48(0x21)),
                author_key_digest: None,
            }
        );
    }

    #[test]
    fn tee_identity_rejects_missing_sev_snp_required_field() {
        let inputs = TeeIdentityInputs {
            backend: Some(TeeBackend::SevSnp),
            sev_snp_guest_policy: Some("0x30000".into()),
            sev_snp_min_boot_loader: Some(3),
            sev_snp_min_tee: Some(3),
            sev_snp_min_snp: Some(3),
            sev_snp_min_microcode: Some(3),
            ..Default::default()
        };
        let err = build_tee_identity_policy(&inputs).unwrap_err();
        assert!(err.to_string().contains("sev-snp-measurement"), "{err}");
    }

    #[test]
    fn tee_identity_rejects_malformed_hex() {
        let inputs = TeeIdentityInputs {
            backend: Some(TeeBackend::SevSnp),
            sev_snp_measurement: Some("not-hex".into()),
            sev_snp_guest_policy: Some("0x30000".into()),
            sev_snp_min_boot_loader: Some(3),
            sev_snp_min_tee: Some(3),
            sev_snp_min_snp: Some(3),
            sev_snp_min_microcode: Some(3),
            ..Default::default()
        };
        let err = build_tee_identity_policy(&inputs).unwrap_err();
        assert!(err.to_string().contains("valid hex"), "{err}");
    }

    #[test]
    fn tee_identity_rejects_unsupported_guest_policy_bits() {
        let inputs = TeeIdentityInputs {
            backend: Some(TeeBackend::SevSnp),
            sev_snp_measurement: Some(hex48(0x20)),
            sev_snp_guest_policy: Some("0x2000000".into()),
            sev_snp_min_boot_loader: Some(3),
            sev_snp_min_tee: Some(3),
            sev_snp_min_snp: Some(3),
            sev_snp_min_microcode: Some(3),
            ..Default::default()
        };
        let err = build_tee_identity_policy(&inputs).unwrap_err();
        assert!(err.to_string().contains("unsupported bits"), "{err}");
    }
}
