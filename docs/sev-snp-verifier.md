# SEV-SNP Verifier

The production SEV-SNP verifier in `enclavia-protocol` uses VirTEE `sev` 8.x with `default-features = false` and `features = ["snp", "crypto_nossl"]`.

## Dependency Choice

`sev` is the smallest library dependency found for this layer because it provides the AMD SEV-SNP report ABI, byte parser, ARK/ASK/VCEK certificate-chain parser, and report-signature verification in one crate. The protocol crate only needs those pure parsing and verification APIs; it does not need `snpguest`'s CLI workflow or measurement tooling.

The selected feature set intentionally avoids OpenSSL:

- `snp` enables the SEV-SNP report and certificate APIs.
- `crypto_nossl` enables report and certificate verification through pure-Rust crypto dependencies.
- Default features are disabled so the protocol crate does not pull in the `sev` hardware feature or vendored OpenSSL.

References:

- `sev` crate: https://docs.rs/sev/8.0.0/sev/
- `AttestationReport`: https://docs.rs/sev/8.0.0/sev/firmware/guest/struct.AttestationReport.html
- VirTEE repository: https://github.com/virtee/sev

## Verifier Inputs

The real verifier accepts `Evidence::SevSnp`:

- `report`: the raw 1184-byte SEV-SNP attestation report.
- `cert_chain.ark`: AMD Root Key certificate, DER or PEM.
- `cert_chain.ask`: AMD Signing Key certificate, DER or PEM.
- `cert_chain.vcek`: Versioned Chip Endorsement Key certificate, DER or PEM.

The expected identity must be `ExpectedIdentity::SevSnp`:

- `measurement`: expected 48-byte launch measurement.
- `guest_policy`: exact expected guest-policy value.
- `minimum_tcb`: minimum bootloader, TEE, SNP, and microcode SVN values.
- Optional `id_key_digest` and `author_key_digest`: exact 48-byte digest pins when supplied.

Session binding uses `AttestationBinding` with domain `enclavia/sev-snp/session/v1`. The verifier computes `REPORT_DATA = SHA-512(domain || Noise handshake hash)` and compares it to the report.

## Security Notes

The verifier is offline-only. It does not fetch AMD KDS certificates, infer expected measurements, or loosen identity policy. Callers must supply trusted ARK/ASK/VCEK material and a trusted expected identity policy.

Fake SEV-SNP evidence remains separate: `FakeSevSnpVerifier` is compiled only for tests or the explicit `test-utils` feature. The production `SevSnpVerifier` parses raw SNP report bytes and rejects the fake CBOR report format.

## Fixture Test

The repository does not carry real SEV-SNP fixtures because report/certificate bundles can be environment-specific and may need provenance review before committing. The ignored test documents the required shape:

```text
ENCLAVIA_SEV_SNP_REPORT=/path/report.bin
ENCLAVIA_SEV_SNP_ARK=/path/ark.der
ENCLAVIA_SEV_SNP_ASK=/path/ask.der
ENCLAVIA_SEV_SNP_VCEK=/path/vcek.der
ENCLAVIA_SEV_SNP_HANDSHAKE_HASH_HEX=<32-byte hex handshake hash used to request the report>
ENCLAVIA_SEV_SNP_MEASUREMENT_HEX=<48-byte hex launch measurement>
ENCLAVIA_SEV_SNP_GUEST_POLICY=0x30000
ENCLAVIA_SEV_SNP_MIN_TCB=boot_loader,tee,snp,microcode
ENCLAVIA_SEV_SNP_ID_KEY_DIGEST_HEX=<optional 48-byte hex digest>
ENCLAVIA_SEV_SNP_AUTHOR_KEY_DIGEST_HEX=<optional 48-byte hex digest>
```

Run it with:

```text
cargo test -p enclavia-protocol real_sev_snp_verifier_accepts_local_fixture -- --ignored
```

Operationally, `snpguest` is still useful for collecting reports and fetching VCEK material, but it is not linked into the protocol verifier.
