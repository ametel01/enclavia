# SEV-SNP/Nitro Compatibility Surface

This map records the Nitro-specific behavior that must remain compatible while SEV-SNP is added as a second TEE backend. It is based on the current workspace at Step 1 of the SEV-SNP implementation plan.

## Baseline Gate Results

The plan's CI-equivalent validation commands are Nix-wrapped. In this local shell, `nix` is not installed, so the exact CI commands cannot run here:

```text
nix develop --command cargo fmt --all -- --check
```

failed with:

```text
zsh:1: command not found: nix
```

Closest local fallback checks were attempted directly with Cargo:

- `cargo fmt --all -- --check`: failed before Step 1 edits with formatting diffs across existing Rust files.
- `cargo build --workspace`: failed before Step 1 edits on macOS while compiling the transitive `vsock` crate. The failure is in Linux-vsock symbols such as `VMADDR_CID_LOCAL`, `VsockAddr`, `SOCK_CLOEXEC`, and `accept4` being unavailable for this target.

No source behavior was changed in Step 1. The CI workflow remains authoritative for the full Linux/Nix gate set.

## Protocol Crate

`enclavia-protocol/src/attestation.rs` owns the shared Nitro verification model:

- `Pcrs` is the public Nitro identity type. It carries PCR0, PCR1, and PCR2 as raw bytes and derives the synchronizer key material with `SHA-256(PCR0 || PCR1 || PCR2)`.
- `verify_against` is the SDK verifier. It parses a Nitro NSM attestation document, checks the Noise handshake binding through the document nonce, and compares the document PCRs to the caller's expected `Pcrs`.
- `verify_control_nonce_attestation` is the backend control-dispatch verifier. It preserves the same Nitro document and PCR checks, then requires `user_data` to carry the 32-byte control nonce.
- `verify_and_extract` is the synchronizer customer-session verifier. It validates a Nitro document, checks the Noise handshake nonce, extracts PCR0/1/2, and requires `user_data` to be the 65-byte uncompressed SEC1 P-256 control public key.
- `verify_and_extract_pcrs` verifies a synchronizer server-attestation document against a non-empty expected PCR policy and returns the matched PCR triple.
- `extract_own_pcrs` is explicitly not a remote verifier. It structurally decodes a document just requested from this node's own `/dev/nsm` and extracts PCRs for self-identity derivation.
- `verify_chain_attestation` validates chain-link attestations where Nitro `user_data` must equal `sha256(payload)` and the document PCRs must equal the expected source PCRs.
- `parse_and_validate` selects the Nitro validation mode. Production mode uses `attestation-doc-validation` to validate the AWS Nitro CA chain and COSE signature. Debug/QEMU/test mode structurally decodes the document and skips certificate-chain validation.
- `test_utils::FakeAttestation` and related helpers produce Nitro-shaped fake documents accepted only by debug/test verification paths.

`enclavia-protocol/src/lib.rs` contains the current wire shape:

- `ClientMessage::RequestAttestation` has no backend discriminator.
- `ServerMessage::Attestation { data, control_nonce }` carries raw attestation bytes and assumes the receiver knows how to interpret them. Today those bytes are Nitro NSM COSE/CBOR documents, or Nitro-shaped fake documents in debug tests.
- Any SEV-SNP evidence envelope must preserve the existing Nitro interpretation for current callers or be introduced through an additive, versioned path.

## SDK

`enclavia/src/client.rs` is currently Nitro-policy-only:

- `Client::connect(url, Pcrs)` and `ClientBuilder::pcrs(Pcrs)` configure the expected Nitro PCR identity.
- `ClientBuilder::debug_mode(true)` keeps the current QEMU/test behavior by skipping Nitro certificate-chain verification in the protocol verifier.
- During `ClientBuilder::build`, the SDK performs WebSocket connection, Noise handshake, `ClientMessage::RequestAttestation`, then verifies `ServerMessage::Attestation.data` with `attestation::verify_against(&data, &handshake_hash, &pcrs, debug_mode)`.
- Existing SDK callers must continue to compile with PCR-based Nitro identity configuration after SEV-SNP support is added.

## Enclave Server

`enclavia-server/src/attestation.rs` is the production Nitro NSM provider for the in-enclave server:

- `get_attestation_with_data(handshake_hash, user_data)` opens `/dev/nsm`, requests `Request::Attestation`, sets `nonce = handshake_hash`, sets `user_data` to the caller-provided binding bytes, and returns the raw NSM document.
- `get_chain_attestation(user_data, nonce)` is a named wrapper for chain-link attestations where `user_data = sha256(payload)` and `nonce` is a random chain payload nonce.
- The current provider returns raw Nitro documents. A future provider abstraction must retain this path unchanged for Nitro builds.

## Chain Init

`enclavia-chain-init/src/attestation.rs` is Nitro-specific chain boot plumbing:

- It opens `/dev/nsm` directly through `aws-nitro-enclaves-nsm-api`.
- `Nsm::read_pcrs` reads PCR0, PCR1, and PCR2 with `DescribePCR` so boot payloads carry the same measurements the attestation verifier will later observe.
- `Nsm::attest` creates an NSM attestation document with `user_data = sha256(payload)` and a chain nonce.
- The code assumes Nitro PCR byte semantics and `/dev/nsm` availability.

## Synchronizer

The synchronizer has several Nitro-bound surfaces.

`synchronizer/src/wire.rs`:

- `Frame::Authenticate { nsm_doc }` is documented and modeled as raw Nitro NSM attestation document bytes.
- The customer-to-synchronizer session identity is `PcrKey = SHA-256(PCR0 || PCR1 || PCR2)` from verified Nitro PCRs.
- `ServerPcrPolicy::Expected(Vec<Pcrs>)` admits synchronizer server attestations only by exact PCR triple match. There is deliberately no "accept any" mode.
- `verify_server_attestation` calls `enclavia_protocol::attestation::verify_and_extract_pcrs` and maps PCR mismatch separately from malformed or replayed Nitro documents.
- `verify_transition_link` calls `verify_chain_attestation` so upgrade-chain links remain bound to Nitro PCR identity and `sha256(payload)` in `user_data`.

`synchronizer/src/mesh/attestation.rs`:

- `AttestationProvider` currently produces raw NSM documents for peer mesh handshakes.
- `NsmAttestor` drives `/dev/nsm` and stamps `nonce = handshake_hash` and `user_data = mesh_pubkey`.
- `request_own_attestation` is shared by per-peer Nitro attestations and startup self-attestation.
- `FakeAttestor` is gated behind `test-utils` and emits Nitro-shaped fake documents through `enclavia-protocol` test utilities.

`synchronizer/src/main.rs`:

- The `debug`, `qemu`, and `enclave` feature combinations select transport and Nitro verification mode.
- `DEBUG_MODE = true` for `debug` and `qemu`, matching synthetic or QEMU self-signed NSM documents.
- `DEBUG_MODE = false` for real Nitro `enclave` builds, requiring full AWS Nitro chain validation.
- Mesh self-PCR allowlists are derived from this node's own `/dev/nsm` attestation via `extract_own_pcrs`; host-supplied PCRs are intentionally rejected as a trust source.
- Customer-facing server attestation uses `NsmSessionAttestor` in enclave builds and `FakeSessionAttestor` only in debug builds.

## Nix and EIF Build Assumptions

`flake.nix` and `nix/synchronizer-eif.nix` are Nitro/QEMU-oriented:

- The flake builds Rust with a pinned Nix toolchain and exposes a dedicated `synchronizer-eif` package.
- The synchronizer package is built as the `qemu,raft` variant for the dedicated EIF.
- `nix/synchronizer-eif.nix` uses `monzo/aws-nitro-util` `nitroLib.buildEif`, Nitro kernel/init blobs, and `nsm.ko`.
- The dedicated synchronizer EIF intentionally carries no per-node identity so all nodes share PCR0/1/2.
- The QEMU debug init uses the builder's patched CID-2 heartbeat.

`nix/synchronizer-init.sh`:

- Mounts `/dev` and `/proc`, expects `/dev/nsm`, and warns if `/dev/nsm` is missing.
- Fetches `MESH_SELF_NAME` and `MESH_PEERS` over an unmeasured vsock side channel, keeping node names out of the measured EIF.
- Starts `enclavia-synchronizer`, which derives self-PCR identity from `/dev/nsm` and binds customer and mesh listeners over vsock.

## CI and E2E Gates

`.github/workflows/ci.yml` is the normal compatibility gate:

- Runs on self-hosted runners with the `nix` label.
- Warms `nix develop`, then runs workspace build, clippy, tests, egress `test-utils`, synchronizer full-suite tests, synchronizer feature-matrix clippy, and doctests.
- The synchronizer feature matrix explicitly checks `qemu,raft`, `enclave,raft`, `debug,raft`, `debug,mesh`, `debug`, `enclave`, `client`, and `debug,client`.

`.github/workflows/e2e-synchronizer.yml` is the hardware/virtualization-heavy gate:

- Runs on self-hosted `kvm` runners.
- Boots a real three-node QEMU synchronizer cluster using one shared EIF and runtime identity injection.
- Requires sibling builder and private crates checkouts and the `E2E_CRATES_TOKEN` secret.
- Exercises cross-node Pin/Get plus restart/rejoin behavior through `tests/run_e2e_synchronizer.sh`.

## Compatibility Requirements for SEV-SNP Work

- Preserve every existing Nitro public API until an explicit migration is planned: `Pcrs`, `AttestedIdentity`, `verify_against`, `verify_and_extract`, `verify_and_extract_pcrs`, `verify_control_nonce_attestation`, `verify_chain_attestation`, and existing test utilities.
- Keep `ServerMessage::Attestation { data, control_nonce }` backward-compatible for Nitro SDK clients.
- Do not weaken the mandatory identity checks. Nitro PCR comparison and synchronizer server PCR policy must remain fail-closed.
- Keep fake/debug attestation gated to debug, test, or explicit feature contexts.
- Keep `/dev/nsm` providers working for Nitro server, chain-init, synchronizer server attestation, mesh attestation, and startup self-PCR derivation.
- Do not replace Nitro EIF/QEMU assumptions in Nix while adding SEV-SNP paths; add SEV-SNP as a separate backend/build path.
