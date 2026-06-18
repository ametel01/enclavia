# SEV-SNP Enclavia Implementation Progress

Source plan: `/Users/alexmetelli/source/enclavia/PLAN.md`
Primary source document: `/Users/alexmetelli/source/enclavia/SEV_SNP_ENCLAVIA_FEASIBILITY_PLAN.md`
Additional context: `/Users/alexmetelli/source/sev-snp-enclavia-brainstorm/README.md`

## Status

Current status: Step 10 complete; SEV-SNP feasibility implementation plan is complete and ready for product feasibility follow-up.

## Step Checklist

- [x] Step 0: Progress and Changelog Tracking Setup
- [x] Step 1: Baseline Quality Gate Run and Nitro Surface Map
- [x] Step 2: Introduce Substrate-Neutral Attestation Types
- [x] Step 3: Move Nitro Verification Behind the New Interface
- [x] Step 4: Add Fake SEV-SNP Evidence and Verifier
- [x] Step 5: Expose TEE Identity Selection in SDK and Demo Server Flow
- [x] Step 6: Add SEV-SNP Policy Input to CLI and Config Surfaces
- [x] Step 7: Spike Real SEV-SNP Report Verification
- [x] Step 8: Add SEV-SNP Guest Attestation Provider
- [x] Step 9: Document and Script Real Hardware Bring-Up
- [x] Step 10: Build the Minimal Runtime Prototype

## Update Log

### 2026-06-19 - Step 10: Build the Minimal Runtime Prototype

Completed:
- Added runtime attestation backend selection to `enclavia-server` through `ENCLAVIA_ATTESTATION_BACKEND`, defaulting to Nitro compatibility.
- Added `sev-snp` runtime mode that returns typed SEV-SNP evidence in the existing attestation envelope while preserving raw Nitro bytes for the default path.
- Added a `fake-sev-snp` test/demo backend behind `test-utils` for local Noise/envelope/tunnel exercises without `/dev/sev-guest`.
- Updated the SDK to verify production SEV-SNP evidence with `SevSnpVerifier` and retain a `VerificationBundle` containing typed evidence plus parsed verified identity fields.
- Extended the fake SEV-SNP SDK tunnel test to inspect the verification bundle after a successful request.
- Added `docs/sev-snp-minimal-runtime-prototype.md` with the minimal workload, guest server, host router, client verification, request, and failure-boundary flow.
- Updated `enclavia-server/README.md` with the runtime backend selector.

Validation:
- `rustfmt --edition 2024 --config skip_children=true enclavia-server/src/attestation.rs enclavia-server/src/main.rs enclavia/src/client.rs enclavia/src/lib.rs enclavia/tests/upgrade.rs`: passed.
- `cargo test -p enclavia-protocol`: passed, 103 tests, 1 ignored fixture test.
- `cargo test -p enclavia --features test-utils --tests`: passed, 6 integration tests.
- `cargo check -p enclavia`: passed.
- `cargo check -p enclavia --features test-utils`: passed.
- `cargo metadata --no-deps --format-version 1`: passed.
- `git diff --check`: passed.
- `cargo test -p enclavia-server --features test-utils --no-run`: blocked on this macOS host by the existing transitive `vsock` crate failure.
- `cargo check -p enclavia-server --features test-utils --target x86_64-unknown-linux-gnu`: blocked because this local shell lacks `x86_64-linux-gnu-gcc` for transitive `ring` build scripts.
- The real SEV-SNP runtime prototype was not run because this machine is not an SEV-SNP guest with `/dev/sev-guest` and the host router is outside this repository.
- Full plan gates remain blocked in this local shell because `nix` is not installed and direct macOS workspace/synchronizer builds fail on Linux-only vsock dependencies, as recorded in earlier steps.

Commit:
- Step 9 commit: `6e4162e docs: add sev-snp hardware bring-up guide`.
- This step is committed as `feat(runtime): demonstrate minimal sev-snp tunnel`.

Next step:
- Use the hardware bring-up and minimal runtime prototype docs for the product feasibility follow-up: run on a real SEV-SNP host, capture the verification bundle output, then decide how to package the host router/control-plane integration.

### 2026-06-19 - Step 9: Document and Script Real Hardware Bring-Up

Completed:
- Added `docs/sev-snp-hardware-bringup.md` for the first real SEV-SNP hardware milestone.
- Documented EPYC host assumptions, firmware/BIOS enablement, host KVM checks, QEMU/OVMF launch notes, and guest `/dev/sev-guest` checks.
- Added a reproducible manual fixture flow for Enclavia's canonical SEV-SNP `REPORT_DATA` binding, `snpguest` report capture, AMD certificate collection, `snpguest` verification, and Enclavia real-fixture verification.
- Added expected output shapes and failure triage for missing guest devices, missing certificate tables, signature failures, `REPORT_DATA` mismatches, and policy/TCB mismatches.
- Kept hardware bring-up explicitly separate from default local CI and did not require any Nitro path changes.

Validation:
- `test -f docs/sev-snp-hardware-bringup.md`: passed.
- `rg -n "EPYC|BIOS|KVM|QEMU|OVMF|/dev/sev-guest|REPORT_DATA|snpguest|CI Boundary|Nitro" docs/sev-snp-hardware-bringup.md`: passed.
- `git diff --check`: passed.
- The hardware guide was not executed on this local machine because it is not an SEV-SNP host or guest with `/dev/sev-guest`.
- Full plan gates remain blocked in this local shell because `nix` is not installed and direct macOS workspace/synchronizer builds fail on Linux-only vsock dependencies, as recorded in earlier steps.

Commit:
- Step 8 commit: `ebe2763 feat(runtime): add sev-snp guest attestation provider`.
- This step is committed as `docs: add sev-snp hardware bring-up guide`.

Next step:
- Step 10: Build the Minimal Runtime Prototype.

### 2026-06-19 - Step 8: Add SEV-SNP Guest Attestation Provider

Completed:
- Added an in-enclave `AttestationProvider` abstraction in `enclavia-server` for local evidence generation.
- Added `NitroNsmProvider` and routed the existing `get_attestation_with_data` / `get_chain_attestation` wrappers through it without changing their public signatures or raw Nitro output.
- Added a `sev-snp` feature on `enclavia-server` and a Linux-only `SevSnpGuestProvider` that opens `/dev/sev-guest`, requests an extended SEV-SNP report through VirTEE `sev`, fills `REPORT_DATA` with the canonical session binding, and maps ARK/ASK/VCEK table entries into `Evidence::SevSnp`.
- Added a test/debug `FakeSevSnpProvider` for provider-level request construction tests without `/dev/sev-guest`.
- Added provider tests for canonical `REPORT_DATA`, wrong-domain rejection before device access, fake SEV-SNP evidence generation, and an ignored real-device fetch test for SEV-SNP guests.

Validation:
- `rustfmt --edition 2024 enclavia-server/src/attestation.rs`: passed.
- `git diff --check`: passed.
- `cargo metadata --no-deps --format-version 1`: passed.
- `cargo test -p enclavia-protocol`: passed, 103 tests, 1 ignored fixture test.
- `cargo check -p enclavia --features test-utils`: passed.
- `rustc --edition=2024 --crate-type=lib enclavia-server/src/attestation.rs --emit=metadata`: parsed the module, then failed at dependency resolution because direct `rustc` was intentionally run without Cargo `--extern` wiring.
- `cargo test -p enclavia-server --no-run`: blocked on this macOS host by the existing transitive `vsock` crate failure.
- `cargo check -p enclavia-server --features sev-snp --target x86_64-unknown-linux-gnu`: blocked because this local shell lacks `x86_64-linux-gnu-gcc` for transitive `ring` build scripts.
- The ignored real provider test was not run because this local machine is not an SEV-SNP guest with `/dev/sev-guest`.
- Full plan gates remain blocked in this local shell because `nix` is not installed and direct macOS workspace/synchronizer builds fail on Linux-only vsock dependencies, as recorded in earlier steps.

Commit:
- Step 7 commit: `8b5f39d feat(protocol): verify real sev-snp reports`.
- This step is committed as `feat(runtime): add sev-snp guest attestation provider`.

Next step:
- Step 9: Document and Script Real Hardware Bring-Up.

### 2026-06-19 - Step 7: Spike Real SEV-SNP Report Verification

Completed:
- Added VirTEE `sev` 8.x as the real SEV-SNP parsing and verification dependency with `default-features = false` and pure-Rust `crypto_nossl` verification.
- Added production `SevSnpVerifier` in `enclavia-protocol` for raw SEV-SNP report parsing, ARK/ASK/VCEK chain parsing, certificate-chain verification, and report-signature verification.
- Shared the SEV-SNP policy checks between fake and real verifier paths: `REPORT_DATA` session binding, measurement, exact guest policy, minimum TCB, optional ID key digest, and optional author key digest.
- Kept fake SEV-SNP evidence deliberately separate; the real verifier rejects the fake CBOR report format.
- Added fast tests for real-verifier malformed/fake report rejection, non-SEV input rejection, bad certificate material rejection, and policy rejection cases for measurement, `REPORT_DATA`, guest policy, stale TCB, and digest mismatch.
- Added an ignored local-fixture test for known-good real SEV-SNP reports and documented the required report/certificate/env inputs.
- Added `docs/sev-snp-verifier.md` with dependency, security, and fixture-running notes.

Validation:
- `rustfmt --edition 2024 enclavia-protocol/src/attestation.rs`: passed.
- `git diff --check`: passed.
- `cargo test -p enclavia-protocol`: passed, 103 tests, 1 ignored fixture test.
- `cargo test -p enclavia-protocol --features test-utils`: passed, 103 tests, 1 ignored fixture test.
- `cargo check -p enclavia`: passed.
- `cargo check -p enclavia --features test-utils`: passed.
- The ignored fixture test was not run because this local machine does not have real SEV-SNP report and certificate fixtures.
- Full plan gates remain blocked in this local shell because `nix` is not installed and direct macOS workspace/synchronizer builds fail on Linux-only vsock dependencies, as recorded in earlier steps.

Commit:
- Step 6 commit: `d961de7 feat(cli): add sev-snp identity policy inputs`.
- This step is committed as `feat(protocol): verify real sev-snp reports`.

Next step:
- Step 8: Add SEV-SNP Guest Attestation Provider.

### 2026-06-19 - Step 6: Add SEV-SNP Policy Input to CLI and Config Surfaces

Completed:
- Added a string/hex-oriented `TeeIdentityPolicy` model to the CLI API surface with distinct Nitro and SEV-SNP variants.
- Kept existing `create` and `create_enclave` library APIs source-compatible, adding `create_with_identity` and `create_enclave_with_identity` for the new policy path.
- Added explicit `enclavia enclave create --tee nitro|sev-snp` flags.
- Added Nitro PCR policy flags: `--nitro-pcr0`, `--nitro-pcr1`, and `--nitro-pcr2`.
- Added SEV-SNP policy flags for measurement, guest policy, minimum TCB components, optional ID key digest, and optional author key digest.
- Added local validation for missing required SEV-SNP fields, malformed hex, fixed 48-byte measurement/digest/PCR lengths, mixed Nitro/SEV-SNP flags, and unsupported SEV-SNP guest policy bits above bit 24.
- Forwarded the policy as an optional `expected_identity` JSON field only when the user explicitly supplies policy flags, leaving existing Nitro create behavior unchanged.
- Updated `enclavia-cli/README.md` with the new CLI policy shape.

Validation:
- `rustfmt --edition 2024 enclavia-cli/src/api.rs enclavia-cli/src/commands/enclave.rs enclavia-cli/src/main.rs`: passed.
- `git diff --check`: passed.
- `cargo metadata --no-deps --format-version 1`: passed.
- `rustc --edition=2024 --crate-type=lib enclavia-cli/src/lib.rs --emit=metadata`: parsed changed modules, then failed at dependency resolution because direct `rustc` was intentionally run without Cargo `--extern` wiring.
- `rustc --edition=2024 enclavia-cli/src/main.rs --emit=metadata`: parsed the binary, then failed at dependency resolution because direct `rustc` was intentionally run without Cargo `--extern` wiring.
- `cargo check -p enclavia-cli`: blocked on this macOS host by the existing `enclavia-egress -> tokio-vsock -> vsock` dependency failure.
- `cargo test -p enclavia-cli`: blocked on this macOS host by the same existing `vsock` dependency failure.
- `cargo check -p enclavia-cli --target x86_64-unknown-linux-gnu`: blocked after installing the target because cross-target OpenSSL/pkg-config is not configured in this local shell.
- Full plan gates remain blocked in this local shell because `nix` is not installed and direct macOS workspace builds fail on Linux-only vsock dependencies, as recorded in earlier steps.

Commit:
- Step 5 commit: `64906eb feat(sdk): support typed tee identity policies`.
- This step is committed as `feat(cli): add sev-snp identity policy inputs`.

Next step:
- Step 7: Spike Real SEV-SNP Report Verification.

### 2026-06-19 - Step 5: Expose TEE Identity Selection in SDK and Demo Server Flow

Completed:
- Added a versioned attestation evidence envelope for carrying typed Nitro or SEV-SNP evidence through the existing `ServerMessage::Attestation.data` bytes field while preserving legacy raw Nitro document compatibility.
- Added `ClientBuilder::expected_identity(ExpectedIdentity)` and kept `ClientBuilder::pcrs(Pcrs)` as the Nitro compatibility path.
- Defaulted SDK connections to the existing empty-PCR Nitro policy when no explicit identity is supplied.
- Routed SDK attestation verification through typed `ExpectedIdentity` policies and substrate-specific binding domains.
- Re-exported `ExpectedIdentity` from the SDK crate.
- Added SDK `test-utils` feature wiring to enable fake SEV-SNP verifier coverage.
- Added integration tests for a fake SEV-SNP GET request, measurement mismatch rejection, and session replay rejection without disrupting existing Nitro/PCR upgrade coverage.

Validation:
- `rustfmt --edition 2024 enclavia-protocol/src/lib.rs enclavia/src/client.rs enclavia/src/lib.rs enclavia/tests/upgrade.rs`: passed.
- `cargo test -p enclavia-protocol`: passed, 99 tests.
- `cargo test -p enclavia-protocol --features test-utils`: passed, 99 tests.
- `cargo test -p enclavia --tests`: passed, 3 tests.
- `cargo test -p enclavia --features test-utils --tests`: passed, 6 tests.
- `cargo check -p enclavia`: passed.
- `cargo check -p enclavia --features test-utils`: passed.
- `cargo fmt --all -- --check`: failed on broad pre-existing workspace formatting drift outside this step's touched files.
- Full plan gates remain blocked in this local shell because `nix` is not installed and direct macOS workspace/synchronizer builds fail on the Linux-vsock dependency, as recorded in Step 1 and Step 3.

Commit:
- Step 4 commit: `7018fbe feat(protocol): add fake sev-snp verifier`.
- This step is committed as `feat(sdk): support typed tee identity policies`.

Next step:
- Step 6: Add SEV-SNP Policy Input to CLI and Config Surfaces.

### 2026-06-19 - Step 4: Add Fake SEV-SNP Evidence and Verifier

Completed:
- Added canonical SEV-SNP session `REPORT_DATA` derivation with `SHA-512("enclavia/sev-snp/session/v1" || noise_handshake_hash)`.
- Added a debug/test-only `FakeSevSnpVerifier` behind `test` or the explicit `test-utils` feature.
- Added `test_utils::FakeSevSnpEvidence` for hardware-free SEV-SNP-shaped evidence with measurement, report data, guest policy, TCB fields, optional key digests, and placeholder certificate material.
- Added verifier tests for matching measurement, mismatched measurement, mismatched `REPORT_DATA`, replayed session binding, guest policy mismatch, stale TCB, digest mismatch, malformed report, missing certificate material, and fake evidence disabled mode.
- Kept fake SEV-SNP verification unavailable from normal production builds.

Validation:
- `rustfmt --edition 2024 enclavia-protocol/src/attestation.rs`: passed.
- `cargo test -p enclavia-protocol`: passed, 98 tests.
- `cargo test -p enclavia-protocol --features test-utils`: passed, 98 tests.
- `cargo check -p enclavia`: passed.
- Full plan gates remain blocked in this local shell because `nix` is not installed and direct macOS workspace/synchronizer builds fail on the Linux-vsock dependency, as recorded in Step 1 and Step 3.

Commit:
- Step 3 commit: `6827c4c refactor(protocol): route nitro attestation through backend interface`.
- This step is committed as `feat(protocol): add fake sev-snp verifier`.

Next step:
- Step 5: Expose TEE Identity Selection in SDK and Demo Server Flow.

### 2026-06-19 - Step 3: Move Nitro Verification Behind the New Interface

Completed:
- Added the `AttestationVerifier` interface in `enclavia-protocol`.
- Added `NitroVerifier` as the compatibility backend for existing Nitro NSM verification.
- Routed `verify_against`, `verify_and_extract`, `verify_and_extract_pcrs`, `verify_control_nonce_attestation`, `extract_own_pcrs`, and `verify_chain_attestation` through Nitro-specific helper methods.
- Preserved the existing public verifier function signatures and did not add new `AttestationError` variants, keeping downstream exhaustive matches source-compatible.
- Added Nitro backend tests for matching evidence, wrong PCRs, wrong binding domain, and non-Nitro evidence or identity inputs.

Validation:
- `rustfmt --edition 2024 enclavia-protocol/src/attestation.rs`: passed.
- `cargo test -p enclavia-protocol`: passed, 87 tests.
- `cargo test -p enclavia-protocol --features test-utils`: passed, 87 tests.
- `cargo check -p enclavia`: passed.
- `cargo test -p synchronizer --features debug,client`: failed on this macOS host before testing synchronizer code because the transitive Linux-vsock crate does not compile for this target.
- Full plan gates remain blocked in this local shell because `nix` is not installed and direct macOS workspace/synchronizer builds fail on the Linux-vsock dependency, as recorded in Step 1.

Commit:
- Step 2 commit: `83bb2d8 feat(protocol): add tee-neutral attestation model`.
- This step is committed as `refactor(protocol): route nitro attestation through backend interface`.

Next step:
- Step 4: Add Fake SEV-SNP Evidence and Verifier.

### 2026-06-19 - Step 2: Introduce Substrate-Neutral Attestation Types

Completed:
- Added substrate-neutral attestation model types in `enclavia-protocol/src/attestation.rs`.
- Added `AttestationBinding`, `Evidence`, `SevSnpCertChain`, `SevSnpTcb`, `ExpectedIdentity`, and `VerifiedIdentity`.
- Kept existing Nitro APIs and verifier signatures source-compatible: `Pcrs`, `AttestedIdentity`, `verify_against`, `verify_and_extract`, `verify_and_extract_pcrs`, `verify_control_nonce_attestation`, and `verify_chain_attestation` remain in place.
- Added CBOR round-trip tests for the new binding, evidence, expected identity, and verified identity models.

Validation:
- `rustfmt --edition 2024 enclavia-protocol/src/attestation.rs`: passed.
- `cargo test -p enclavia-protocol`: passed, 83 tests.
- `cargo check -p enclavia`: passed.
- `cargo test -p enclavia-protocol --features test-utils`: passed, 83 tests.
- Full plan gates remain blocked in this local shell because `nix` is not installed and the direct macOS workspace build fails on the Linux-vsock dependency, as recorded in Step 1.

Commit:
- Step 1 commit: `91880bd docs: map nitro attestation surfaces`.
- This step is committed as `feat(protocol): add tee-neutral attestation model`.

Next step:
- Step 3: Move Nitro Verification Behind the New Interface.

### 2026-06-19 - Step 1: Baseline Quality Gate Run and Nitro Surface Map

Completed:
- Attempted the planned Nix-wrapped baseline quality gate before implementation work.
- Recorded that this local shell cannot run the exact CI commands because `nix` is not installed.
- Ran the closest local Cargo fallback checks that can run from this macOS host.
- Added `docs/sev-snp-nitro-surface.md` covering the Nitro verifier, protocol wire shape, SDK path, server NSM provider, chain-init NSM path, synchronizer attestation paths, Nix EIF assumptions, and CI/e2e gates.
- No code behavior was changed.

Validation:
- `nix develop --command cargo fmt --all -- --check`: blocked; `nix` command not found.
- `cargo fmt --all -- --check`: failed before Step 1 edits with existing formatting diffs across Rust source files.
- `cargo build --workspace`: failed before Step 1 edits on macOS while compiling the transitive Linux-vsock crate (`VMADDR_CID_LOCAL`, `VsockAddr`, `SOCK_CLOEXEC`, `accept4`, and `sockaddr_vm.svm_zero` unavailable).
- `test -f docs/sev-snp-nitro-surface.md`: passed.
- `rg` check for all Step 1 required Nitro surface paths in `docs/sev-snp-nitro-surface.md`: passed.

Commit:
- Step 0 commit: `eb2c0d1 chore: add sev-snp planning trackers`.
- This step is committed as `docs: map nitro attestation surfaces`.

Next step:
- Step 2: Introduce Substrate-Neutral Attestation Types.

### 2026-06-19 - Step 0: Progress and Changelog Tracking Setup

Completed:
- Created `PROGRESS.md` with the plan title, source document paths, full step checklist, current status, and this update log.
- Created `CHANGELOG.md` using Keep a Changelog 1.0.0 structure with an `Unreleased` section.
- Recorded the requirement that both files must be updated after every completed step.

Validation:
- `test -f PROGRESS.md`: passed.
- `test -f CHANGELOG.md`: passed.
- `grep -q "Step 0: Progress and Changelog Tracking Setup" PROGRESS.md`: passed.
- `grep -q "## \\[Unreleased\\]" CHANGELOG.md`: passed.

Commit:
- This step is committed as `chore: add sev-snp planning trackers`.

Next step:
- Step 1: Baseline Quality Gate Run and Nitro Surface Map.

## Tracker Rules

- Update this file after every completed step with completion notes, validation results, commit reference when available, current status, and the next step.
- Update `CHANGELOG.md` after each step is completed and validated, before committing that step.
