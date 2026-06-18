# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Changed

- Route Nitro attestation verification through the new protocol backend interface while preserving existing public verifier signatures.

### Added

- Add a minimal SEV-SNP runtime prototype path with server backend selection, SDK verification bundles, and demo documentation.
- Add SEV-SNP hardware bring-up documentation for report generation, certificate collection, and verification.
- Add an in-enclave SEV-SNP guest attestation provider behind an explicit server feature, with Nitro provider wrappers preserved.
- Add a production SEV-SNP report verifier using VirTEE `sev`, with offline certificate-chain/signature verification and documented real-fixture requirements.
- Add CLI/config TEE identity policy inputs for Nitro PCR and SEV-SNP launch policies.
- Add SDK typed TEE identity selection and fake SEV-SNP request-flow coverage.
- Add fake SEV-SNP evidence utilities, session binding derivation, and debug/test verifier coverage.
- Add substrate-neutral attestation model types for Nitro and SEV-SNP evidence and identity policies.
- Document the current Nitro attestation compatibility surface for the SEV-SNP backend work.
- Establish progress and changelog tracking for the SEV-SNP implementation plan.
