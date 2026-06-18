# Enclavia SEV-SNP Docs

These docs are the current SEV-SNP implementation and validation trail for Enclavia. Read them as a sequence: first understand the Nitro contract that must keep working, then the SEV-SNP verifier model, then the hardware proof, then the smallest end-to-end runtime proof.

## Recommended Reading Order

1. [`sev-snp-nitro-surface.md`](./sev-snp-nitro-surface.md)

   Start here to understand the existing AWS Nitro compatibility surface. This page maps the current Nitro attestation APIs, SDK expectations, synchronizer behavior, Nix/EIF assumptions, and CI gates that SEV-SNP work must preserve.

2. [`sev-snp-verifier.md`](./sev-snp-verifier.md)

   Read this next for the production SEV-SNP verifier contract in `enclavia-protocol`: dependency choice, evidence shape, expected identity policy, session binding, certificate inputs, and fixture-test boundary.

3. [`sev-snp-hardware-bringup.md`](./sev-snp-hardware-bringup.md)

   Use this guide when you are ready to prove the verifier against real SEV-SNP hardware. It walks through host assumptions, guest launch, report-data generation, report and certificate collection, `snpguest` verification, and Enclavia fixture verification.

4. [`sev-snp-minimal-runtime-prototype.md`](./sev-snp-minimal-runtime-prototype.md)

   Read this last. It assumes hardware bring-up is complete and describes the narrow runtime prototype: `enclavia-server` in an SEV-SNP guest, typed SEV-SNP evidence through the existing Noise protocol, SDK policy verification, and one HTTP request over the tunnel.

## Reader Paths

- To review compatibility risk, read the Nitro surface map first, then compare it with the verifier and prototype docs.
- To validate real hardware, read the verifier doc, complete the hardware bring-up guide, then record the captured identity fields for later policy comparison.
- To exercise the runtime path, complete hardware bring-up before using the minimal runtime prototype.
- To work without SEV-SNP hardware, use the fake variant in the minimal runtime prototype only for local protocol shape testing.

## Boundaries

These docs are focused on SEV-SNP attestation and the smallest runtime proof inside this repository. They do not document the hosted control plane, production router, builder service, warm pools, storage, egress, or full synchronizer integration except where those systems define compatibility constraints.
