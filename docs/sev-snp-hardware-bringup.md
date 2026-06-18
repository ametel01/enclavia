# SEV-SNP Hardware Bring-Up

This guide proves one narrow milestone: boot an SEV-SNP guest, produce a report bound to Enclavia's canonical `REPORT_DATA`, collect AMD certificate material, and verify the report outside the guest. It does not prove the hosted control plane, serverless routing, warm pools, storage, egress, or production image builder.

## References

- AMD SEV-SNP attestation overview: https://www.amd.com/content/dam/amd/en/documents/developer/lss-snp-attestation.pdf
- Linux SEV guest API: https://docs.kernel.org/virt/coco/sev-guest.html
- QEMU AMD SEV documentation: https://www.qemu.org/docs/master/system/i386/amd-memory-encryption.html
- Ubuntu SEV-SNP host notes: https://ubuntu.com/server/docs/how-to/virtualisation/sev-snp/
- VirTEE `snpguest`: https://github.com/virtee/snpguest

## Host Assumptions

Use a dedicated AMD EPYC host with SEV-SNP support. Milan or newer EPYC parts are the practical baseline. Cloud confidential VM products may work, but this guide assumes direct host control first because firmware, KVM, QEMU, OVMF, and certificate handling are easier to inspect.

Firmware/BIOS checklist:

- Enable SVM/AMD-V.
- Enable SME/SEV.
- Enable SEV-SNP.
- Enable IOMMU when the platform exposes it as a separate option.
- Allocate enough SEV/SEV-ES/SNP ASIDs for at least one guest.
- Record the platform generation, firmware version, and any SNP-related BIOS setting names in the bring-up notes.

Host kernel and KVM checklist:

```text
uname -a
cat /sys/module/kvm_amd/parameters/sev
cpuid -1 -l 0x8000001f
ls -l /dev/sev
```

Expected shape:

- `cat /sys/module/kvm_amd/parameters/sev` prints `Y`.
- CPUID leaf `0x8000001f` reports SME, SEV, SEV-ES, and SEV-SNP.
- `/dev/sev` exists on the host.
- QEMU and OVMF are new enough to expose `sev-snp-guest`.

Ubuntu 25.04 and newer document host-side SEV-SNP support. Older distributions may require vendor kernels, AMDSEV builds, or backported QEMU/OVMF packages.

## Launch A Guest

Use a current QEMU with SNP support and an OVMF build that supports SEV-SNP. The exact `cbitpos` and `reduced-phys-bits` values are platform-specific; confirm them from host tooling or your distro/vendor documentation.

Skeleton command:

```text
qemu-system-x86_64 \
  -enable-kvm \
  -nographic \
  -machine q35,memory-backend=ram1,memory-encryption=sev0,vmport=off \
  -object memory-backend-memfd,id=ram1,size=6G,share=true,prealloc=false \
  -object sev-snp-guest,id=sev0,cbitpos=47,reduced-phys-bits=1,kernel-hashes=on,policy=0x30000 \
  -cpu EPYC-v4 \
  -smp 6 \
  -m 6G \
  -bios /path/to/OVMF.amdsev.fd \
  -drive if=virtio,format=qcow2,file=/path/to/guest.qcow2 \
  -net nic,model=e1000 \
  -net user,hostfwd=tcp::2222-:22
```

Inside the guest:

```text
dmesg | grep -i -E 'sev|snp'
ls -l /dev/sev-guest
```

Expected shape:

- The kernel reports SEV-SNP/confidential virtualization.
- `/dev/sev-guest` exists.
- `modprobe sev-guest` succeeds if the driver was built as a module.

If `/dev/sev-guest` is missing, this is a guest/kernel launch problem, not an Enclavia verifier problem.

## Generate Bound Report Data

Enclavia's current SEV-SNP session binding is:

```text
REPORT_DATA = SHA-512("enclavia/sev-snp/session/v1" || noise_handshake_hash)
```

For a manual fixture, use a random 32-byte stand-in for the Noise handshake hash and write the derived 64-byte request data:

```text
python3 - <<'PY'
import hashlib
import os

domain = b"enclavia/sev-snp/session/v1"
handshake_hash = os.urandom(32)
report_data = hashlib.sha512(domain + handshake_hash).digest()

open("handshake_hash.hex", "w").write(handshake_hash.hex() + "\n")
open("report_data.bin", "wb").write(report_data)
open("report_data.hex", "w").write(report_data.hex() + "\n")
PY
```

Keep `handshake_hash.hex`; the Enclavia verifier fixture test needs it.

## Produce A Report In The Guest

Option A, provider smoke test:

```text
cargo test -p enclavia-server --features sev-snp \
  real_sev_snp_provider_fetches_report_when_device_exists -- --ignored --nocapture
```

This proves the Enclavia provider can open `/dev/sev-guest` and request typed evidence, but it does not save a fixture to disk.

Option B, `snpguest` fixture capture:

```text
git clone https://github.com/virtee/snpguest
cd snpguest
cargo build --release
install -m 0755 target/release/snpguest ~/.local/bin/snpguest
cd -

snpguest report attestation-report.bin report_data.bin
snpguest display report attestation-report.bin
```

The report command writes a binary report whose `REPORT_DATA` should equal `report_data.hex`.

## Collect Certificates

First try the extended guest path, which asks the host-provided certificate table for ARK/ASK/VCEK:

```text
mkdir -p certs-ext
snpguest certificates der certs-ext
```

If the host did not preload the certificate table, fetch from AMD KDS:

```text
mkdir -p certs-kds
snpguest fetch ca der certs-kds -r attestation-report.bin -e vcek
snpguest fetch vcek der certs-kds attestation-report.bin
snpguest verify certs certs-kds
```

`snpguest` also supports PEM. The Enclavia verifier accepts DER or PEM, but keep all three files in the same encoding for the first run.

## Verify With snpguest

```text
snpguest verify attestation certs-kds attestation-report.bin
```

Expected shape:

- Certificate verification succeeds.
- Report signature verification succeeds.
- Displayed `Report Data` equals `report_data.hex`.
- Displayed `Measurement`, `Guest Policy`, and `Reported TCB` are copied into the Enclavia fixture environment below.

## Verify With Enclavia

Set paths and policy from the captured report. Certificate filenames vary by `snpguest` version and encoding; inspect `certs-kds` and point each variable at the matching ARK, ASK, and VCEK file.

```text
export ENCLAVIA_SEV_SNP_REPORT=$PWD/attestation-report.bin
export ENCLAVIA_SEV_SNP_ARK=$PWD/certs-kds/ark.der
export ENCLAVIA_SEV_SNP_ASK=$PWD/certs-kds/ask.der
export ENCLAVIA_SEV_SNP_VCEK=$PWD/certs-kds/vcek.der
export ENCLAVIA_SEV_SNP_HANDSHAKE_HASH_HEX=$(cat handshake_hash.hex)
export ENCLAVIA_SEV_SNP_MEASUREMENT_HEX=<48-byte measurement hex from report>
export ENCLAVIA_SEV_SNP_GUEST_POLICY=0x30000
export ENCLAVIA_SEV_SNP_MIN_TCB=boot_loader,tee,snp,microcode

cargo test -p enclavia-protocol \
  real_sev_snp_verifier_accepts_local_fixture -- --ignored --nocapture
```

Expected output:

```text
test attestation::tests::real_sev_snp_verifier_accepts_local_fixture ... ok
```

Record the exact command output, host generation, guest kernel, QEMU version, OVMF source, measurement, guest policy, and TCB in `PROGRESS.md` or a hardware-run note.

## Failure Triage

`/dev/sev-guest` is missing:

- Confirm the guest is actually launched as SEV-SNP.
- Confirm the guest kernel has `CONFIG_SEV_GUEST` enabled or the `sev-guest` module available.
- Check `dmesg` for SNP guest driver errors.

`snpguest certificates` returns no ARK/ASK/VCEK:

- The host may not have loaded the extended certificate table.
- Use KDS fetch commands and keep the fetched certs with the report fixture.

Report signature fails:

- Ensure VCEK matches the report's chip ID, reported TCB, and processor model.
- Re-fetch VCEK using the report path rather than a manually supplied processor model.
- Do not mix DER and PEM files in one run.

Enclavia verifier rejects `REPORT_DATA`:

- Recompute `report_data.bin` from the exact `handshake_hash.hex`.
- Confirm the report was generated from `report_data.bin`, not `--random`.
- Confirm `ENCLAVIA_SEV_SNP_HANDSHAKE_HASH_HEX` is the 32-byte hash, not the 64-byte `REPORT_DATA`.

Enclavia verifier rejects measurement, policy, or TCB:

- Treat this as a policy failure first.
- Copy the displayed report fields exactly.
- Lowering minimum TCB may be acceptable for a lab fixture, but do not loosen production policy without a recorded firmware decision.

## CI Boundary

Default CI should continue to run local protocol, SDK, CLI, fake-provider, and verifier tests without SEV-SNP hardware. Hardware validation is a separate manual or hardware-runner gate because it depends on firmware, host kernel, QEMU, OVMF, guest kernel, `/dev/sev-guest`, and KDS availability.
