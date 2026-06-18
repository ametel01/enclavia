# SEV-SNP Minimal Runtime Prototype

This prototype demonstrates the smallest Enclavia-style SEV-SNP flow: a workload listens on guest loopback, `enclavia-server` terminates the existing Noise protocol, the server returns SEV-SNP evidence in the typed attestation envelope, the SDK verifies the SEV-SNP identity policy, and one HTTP request crosses the encrypted tunnel.

It deliberately excludes storage, egress, upgrade chains, synchronizer, snapshot/resume, warm pools, and hosted control-plane integration.

## Preconditions

- Complete the hardware bring-up in [`sev-snp-hardware-bringup.md`](./sev-snp-hardware-bringup.md) first.
- Run inside an SEV-SNP guest with `/dev/sev-guest`.
- Build `enclavia-server` for Linux with the `sev-snp` feature.
- Provide the existing WebSocket-to-vsock router on the host side. This repository defines the server and SDK wire protocol, but the production router remains outside this repo.
- Know the expected SEV-SNP policy fields from the launch: measurement, guest policy, and minimum TCB.

## Build The Server

On the build host:

```text
cargo build -p enclavia-server --features sev-snp --release --target x86_64-unknown-linux-gnu
```

Copy the resulting `enclavia-server` binary into the guest image or guest filesystem.

## Start The Workload

Inside the SEV-SNP guest:

```text
mkdir -p /tmp/enclavia-demo
printf 'sev-snp tunnel ok\n' >/tmp/enclavia-demo/index.txt
python3 -m http.server 8080 --bind 127.0.0.1 --directory /tmp/enclavia-demo
```

Expected shape:

- `curl http://127.0.0.1:8080/index.txt` returns `sev-snp tunnel ok` inside the guest.
- Nothing on the host can reach this loopback service directly.

## Start enclavia-server

Inside the same SEV-SNP guest:

```text
export ENCLAVIA_ATTESTATION_BACKEND=sev-snp
export RUST_LOG=info
./enclavia-server --container-addr 127.0.0.1:8080
```

Expected shape:

- Startup logs include `attestation_backend=sev-snp`.
- The public Noise responder listens on vsock port `5000`.
- The control channel listens on vsock port `5007`.
- If `/dev/sev-guest` is unavailable, attestation requests fail with a SEV-SNP guest-attestation error before any workload traffic is proxied.

## Connect The Host Router

On the host, point the existing WebSocket-to-vsock router at the guest CID and server vsock port:

```text
export ENCLAVIA_GUEST_CID=<guest-cid>
export ENCLAVIA_GUEST_VSOCK_PORT=5000
export ENCLAVIA_ROUTER_LISTEN=127.0.0.1:9000
```

Start the router with the same settings. The exact command is router-repo specific; the required behavior is a byte-for-byte WebSocket bridge between SDK clients and guest vsock `ENCLAVIA_GUEST_CID:5000`.

Failure boundary:

- Router cannot connect to vsock: transport failure.
- Router connects but the SDK fails during `RequestAttestation`: attestation failure or policy rejection.
- SDK connects and verifies but `GET /index.txt` fails: workload failure.

## Connect A Client

Use the SDK with an explicit SEV-SNP identity policy:

```rust
use enclavia::{Client, ExpectedIdentity, Method, SevSnpTcb};

# async fn run() -> Result<(), enclavia::Error> {
let expected_identity = ExpectedIdentity::SevSnp {
    measurement: hex::decode("<48-byte-measurement-hex>").unwrap(),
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

let client = Client::builder("ws://127.0.0.1:9000")
    .expected_identity(expected_identity)
    .build()
    .await?;

let bundle = client.verification_bundle();
println!("verified identity: {:?}", bundle.identity);

let response = client.request(Method::Get, "/index.txt").send().await?;
println!("status: {}", response.status());
println!("{}", String::from_utf8_lossy(response.bytes()));
# Ok(())
# }
```

Expected shape:

```text
verified identity: SevSnp { measurement: ..., guest_policy: 196608, tcb: ... }
status: 200
sev-snp tunnel ok
```

The verification bundle contains the typed SEV-SNP evidence returned by the server and the parsed identity fields accepted by the verifier. Keep the printed identity fields with the hardware-run notes so later policy changes can compare measurement, guest policy, and TCB drift.

## Local Fake Variant

For local protocol exercises without SEV-SNP hardware, run the SDK's in-process fake SEV-SNP tunnel test:

```text
export ENCLAVIA_ATTESTATION_BACKEND=fake-sev-snp
export ENCLAVIA_FAKE_SEV_SNP_MEASUREMENT_HEX=$(python3 - <<'PY'
print("71" * 48)
PY
)
cargo test -p enclavia --features test-utils fake_sev_snp_identity_get_request_succeeds
```

This proves the Noise handshake, typed evidence envelope, SDK policy check, and one HTTP request through the tunnel shape. It does not prove AMD certificate validation or `/dev/sev-guest`; those require the real hardware flow above.
