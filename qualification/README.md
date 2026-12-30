# Run Nexora qualification

Run these commands from the repository root. The [qualification workspace](Cargo.toml)
builds separately from the library. See the [measured results](RESULTS.md) for the
tested revision and tool versions.

## Prepare a quiet host

Use a dedicated x86-64 Linux host with at least two physical cores available.
Allow loopback traffic, Docker with host networking, `io_uring` with SQPOLL,
child tracing with `ptrace`, and hardware counters for `perf stat` and `perf c2c`.
Avoid concurrent builds, traffic generators, and network configuration changes.

Install Rust nightly with Clippy, rustfmt, Miri, and Rust sources. Install
cargo-deny, cargo-fuzz, Git, CMake, Clang, libclang, pkg-config, llvm-objdump,
curl, Python 3.11 or later, pytest, iproute2, Docker, OpenSSL 3, Go 1.25,
h2spec 2.6.0, wrk2, h2load, and perf.
Make the wrk2 executable available as `wrk2`. The build needs access to locked
dependencies or a populated Cargo cache.

The commands below assume an empty input cache. If you already have the
pinned inputs, skip the clone and download steps. Fetch the Rust peer's
dependencies before the run because the runner builds that peer offline.

```sh
unset LD_PRELOAD
export CARGO_BUILD_JOBS=3 RUST_TEST_THREADS=1
cargo fetch --manifest-path qualification/peers/rustls_peer/Cargo.toml --locked
docker pull crossbario/autobahn-testsuite:25.10.1
docker pull nginx:1.28.0-alpine
cache="$HOME/.cache/nexora-qual"
mkdir -p "$cache/x509-limbo"
git clone https://github.com/http2jp/hpack-test-case.git "$cache/hpack-test-case"
git -C "$cache/hpack-test-case" checkout --detach 8a1406e7d14bfcb6c046021f13cc15cfb162726d
limbo=815c1fbd1e84768bfb7d4b830f358a3e234a0901
curl -fL "https://raw.githubusercontent.com/C2SP/x509-limbo/$limbo/limbo.json" \
  -o "$cache/x509-limbo/limbo.json"
(cd qualification/spec && sha256sum -c SHA256SUMS)
python3 -B qualification/scripts/prepare_host.py --suite all --strict-tools
```

The host check verifies local inputs against the [protocol](spec/proto_matrix.json)
and [TLS](spec/tls_interop_matrix.json) specifications. It does not download them.
For a different cache, pass the same `--cache-dir` to the host check and runner.

## Check the runner offline

These tests check the runner and its controls without a live server.

```sh
pytest -q qualification/scripts/test_foundation.py \
  qualification/scripts/test_proto_tls.py \
  qualification/scripts/test_chaos_fuzz.py \
  qualification/scripts/test_gateway_bench.py
```

## Collect evidence

Choose a fresh output directory for each run. The runner replaces the ledger
in an existing directory. Let it take its own lock at `/run/lock/nexora-qual.lock`.
An outer lock on the same file will block the runner. The network guard checks
loopback addresses, routes, and routing rules around each suite.

```sh
python3 -B qualification/scripts/run.py --suite all --mode quick \
  --strict-tools --out-dir qualification/out/final-quick
python3 -B qualification/scripts/run.py --suite all --mode full \
  --strict-tools --out-dir qualification/out/final-full
```

To isolate one suite, replace `all` with a name from the table.

```sh
python3 -B qualification/scripts/run.py --suite tls_interop --mode quick \
  --strict-tools --out-dir qualification/out/tls-quick
```

| Suite | Scope |
| --- | --- |
| `proto_conformance` | WebSocket, HTTP/1, HTTP/2, and HPACK |
| `tls_interop` | TLS peers, alerts, and certificate paths |
| `proactor_dma_chaos` | Completions, cancellation, and buffer lifetimes |
| `fuzz_equiv_ub` | Sanitizers, input fragmentation, and Miri |
| `dns_pool_gateway_resilience` | DNS, idle connections, redirects, and peer isolation |
| `bench_soak_tma` | Latency, throughput, allocations, counters, and soak |

Keep the entire output directory. The top-level `host.json` records tool versions,
image IDs, and input hashes. Each suite writes `results.jsonl` and supporting
artifacts. The combined `results.jsonl` records one row per case after reconciliation
with the specifications. A `PASS` meets the case criteria. A `NEG_CAUGHT` means
the check detected the deliberate fault. Inspect the suite logs for any `FAIL`.
Require exit code zero and a complete combined ledger before quoting results.
The runner returns 1 for a failed case and 2 for a specification or host
check failure.

## Compare full runs

Set `CPP_LEDGER` to the sibling C++ run's `bench_soak_tma/results.jsonl`.
Use the suite ledger from each run. Different modes use different loads.

```sh
out=qualification/out/final-full
python3 -B qualification/scripts/compare_cross_lang.py \
  --rust-ledger "$out/bench_soak_tma/results.jsonl" \
  --cpp-ledger "${CPP_LEDGER:?Set CPP_LEDGER to the C++ benchmark ledger}" \
  --out-json "$out/cross_lang_compare.json" --out-md "$out/cross_lang_compare.md"
```

A ratio above one favors C++. The script divides C++ throughput by Rust
throughput and Rust latency by C++ latency.
