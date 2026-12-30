# Qualification results

Both [strict runs](README.md) passed all six suites. Each ledger contains
52 passing cases, 10 detected negative controls (`NEG_CAUGHT`), and zero
failures. The certificate gate allows documented differences from x509-limbo.
The full run found 51 such differences.

## Measured revision and host

- Rust revision `e43625b6ce2af749e7679153d0b4d2358c5be378`
- Git tree `7ec89ae8273fb06e6650d45508268a4a82095884`
- Quick ledger SHA-256 `4720fe755186bc902c0fbe9c3a5599b8772c875cbde68752fff2eba423363991`
- Full ledger SHA-256 `4732922223ca4cbb263ac5b3f65d9c284d4757ba7ab2195acb3cf5ef99019fd6`

The commits after the measured revision change only this report, the
qualification guide, and the root README.
Both runs used seed 1 on Ubuntu 24.04.5 LTS, Linux
`7.3.8-070308-generic`, x86-64, AMD Ryzen AI Max+ 395 with Radeon 8060S,
16 physical cores, 32 hardware threads, and 123 GiB of usable RAM.
The kernel reported `io_uring_disabled=0` and `perf_event_paranoid=2`.

Workspace formatting, Clippy, 482 test executions, and rustdoc
with warnings denied passed. `cargo deny check sources licenses` passed with
three unused license allowances. The existing bans findings in `deny.toml`
remain outside that check. Standalone formatting, Clippy, 306 offline tests,
and the strict host check passed. The workspace total includes five policy
tests that also run in the TLS boundary binary. Standalone Clippy exited
with status zero and one Cargo warning for the unused `sonic-rs` dependency
in the [qualification manifest](Cargo.toml#L23).

### Tool versions

| Command | Version reported by the host check |
| --- | --- |
| `cargo` | `cargo 1.103.0-nightly (09f5d233d 2026-12-22)` |
| `cargo-deny` | `cargo-deny 0.20.2` |
| `cargo-fuzz` | `cargo-fuzz 0.13.2` |
| `docker` | `Docker version 29.9.3, build 5457199` |
| `git` | `git version 2.43.0` |
| `go` | `go version go1.25.5 linux/amd64` |
| `h2load` | `h2load nghttp2/1.59.0` |
| `h2spec` | `Version: 2.6.0 (70ac2294010887f48b18e2d64f5cccd48421fad1)` |
| `ip` | `ip utility, iproute2-6.1.0, libbpf 1.3.0` |
| `miri` | `miri 0.1.0 (33686a5743 2026-12-24)` |
| `openssl` | `OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)` |
| `perf` | `perf version 6.8.12` |
| `rustc` | `rustc 1.103.0-nightly (33686a574 2026-12-24)` |
| `wrk2` | `wrk 4.0.0 [epoll] Copyright (C) 2012 Will Glozer` |

The runner used Python 3.15.0, pytest 9.1.0, sccache 0.17.0, rustfmt
1.13.0-nightly, Clippy 0.1.102, CMake 4.4.5, and LLVM 23.0.0. The drivers use
`aws-lc-sys` 0.46.0. The Rust peer uses rustls 0.23.49. Each run records
the exact input hashes and Docker image IDs in `host.json`.

## Coverage

| Suite | Quick PASS | Full PASS | Controls per mode |
| --- | --- | --- | --- |
| `proto_conformance` | 6 | 6 | 3 |
| `tls_interop` | 14 | 14 | 2 |
| `proactor_dma_chaos` | 8 | 8 | 1 |
| `fuzz_equiv_ub` | 12 | 12 | 1 |
| `dns_pool_gateway_resilience` | 5 | 5 | 2 |
| `bench_soak_tma` | 7 | 7 | 1 |

### Protocol conformance

Autobahn ran 120 cases per role in quick mode and 301 per role in full mode.
Each role had three informational cases, zero failures, and zero non-strict
outcomes. Both runs completed all 147 strict h2spec cases without skips.
HPACK matched 10,647 blocks in 162 stories and 47,142 blocks in 446 stories,
respectively. HTTP/1 matched 60 Garden vectors and four round trips.
HTTP/2 remained responsive after five stress cases, including 2,000 rapid resets.

### TLS interoperability

OpenSSL and rustls each completed 12 handshakes per role, Go completed four
per role, and nginx completed 12. Go selected its own cipher. The TLS 1.3
tests covered HTTP/1.1 and HTTP/2 with and without client authentication.
Both runs rejected all three downgrade attempts, both missing-ALPN cases,
and seven weak or malformed credentials. All six expected fatal alerts
arrived and all three truncations were detected.

The [TLS matrix](spec/tls_interop_matrix.json) selects server validation
and excludes CRL and ML-DSA cases. Quick mode checked 186 chains. Full mode
added BetterTLS for a total of 9,758. Both found 51 registered divergences,
zero unregistered differences, and zero stale entries. The gate matches the
case ID, expected result, actual result, and verification error.

The [register](src/proto_tls/x509_limbo_register.json) lists 46 unexpected
acceptances and five unexpected rejections. It shares 42 case IDs with the
C++ register. The other nine are acceptances with `aws-lc-sys` 0.46.0.
Seven concern trust anchors, including a directly trusted leaf. Two concern
2,052-bit RSA keys, which meet the minimum size despite their non-byte-aligned
length. Passing this gate means the observed differences match the register.

### Proactor and buffer lifetimes

Each ring mode ran 1,000 in-flight rounds in quick mode and 10,000 in full mode.
The full run routed 10,032 shared-ring completions without misrouting. It
reported zero corrupted HTTPS uploads or WSS frames. The peer reset case
observed zero `SIGPIPE` signals over 1,000 resets.

The [drop case](src/chaos_fuzz/chaos.rs#L290) calls `HttpClient::shutdown_with`
before dropping the client. This measures clean teardown. If a client drops
with outstanding `io_uring` work and no shutdown,
[`Connection::drop`](../crates/nexora/src/pool/connection.rs#L278) deliberately
retains affected descriptors and DMA buffers to prevent kernel use-after-free
and descriptor reuse while operations are pending.

### Fuzzing, fragmentation, and Miri

| Mode | Fuzzer executions | Crashes | Fragmented decodes | Mismatches |
| --- | --- | --- | --- | --- |
| Quick | 617011 | 0 | 675 | 0 |
| Full | 2323208 | 0 | 5475 | 0 |

Six targets ran with a full-mode budget of 60 seconds each. The equivalence
checks compared five chunking plans for HTTP/1, HTTP/2, WebSocket, and TLS.

Both Miri models ran 13 tests across three pure Rust targets with zero
reported undefined behavior. Stacked Borrows and Tree Borrows covered
codec provenance, inbox delivery, and the ALPN callback's pointer lifetime.
Miri cannot execute AWS-LC. The native TLS paths ran under AddressSanitizer
and libFuzzer. These results apply to the exercised inputs and paths.

### DNS, pooling, and gateway resilience

| Case | Quick | Full | Full failures |
| --- | --- | --- | --- |
| Dual-stack DNS scenarios | 10 | 10 | 0 |
| Pool scenarios | 6 | 6 | 0 |
| Redirect scenarios | 6 | 6 | 0 |
| Healthy requests alongside faulty peers | 100 | 1000 | 0 |
| Responder scenarios | 4 | 4 | 0 |

Before the [idle accounting fix](../crates/nexora/src/client.rs#L341),
unclaimed ready connections missed `mark_idle` and ignored `idle_timeout`
and `max_idle_per_origin`. Queued requests now get first claim. The client
then accounts for idle connections and expires those over the limits.

### Benchmarks and soak

Both runs counted zero heap allocations and zero extra system calls across
100,000 iterations of the [steady-state loop](src/gateway_bench/steady.rs#L51).
This covers header scanning, frame decoding, masking, socket state, and pool
bookkeeping after setup. It excludes whole requests and handshakes.
Four code generation probes reported zero IR violations. The full run
recorded two hardware counter values and 4,035 cache-to-cache samples.
These samples confirm counter availability. They do not identify a bottleneck.

| Mode | Seconds | Operations | RSS change (MiB) | Errors |
| --- | --- | --- | --- | --- |
| Quick | 15 | 2095467 | -0.5625 | 0 |
| Full | 600 | 82258308 | -3.5 | 0 |

Both runs ended with zero net descriptor or timer changes and zero leaked slots.

The [soak](src/gateway_bench/traffic.rs#L350) alternates HTTP/1.1, HTTP/2,
and WebSocket echo with periodic timers. RSS drift compares the end of the
timed loop with the post-warmup baseline.

## Negative controls

Each baseline passed and each deliberate change triggered the expected
check in both modes. One control can test multiple changes.

| Control | Detected outcome | Changes caught per mode |
| --- | --- | --- |
| `neg_ws_unchecked_utf8` | `autobahn_utf8_failure` | 1 |
| `neg_h2_zero_window_update` | `h2spec_window_update_zero` | 1 |
| `neg_h2_continuation_flood` | `h2_continuation_flood_unbounded` | 1 |
| `neg_skip_hostname_check` | `tls_hostname_bypass_caught` | 1 |
| `neg_accept_tls12_downgrade` | `tls12_downgrade_caught` | 1 |
| `neg_uring_fd_or_timer_leak` | `uring_fd_or_timer_leak_caught` | 3 |
| `neg_equiv_corrupt_chunk` | `equiv_event_mismatch` | 4 |
| `neg_bad_peer_aborts_server` | `healthy_peer_dropped` | 1 |
| `neg_redirect_https_downgrade` | `https_downgrade_followed` | 1 |
| `neg_steady_alloc_injected` | `steady_heap_allocation_detected` | 1 |

## Cross-language measurements

The [comparison script](scripts/compare_cross_lang.py) reads the two full
benchmark ledgers. The sibling C++ revision was
`fcb2ebeb9993b8d6d559ebdbb9fdbe498b8b9ba9`. Its combined full ledger had
SHA-256 `7127754530b413d24fea83736d71bed5f985bc893949fd8f412a10b3ddf05586`.

The Rust driver targeted 5,000 requests per second in quick mode and 20,000
in full mode. Each workload used three blocks in Nexora, nginx, nginx,
Nexora order. The HTTP generator and servers ran on separate physical cores
chosen from recent CPU activity, including sibling threads. For WebSocket
echo, nginx proxied the native service. The comparison below uses the
Nexora measurements from separate runs on the two implementations.

### HTTP scheduling

HTTP/1 uses wrk2's uncorrected latency histogram to exclude its scheduling
timer. HTTP/2 measures from the start of each h2load burst, including time
queued behind the stream limit. The runner tracks schedule lateness separately.
Each HTTP run must reach 90% of the target rate and stay at or below 50,000
microseconds for corrected p99.9.

| Protocol | Service p99.9 | Corrected p99.9 | Backlog | Minimum RPS |
| --- | --- | --- | --- | --- |
| HTTP/1.1 | 582.6666666666666 | 6610.0 | 6027.333333333333 | 19984.73 |
| HTTP/2 | 4178.333333333333 | 12039.0 | 7860.666666666667 | 19930.98 |

The full Rust rows show mean service p99.9, maximum corrected p99.9,
and their nonnegative difference in microseconds. The difference is a
scheduling diagnostic. It does not measure individual queue times.

### Variation between sessions

**These separate sessions do not rank the implementations.** Both used
the same nginx image, load, and block order. The table shows the mean of
six nginx run percentiles in microseconds. The ratio divides the Rust
session value by the C++ session value.

| nginx workload | Metric | C++ session | Rust session | Ratio |
| --- | --- | --- | --- | --- |
| `h1_wrk2` | p50 | 7.0 | 14.0 | 2x |
| `h1_wrk2` | p99.9 | 125.33333333333333 | 541.5 | 4.32048x |
| `h2_h2load` | p99.9 | 1774.8333333333333 | 4464.5 | 2.51545x |
| `ws_echo` | p99.9 | 148.62 | 717.5748333333332 | 4.82825x |
| `defer_taskrun / event_driven` | p99.9 | 70.76866666666668 | 516.3166666666666 | 7.29584x |
| `sqpoll` | p99.9 | 88.25666666666666 | 1256.3068333333333 | 14.2347x |

Across HTTP and WebSocket, the nginx p99.9 ratio reached about 4.8x.
For each of these workloads, the control shifted more than the corresponding
Nexora measurement. The ring controls varied even more. The ledgers cannot
separate implementation effects from changes in session conditions.

### SQPOLL tail latency

Each row summarizes six Nexora run values for p99.9 in microseconds.
The largest observation in each session pulls the mean upward. The C++
session has the larger mean and the smaller median. Switching the summary
statistic reverses the order.

| Session | Mean | Median | Largest run |
| --- | --- | --- | --- |
| C++ | 1312.7506666666666 | 322.8505 | 6413.923 |
| Rust | 927.8560000000001 | 435.066 | 3034.862 |

### Full-mode ratios

Both implementations ran near the offered rate. `compare_cross_lang.py`
computes `C++ / Rust` for throughput in requests per second and
`Rust / C++` for latency in microseconds. Each latency is a mean of run
percentiles. The ring summary averages the two modes. The recorded ratios
describe the two sessions. They cannot establish a controlled speedup
or peak capacity.

| Case | Metric | C++ | Rust | Recorded ratio |
| --- | --- | --- | --- | --- |
| h1_wrk2 | throughput_rps | 19988.115 | 19987.353333333333 | 1.00004x |
| h1_wrk2 | p50_us | 8.0 | 14.166666666666666 | 1.77083x |
| h1_wrk2 | p99_us | 22.666666666666668 | 33.166666666666664 | 1.46324x |
| h1_wrk2 | p999_us | 163.5 | 582.6666666666666 | 3.56371x |
| h2_h2load | throughput_rps | 19955.376666666667 | 19959.513333333332 | 0.999793x |
| h2_h2load | p50_us | 757.1666666666666 | 605.8333333333334 | 0.800132x |
| h2_h2load | p99_us | 1599.8333333333333 | 3237.8333333333335 | 2.02386x |
| h2_h2load | p999_us | 2165.3333333333335 | 4178.333333333333 | 1.92965x |
| ws_echo | throughput_rps | 19999.52866666667 | 20000.322212909174 | 0.99996x |
| ws_echo | p50_us | 6.3535 | 6.8975 | 1.08562x |
| ws_echo | p99_us | 13.985333333333331 | 20.345 | 1.45474x |
| ws_echo | p999_us | 31.248833333333334 | 88.335 | 2.82683x |
| ring_modes | throughput_rps | 19993.989083333334 | 20000.805984156752 | 0.999659x |
| ring_modes | p50_us | 8.88675 | 7.855916666666667 | 0.884003x |
| ring_modes | p99_us | 452.05008333333325 | 196.18983333333333 | 0.434x |
| ring_modes | p999_us | 695.289 | 513.30325 | 0.738259x |
| defer_taskrun / event_driven | throughput_rps | 19993.380833333333 | 20000.805222424253 | 0.999629x |
| defer_taskrun / event_driven | p50_us | 9.187666666666667 | 7.634333333333333 | 0.830933x |
| defer_taskrun / event_driven | p99_us | 19.6105 | 22.23266666666667 | 1.13371x |
| defer_taskrun / event_driven | p999_us | 77.82733333333333 | 98.7505 | 1.26884x |
| sqpoll / sqpoll | throughput_rps | 19994.597333333335 | 20000.80674588925 | 0.99969x |
| sqpoll / sqpoll | p50_us | 8.585833333333333 | 8.0775 | 0.940794x |
| sqpoll / sqpoll | p99_us | 884.4896666666665 | 370.147 | 0.418487x |
| sqpoll / sqpoll | p999_us | 1312.7506666666666 | 927.8560000000001 | 0.706803x |
