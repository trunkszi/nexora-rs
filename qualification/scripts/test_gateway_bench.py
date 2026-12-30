"""Offline checks for measurements and negative controls."""

import json
import sys
from unittest.mock import MagicMock

import compare_cross_lang as compare
import pytest
import run_bench_soak_tma as bench
import run_dns_pool_gateway_resilience as gateway


@pytest.mark.parametrize(
    ("ticks", "expected"),
    [
        ((18, 0, 2, 0, 0, 2), (1, 3)),
        ((18, 16, 20, 0, 0, 0), (4, 3)),
    ],
)
def test_http_cpus_pick_idle_siblings_on_distinct_cores(monkeypatch, ticks, expected):
    samples = iter(((0,) * 6, ticks))

    def read(path):
        if path.name == "thread_siblings_list":
            core = int(path.parents[1].name[3:]) % 3
            return f"{core},{core + 3}"
        assert str(path) == "/proc/stat"
        return "\n".join(f"cpu{i} {n} 0 0 0 0" for i, n in enumerate(next(samples)))

    monkeypatch.setattr(bench.os, "sched_getaffinity", lambda _: set(range(6)))
    monkeypatch.setattr(bench.time, "sleep", lambda _: None)
    monkeypatch.setattr(bench.Path, "read_text", read)
    assert bench.http_cpus() == expected


def wrk_output(tail="1.94ms"):
    return f"""Latency Distribution (HdrHistogram - Recorded Latency)
50.000% 970us
99.000% 1.9ms
99.900% {tail}
Total count = 12001]
Latency Distribution (HdrHistogram - Uncorrected Latency (measured without taking delayed starts into account))
50.000% 9us
99.000% 24us
99.900% 51us
100.000% 3ms
Total count = 12001]
Requests/sec: 5001.2"""


def test_wrk_timer_is_not_service_time():
    sample = wrk_output()
    result = bench.parse_wrk(sample)
    assert [result[k] for k in bench.METRICS] == [5001.2, 9, 24, 51]
    assert result["samples"] == 12001
    assert result["raw_max_us"] == 3000 and result["corrected_p999_us"] == 1940
    for error in ("Non-2xx or 3xx responses: 1", "Socket errors: timeout 1"):
        with pytest.raises(ValueError):
            bench.parse_wrk(sample + "\n" + error)


def test_isolated_backlog_survives_aggregation():
    rows = [
        dict(target=t, **bench.parse_wrk(wrk_output()))
        for t in ("nexora", "nginx", "nginx", "nexora") * 3
    ]
    rows[0].update(bench.parse_wrk(wrk_output("3.32ms")))
    summary = bench.aggregate(rows)
    assert summary["corrected_p999_us"] == 3320
    assert summary["backlog_us"] == 3269
    assert summary["nginx"]["backlog_us"] == 1889


def test_wrk_stall_rejects_run():
    with pytest.raises(ValueError):
        bench.parse_wrk(wrk_output("100ms"))
    with pytest.raises(ValueError):
        bench.parse_wrk(wrk_output().replace("Uncorrected", "Other"))


def h2_output(count):
    return f"finished in 2.00s, 5000.00 req/s\nrequests: {count} total, {count} started, {count} done, {count} succeeded, 0 failed, 0 errored, 0 timeout"


def test_h2_batch_timer_and_stream_backlog():
    # A startup request precedes two bursts. Their sizes vary with timer jitter.
    data = "1000\t200\t50\n" + "11000\t200\t20\n" * 49 + "21200\t200\t30\n" * 51
    fast = bench.parse_h2(h2_output(101), data, 101, 5000)
    assert (fast["p50_us"], fast["p99_us"], fast["p999_us"]) == (30, 30, 50)
    assert fast["raw_max_us"] == 50
    assert fast["corrected_p999_us"] == 10230
    assert fast["backlog_us"] == 10180
    stalled = "11000\t200\t3000\n" * 16 + "14000\t200\t20\n" * 34
    slow = bench.parse_h2(h2_output(50), stalled, 50, 5000)
    assert slow["p50_us"] == 3020 and slow["p999_us"] == 3020


@pytest.mark.parametrize("parser", ["wrk", "h2"])
def test_stall_boundaries(parser):
    def measure(tail, achieved):
        if parser == "wrk":
            return bench.parse_wrk(
                wrk_output(f"{tail}us").replace("5001.2", str(achieved)), 5000
            )
        data = f"1000\t200\t20\n{1200 + tail - 20}\t200\t20\n"
        return bench.parse_h2(
            h2_output(2).replace("5000.00", str(achieved)), data, 2, 5000
        )

    edge = measure(50000, 4500)
    assert edge["corrected_p999_us"] == 50000 and edge["achieved_rps"] == 4500
    assert edge["p999_us"] <= 51
    for tail, achieved in ((50001, 5000), (4740, 4499)):
        with pytest.raises(ValueError, match="HTTP stall"):
            measure(tail, achieved)


def test_stalled_stream_rejected():
    with pytest.raises(ValueError, match="HTTP stall"):
        bench.parse_h2(h2_output(2), "1000\t200\t100000\n101000\t200\t10\n", 2, 5000)


def test_delayed_start_counts():
    text = h2_output(2)
    data = "1000\t200\t50\n1500\t200\t20\n"
    result = bench.parse_h2(text, data, 2, 5000)
    assert result["p50_us"] == 50 and result["p999_us"] == 520
    for bad in ("", data.replace("200", "500"), data.splitlines()[0]):
        with pytest.raises(ValueError):
            bench.parse_h2(text, bad, 2, 5000)
    with pytest.raises(ValueError):
        bench.parse_h2(text.replace("0 failed", "1 failed"), data, 2, 5000)


def test_counter_evidence():
    assert bench.parse_perf("123,,cycles,\n456,,instructions,") == {
        "pmu_samples": 2,
        "cycles": 123,
        "instructions": 456,
    }
    assert bench.parse_c2c("  Total records : 217") == 217
    for text in ("", "Total records: 0", "<not supported>,,cycles,"):
        for parser in (bench.parse_perf, bench.parse_c2c):
            with pytest.raises(ValueError):
                parser(text)


def test_blocks_keep_servers_separate():
    rows = [
        dict(target=t, **bench.measurement(11000 - i, i + 1, 1, 2, 3))
        for i, t in enumerate(["nexora", "nginx", "nginx", "nexora"] * 3)
    ]
    rows[0]["p50_us"] = 1.6
    out = bench.aggregate(rows)
    assert out["blocks"] == 3 and out["min_samples"] == 10989
    assert out["p50_us"] == pytest.approx(1.1) and out["nginx"]["p50_us"] == 1
    for bad in (rows[:-1], sorted(rows, key=lambda row: row["target"])):
        with pytest.raises(ValueError):
            bench.aggregate(bad)


@pytest.mark.parametrize(
    "baseline,caught", [(False, True), (True, False), (False, False)]
)
def test_control_needs_both(baseline, caught):
    with pytest.raises(ValueError):
        gateway.control(baseline, caught, "healthy_peer_dropped")


@pytest.mark.parametrize("counts", [(0, 0), (1, 1), (0, 2)])
def test_injected_allocation_is_observed(monkeypatch, counts):
    monkeypatch.setattr(
        bench,
        "steady",
        lambda inject=False: {
            "operations": 100000,
            "heap_allocations": counts[int(inject)],
        },
    )
    with pytest.raises(ValueError):
        bench.allocation_control(None)


def pair(tmp_path):
    paths = []
    for repo, value in (("nexora", 3), ("nexora-rs", 2)):
        path = tmp_path / repo
        rows = [
            {
                "schema_version": 1,
                "repo": repo,
                "suite": bench.SUITE,
                "mode": "quick",
                "status": "PASS",
                "case_id": bench.SUITE + "." + case,
                "metrics": dict.fromkeys(bench.METRICS, value),
            }
            for case in compare.SPEC["cases"]
        ]
        mode = "event_driven" if repo == "nexora-rs" else "defer_taskrun"
        rows[-1]["metrics"]["by_mode"] = {
            mode: dict.fromkeys(bench.METRICS, value),
            "sqpoll": dict.fromkeys(bench.METRICS, value),
        }
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        paths.append(path)
    return paths


def test_comparison(tmp_path, monkeypatch):
    cpp, rust = pair(tmp_path)
    output = tmp_path / "out.json"
    md = tmp_path / "out.md"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "compare",
            "--cpp-ledger",
            str(cpp),
            "--rust-ledger",
            str(rust),
            "--out-json",
            str(output),
            "--out-md",
            str(md),
        ],
    )
    compare.main()
    out = json.loads(output.read_text())
    assert len(out["cases"]) == 4 and "ws_echo" in md.read_text()
    for metrics in out["cases"].values():
        assert metrics["throughput_rps"]["speedup"] == 1.5
        assert metrics["p999_us"]["speedup"] == 2 / 3


@pytest.mark.parametrize(
    "before,after",
    [
        ("event_driven", "unknown"),
        ("PASS", "FAIL"),
        ("1,", "2,"),
        ("p50_us", "missing"),
        ("nexora-rs", "nexora"),
    ],
)
def test_invalid_pair(tmp_path, before, after):
    cpp, rust = pair(tmp_path)
    rust.write_text(rust.read_text().replace(before, after))
    with pytest.raises((ValueError, KeyError)):
        compare.compare(cpp, rust)


def test_partial_run(tmp_path):
    cpp, rust = pair(tmp_path)
    cpp.write_text("\n".join(cpp.read_text().splitlines()[:-1]))
    with pytest.raises(ValueError):
        compare.compare(cpp, rust)


@pytest.mark.parametrize("value", [0, -1, None, True, float("inf"), float("nan")])
def test_metric_must_be_positive_and_finite(tmp_path, value):
    cpp, rust = pair(tmp_path)
    rows = cpp.read_text().splitlines()
    first = json.loads(rows[0])
    first["metrics"]["throughput_rps"] = value
    rows[0] = json.dumps(first)
    cpp.write_text("\n".join(rows))
    with pytest.raises(ValueError):
        compare.compare(cpp, rust)


def test_duplicate_measurement(tmp_path):
    cpp, rust = pair(tmp_path)
    rust.write_text(rust.read_text() * 2)
    with pytest.raises(ValueError):
        compare.compare(cpp, rust)


@pytest.mark.parametrize("text", ["100000 0 0 0", "100000 0 1 1"])
def test_syscall_counter_failures(monkeypatch, text):
    monkeypatch.setattr(bench, "driver", lambda: "driver")
    monkeypatch.setattr(bench, "execute", lambda *_: text + " primitives")
    with pytest.raises(ValueError):
        bench.steady()


def test_rejected_run_keeps_histograms(monkeypatch, tmp_path):
    def stalled(*command):
        assert "-L" in command and "-U" in command and "-R5000" in command
        return wrk_output("100ms")

    monkeypatch.setattr(bench, "execute", stalled)
    ctx = bench.ledger.RunContext("quick", tmp_path, True, tmp_path, {})
    with pytest.raises(ValueError, match="100000"):
        bench.sample(ctx, "h1_wrk2", 1234, 5000, 5)
    assert (tmp_path / "wrk-5.txt").read_text() == wrk_output("100ms")


def test_client_affinity_restored_on_stall(monkeypatch, tmp_path):
    monkeypatch.setattr(bench.os, "setpriority", lambda *_: None)
    changes = []
    monkeypatch.setattr(bench, "http_cpus", lambda: (3, 5))
    monkeypatch.setattr(bench.os, "sched_getaffinity", lambda _: {3, 5, 6})
    monkeypatch.setattr(
        bench.os, "sched_setaffinity", lambda _, cpus: changes.append(cpus)
    )

    @bench.contextlib.contextmanager
    def targets(_, server_cpu):
        assert server_cpu == 5
        yield 1, 2, 3

    monkeypatch.setattr(bench, "targets", targets)
    monkeypatch.setattr(bench, "execute", lambda *_: wrk_output("100ms"))
    params = {
        "requests_per_second": {"quick": 5000},
        "block_order": ["nexora", "nginx", "nginx", "nexora"],
    }
    ctx = bench.ledger.RunContext("quick", tmp_path, True, tmp_path, params)
    with pytest.raises(ValueError, match="100000"):
        bench.bench(ctx, "h1_wrk2")
    assert changes == [{3}, {3, 5, 6}]


@pytest.mark.parametrize(("primary", "expected"), [(0, (0, 2)), (2, (2, 1))])
def test_sibling_load_affects_core_selection(monkeypatch, primary, expected):
    monkeypatch.setattr(bench.os, "sched_getaffinity", lambda _: {0, 1, 2, 3})
    monkeypatch.setattr(bench.time, "sleep", lambda _: None)
    stats = iter(
        [
            "cpu0 0 0 0 0 0 0 0 0\ncpu1 0 0 0 0 0 0 0 0\ncpu2 0 0 0 0 0 0 0 0\ncpu3 0 0 0 0 0 0 0 0\n",
            f"cpu0 {primary} 0 0 0 0 0 0 0\ncpu1 2 0 0 0 0 0 0 0\ncpu2 1 0 0 0 0 0 0 0\ncpu3 8 0 0 0 0 0 0 0\n",
        ]
    )

    def read(path):
        if path.name == "stat":
            return next(stats)
        cpu = path.parents[1].name
        return "0,3" if cpu in {"cpu0", "cpu3"} else cpu

    monkeypatch.setattr(bench.Path, "read_text", read)
    assert bench.http_cpus() == expected


@pytest.mark.parametrize("case", ["h1_wrk2", "h2_h2load"])
def test_http_priority_restored_after_stall(monkeypatch, tmp_path, case):
    calls = []
    monkeypatch.setattr(bench.os, "getpriority", lambda *_: 4)
    monkeypatch.setattr(bench.os, "setpriority", lambda *args: calls.append(args))
    monkeypatch.setattr(bench.os, "sched_setaffinity", lambda *_: None)
    monkeypatch.setattr(bench, "http_cpus", lambda: (1, 3))
    server = MagicMock(pid=101)
    server.stdout.readline.return_value = b"3000"
    monkeypatch.setattr(bench, "driver", lambda: "driver")
    monkeypatch.setattr(
        bench.subprocess,
        "Popen",
        lambda *_a, **_kw: bench.contextlib.nullcontext(server),
    )
    monkeypatch.setattr(
        bench.socket, "create_connection", lambda *_: bench.contextlib.nullcontext()
    )
    monkeypatch.setattr(
        bench.ledger,
        "docker_peer",
        lambda *_a, **_kw: bench.contextlib.nullcontext(("127.0.0.1", 3001)),
    )
    ports = iter([3001, 3002])
    monkeypatch.setattr(bench, "free_port", lambda: next(ports))

    def execute(*args):
        if args[:2] == ("docker", "ps"):
            return "nexora-qual-" + "1" * 32
        if args[:2] == ("docker", "top"):
            assert args[3:] == ("-eo", "pid")
            return "PID\n 102\n103\n"
        if args[0] != "docker":
            assert args[0] in {"wrk2", "h2load"}
            assert calls == [
                (bench.os.PRIO_PROCESS, pid, -10) for pid in (0, 101, 102, 103)
            ]
            raise RuntimeError("generator failed")
        return ""

    monkeypatch.setattr(bench, "execute", execute)
    params = {"requests_per_second": {"quick": 5000}, "block_order": ["nexora"]}
    ctx = bench.ledger.RunContext("quick", tmp_path, True, tmp_path, params)
    with pytest.raises(RuntimeError, match="generator failed"):
        bench.bench(ctx, case)
    assert calls[-1] == (bench.os.PRIO_PROCESS, 0, 4)


@pytest.mark.parametrize("error", [PermissionError, ProcessLookupError, OSError])
def test_priority_unavailable(monkeypatch, error):
    monkeypatch.setattr(bench.os, "getpriority", lambda *_: 0)
    monkeypatch.setattr(bench.os, "setpriority", MagicMock(side_effect=error))
    assert bench.elevate_priority(0) is None


def test_different_loads_are_labelled(tmp_path):
    cpp, rust = pair(tmp_path)
    cpp.write_text(cpp.read_text().replace("quick", "full"))
    report = compare.compare(cpp, rust)
    assert not report["comparable"]
    assert "smoke only" in compare.markdown(report)
    assert report["by_mode"]["event_driven"]["p50_us"]["speedup"] == 2 / 3


@pytest.mark.parametrize(
    "bad", ["call void @malloc()", "invoke void @panic()", "call void asm sideeffect"]
)
def test_probe_rejection(bad):
    with pytest.raises(ValueError, match="operation"):
        bench.audit(
            "define void @probe() {\n" + bad + "\n}", "<probe>:\nretq\n", ["probe"]
        )


@pytest.mark.parametrize(
    "case,metric",
    [
        ("redirect_security", "followed_downgrades"),
        ("server_isolation", "healthy_failures"),
    ],
)
def test_negative_isolation(case, metric, monkeypatch, tmp_path):
    ctx = bench.ledger.RunContext("quick", tmp_path, True, tmp_path, {})
    spec = bench.ledger.check_specs()[gateway.SUITE]
    base = {
        key: bench.ledger.rule_for(v, "quick")
        for key, v in spec["cases"][gateway.SUITE + "." + case].items()
    }
    if case == "server_isolation":
        base["healthy_requests"] = 100
    monkeypatch.setattr(
        gateway, "run", lambda ctx, case, inject=False: {**base, metric: int(inject)}
    )
    assert gateway.challenge(ctx, case, metric, "fault")["mutants_rejected"] == 1
    monkeypatch.setattr(gateway, "run", lambda *args: base)
    with pytest.raises(ValueError):
        gateway.challenge(ctx, case, metric, "fault")


def test_priority_permission_keeps_original_nice(monkeypatch):
    change = MagicMock(side_effect=PermissionError)
    monkeypatch.setattr(bench.os, "getpriority", lambda *_: 3)
    monkeypatch.setattr(bench.os, "setpriority", change)
    assert bench.elevate_priority(101) is None
    change.assert_called_once_with(bench.os.PRIO_PROCESS, 101, -10)


def test_http_cpu_sample_duration(monkeypatch):
    pause = MagicMock()
    monkeypatch.setattr(bench.time, "sleep", pause)
    monkeypatch.setattr(bench.os, "sched_getaffinity", lambda _: {1, 3})
    monkeypatch.setattr(
        bench.Path,
        "read_text",
        lambda p: (
            "cpu1 0 0 0 1 0\ncpu3 0 0 0 2 0" if p.name == "stat" else p.parents[1].name
        ),
    )
    assert bench.http_cpus() == (1, 3)
    pause.assert_called_once_with(0.5)


def test_h2_generator_command(tmp_path, monkeypatch):
    ctx = bench.ledger.RunContext("quick", tmp_path, True, tmp_path, {})

    def generate(*command):
        log = tmp_path / "h2-4.tsv"
        assert command == (
            "h2load",
            "-n10000",
            "-c1",
            "-m16",
            "--rps=5000",
            f"--log-file={log}",
            "http://127.0.0.1:8081/",
        )
        log.write_text("1000\t200\t50\n" * 10000)
        return h2_output(10000)

    monkeypatch.setattr(bench, "execute", generate)
    assert bench.sample(ctx, "h2_h2load", 8081, 5000, 4)["samples"] == 10000


@pytest.mark.parametrize(
    "instruction", ["syscall", "callq malloc", "jmpq panic", "jne panic"]
)
def test_machine_code_rejection(instruction):
    with pytest.raises(ValueError, match="operation"):
        bench.audit(
            "define void @probe() {\nret void\n}",
            "<probe>:\n" + instruction + "\n",
            ["probe"],
        )


def test_ring_pairing_uses_per_mode_measurements(tmp_path):
    cpp, rust = pair(tmp_path)
    rows = [json.loads(line) for line in cpp.read_text().splitlines()]
    rings = rows[-1]["metrics"]["by_mode"]
    rings["defer_taskrun"]["throughput_rps"] = 10
    rings["sqpoll"]["throughput_rps"] = 8
    cpp.write_text("".join(json.dumps(row) + "\n" for row in rows))
    out = compare.compare(cpp, rust)
    assert out["by_mode"]["event_driven"]["throughput_rps"]["speedup"] == 5
    assert out["by_mode"]["sqpoll"]["throughput_rps"]["speedup"] == 4


def delayed_peer(mode, rate=1000, count=2000):
    """Run explicitly with this script to keep the pytest suite offline."""
    import socket
    import subprocess
    import time
    from collections import deque

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        port = listener.getsockname()[1]
        with subprocess.Popen(
            [bench.driver(), mode, str(port), str(rate), str(count)],
            stdout=subprocess.PIPE,
            text=True,
        ) as proc:
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    buf = bytearray()
                    if mode == "ws":
                        conn.settimeout(3)
                        while not buf.endswith(b"\r\n\r\n"):
                            chunk = conn.recv(4096)
                            if not chunk:
                                raise RuntimeError("upgrade EOF")
                            buf.extend(chunk)
                        conn.sendall(
                            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
                        )
                        buf.clear()
                    conn.setblocking(False)
                    pending = deque()
                    deadline = time.monotonic() + 15
                    sent = 0
                    while sent < count:
                        if time.monotonic() > deadline:
                            raise TimeoutError(mode)
                        try:
                            chunk = conn.recv(65536)
                            if not chunk:
                                raise RuntimeError("early EOF")
                            buf.extend(chunk)
                        except BlockingIOError:
                            pass
                        while buf:
                            end = 8 if mode == "ws" else buf.find(b"\r\n\r\n") + 4
                            if end < 4 or len(buf) < end:
                                break
                            del buf[:end]
                            pending.append(time.monotonic() + 0.005)
                        while pending and pending[0] <= time.monotonic():
                            conn.sendall(
                                b"\x82\x02ok"
                                if mode == "ws"
                                else b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                            )
                            pending.popleft()
                            sent += 1
                output, _ = proc.communicate(timeout=4)
                assert proc.returncode == 0
                samples, rps, p50, _, _ = map(float, output.split())
                print(mode, output.strip(), flush=True)
                assert samples == count and rps >= 0.95 * rate and 4900 <= p50 <= 8000
            finally:
                if proc.poll() is None:
                    proc.kill()


if __name__ == "__main__":
    with bench.ledger.heavy_lock(), bench.ledger.HostNetGuard():
        for mode in ("ws", "event_driven", "sqpoll"):
            delayed_peer(mode)


def test_codegen_rejects_replacement(tmp_path, monkeypatch):
    binary = tmp_path / "bench_soak_driver"
    binary.write_bytes(b"release build")
    monkeypatch.setattr(bench, "driver", lambda: binary)
    monkeypatch.setattr(
        bench, "audit_and_sample", lambda _, path: path.write_bytes(b"probe build")
    )
    with pytest.raises(RuntimeError, match="changed the timing binary"):
        bench.codegen(None)
