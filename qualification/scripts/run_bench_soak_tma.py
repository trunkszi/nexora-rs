"""Fixed-rate loopback measurements and generated-code checks."""

import contextlib
import functools
import hashlib
import math
import os
import re
import socket
import statistics
import subprocess
import time
from pathlib import Path

import ledger
import prepare_host

SUITE = "bench_soak_tma"
METRICS = ("throughput_rps", "p50_us", "p99_us", "p999_us")
LOCAL = "127.0.0.1"


@functools.cache
def build():
    return ledger.build("bench_soak_driver")


def driver():
    return build() / "bench_soak_driver"


def execute(*args, timeout=30, **kwargs):
    result = subprocess.run(
        list(map(str, args)),
        text=True,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
        **kwargs,
    )
    if result.returncode:
        raise RuntimeError(
            f"{args[0]} exited {result.returncode}: {result.stdout[-600:]}"
        )
    return result.stdout


def number(regex, text):
    match = re.search(regex, text, re.MULTILINE)
    if not match:
        raise ValueError(f"no {regex} in {text[-200:]}")
    return float(match[1])


def measurement(count, *metrics):
    if (
        count <= 0
        or len(metrics) != 4
        or any(x <= 0 or not math.isfinite(x) for x in metrics)
        or list(metrics[1:]) != sorted(metrics[1:])
    ):
        raise ValueError("incomplete measurement")
    return dict(samples=count, **dict(zip(METRICS, metrics, strict=True)))


def http_measurement(result, corrected, raw_max, rate):
    achieved = result["throughput_rps"]
    if corrected > 50000.0 or achieved < 0.90 * rate:
        raise ValueError(
            f"HTTP stall: corrected p999 {corrected} us, achieved {achieved}/{rate} rps"
        )
    return dict(
        result,
        corrected_p999_us=corrected,
        raw_max_us=raw_max,
        backlog_us=max(0.0, corrected - result["p999_us"]),
        achieved_rps=achieved,
    )


def parse_wrk(text, rate=5000):
    if "Socket errors:" in text or "Non-2xx or 3xx" in text:
        raise ValueError(text[-300:])
    recorded, marker, raw = text.partition("HdrHistogram - Uncorrected Latency")
    if not marker or "HdrHistogram - Recorded Latency" not in recorded:
        raise ValueError("missing wrk2 histogram")

    def percentile(histogram, level):
        match = re.search(
            r"^\s*" + re.escape(level) + r"%\s+([\d.]+)(us|ms|s)\b",
            histogram,
            re.MULTILINE,
        )
        if not match:
            raise ValueError("missing wrk2 percentile")
        return float(match[1]) * {"us": 1, "ms": 1000, "s": 1000000}[match[2]]

    # The corrected distribution includes wrk2's millisecond scheduling timer.
    percentiles = [percentile(raw, level) for level in ("50.000", "99.000", "99.900")]
    result = measurement(
        int(number(r"Total count\s*=\s*(\d+)", raw)),
        number(r"Requests/sec:\s+([\d.]+)", text),
        *percentiles,
    )
    return http_measurement(
        result, percentile(recorded, "99.900"), percentile(raw, "100.000"), rate
    )


def parse_h2(text, log, count, rate):
    if not re.search(
        rf"requests: {count} total, {count} started, {count} done, {count} succeeded, 0 failed, 0 errored, 0 timeout",
        text,
    ):
        raise ValueError(text[-900:])
    rows = sorted(tuple(map(int, line.split()[:3])) for line in log.splitlines())
    if len(rows) != count or any(
        status != 200 or delta <= 0 for _, status, delta in rows
    ):
        raise ValueError("bad h2load request log")
    # h2load --rps releases a burst every 10 ms, after a single startup
    # request. Split at idle gaps, never while a prior response is outstanding.
    # A stream queued behind the concurrency limit shares its burst's clock.
    tick_us = 10_000
    idle_gap = max(1000, 2 * 1e6 / rate)
    start = finished = rows[0][0]
    latencies = []
    for stamp, _, delta in rows:
        if stamp - start >= tick_us / 2 and stamp - finished >= idle_gap:
            start = stamp
        finished = max(finished, stamp + delta)
        latencies.append(stamp + delta - start)
    latencies.sort()
    result = measurement(
        count,
        number(r"finished in [^,]+, ([\d.]+) req/s", text),
        *(latencies[math.ceil(count * p) - 1] for p in (0.5, 0.99, 0.999)),
    )
    # Keep lateness relative to the open-loop schedule in a separate diagnostic.
    scheduled = sorted(
        delta + max(0.0, stamp - rows[0][0] - i * 1e6 / rate)
        for i, (stamp, _, delta) in enumerate(rows)
    )
    corrected = max(result["p999_us"], scheduled[math.ceil(count * 0.999) - 1])
    return http_measurement(result, corrected, max(row[2] for row in rows), rate)


def parse_perf(text):
    values = [
        number(r"^([0-9]+),," + event + r",", text)
        for event in ("cycles", "instructions")
    ]
    if min(values) <= 0:
        raise ValueError("empty counters")
    return {
        "pmu_samples": len(values),
        "cycles": int(values[0]),
        "instructions": int(values[1]),
    }


def parse_c2c(text):
    records = int(number(r"^\s*Total records\s*:\s*(\d+)", text))
    if records <= 0:
        raise ValueError("empty c2c trace")
    return records


def free_port():
    with socket.socket() as sock:
        sock.bind((LOCAL, 0))
        return sock.getsockname()[1]


def elevate_priority(pid, level=-10):
    try:
        previous = os.getpriority(os.PRIO_PROCESS, pid)
        os.setpriority(os.PRIO_PROCESS, pid, level)
        return previous
    except OSError:
        # Unprivileged hosts and processes that have exited keep their defaults.
        return None


def http_cpus():
    # Keep both HTTP servers on the same core across blocks and the generator
    # on a separate physical core. Include sibling activity in the selection.
    topology = Path("/sys/devices/system/cpu")
    cores = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        siblings = (topology / f"cpu{cpu}/topology/thread_siblings_list").read_text()
        cores.setdefault(siblings, []).append(cpu)
    if len(cores) < 2:
        raise RuntimeError("HTTP timing needs two physical cores")

    def busy():
        counters = {}
        for line in Path("/proc/stat").read_text().splitlines():
            key, *fields = line.split()
            if key.startswith("cpu") and key[3:].isdigit():
                ticks = list(map(int, fields[:8]))
                counters[int(key[3:])] = sum(ticks) - ticks[3] - ticks[4]
        return counters

    before = busy()
    time.sleep(0.5)
    after = busy()
    delta = {i: after[i] - before[i] for group in cores.values() for i in group}
    ranked = sorted(
        cores.values(),
        key=lambda group: (min(delta[i] for i in group), sum(delta[i] for i in group)),
    )
    return min(ranked[0], key=delta.__getitem__), min(ranked[1], key=delta.__getitem__)


@contextlib.contextmanager
def targets(out, server_cpu=None):
    with subprocess.Popen([driver(), "server"], stdout=subprocess.PIPE) as server:
        try:
            native = int(server.stdout.readline())
            if server_cpu is not None:
                os.sched_setaffinity(server.pid, {server_cpu})
                elevate_priority(server.pid)
            h2 = free_port()
            config = out / "nginx.conf"

            def command(host, h1):
                nonlocal h2
                while h2 == h1:
                    h2 = free_port()
                ledger.write_text(
                    config,
                    f"""worker_processes 1;
events {{ worker_connections 128; }}
http {{
    access_log off;
    keepalive_requests 1000000;
    server {{
        listen {LOCAL}:{h1};
        location / {{ return 200 'ok'; }}
        location /echo {{
            proxy_pass http://{LOCAL}:{native};
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection upgrade;
        }}
    }}
    server {{
        listen {LOCAL}:{h2};
        http2 on;
        location / {{ return 200 'ok'; }}
    }}
}}
""",
                )
                return []

            with ledger.docker_peer(
                "nginx:1.28.0-alpine",
                command,
                mounts=[f"{config}:/etc/nginx/nginx.conf:ro"],
            ) as (_, h1):
                for _ in range(100):
                    try:
                        with socket.create_connection((LOCAL, h1), 0.1):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    raise RuntimeError("nginx failed to listen")
                if server_cpu is not None:
                    # docker_peer owns cleanup. Identify this peer by its unique mount.
                    names = execute(
                        "docker",
                        "ps",
                        "--filter",
                        f"volume={config}",
                        "--format",
                        "{{.Names}}",
                    ).splitlines()
                    if len(names) != 1 or not re.fullmatch(
                        r"nexora-qual-[a-f0-9]{32}", names[0]
                    ):
                        raise RuntimeError(f"unexpected nginx peers {names}")
                    processes = execute("docker", "top", names[0], "-eo", "pid")
                    pids = [
                        int(x)
                        for x in processes.splitlines()[1:]
                        if x.strip().isdecimal()
                    ]
                    if len(pids) < 2 or min(pids) <= 0:
                        raise RuntimeError("nginx master or worker missing")
                    for pid in pids:
                        os.sched_setaffinity(pid, {server_cpu})
                        elevate_priority(pid)
                yield native, h1, h2
        finally:
            server.terminate()
            server.wait(timeout=5)


def sample(ctx, kind, port, rate, index):
    url = f"http://{LOCAL}:{port}/"
    count = max(10000, rate)
    if kind == "h1_wrk2":
        text = execute("wrk2", "-t1", "-c1", "-d3s", "-L", "-U", f"-R{rate}", url)
        ledger.write_text(ctx.out_dir / f"wrk-{index}.txt", text)
        return parse_wrk(text, rate)
    if kind == "h2_h2load":
        path = ctx.out_dir / f"h2-{index}.tsv"
        path.unlink(missing_ok=True)
        text = execute(
            "h2load",
            f"-n{count}",
            "-c1",
            "-m16",
            f"--rps={rate}",
            f"--log-file={path}",
            url,
        )
        return parse_h2(text, path.read_text(), count, rate)
    values = execute(
        driver(), "ws" if kind == "ws_echo" else kind, port, rate, count
    ).split()
    return measurement(int(values[0]), *map(float, values[1:]))


def aggregate(rows):
    if [r["target"] for r in rows] != ["nexora", "nginx", "nginx", "nexora"] * 3:
        raise ValueError("incomplete ABBA blocks")

    def means(target):
        selected = [r for r in rows if r["target"] == target]
        values = {key: statistics.fmean(r[key] for r in selected) for key in METRICS}
        # Averaging across blocks can hide an isolated stall.
        if "corrected_p999_us" in selected[0]:
            for key in ("corrected_p999_us", "raw_max_us"):
                values[key] = max(r[key] for r in selected)
            values["backlog_us"] = max(
                0.0, values["corrected_p999_us"] - values["p999_us"]
            )
            values["achieved_rps"] = min(r["achieved_rps"] for r in selected)
        return values

    return dict(
        blocks=3,
        min_samples=min(r["samples"] for r in rows),
        errors=0,
        nginx=means("nginx"),
        runs=rows,
        **means("nexora"),
    )


def bench(ctx, case):
    modes = ctx.parameters["ring_modes"] if case == "ring_modes" else [case]
    rate = ctx.parameters["requests_per_second"][ctx.mode]
    summaries = {}
    with contextlib.ExitStack() as stack:
        server_cpu = None
        if case in ("h1_wrk2", "h2_h2load"):
            client_cpu, server_cpu = http_cpus()
            stack.callback(os.sched_setaffinity, 0, os.sched_getaffinity(0))
            os.sched_setaffinity(0, {client_cpu})
            previous = elevate_priority(0)
            if previous is not None:
                stack.callback(os.setpriority, os.PRIO_PROCESS, 0, previous)
        native, h1, h2 = stack.enter_context(targets(ctx.out_dir, server_cpu))
        for mode in modes:
            runs = []
            for i, target in enumerate(ctx.parameters["block_order"] * 3):
                port = (
                    native if target == "nexora" else h2 if mode == "h2_h2load" else h1
                )
                runs.append(dict(target=target, **sample(ctx, mode, port, rate, i)))
            summaries[mode] = aggregate(runs)
            if server_cpu is not None:
                summaries[mode].update(client_cpu=client_cpu, server_cpu=server_cpu)
    if len(modes) == 1:
        return summaries[case]
    values = list(summaries.values())
    return dict(
        modes=len(values),
        blocks=min(v["blocks"] for v in values),
        min_samples=min(v["min_samples"] for v in values),
        errors=sum(v["errors"] for v in values),
        by_mode=summaries,
        **{k: statistics.fmean(v[k] for v in values) for k in METRICS},
    )


def steady(inject=False):
    *counts, scope = execute(
        driver(), "steady", *(["inject"] if inject else [])
    ).split()
    operations, alloc, extra, self_test = map(int, counts)
    if extra or self_test != 1:
        raise ValueError("syscall counter failure")
    return {
        "operations": operations,
        "heap_allocations": alloc,
        "primitives": scope,
        "extra_syscalls": extra,
        "syscall_counter_self_test": self_test,
    }


def allocation_control(_):
    base, mutant = steady(), steady(True)
    if (
        min(base["operations"], mutant["operations"]) < 100000
        or base["heap_allocations"] != 0
        or mutant["heap_allocations"] != 1
    ):
        raise ValueError("expected one injected allocation")
    return {
        "baseline_accepted": 1,
        "mutants_rejected": 1,
        "violation": "steady_heap_allocation_detected",
    }


def soak(ctx):
    seconds = ctx.parameters["soak_seconds"][ctx.mode]
    operations, drift, delta, leaks, timers = execute(
        driver(), "soak", seconds, timeout=seconds + 30
    ).split()
    return {
        "seconds": seconds,
        "operations": int(operations),
        "rss_drift_mib": float(drift),
        "fd_delta": int(delta),
        "leaked_slots": int(leaks),
        "timers_delta": int(timers),
        "errors": 0,
    }


def audit(code, assembly, probes):
    for symbol in probes:
        body = re.search(
            r"^define [^\n]*@" + symbol + r"\(.*?^}", code, re.MULTILINE | re.DOTALL
        )
        machine = re.search(
            r"<" + symbol + r">:\n(.*?)(?:\n\n|\Z)", assembly, re.DOTALL
        )
        if not body or not machine or not machine[1].strip():
            raise ValueError(f"missing probe {symbol}")
        if re.search(
            r"\b(?:invoke|callbr)\b|\bcall\b[^\n]*?(?:@(?!llvm\.)|asm\b)", body[0]
        ) or re.search(r"\b(?:callq?|syscall|sysenter|int|j[a-z]+)\b", machine[1]):
            raise ValueError(f"unexpected probe operation: {symbol}")


def codegen(ctx):
    binary = driver()
    before = hashlib.sha256(binary.read_bytes()).digest()
    try:
        return audit_and_sample(ctx, binary)
    finally:
        if hashlib.sha256(binary.read_bytes()).digest() != before:
            raise RuntimeError("codegen changed the timing binary")


def audit_and_sample(ctx, binary):
    # Cargo also links the rustc target, even when an explicit IR path is given.
    tree = binary.parent.parent / "probe-build"
    env = ledger.clean_env({"CARGO_TARGET_DIR": str(tree)})
    ir = ctx.out_dir / "probes.ll"
    execute(
        "cargo",
        "rustc",
        "--manifest-path",
        "qualification/Cargo.toml",
        "--release",
        "--locked",
        "-p",
        "nexora-qualification",
        "--bin",
        "bench_soak_driver",
        "--",
        "-Ccodegen-units=1",
        f"--emit=llvm-ir={ir}",
        env=env,
        cwd=ledger.REPOSITORY,
        timeout=180,
    )
    probes = ctx.parameters["codegen_probes"]
    code = ir.read_text()
    assembly = execute(
        "llvm-objdump",
        "-d",
        "--disassemble-symbols=" + ",".join(probes),
        tree / "release" / binary.name,
    )
    ledger.write_text(ctx.out_dir / "probes.asm", assembly)
    audit(code, assembly, probes)
    perf = prepare_host.find_tool("perf", r"^perf version")[0]
    counters = parse_perf(
        execute(perf, "stat", "-x,", "-e", "cycles,instructions", driver(), "soak", 1)
    )
    trace = ctx.out_dir / "c2c.data"
    execute(
        perf,
        "c2c",
        "record",
        "--no-buildid-cache",
        "-o",
        trace,
        "--",
        driver(),
        "soak",
        1,
    )
    out = execute(perf, "c2c", "report", "-i", trace, "--stdio")
    ledger.write_text(ctx.out_dir / "c2c.txt", out)
    return dict(
        probes=len(probes), ir_violations=0, c2c_samples=parse_c2c(out), **counters
    )


if __name__ == "__main__":
    cases = {
        "steady_state": lambda _: steady(),
        "neg_steady_alloc_injected": allocation_control,
        "codegen_and_pmu": codegen,
        **{
            k: functools.partial(bench, case=k)
            for k in ("h1_wrk2", "h2_h2load", "ws_echo", "ring_modes")
        },
        "mixed_soak": soak,
    }
    raise SystemExit(
        ledger.suite_main(SUITE, {SUITE + "." + k: v for k, v in cases.items()})
    )
