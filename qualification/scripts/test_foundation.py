"""Offline tests for the qualification contract and orchestration."""
import json
import os
import signal
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

import ledger
import prepare_host
import run


def test_frozen_suites():
    specs = ledger.check_specs()
    assert [len(s["negative_controls"]) for s in specs.values()] == [3, 2, 1, 1, 2, 1]
    proto, tls, chaos, fuzz, gateway, perf = specs.values()
    params = proto["parameters"]
    assert params["http1_reject_includes_incomplete"] is True
    garden = {v["id"]: v["expected"] for v in params["http1_garden_vectors"]}
    assert len(garden) == 60 and len(params["http1_round_trips"]) == 4
    assert garden["duplicate_length"] == "accept"
    assert garden["conflicting_length"] == garden["length_list"] == "reject"
    assert tls["cases"]["tls_interop.x509_limbo"] == {
        "executed": {"quick": 186, "full": 9758}, "unregistered_divergences": 0, "stale_register_entries": 0}
    assert "proactor_dma_chaos.shutdown_with" in chaos["cases"]
    assert all(c["fd_delta"] == c["active_timers"] == 0 for c in chaos["cases"].values())
    assert len([c for c in fuzz["cases"] if ".fuzz_" in c]) == 6
    assert fuzz["parameters"]["fuzz_limits"]["rss_limit_mb"] == 1024
    assert {"fuzz_equiv_ub.miri_stacked", "fuzz_equiv_ub.miri_tree"} <= fuzz["cases"].keys()
    assert gateway["cases"]["dns_pool_gateway_resilience.origin_pool"]["origins"]["min"] >= 33
    assert perf["parameters"]["cross_language"]["repo"] == "nexora"
    assert perf["parameters"]["ring_modes"] == chaos["parameters"]["ring_modes"] == ["event_driven", "sqpoll"]
    assert perf["cases"]["bench_soak_tma.steady_state"] == {
        "operations": {"min": 100000}, "heap_allocations": 0, "extra_syscalls": 0, "syscall_counter_self_test": 1}


def test_workspace():
    root = ledger.ROOT
    manifest = tomllib.loads((root / "Cargo.toml").read_text())
    assert manifest["package"]["edition"] == "2024"
    assert manifest["workspace"]["exclude"] == ["fuzz"]
    assert "bin" not in manifest and manifest["package"].get("autobins", True)
    assert set(manifest["dependencies"]) == set(
        "nexora nexora-proto nexora-macros uarch liburing cares aws-lc-sys aws-lc-rs libc base64 sonic-rs "
        "thiserror mimalloc".split())
    for directory in (root, root.parent):
        packages = tomllib.loads((directory / "Cargo.lock").read_text())["package"]
        assert {p["source"].split("#")[1] for p in packages if p.get("source", "").startswith("git+")} == {
            "04d0a257b87deb8654bba39cbf15a5c666496f33", "41ccfcb815de3804b9ab80940f6b47444cc16aca",
            "68cf8b431c2cca2a3be2ae2092fdd25344978644"}


def test_hygiene():
    for directory, dirs, files in os.walk(ledger.ROOT):
        dirs[:] = [d for d in dirs if d not in ("target", "out", ".pytest_cache", "__pycache__")]
        for name in files:
            path = Path(directory) / name
            assert path.suffix != "." + "sh" and not name.startswith("verify" + "-")
            if path.suffix in (".py", ".toml", ".rs"):
                assert len(path.read_text().splitlines()) <= 800


def test_checksum_tamper(tmp_path, monkeypatch):
    import shutil
    folder = tmp_path / "spec"
    shutil.copytree(ledger.ROOT / "spec", folder)
    monkeypatch.setattr(ledger, "ROOT", tmp_path)
    (folder / ledger.SCHEMA).write_text("{}")
    with pytest.raises(ledger.SpecError, match="checksum mismatch"):
        ledger.check_specs()
    (folder / "extra.json").write_text("{}")
    with pytest.raises(ledger.SpecError, match="exactly"):
        ledger.check_specs()


def passing_rows(suite, mode):
    spec = ledger.check_specs()[suite]
    rows = []
    for case, rules in (spec["cases"] | spec["negative_controls"]).items():
        control = case in spec["negative_controls"]
        metrics = {}
        if control:
            metrics["violation"] = rules["violation"]
            rules = rules["metrics"]
        for key, rule in rules.items():
            selected = ledger.rule_for(rule, mode)
            metrics[key] = selected.get("min", 0) if isinstance(selected, dict) else selected
        rows.append(ledger.record(case, mode, "NEG_CAUGHT" if control else "PASS", metrics=metrics))
    return rows


@pytest.mark.parametrize("suite", ledger.SUITES)
@pytest.mark.parametrize("mode", ledger.MODES)
def test_matrix_reconciliation(suite, mode):
    spec = ledger.check_specs()[suite]
    rows = passing_rows(suite, mode)

    def problems(records):
        return ledger.reconcile(records, suite, mode, spec)

    assert not problems(rows)
    assert problems(rows[:-1]) and problems(rows + rows[:1])
    assert problems([dict(rows[0], metrics={}), *rows[1:]])
    assert problems([*rows[:-1], dict(rows[-1], status="PASS")])
    rows[-1]["metrics"]["violation"] = "other"
    assert problems(rows)


@pytest.mark.parametrize("change", [
    {"repo": "nexora"}, {"schema_version": True}, {"suite": "other"}, {"status": "SKIP"},
    {"case_id": ""}, {"duration_ms": -1}, {"duration_ms": float("nan")}, {"metrics": []},
    {"error": 0}, {"extra": True}, {"mode": "small"},
])
def test_invalid_field(change):
    row = ledger.record("tls_interop.nginx", "quick", "PASS")
    with pytest.raises(ValueError):
        ledger.validate_record(row | change)


def test_build_scope(monkeypatch):
    monkeypatch.setenv("LD_PRELOAD", "ignored")
    monkeypatch.delenv("CARGO_BUILD_JOBS", raising=False)
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **opts: calls.append((cmd, opts["env"])))
    for args in ((), ("--bins",)):
        with pytest.raises(ValueError):
            ledger.build(*args)
    ledger.build("driver")
    cmd, env = calls.pop()
    assert cmd[:5] == ["cargo", "build", "--manifest-path", "qualification/Cargo.toml", "--locked"]
    assert cmd[-2:] == ["--bin", "driver"]
    assert "--release" in cmd and env["CARGO_TARGET_DIR"] == str(ledger.ROOT / "target")
    assert env["CARGO_BUILD_JOBS"] == "2" and "LD_PRELOAD" not in env
    monkeypatch.setenv("CARGO_BUILD_JOBS", "1")
    assert ledger.clean_env()["CARGO_BUILD_JOBS"] == "1"


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "host.lock")
    monkeypatch.delenv("QUAL_LOCK_HELD", raising=False)
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: {"routes": []}))
    monkeypatch.setattr(run, "SCRIPTS", tmp_path)
    monkeypatch.setattr(prepare_host, "inspect", lambda *a, **kw: dict(errors=[], warnings=[], ready=True))
    return tmp_path


def test_lock_reentry(isolated):
    import fcntl
    with ledger.heavy_lock():
        with ledger.heavy_lock():
            assert ledger.clean_env()["QUAL_LOCK_HELD"] == "1"
        with ledger.LOCK_PATH.open() as stream, pytest.raises(BlockingIOError):
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    assert "QUAL_LOCK_HELD" not in os.environ
    with ledger.LOCK_PATH.open() as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_loopback_only(isolated, monkeypatch):
    import socket
    guard = ledger.HostNetGuard
    for host in ("::1", "127.0.0.1"):
        assert guard.require_loopback(host) == host
    for host in ("::", "0.0.0.0", "example.invalid", "::ffff:0:1", "127.0.0.1%lo"):
        with pytest.raises(ledger.HostNetworkError):
            guard.require_loopback(host)
    with guard(), socket.socket() as sock:
        for event in ("socket.getaddrinfo", "socket.gethostbyname"):
            with pytest.raises(ledger.HostNetworkError):
                sys.audit(event, "example.invalid")
        with pytest.raises(ledger.HostNetworkError):
            sys.audit("socket.connect", sock, ("0.0.0.0", 80))
    snapshots = iter([{"routes": []}, {"routes": ["changed"]}])
    monkeypatch.setattr(guard, "snapshot", staticmethod(lambda: next(snapshots)))
    with pytest.raises(ledger.HostNetworkError, match="changed"), guard():
        pass


@pytest.mark.parametrize("sig", ledger.TERMINATION_SIGNALS)
def test_peer_cleanup(sig, monkeypatch):
    calls = []

    def invoke(cmd, **opts):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", invoke)
    previous = signal.getsignal(sig)
    try:
        signal.signal(sig, signal.SIG_DFL)
        with pytest.raises(SystemExit) as stopped, ledger.docker_peer("peer", lambda h, p: [f"{h}:{p}"]) as endpoint:
            signal.getsignal(sig)(sig, None)
        assert stopped.value.code == 128 + sig
        assert signal.getsignal(sig) == signal.SIG_DFL
    finally:
        signal.signal(sig, previous)
    start, remove = calls
    assert start[start.index("--network") + 1] == "host"
    assert endpoint[1] > 0 and start[-1] == f"127.0.0.1:{endpoint[1]}"
    assert remove == ["docker", "rm", "-f", start[start.index("--name") + 1]]


@pytest.mark.parametrize("strict", [True, False])
def test_host_reports(strict, tmp_path, monkeypatch, capsys):
    versions = {
        "rustc": "rustc 1.90.0", "cargo": "cargo 1.90.0", "cargo-deny": "cargo-deny 0.20",
        "cargo-fuzz": "cargo-fuzz 0.13", "miri": "miri 0.1", "git": "git version 2.4",
        "ip": "ip utility, iproute2", "h2spec": "Version: 2.6.0", "docker": "Docker version 29",
        "go": "go version go1.25.5 linux/amd64", "openssl": "OpenSSL 3.0", "wrk2": "wrk 4.0",
        "h2load": "h2load nghttp2/1.5", "perf": "perf version 6.8",
    }
    for name in versions:
        (tmp_path / name).touch()

    def invoke(cmd, **opts):
        name = Path(cmd[0]).name
        if name == "docker" and cmd[1] == "image":
            return subprocess.CompletedProcess(cmd, 0, "image-id")
        if name == "miri":
            assert cmd[1:] == ["+nightly", "miri", "--version"]
        return subprocess.CompletedProcess(cmd, int(name == "wrk2"), versions[name] + "\n")

    monkeypatch.setattr(prepare_host, "_candidates", lambda name, root: [tmp_path / name])
    monkeypatch.setattr(subprocess, "run", invoke)
    monkeypatch.setattr(prepare_host, "find_corpus", lambda path, source: path.name)
    monkeypatch.setattr(prepare_host, "kernel_value", lambda name: 0)
    code = prepare_host.main(["--check", "--json"] + (["--strict-tools"] if strict else []))
    report = json.loads(capsys.readouterr().out)
    assert report["ready"] == (not strict)
    assert code == (2 if strict else 0)
    gaps = report["errors" if strict else "warnings"]
    assert len(gaps) == 1 and gaps[0].startswith("rustc:") and "nightly" in gaps[0]
    assert {"cargo", "cargo-deny", "cargo-fuzz", "miri", "perf", "h2spec", "h2load", "wrk2",
            "docker", "go", "openssl"} <= report["commands"].keys()
    assert set(report["images"]) == {"crossbario/autobahn-testsuite:25.10.1", "nginx:1.28.0-alpine"}
    assert set(report["corpora"]) == {"hpack-test-case", "x509-limbo/limbo.json"}


def test_missing_runner(isolated):
    args = ["--suite", "tls_interop", "--out-dir", str(isolated)]
    assert run.main(args) == 1
    rows = ledger.read_ledger(isolated / ledger.RESULTS)
    assert all(r["status"] == "FAIL" and "does not exist" in r["error"] for r in rows)


def test_all_dispatch(isolated, monkeypatch):
    seen = []
    for suite in ledger.SUITES:
        (isolated / f"run_{suite}.py").touch()

    def suite_program(command, timeout):
        out = Path(command[command.index("--out-dir") + 1])
        assert Path(command[2]).name == f"run_{out.name}.py"
        assert command[command.index("--seed") + 1] == "42"
        assert "--strict-tools" in command
        seen.append(out.name)
        ledger.write_ledger(out / ledger.RESULTS, passing_rows(out.name, "full"))
        return 0

    monkeypatch.setattr(run, "_run_program", suite_program)
    assert run.main(["--suite", "all", "--out-dir", str(isolated), "--mode", "full",
                     "--seed", "42", "--strict-tools"]) == 0
    assert seen == list(ledger.SUITES)
    rows = ledger.read_ledger(isolated / ledger.RESULTS)
    assert sum(r["status"] == "NEG_CAUGHT" for r in rows) == 10


@pytest.mark.parametrize("fault", ["metric", "duplicate", "stale", "exit", "invalid"])
def test_dispatch_rejects(isolated, monkeypatch, fault):
    suite = "bench_soak_tma"
    (isolated / f"run_{suite}.py").touch()
    path = isolated / suite / ledger.RESULTS
    path.parent.mkdir()
    rows = passing_rows(suite, "quick")
    ledger.write_ledger(path, rows)

    def broken(command, timeout):
        assert not path.exists()
        if fault == "invalid":
            path.write_text('{"status":"PASS"}\n')
        elif fault != "stale":
            if fault == "metric":
                next(r for r in rows if r["case_id"].endswith(".steady_state"))["metrics"]["heap_allocations"] = 1
            if fault == "duplicate":
                rows.append(rows[0])
            ledger.write_ledger(path, rows)
        return int(fault == "exit")

    monkeypatch.setattr(run, "_run_program", broken)
    assert run.main(["--out-dir", str(isolated), "--suite", suite]) == 1
    assert all(row["status"] == "FAIL" for row in ledger.read_ledger(isolated / ledger.RESULTS))


def test_runner_process(isolated, monkeypatch):
    suite = "dns_pool_gateway_resilience"
    expected = passing_rows(suite, "quick")
    runner = isolated / f"run_{suite}.py"
    runner.write_text(f"""
import os
import sys
from pathlib import Path
sys.path.insert(0, {str(Path(ledger.__file__).parent)!r})
import ledger

assert "LD_PRELOAD" not in os.environ and os.environ["QUAL_LOCK_HELD"] == "1"
ledger.LOCK_PATH = Path(__file__).with_name("host.lock")
ledger.HostNetGuard.snapshot = staticmethod(lambda: {{}})

def measure(ctx, row):
    assert ctx.seed == 71 and ctx.strict_tools
    return row["metrics"]

functions = {{r["case_id"]: lambda ctx, row=r: measure(ctx, row) for r in {expected!r}}}
sys.exit(ledger.suite_main({suite!r}, functions))
""")
    monkeypatch.setenv("LD_PRELOAD", "ignored")
    monkeypatch.setitem(run.TIMEOUT_SECONDS, "quick", 10)
    assert run.main(["--suite", suite, "--seed", "71", "--strict-tools", "--out-dir", str(isolated)]) == 0
    rows = ledger.read_ledger(isolated / ledger.RESULTS)
    assert [r["metrics"] for r in rows] == [r["metrics"] for r in expected]


def test_strict_stops_before_runner(isolated, monkeypatch):
    (isolated / ledger.RESULTS).write_text("stale")
    monkeypatch.setattr(prepare_host, "inspect", lambda *a, **kw: dict(errors=["missing"], warnings=[], ready=False))
    monkeypatch.setattr(run, "_run_suite", lambda *a: pytest.fail("unexpected runner"))
    assert run.main(["--strict-tools", "--out-dir", str(isolated)]) == 2
    assert not (isolated / ledger.RESULTS).exists()


def test_nested_peer_termination(monkeypatch):
    started, removed = [], []

    def invoke(cmd, **opts):
        if cmd[1] == "run":
            started.append(cmd[cmd.index("--name") + 1])
        else:
            if cmd[-1] == started[0]:
                signal.raise_signal(signal.SIGHUP)
            removed.append(cmd[-1])
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", invoke)
    previous = {sig: signal.getsignal(sig) for sig in ledger.TERMINATION_SIGNALS}

    def unexpected(*args):
        pytest.fail("restored handler before cleanup finished")

    try:
        for sig in previous:
            signal.signal(sig, unexpected)
        with pytest.raises(SystemExit) as stopped:
            with ledger.docker_peer("outer", lambda *_: []), ledger.docker_peer("inner", lambda *_: []):
                signal.raise_signal(signal.SIGTERM)
        assert (stopped.value.code, removed) == (143, started[::-1])
        assert len(set(started)) == 2
        assert all(signal.getsignal(sig) is unexpected for sig in previous)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def test_failed_tool(tmp_path, monkeypatch):
    tool = tmp_path / "cargo"
    tool.touch()
    monkeypatch.setattr(prepare_host, "_candidates", lambda *_: [tool])
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 2, "cargo 1.90"))
    with pytest.raises(prepare_host.Unavailable, match="cargo 1.90"):
        prepare_host.find_tool("cargo", r"^cargo 1\.")


def test_disabled_ring(tmp_path, monkeypatch):
    monkeypatch.setattr(prepare_host, "find_tool", lambda name, pattern: (name, "version"))
    monkeypatch.setattr(prepare_host, "kernel_value", lambda name: 2 if name == "io_uring_disabled" else 0)
    report = prepare_host.inspect(["proactor_dma_chaos"], tmp_path)
    assert not report["ready"] and report["errors"] == ["io_uring is disabled"]


def test_success_limits():
    suite = "bench_soak_tma"
    spec = ledger.check_specs()[suite]
    rows = passing_rows(suite, "full")
    soak = next(r for r in rows if r["case_id"].endswith(".mixed_soak"))
    soak["metrics"]["rss_drift_mib"] = 2
    assert not ledger.reconcile(rows, suite, "full", spec)
    soak["metrics"]["rss_drift_mib"] = 3
    assert ledger.reconcile(rows, suite, "full", spec)
    soak["metrics"]["rss_drift_mib"] = 2
    soak["error"] = "unexpected"
    assert ledger.reconcile(rows, suite, "full", spec)


def test_duplicate_json_key(tmp_path):
    path = tmp_path / ledger.RESULTS
    row = ledger.record("tls_interop.nginx", "quick", "PASS")
    path.write_text('{"status":"FAIL",' + json.dumps(row)[1:])
    with pytest.raises(ValueError, match="duplicate JSON key"):
        ledger.read_ledger(path)


@pytest.mark.parametrize("failure", ["run", "rm"])
def test_peer_failure(failure, monkeypatch):
    commands = []

    def invoke(cmd, **opts):
        commands.append(cmd)
        result = subprocess.CompletedProcess(cmd, int(cmd[1] == failure), stderr="failed")
        if opts.get("check"):
            result.check_returncode()
        return result

    monkeypatch.setattr(subprocess, "run", invoke)
    with pytest.raises(subprocess.CalledProcessError) as error:
        with ledger.docker_peer("peer", lambda *_: []):
            assert failure == "rm"
    assert error.value.cmd[1] == failure
    start, remove = commands
    assert remove == ["docker", "rm", "-f", start[start.index("--name") + 1]]


def test_wait_for_busy_lock(isolated, monkeypatch):
    import fcntl
    import threading
    from concurrent.futures import ThreadPoolExecutor

    attempted = threading.Event()
    flock = fcntl.flock

    def observe(fd, flags):
        attempted.set()
        flock(fd, flags)

    def acquire():
        with ledger.heavy_lock():
            return os.environ["QUAL_LOCK_HELD"]

    monkeypatch.setattr(fcntl, "flock", observe)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with ledger.LOCK_PATH.open("w") as owner:
            flock(owner, fcntl.LOCK_EX)
            waiter = pool.submit(acquire)
            assert attempted.wait(2)
            with pytest.raises(TimeoutError):
                waiter.result(timeout=0.1)
        assert waiter.result(timeout=2) == "1"


def test_stop_on_network_change(isolated, monkeypatch):
    seen = []
    snapshots = iter([{"routes": []}, {"routes": ["changed"]}])
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: next(snapshots, {"routes": ["changed"]})))

    def invoke(suite, args, out):
        seen.append(suite)
        return passing_rows(suite, args.mode), []

    monkeypatch.setattr(run, "_run_suite", invoke)
    assert run.main(["--suite", "all", "--out-dir", str(isolated)]) == 1
    assert seen == [next(iter(ledger.SUITES))]
    rows = ledger.read_ledger(isolated / ledger.RESULTS)
    assert {r["suite"] for r in rows} == ledger.SUITES.keys()
    assert all(r["status"] == "FAIL" and "network changed" in r["error"] for r in rows)


def test_network_error_escapes_case():
    def measure(ctx):
        raise ledger.HostNetworkError("network changed")

    spec = ledger.check_specs()["tls_interop"]
    with pytest.raises(ledger.HostNetworkError):
        ledger._run_case(ledger.RunContext("quick", Path("."), False, Path("."), {}), spec,
                         "tls_interop.nginx", measure)


def test_child_group_cleanup(monkeypatch):
    from unittest.mock import MagicMock
    child = MagicMock(pid=123)
    child.wait.return_value = 0
    spawn = MagicMock()
    spawn.return_value.__enter__.return_value = child
    kill = MagicMock()
    monkeypatch.setattr(subprocess, "Popen", spawn)
    monkeypatch.setattr(os, "killpg", kill)
    assert run._run_program(["runner"], 1) == 0
    assert spawn.call_args.kwargs["start_new_session"]
    kill.assert_called_once_with(child.pid, signal.SIGKILL)
