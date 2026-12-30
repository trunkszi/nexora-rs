"""Offline tests of the chaos and fuzz suites. Small stub programs replace the drivers, fuzz targets and cargo."""
import functools
import json
import os
import re
import subprocess
import sys
import time

import ledger
import pytest
import run_fuzz_equiv_ub as fuzz_suite
import run_proactor_dma_chaos as chaos_suite

SPECS = ledger.check_specs()
CHAOS, FUZZ = chaos_suite.SUITE, fuzz_suite.SUITE
CLEAN = {"fd_delta": 0, "active_timers": 0, "uaf": 0, "quarantined_blocks": 64}
PINS = {
    "uarch-rs": "68cf8b431c2cca2a3be2ae2092fdd25344978644",
    "liburing-rs": "41ccfcb815de3804b9ab80940f6b47444cc16aca",
    "cares-rs": "04d0a257b87deb8654bba39cbf15a5c666496f33",
}
FUZZ_LOG = "stat::number_of_executed_units: 54321\nstat::average_exec_per_sec:     6790\n"
LEAK_LOG = ("ERROR: LeakSanitizer: detected memory leaks\n"
            "SUMMARY: AddressSanitizer: 96 byte(s) leaked in 3 allocation(s).\n")
FREED_LOG = ("ERROR: AddressSanitizer: heap-use-after-free on address 0x1\n"
             "SUMMARY: AddressSanitizer: heap-use-after-free a.rs:1\n")
MIRI_PASS = "test a ... ok\ntest result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 9 filtered out\n"
STUB = """#!{python} -I
import json, os, pathlib, sys
here = pathlib.Path(__file__)
words = [part for part in sys.argv[1:] if not part.isdigit() and part[0] not in "-/+"]
key = " ".join([here.name, *words])
if here.name == "cargo":
    model = "tree" if "tree-borrows" in os.environ["MIRIFLAGS"] else "stacked"
    key = f"cargo {{model}} {{words[-1]}}"
names = ("ASAN_OPTIONS", "LSAN_OPTIONS", "UBSAN_OPTIONS", "MIRIFLAGS", "LD_PRELOAD")
with (here.parent / "calls.jsonl").open("a") as calls:
    calls.write(json.dumps([sys.argv, {{k: v for k, v in os.environ.items() if k in names}}]) + "\\n")
code, output, log, artifact = json.loads((here.parent / "replies.json").read_text())[key]
prefix = [part.split("=", 1)[1] for part in sys.argv if part.startswith("-artifact_prefix=")]
if artifact:
    pathlib.Path(prefix[0] + artifact).write_text("input")
print(output)
sys.stderr.write(log)
sys.exit(code)
"""


def reply(metrics=None, code=0, log="", artifact=""):
    return [code, metrics if isinstance(metrics, str) else "" if metrics is None else json.dumps(metrics), log, artifact]


def chaos_metrics(case, mode="quick", **changes):
    rounds = chaos_suite.ROUNDS[case][mode]
    counts = {
        "shutdown_with": {"modes": 2, "drained": 124, "stalls": 0},
        "in_flight_event_driven": {"rounds": rounds, "events": 3},
        "in_flight_sqpoll": {"rounds": rounds, "events": 3},
        "shared_ring_routes": {"owners": 4, "completions": rounds, "misrouted_completions": 0},
        "large_https_upload": {"uploads": 8 * rounds, "largest_body_bytes": 1048576, "corrupted_bodies": 0},
        "large_wss_frame": {"frames": 4 * rounds, "largest_frame_bytes": 4194305, "corrupted_frames": 0},
        "peer_reset_sigpipe": {"resets": rounds, "sigpipes": 0},
        "read_timeout_keeps_socket": {"timeouts": rounds, "destroyed_sockets": 0},
    }
    return counts[case] | CLEAN | changes


def program_replies():
    chaos, equivalence = chaos_suite.DRIVER, fuzz_suite.DRIVER
    control = chaos_metrics("in_flight_event_driven")
    same = {"inputs": 14, "plans": 5, "decodes": 70, "mismatches": 0}
    replies = {f"{tree}/{chaos} {case}": reply(chaos_metrics(case))
               for tree in ("release", "asan") for case in chaos_suite.ROUNDS}
    replies |= {f"release/{chaos} in_flight_event_driven none": reply(control)}
    replies |= {f"release/{chaos} in_flight_event_driven {mutant}": reply(control | {metric: 1})
                for mutant, metric in chaos_suite.MUTANTS.items()}
    replies |= {f"fuzz/{target}": reply(log=FUZZ_LOG) for target in fuzz_suite.FUZZERS}
    replies |= {f"release/{equivalence} {protocol}": reply(same) for protocol in fuzz_suite.PROTOCOLS}
    replies |= {f"release/{equivalence} {protocol} corrupt_chunk": reply(same | {"mismatches": 14})
                for protocol in fuzz_suite.PROTOCOLS}
    replies |= {f"tools/cargo {model} {target[-1]}": reply(MIRI_PASS)
                for model in fuzz_suite.MIRI_FLAGS for target in fuzz_suite.MIRI_TARGETS.values()}
    return replies


@pytest.fixture
def programs(tmp_path, monkeypatch):
    """Replaces every build with stubs that print prepared replies. The returned object can change a reply."""

    class Programs:
        replies = program_replies()

        def build(self, tree, *targets):
            directory = tmp_path / tree
            directory.mkdir(exist_ok=True)
            prefix = f"{tree}/"
            (directory / "replies.json").write_text(json.dumps(
                {key.removeprefix(prefix): value for key, value in self.replies.items() if key.startswith(prefix)}))
            for target in targets:
                (directory / target).write_text(STUB.format(python=sys.executable))
                (directory / target).chmod(0o755)
            return directory

        def calls(self, tree):
            return [json.loads(line) for line in (tmp_path / tree / "calls.jsonl").read_text().splitlines()]

        def run(self, module, mode="quick"):
            """Run a whole suite and return its exit code and its rows by case name."""
            self.build("tools", "cargo")
            out = tmp_path / "out"
            code = ledger.suite_main(module.SUITE, module.CASES, ["--mode", mode, "--out-dir", str(out)])
            return code, {row["case_id"].split(".")[1]: row for row in ledger.read_ledger(out / ledger.RESULTS)}

        def require_failure(self, module, case, reason):
            code, rows = self.run(module)
            assert code == 1
            assert [name for name, row in rows.items() if row["status"] == "FAIL"] == [case]
            assert reason in rows[case]["error"]

    stubs = Programs()
    monkeypatch.setattr(ledger, "build", functools.partial(stubs.build, "release"))
    monkeypatch.setattr(chaos_suite, "build_sanitized", lambda: stubs.build("asan", chaos_suite.DRIVER))
    monkeypatch.setattr(fuzz_suite, "fuzzers", lambda: stubs.build("fuzz", *fuzz_suite.FUZZERS))
    monkeypatch.setenv("PATH", f"{tmp_path / 'tools'}:{os.environ['PATH']}")
    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "lock")
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: {}))
    monkeypatch.delenv("QUAL_LOCK_HELD", raising=False)
    # The stubs end at once, but the specification requires a minimum duration of each fuzz run.
    clock = iter(range(0, 1 << 30, 60))
    monkeypatch.setattr(time, "monotonic", lambda: next(clock))
    clear_builds()
    yield stubs
    clear_builds()


def clear_builds():
    for cached in (chaos_suite.driver, fuzz_suite.driver):
        cached.cache_clear()


@pytest.mark.parametrize("module", [chaos_suite, fuzz_suite])
def test_suites_define_exactly_the_specified_cases(module):
    spec = SPECS[module.SUITE]
    assert module.CASES.keys() == {*spec["cases"], *spec["negative_controls"]}


@pytest.mark.parametrize("module", [chaos_suite, fuzz_suite])
def test_suites_pass_with_correct_programs(programs, module):
    code, rows = programs.run(module)
    assert code == 0
    assert {row["status"] for row in rows.values()} == {"PASS", "NEG_CAUGHT"}


@pytest.mark.parametrize("mode", ledger.MODES)
def test_requested_counts_meet_the_specification(mode):
    for case in chaos_suite.ROUNDS:
        metrics = chaos_metrics(case, mode)
        for name, rule in SPECS[CHAOS]["cases"][f"{CHAOS}.{case}"].items():
            assert ledger._meets(metrics[name], ledger.rule_for(rule, mode)), (case, name)


def test_runner_covers_the_specified_miri_runs():
    parameters = SPECS[FUZZ]["parameters"]
    assert set(parameters["miri_models"]) == fuzz_suite.MIRI_FLAGS.keys()
    assert set(parameters["miri_targets"]) == fuzz_suite.MIRI_TARGETS.keys()


@pytest.mark.parametrize("tree", ["release", "asan"])
@pytest.mark.parametrize("case, name", [
    ("shutdown_with", "stalls"),
    ("in_flight_event_driven", "fd_delta"),
    ("in_flight_sqpoll", "uaf"),
    ("in_flight_sqpoll", "active_timers"),
    ("shared_ring_routes", "misrouted_completions"),
    ("large_https_upload", "corrupted_bodies"),
    ("large_wss_frame", "corrupted_frames"),
    ("peer_reset_sigpipe", "sigpipes"),
    ("read_timeout_keeps_socket", "destroyed_sockets"),
])
def test_a_defect_in_either_build_fails_its_case(programs, tree, case, name):
    programs.replies[f"{tree}/{chaos_suite.DRIVER} {case}"] = reply(chaos_metrics(case, **{name: 1}))
    programs.require_failure(chaos_suite, case, name)


def test_opposite_descriptor_changes_do_not_cancel(programs):
    for tree, change in (("release", 1), ("asan", -1)):
        programs.replies[f"{tree}/{chaos_suite.DRIVER} shared_ring_routes"] = reply(
            chaos_metrics("shared_ring_routes", fd_delta=change))
    programs.require_failure(chaos_suite, "shared_ring_routes", "fd_delta")


@pytest.mark.parametrize("case, changes, reason", [
    ("in_flight_sqpoll", {"rounds": 999}, "rounds"),
    ("large_https_upload", {"largest_body_bytes": 65536}, "largest_body_bytes"),
    ("large_wss_frame", {"largest_frame_bytes": 4194304}, "largest_frame_bytes"),
    ("shutdown_with", {"drained": 0}, "drained"),
    ("shutdown_with", {"quarantined_blocks": 0}, "cannot detect a late write"),
])
def test_insufficient_work_fails_its_case(programs, case, changes, reason):
    programs.replies[f"release/{chaos_suite.DRIVER} {case}"] = reply(chaos_metrics(case, **changes))
    programs.require_failure(chaos_suite, case, reason)


@pytest.mark.parametrize("tree, answer, reason", [
    ("asan", reply(chaos_metrics("shared_ring_routes"), 134, LEAK_LOG), "96 byte(s) leaked"),
    ("asan", reply(code=134, log=FREED_LOG), "metric uaf is 1"),
    ("release", reply(chaos_metrics("shared_ring_routes"), 1), "exited with 1"),
    ("release", reply(code=134, log="thread 'main' panicked at a.rs:7:1:\n"), "134: thread 'main' panicked at a.rs"),
    ("release", reply(["not", "an", "object"]), "no measurements"),
    ("release", reply("text"), "no measurements"),
])
def test_crashes_fail_their_case(programs, tree, answer, reason):
    programs.replies[f"{tree}/{chaos_suite.DRIVER} shared_ring_routes"] = answer
    programs.require_failure(chaos_suite, "shared_ring_routes", reason)


@pytest.mark.parametrize("mutant", chaos_suite.MUTANTS)
@pytest.mark.parametrize("changes", [{}, {"fd_delta": 1, "active_timers": 1, "uaf": 1}])
def test_leak_control_needs_the_matching_measurement(programs, capfd, mutant, changes):
    prefix = f"release/{chaos_suite.DRIVER} in_flight_event_driven"
    programs.replies[f"{prefix} {mutant}"] = reply(chaos_metrics("in_flight_event_driven", **changes))
    programs.require_failure(chaos_suite, "neg_uring_fd_or_timer_leak", "violation")
    assert f"missed defects: ['{mutant}']" in capfd.readouterr().err


def test_leak_control_needs_a_clean_baseline(programs):
    programs.replies[f"release/{chaos_suite.DRIVER} in_flight_event_driven none"] = reply(
        chaos_metrics("in_flight_event_driven", fd_delta=1))
    programs.require_failure(chaos_suite, "neg_uring_fd_or_timer_leak", "baseline_accepted")


def test_caller_cannot_change_the_instrumentation(programs, monkeypatch):
    for variable in (*chaos_suite.SANITIZER_VARIABLES, "MIRIFLAGS"):
        monkeypatch.setenv(variable, "detect_leaks=0:halt_on_error=0")
    monkeypatch.setenv("LD_PRELOAD", "")
    assert programs.run(chaos_suite)[0] == 0
    assert programs.run(fuzz_suite)[0] == 0
    for tree in ("asan", "fuzz"):
        for _, options in programs.calls(tree):
            assert {key: value for key, value in options.items() if key != "MIRIFLAGS"} == chaos_suite.SANITIZER_OPTIONS
    assert {options["MIRIFLAGS"] for _, options in programs.calls("tools")} == set(fuzz_suite.MIRI_FLAGS.values())
    assert "detect_leaks=1" in chaos_suite.SANITIZER_OPTIONS["ASAN_OPTIONS"]


@pytest.mark.parametrize("mode", ledger.MODES)
def test_every_fuzz_run_is_bounded(programs, mode):
    programs.run(fuzz_suite, mode)
    limits = SPECS[FUZZ]["parameters"]["fuzz_limits"]
    commands = [arguments for arguments, _ in programs.calls("fuzz")]
    assert [command[0].rsplit("/", 1)[1] for command in commands] == list(fuzz_suite.FUZZERS)
    for command in commands:
        assert f"-rss_limit_mb={limits['rss_limit_mb']}" in command and limits["rss_limit_mb"] == 1024
        assert f"-max_total_time={limits['seconds'][mode]}" in command
        # The committed seeds must be the second directory, because libFuzzer writes to the first one.
        assert command[-1] == str(fuzz_suite.CORPUS / command[0].rsplit("/", 1)[1]) != command[-2]


@pytest.mark.parametrize("answer, reason", [
    (reply(log=FUZZ_LOG, code=77, artifact="crash-1"), "crashes"),
    (reply(code=77, log="ERROR: libFuzzer: deadly signal\n", artifact="crash-1"), "crashes"),
    (reply(log=FUZZ_LOG, artifact="leak-1"), "crashes"),
    (reply(log=FUZZ_LOG, artifact="oom-1"), "crashes"),
    (reply(log=FUZZ_LOG, artifact="timeout-1"), "crashes"),
    (reply(log=FUZZ_LOG + "ERROR: libFuzzer: out-of-memory\n", code=71), "71: ERROR: libFuzzer: out-of-memory"),
    (reply(log="INFO: Loaded 1 modules\n"), "no completed run"),
    (reply(log=FUZZ_LOG.replace("54321", "999")), "runs"),
])
def test_fuzz_failures_fail_their_case(programs, tmp_path, answer, reason):
    programs.replies["fuzz/fuzz_hpack"] = answer
    programs.require_failure(fuzz_suite, "fuzz_hpack", reason)
    assert len(list((tmp_path / "out").glob("fuzz_hpack-*-1"))) == bool(answer[3])


def test_slow_input_is_no_crash(programs):
    programs.replies["fuzz/fuzz_hpack"] = reply(log=FUZZ_LOG, artifact="slow-unit-1")
    assert programs.run(fuzz_suite)[1]["fuzz_hpack"]["metrics"]["crashes"] == 0


def test_early_end_fails_the_fuzz_run(programs, monkeypatch):
    monkeypatch.setattr(time, "monotonic", functools.partial(next, iter(x / 1000 for x in range(1 << 20))))
    code, rows = programs.run(fuzz_suite)
    assert code == 1
    assert all("seconds" in rows[target]["error"] for target in fuzz_suite.FUZZERS)


@pytest.mark.parametrize("log", [
    "", "stat::average_exec_per_sec: 5\n", "#8 stat::number_of_executed_units: 5 cov\n", FUZZ_LOG * 2])
def test_unusable_fuzz_log_is_rejected(log):
    with pytest.raises(RuntimeError, match="no completed run"):
        fuzz_suite.executed_units(log)


def test_fuzz_build_must_keep_its_lock_file(tmp_path, monkeypatch):
    lock = tmp_path / "Cargo.lock"
    lock.write_text("pinned")
    monkeypatch.setattr(fuzz_suite, "FUZZ", tmp_path)
    monkeypatch.setattr(subprocess, "run", lambda *_, **__: lock.write_text("changed"))
    fuzz_suite.fuzzers.cache_clear()
    with pytest.raises(RuntimeError, match="lock file"):
        fuzz_suite.fuzzers()


def test_every_target_has_compact_seeds():
    names = {path.stem for path in (fuzz_suite.FUZZ / "fuzz_targets").glob("*.rs")}
    assert names == set(fuzz_suite.FUZZERS) == {path.name for path in fuzz_suite.CORPUS.iterdir()}
    for target in fuzz_suite.FUZZERS:
        sizes = [path.stat().st_size for path in (fuzz_suite.CORPUS / target).iterdir()]
        assert len(sizes) >= 5 and 0 < min(sizes) and max(sizes) <= 4096


def test_fuzz_workspace_is_separate_and_pinned():
    manifest = (fuzz_suite.FUZZ / "Cargo.toml").read_text(encoding="utf-8")
    assert re.search(r"^\[workspace\]$", manifest, re.MULTILINE)
    assert re.search(r"^\[profile\.release\]\ndebug = true$", manifest, re.MULTILINE)
    for directory in (fuzz_suite.FUZZ, ledger.ROOT):
        sources = re.findall(r'^source = "git\+\S+/([\w-]+)\.git\S*#([0-9a-f]{40})"$',
                             (directory / "Cargo.lock").read_text(encoding="utf-8"), re.MULTILINE)
        assert dict(sources) == PINS and set(sources) == set(PINS.items())


@pytest.mark.parametrize("changes", [{"mismatches": 1}, {"plans": 4}, {"inputs": 9}])
def test_equivalence_defects_fail_their_case(programs, changes):
    metrics = {"inputs": 14, "plans": 5, "mismatches": 0} | changes
    key = f"release/{fuzz_suite.DRIVER} equiv_websocket"
    programs.replies[key] = reply(metrics, log="text with Fixed(2)")
    code, rows = programs.run(fuzz_suite)
    assert code == 1
    assert next(iter(changes)) in rows["equiv_websocket"]["error"]


@pytest.mark.parametrize("protocol", fuzz_suite.PROTOCOLS)
def test_corruption_control_needs_every_input(programs, capfd, protocol):
    programs.replies[f"release/{fuzz_suite.DRIVER} {protocol} corrupt_chunk"] = reply({"inputs": 14, "mismatches": 13})
    programs.require_failure(fuzz_suite, "neg_equiv_corrupt_chunk", "violation")
    assert f"missed: ['{protocol}']" in capfd.readouterr().err


@pytest.mark.parametrize("model", fuzz_suite.MIRI_FLAGS)
@pytest.mark.parametrize("answer, reason", [
    (reply(code=1, log="error: Undefined Behavior: dangling reference\n"), "undefined_behavior"),
    (reply(code=1, log="error: unsupported operation: foreign call\n"), "error: unsupported operation"),
    (reply("test result: ok. 0 passed; 0 failed; 9 filtered out\n"), "ran no test"),
])
def test_miri_failures_fail_their_model(programs, model, answer, reason):
    programs.replies[f"tools/cargo {model} inbox_delivery"] = answer
    programs.require_failure(fuzz_suite, f"miri_{model}", reason)


def test_time_limit_stops_the_whole_group(tmp_path):
    program = ("import subprocess, time; child = subprocess.Popen(['sleep', '60']); "
               "print(child.pid, flush=True); time.sleep(60)")
    outcome = chaos_suite.execute([sys.executable, "-c", program], tmp_path, "slow", 2)
    assert outcome.code is None and "exceeded its time limit" in outcome.explain()
    command = ["ps", "-o", "stat=", "-p", outcome.output.strip()]
    state = subprocess.run(command, capture_output=True, text=True, check=False).stdout
    assert not state.strip() or state.startswith("Z")


@pytest.mark.parametrize("names, sources", [
    ({*chaos_suite.ROUNDS, *chaos_suite.MUTANTS}, ("bin/proactor_chaos_driver.rs", "chaos_fuzz/harness.rs")),
    ({*fuzz_suite.PROTOCOLS, "corrupt_chunk"}, ("bin/equiv_driver.rs",)),
])
def test_runner_names_exist_in_the_drivers(names, sources):
    text = "".join((ledger.ROOT / "src" / source).read_text(encoding="utf-8") for source in sources)
    assert names <= set(re.findall(r'"([a-z0-9_]+)"', text))
