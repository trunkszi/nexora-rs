"""Live io_uring cases: operations in flight, shared rings, large transfers, connection resets and expired reads.

Every case runs twice. The release build quarantines freed buffers and detects writes by the kernel, which a sanitizer
cannot observe. The AddressSanitizer build detects invalid accesses and leaks in the process itself.
"""
import functools
import json
import os
import re
import signal
import subprocess
import sys
from dataclasses import dataclass

import ledger

SUITE = "proactor_dma_chaos"
DRIVER = "proactor_chaos_driver"
TARGET = "x86_64-unknown-linux-gnu"
RELEASE, SANITIZED = "release", "asan"
# Options from the caller could switch a sanitizer off.
SANITIZER_VARIABLES = ("ASAN_OPTIONS", "LSAN_OPTIONS", "UBSAN_OPTIONS")
SANITIZER_OPTIONS = {"ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1:halt_on_error=1"}
TIMEOUT_SECONDS = {"quick": 600, "full": 3600}
# The rounds of each case. Transfers are minimums, because each pass covers both ring modes and all sizes.
ROUNDS = {
    "shutdown_with": {"quick": 4, "full": 40},
    "in_flight_event_driven": {"quick": 1000, "full": 10000},
    "in_flight_sqpoll": {"quick": 1000, "full": 10000},
    "shared_ring_routes": {"quick": 1000, "full": 10000},
    "large_https_upload": {"quick": 1, "full": 4},
    "large_wss_frame": {"quick": 1, "full": 4},
    "peer_reset_sigpipe": {"quick": 100, "full": 1000},
    "read_timeout_keeps_socket": {"quick": 10, "full": 100},
}
# Measurements that count errors. A defect in either build must appear in the ledger.
ERRORS = ("fd_delta", "active_timers", "uaf", "stalls", "misrouted_completions", "corrupted_bodies", "corrupted_frames",
          "sigpipes", "destroyed_sockets")
CONTROL_ROUNDS = 30
# Each deliberate defect with the measurement that has to reveal it.
MUTANTS = {"fd_leak": "fd_delta", "timer_leak": "active_timers", "freed_buffer_write": "uaf"}


@dataclass(frozen=True)
class Outcome:
    """How a program ended. The code is None if the program exceeded its time limit."""

    code: int | None
    output: str
    log: str

    def explain(self):
        """The most specific reason that the log contains."""
        reason = "exceeded its time limit" if self.code is None else f"exited with {self.code}"
        lines = [line.strip() for line in self.log.splitlines() if line.strip()]
        found = [line for line in lines if re.search(r"SUMMARY: |ERROR: |^error: |panicked at ", line)] or lines
        return f"{reason}: {found[-1][:300]}" if found else reason


def execute(command, directory, name, timeout, options=None, cwd=None):
    """Run a program with its output in files, and stop its whole process group when it ends or exceeds the limit."""
    env = ledger.clean_env()
    for variable in SANITIZER_VARIABLES:
        env.pop(variable, None)
    paths = [directory / f"{name}.{stream}" for stream in ("out", "log")]
    with paths[0].open("wb") as output, paths[1].open("wb") as errors:
        process = subprocess.Popen([str(part) for part in command], cwd=cwd or directory, env=env | (options or {}),
                                   stdin=subprocess.DEVNULL, stdout=output, stderr=errors, start_new_session=True)
        try:
            code = process.wait(timeout)
        except subprocess.TimeoutExpired:
            code = None
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
    return Outcome(code, *(path.read_text(encoding="utf-8", errors="replace") for path in paths))


def completed(outcome):
    """The JSON object that a successful driver prints as its last line."""
    if outcome.code != 0:
        raise RuntimeError(outcome.explain())
    try:
        metrics = json.loads(outcome.output.splitlines()[-1])
    except (IndexError, ValueError):
        metrics = None
    if not isinstance(metrics, dict):
        raise RuntimeError("the driver reported no measurements")
    return metrics


def build_sanitized():
    """Build the driver with AddressSanitizer in its own tree, so that the release build stays valid."""
    directory = ledger.ROOT / "target/asan"
    env = ledger.clean_env({"CARGO_TARGET_DIR": str(directory), "RUSTFLAGS": "-Zsanitizer=address"})
    command = ["cargo", "build", "--manifest-path", "qualification/Cargo.toml", "--locked", "--release",
               "--target", TARGET, "-p", "nexora-qualification", "--bin", DRIVER]
    subprocess.run(command, cwd=ledger.REPOSITORY, env=env, stdin=subprocess.DEVNULL, check=True)
    return directory / TARGET / "release"


@functools.cache
def driver(tree):
    return (build_sanitized() if tree == SANITIZED else ledger.build(DRIVER)) / DRIVER


def launch(ctx, tree, case, rounds, *mutant):
    name = "-".join((case, tree, *mutant))
    return execute([driver(tree), case, rounds, *mutant], ctx.out_dir, name, TIMEOUT_SECONDS[ctx.mode],
                   SANITIZER_OPTIONS if tree == SANITIZED else None)


def run_case(ctx, case):
    rounds = ROUNDS[case][ctx.mode]
    metrics = completed(launch(ctx, RELEASE, case, rounds))
    if not metrics["quarantined_blocks"]:
        raise RuntimeError("no freed buffer was observed, so the run cannot detect a late write")
    outcome = launch(ctx, SANITIZED, case, rounds)
    if "ERROR: AddressSanitizer: heap-use-after-free" in outcome.log:
        print(f"{case}: {outcome.explain()}", file=sys.stderr)
        return metrics | {"uaf": metrics["uaf"] + 1}
    sanitized = completed(outcome)
    return metrics | {name: abs(metrics[name]) + abs(sanitized[name]) for name in ERRORS if name in metrics}


def leak_control(ctx):
    """Inject one defect at a time. Only its own measurement may change, and the run without a defect stays clean."""
    def revealed(mutant):
        metrics = completed(launch(ctx, RELEASE, "in_flight_event_driven", CONTROL_ROUNDS, mutant))
        return {name for name in MUTANTS.values() if metrics[name]}

    accepted = not revealed("none")
    missed = [mutant for mutant, metric in MUTANTS.items() if revealed(mutant) != {metric}]
    metrics = {"baseline_accepted": int(accepted), "mutants_rejected": len(MUTANTS) - len(missed)}
    if accepted and not missed:
        return metrics | {"violation": "uring_fd_or_timer_leak_caught"}
    print(f"leak control: baseline accepted: {accepted}, missed defects: {missed}", file=sys.stderr)
    return metrics


CASES = {f"{SUITE}.{case}": functools.partial(run_case, case=case) for case in ROUNDS} | {
    f"{SUITE}.neg_uring_fd_or_timer_leak": leak_control,
}

if __name__ == "__main__":
    sys.exit(ledger.suite_main(SUITE, CASES))
