"""Run qualification suites and reconcile their results with the frozen specifications.

Exit codes: 0 if every case meets its specification, 1 if a case does not, 2 if a specification or a required tool is
unusable.
"""
import argparse
import contextlib
import json
import os
import signal
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import ledger
import prepare_host

SCRIPTS = Path(__file__).resolve().parent
# A stuck suite must end as a failure. Both limits include cold builds.
TIMEOUT_SECONDS = {"quick": 2 * 3600, "full": 8 * 3600}
# A suite needs time to remove its containers after SIGTERM.
GRACE_SECONDS = 30


def _run_program(command, timeout):
    """Run a suite in its own process group, so that nothing it started outlives it."""
    with subprocess.Popen(command, env=ledger.clean_env({"PYTHONDONTWRITEBYTECODE": "1"}), stdin=subprocess.DEVNULL,
                          start_new_session=True) as child:
        try:
            return child.wait(timeout)
        finally:
            child.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                child.wait(GRACE_SECONDS)
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)


def _run_suite(suite, args, out):
    """Return the rows of one suite and the reasons why its program cannot be trusted."""
    program = SCRIPTS / f"run_{suite}.py"
    out.mkdir(parents=True, exist_ok=True)
    results = out / ledger.RESULTS
    results.unlink(missing_ok=True)
    if not program.is_file():
        reason = f"{program.name} does not exist"
        return ledger.failed_rows(suite, args.mode, reason), [f"{suite}: {reason}"]
    command = [sys.executable, "-B", str(program), "--mode", args.mode, "--out-dir", str(out),
               "--seed", str(args.seed), "--cache-dir", str(args.cache_dir.resolve())]
    try:
        code = _run_program([*command, *(["--strict-tools"] if args.strict_tools else [])], TIMEOUT_SECONDS[args.mode])
        rows = ledger.read_ledger(results)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        reason = f"{program.name} left no usable results: {error}"
        return ledger.failed_rows(suite, args.mode, reason), [f"{suite}: {reason}"]
    return rows, [f"{suite}: {program.name} exited with {code}"] if code else []


def execute(args):
    specs = ledger.check_specs()
    suites = tuple(ledger.SUITES) if args.suite == "all" else (args.suite,)
    out = (args.out_dir or ledger.ROOT / "out" / time.strftime("%Y%m%dT%H%M%S")).resolve()
    out.mkdir(parents=True, exist_ok=True)
    results = out / ledger.RESULTS
    # An interrupted run must not leave an older ledger that looks like its own.
    results.unlink(missing_ok=True)
    records, problems = [], []
    report = prepare_host.inspect(suites, args.cache_dir, strict_tools=args.strict_tools)
    ledger.write_text(out / "host.json", json.dumps(report, indent=2, sort_keys=True) + "\n")
    for gap in (*report["errors"], *report["warnings"]):
        print(f"host: {gap}", file=sys.stderr)
    if args.strict_tools and not report["ready"]:
        return 2
    changed = None
    for suite in suites:
        try:
            if changed:
                raise changed
            with ledger.HostNetGuard():
                rows, found = _run_suite(suite, args, out / suite)
        except ledger.HostNetworkError as error:
            # The later suites would measure the changed network, so they do not run.
            changed = error
            rows, found = ledger.failed_rows(suite, args.mode, str(error)), [f"{suite}: {error}"]
        issues = ledger.reconcile(rows, suite, args.mode, specs[suite])
        problems += found + issues
        if found or issues:
            # Keep raw evidence in the suite directory. Never publish invalid successes.
            rows = ledger.failed_rows(suite, args.mode, (found or issues)[0])
        records += rows
        ledger.write_ledger(results, records)
        counts = Counter(row["status"] for row in rows)
        print(f"{suite}: " + ", ".join(f"{count} {status}" for status, count in sorted(counts.items())), flush=True)
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"{'FAIL' if problems else 'PASS'}: {results}")
    return 1 if problems else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--suite", choices=("all", *ledger.SUITES), default="all")
    parser.add_argument("--mode", choices=ledger.MODES, default="quick")
    parser.add_argument("--strict-tools", action="store_true", help="stop if a requirement is missing or unsuitable")
    parser.add_argument("--out-dir", type=Path, help="directory for the results (default: a new one below out/)")
    parser.add_argument("--cache-dir", type=Path, default=ledger.default_cache_dir(), help="directory of the corpora")
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args(argv)
    try:
        with ledger.unwind_on_termination(), ledger.heavy_lock():
            return execute(args)
    except ledger.SpecError as error:
        print(f"specification: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
