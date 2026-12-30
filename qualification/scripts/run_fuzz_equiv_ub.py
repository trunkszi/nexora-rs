"""Sanitized fuzzing of the decoders, chunk equivalence, and undefined-behavior checks with Miri."""
import functools
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import ledger
from run_proactor_dma_chaos import SANITIZER_OPTIONS, TARGET, TIMEOUT_SECONDS, completed, execute

SUITE = "fuzz_equiv_ub"
DRIVER = "equiv_driver"
FUZZERS = ("fuzz_http1", "fuzz_hpack", "fuzz_h2_connection", "fuzz_ws_codec", "fuzz_tls_session", "fuzz_uri_headers")
PROTOCOLS = ("equiv_http1", "equiv_http2", "equiv_websocket", "equiv_tls")
FUZZ = ledger.ROOT / "fuzz"
CORPUS = FUZZ / "corpus"
# Slow inputs also leave a file, but they are not failures.
ARTIFACTS = ("crash-", "leak-", "oom-", "timeout-")
INPUT_TIMEOUT_SECONDS = 20
RANDOM_SEEDS = {"quick": 16, "full": 256}
MIRI_TIMEOUT_SECONDS = 1200
MIRI_FLAGS = {
    "stacked": "-Zmiri-strict-provenance",
    "tree": "-Zmiri-tree-borrows -Zmiri-strict-provenance",
}
# These tests never reach a native library, which Miri cannot execute.
MIRI_TARGETS = {
    "codecs": ("qualification/Cargo.toml", "-p", "nexora-qualification", "--lib", "chaos_fuzz::provenance"),
    "inbox": ("Cargo.toml", "-p", "nexora", "--test", "inbox_delivery"),
    "alpn_policy": ("Cargo.toml", "-p", "nexora-proto", "--lib", "tls::context"),
}


@functools.cache
def fuzzers():
    """Build all fuzz targets. The build must not change the lock file, which pins the reviewed dependencies."""
    lock = (FUZZ / "Cargo.lock").read_bytes()
    env = ledger.clean_env({"CARGO_TARGET_DIR": str(FUZZ / "target")})
    command = ["cargo", "+nightly", "fuzz", "build", "--fuzz-dir", "qualification/fuzz", "--release",
               "--sanitizer", "address", "--target", TARGET]
    subprocess.run(command, cwd=ledger.REPOSITORY, env=env, stdin=subprocess.DEVNULL, check=True)
    if (FUZZ / "Cargo.lock").read_bytes() != lock:
        raise RuntimeError("the fuzz build changed its lock file")
    return FUZZ / "target" / TARGET / "release"


@functools.cache
def driver():
    return ledger.build(DRIVER) / DRIVER


def executed_units(log):
    """The number of inputs that libFuzzer reports after a completed run."""
    units = re.findall(r"^stat::number_of_executed_units:\s*(\d+)\s*$", log, re.MULTILINE)
    if len(units) != 1:
        raise RuntimeError("libFuzzer reported no completed run")
    return int(units[0])


def fuzz(ctx, target):
    limits = ctx.parameters["fuzz_limits"]
    seconds = limits["seconds"][ctx.mode]
    seeds = sorted((CORPUS / target).iterdir())
    program = fuzzers() / target
    with tempfile.TemporaryDirectory(dir=ctx.out_dir) as directory:
        work = Path(directory)
        for name in ("corpus", "artifacts"):
            (work / name).mkdir()
        # libFuzzer writes new inputs to the first directory, so the committed seeds stay unchanged.
        command = [program, f"-max_total_time={seconds}", f"-rss_limit_mb={limits['rss_limit_mb']}",
                   f"-timeout={INPUT_TIMEOUT_SECONDS}", f"-seed={ctx.seed}", "-print_final_stats=1",
                   f"-artifact_prefix={work}/artifacts/", work / "corpus", CORPUS / target]
        started = time.monotonic()
        outcome = execute(command, ctx.out_dir, target, seconds + 120, SANITIZER_OPTIONS)
        elapsed = time.monotonic() - started
        artifacts = [path for path in sorted((work / "artifacts").iterdir()) if path.name.startswith(ARTIFACTS)]
        for artifact in artifacts:
            shutil.copy(artifact, ctx.out_dir / f"{target}-{artifact.name}")
    if outcome.code != 0 and not artifacts:
        raise RuntimeError(outcome.explain())
    metrics = {"seconds": round(elapsed, 3), "crashes": len(artifacts), "seeds": len(seeds)}
    if artifacts:
        # An aborted run prints no final count. The crash is the result that matters.
        print(f"{target}: {outcome.explain()}", file=sys.stderr)
        return metrics
    return metrics | {"runs": executed_units(outcome.log)}


def run_driver(ctx, case, count, *defect):
    return execute([driver(), case, count, *defect], ctx.out_dir, "-".join((case, *defect)), TIMEOUT_SECONDS[ctx.mode])


def equivalence(ctx, protocol):
    outcome = run_driver(ctx, protocol, RANDOM_SEEDS[ctx.mode])
    metrics = completed(outcome)
    if metrics["mismatches"]:
        print(f"{protocol}: {outcome.log.strip()}", file=sys.stderr)
    return metrics


def corruption_control(ctx):
    """Damage one chunk of each input. Every input of every protocol must then produce other events."""
    accepted, rejected = True, []
    for protocol in PROTOCOLS:
        clean = completed(run_driver(ctx, protocol, 1))
        damaged = completed(run_driver(ctx, protocol, 1, "corrupt_chunk"))
        accepted &= clean["mismatches"] == 0
        if damaged["mismatches"] == damaged["inputs"] > 0:
            rejected.append(protocol)
    metrics = {"baseline_accepted": int(accepted), "mutants_rejected": len(rejected)}
    if accepted and len(rejected) == len(PROTOCOLS):
        return metrics | {"violation": "equiv_event_mismatch"}
    missed = sorted(set(PROTOCOLS) - set(rejected))
    print(f"corruption control: baseline accepted: {accepted}, missed: {missed}", file=sys.stderr)
    return metrics


def miri(ctx, model):
    """Interpret every target under one aliasing model. A filter that selects no test proves nothing."""
    options = {"CARGO_TARGET_DIR": str(ledger.ROOT / "target/miri"), "MIRIFLAGS": MIRI_FLAGS[model]}
    metrics = {"targets": 0, "tests": 0, "undefined_behavior": 0}
    for target in ctx.parameters["miri_targets"]:
        manifest, *selection = MIRI_TARGETS[target]
        command = ["cargo", "+nightly", "miri", "test", "--locked", "--manifest-path", manifest, *selection]
        outcome = execute(command, ctx.out_dir, f"miri-{model}-{target}", MIRI_TIMEOUT_SECONDS, options,
                          ledger.REPOSITORY)
        if "error: Undefined Behavior: " in outcome.log:
            print(f"{model} {target}: {outcome.explain()}", file=sys.stderr)
            metrics["undefined_behavior"] += 1
            continue
        if outcome.code != 0:
            raise RuntimeError(f"{target} {outcome.explain()}")
        passed = sum(map(int, re.findall(r"^test result: ok\. (\d+) passed", outcome.output, re.MULTILINE)))
        if not passed:
            raise RuntimeError(f"{target} ran no test")
        metrics["targets"] += 1
        metrics["tests"] += passed
    return metrics


CASES = {
    **{f"{SUITE}.{target}": functools.partial(fuzz, target=target) for target in FUZZERS},
    **{f"{SUITE}.{protocol}": functools.partial(equivalence, protocol=protocol) for protocol in PROTOCOLS},
    **{f"{SUITE}.miri_{model}": functools.partial(miri, model=model) for model in MIRI_FLAGS},
    f"{SUITE}.neg_equiv_corrupt_chunk": corruption_control,
}

if __name__ == "__main__":
    sys.exit(ledger.suite_main(SUITE, CASES))
