"""Inspect local Rust qualification tools, kernel settings, images and pinned corpora."""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import ledger

COMMON_COMMANDS = {
    "rustc": r"^rustc 1\..*nightly", "cargo": r"^cargo 1\.", "cargo-deny": r"^cargo-deny ",
    "git": r"^git version", "ip": r"^ip utility",
}
VERSION_ARGUMENTS = {"openssl": "version", "go": "version", "ip": "-V"}
# wrk2 prints its version together with the usage text and exits with 1.
VERSION_EXIT_CODES = {"wrk2": (0, 1)}
# Distributions install a perf wrapper that fails if no build matches the kernel. The paths are below / so that tests
# can replace the root.
FALLBACKS = {"perf": ("usr/lib/linux-tools-*/perf",)}
HINTS = {
    "h2spec": "install version 2.6.0 from https://github.com/summerwind/h2spec/releases",
    "wrk2": "build https://github.com/giltene/wrk2 and install its wrk binary as wrk2",
    "h2load": "install the nghttp2-client package",
    "go": "install Go 1.25 from https://go.dev/dl/",
    "perf": "install the linux-tools package that provides a working perf",
    "ip": "install the iproute2 package",
}


class Unavailable(Exception):
    """A requirement is missing or unusable."""


class WrongVersion(Unavailable):
    """A tool runs, but its version is not the specified one."""


def _run(*argv, timeout=30, accept=(0,)):
    # Without these settings "go version" may download a toolchain or write telemetry.
    extra = {"LC_ALL": "C", "GOTOOLCHAIN": "local", "GOTELEMETRY": "off", "GIT_TERMINAL_PROMPT": "0"}
    try:
        done = subprocess.run([str(part) for part in argv], env=ledger.clean_env(extra), stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                              timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Unavailable(str(error)) from error
    if done.returncode not in accept:
        raise Unavailable(done.stdout.strip()[-300:] or f"{argv[0]} exited with {done.returncode}")
    return done.stdout.strip()


def _candidates(name, root):
    paths = [shutil.which("cargo" if name == "miri" else name)]
    for pattern in FALLBACKS.get(name, ()):
        paths += sorted(Path(root).glob(pattern), reverse=True)
    return [Path(path) for path in paths if path]


def find_tool(name, pattern="", root="/"):
    """Return the path and version line of the first candidate that runs and matches the pattern."""
    reasons, runs = [], False
    for path in _candidates(name, root):
        if not path.is_file():
            continue
        try:
            args = ("+nightly", "miri", "--version") if name == "miri" else (VERSION_ARGUMENTS.get(name, "--version"),)
            text = _run(path, *args, accept=VERSION_EXIT_CODES.get(name, (0,)))
        except Unavailable as error:
            reasons.append(f"{path}: {error}")
            continue
        if match := re.search(pattern, text, re.MULTILINE):
            return path, text[text.rfind("\n", 0, match.start()) + 1:].partition("\n")[0].strip()
        runs = True
        reasons.append(f"{path}: the version does not match {pattern}")
    raise (WrongVersion if runs else Unavailable)("; ".join(reasons) or "not found")


def find_image(name):
    return _run("docker", "image", "inspect", name, "--format", "{{.Id}}")


def _check_checkout(path, commit):
    if not (path / ".git").exists():
        raise Unavailable("no checkout in the cache")
    if _run("git", "-C", path, "rev-parse", "HEAD") != commit:
        raise Unavailable(f"move the existing checkout away, expected commit {commit}")
    if _run("git", "-C", path, "status", "--porcelain", "--ignored"):
        raise Unavailable("the checkout has local changes")


def _check_file(path, digest):
    if not path.is_file():
        raise Unavailable("no file in the cache")
    with path.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != digest:
            raise Unavailable(f"the file does not match SHA-256 {digest}")


def find_corpus(path, source):
    if "commit" in source:
        _check_checkout(path, source["commit"])
        return source["commit"]
    _check_file(path, source["sha256"])
    return source["sha256"]


def kernel_value(name):
    return int((Path("/proc/sys/kernel") / name).read_text().strip())


def inspect(suites, cache_dir, *, strict_tools=False):
    """Probe every requirement of the suites. The report lists all gaps instead of stopping at the first."""
    specs = ledger.check_specs()
    needs = [specs[suite]["requirements"] for suite in suites]
    cache_dir = Path(cache_dir)
    report = {"commands": {}, "kernel": {}, "images": {}, "corpora": {}, "errors": [], "warnings": []}

    def probe(kind, name, find, *arguments):
        try:
            report[kind][name] = find(*arguments)
        except (Unavailable, OSError, ValueError) as error:
            hint = HINTS.get(name, "")
            tolerated = isinstance(error, WrongVersion) and not strict_tools
            report["warnings" if tolerated else "errors"].append(f"{name}: {error}" + (f" ({hint})" if hint else ""))

    def command(name, pattern):
        path, version = find_tool(name, pattern)
        return {"path": str(path), "version": version}

    commands = COMMON_COMMANDS | {name: pattern for need in needs for name, pattern in need["commands"].items()}
    for name, pattern in sorted(commands.items()):
        probe("commands", name, command, name, pattern)
    for name in ("io_uring_disabled", "perf_event_paranoid"):
        probe("kernel", name, kernel_value, name)
    if report["kernel"].get("io_uring_disabled") == 2:
        report["errors"].append("io_uring is disabled")
    for name in sorted({name for need in needs for name in need["images"]}):
        probe("images", name, find_image, name)
    for name, source in sorted((item for need in needs for item in need["corpora"].items()), key=lambda item: item[0]):
        probe("corpora", name, find_corpus, cache_dir / name, source)
    report["ready"] = not report["errors"]
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="only inspect the host (default)")
    parser.add_argument("--suite", choices=("all", *ledger.SUITES), default="all")
    parser.add_argument("--cache-dir", type=Path, default=ledger.default_cache_dir(), help="directory of the corpora")
    parser.add_argument("--strict-tools", action="store_true", help="reject tools whose version is not the specified one")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)
    suites = tuple(ledger.SUITES) if args.suite == "all" else (args.suite,)
    try:
        report = inspect(suites, args.cache_dir, strict_tools=args.strict_tools)
    except ledger.SpecError as error:
        report = {"errors": [str(error)], "warnings": [], "ready": False}
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        gaps = [*report["errors"], *(f"warning: {warning}" for warning in report["warnings"])]
        print("\n".join(gaps) or "All requirements are available.")
    return 0 if report["ready"] else 2


if __name__ == "__main__":
    sys.exit(main())
