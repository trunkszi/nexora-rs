"""Frozen specifications, ledger records, host protection and builds shared by every qualification suite."""
import argparse
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import signal
import socket
import uuid
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = ROOT.parent
LOCK_PATH = Path("/run/lock/nexora-qual.lock")
# Each suite with its number of negative controls.
SUITES = {
    "proto_conformance": 3,
    "tls_interop": 2,
    "proactor_dma_chaos": 1,
    "fuzz_equiv_ub": 1,
    "dns_pool_gateway_resilience": 2,
    "bench_soak_tma": 1,
}
MODES = ("quick", "full")
SCHEMA = "result_schema.json"
MATRICES = ("proto_matrix.json", "tls_interop_matrix.json", "proactor_chaos_profiles.json",
            "gateway_resilience_matrix.json", "perf_soak_matrix.json")
RESULTS = "results.jsonl"
BUILD_JOBS = "2"
TERMINATION_SIGNALS = (signal.SIGTERM, signal.SIGHUP)

class SpecError(ValueError):
    """A frozen specification is altered, incomplete or inconsistent."""


class HostNetworkError(RuntimeError):
    """The host network is unusable, or a suite changed it."""


@dataclass(frozen=True)
class RunContext:
    """What a case needs to know about its run. The parameters come from the specification of its suite."""

    mode: str
    out_dir: Path
    strict_tools: bool
    cache_dir: Path
    parameters: dict
    seed: int = 1


def default_cache_dir():
    return Path.home() / ".cache/nexora-qual"


def clean_env(extra=None):
    """The environment for child processes. It never contains LD_PRELOAD, which would replace their allocator."""
    env = {**os.environ, **(extra or {})}
    env.setdefault("CARGO_BUILD_JOBS", BUILD_JOBS)
    env.setdefault("SCCACHE_DIR", str(Path.home() / ".cache/sccache"))
    env.pop("LD_PRELOAD", None)
    return env


# Host protection


def _terminate(signum, _frame):
    # A closing session can send both signals. The second must not interrupt the cleanup that the first one started.
    for each in TERMINATION_SIGNALS:
        signal.signal(each, signal.SIG_IGN)
    raise SystemExit(128 + signum)


@contextlib.contextmanager
def unwind_on_termination():
    """Turn SIGTERM and SIGHUP into SystemExit, so that containers, processes and the host lock are released."""
    previous = {signum: signal.getsignal(signum) for signum in TERMINATION_SIGNALS}
    # Only the outer scope may restore handlers after a signal starts unwinding peers.
    if _terminate in previous.values():
        yield
        return
    try:
        for signum, handler in previous.items():
            # nohup ignores SIGHUP on purpose.
            if handler != signal.SIG_IGN:
                signal.signal(signum, _terminate)
        yield
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def _open_lock():
    # Open an existing file without O_CREAT: Linux rejects O_CREAT for another user's file in a sticky directory.
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    while True:
        with contextlib.suppress(FileNotFoundError):
            return os.open(LOCK_PATH, flags)
        with contextlib.suppress(FileExistsError):
            return os.open(LOCK_PATH, flags | os.O_CREAT | os.O_EXCL, 0o644)


@contextlib.contextmanager
def heavy_lock():
    """Serialize heavy runs on this host. Children see QUAL_LOCK_HELD=1 and do not wait for their parent."""
    inherited = os.environ.get("QUAL_LOCK_HELD")
    descriptor = _open_lock()
    try:
        # A leftover variable still takes a free lock. If the lock is busy, the holder counts as the parent.
        with contextlib.suppress(BlockingIOError):
            fcntl.flock(descriptor, fcntl.LOCK_EX | (fcntl.LOCK_NB if inherited == "1" else 0))
        os.environ["QUAL_LOCK_HELD"] = "1"
        try:
            yield
        finally:
            if inherited is None:
                del os.environ["QUAL_LOCK_HELD"]
            else:
                os.environ["QUAL_LOCK_HELD"] = inherited
    finally:
        os.close(descriptor)


# Only names that Docker generates. A wider pattern would hide interfaces that a suite leaks.
_DOCKER_INTERFACE = re.compile(r"docker0|br-[0-9a-f]{12}|veth[0-9a-f]{7}")


def _ip(*arguments):
    return json.loads(subprocess.run(["ip", "-j", *arguments], env=clean_env(), stdin=subprocess.DEVNULL,
                                     capture_output=True, text=True, timeout=10, check=True).stdout or "[]")


def _routes(entries):
    """Routes without Docker interfaces, link state and lifetimes, which change on an idle host."""
    routes = []
    for entry in entries:
        if not _DOCKER_INTERFACE.fullmatch(entry.get("dev", "")):
            stable = {key: value for key, value in entry.items() if key != "expires"}
            stable["flags"] = [flag for flag in entry.get("flags", []) if flag not in ("linkdown", "dead")]
            routes.append(json.dumps(stable, sort_keys=True))
    return sorted(routes)


class HostNetGuard:
    """Restrict Python endpoints to loopback and verify host routes around each suite.

    Native peers must use the validated literal address supplied by their runner.
    """

    depth = 0

    @staticmethod
    def require_loopback(host):
        try:
            if isinstance(host, str) and "%" not in host and ipaddress.ip_address(host).is_loopback:
                return host
        except ValueError:
            pass
        raise HostNetworkError(f"expected a loopback IP literal, got {host!r}")

    @classmethod
    def audit(cls, event, args):
        if not cls.depth:
            return
        if event in ("socket.bind", "socket.connect", "socket.sendto", "socket.sendmsg"):
            sock, address = args
            if sock.family in (socket.AF_INET, socket.AF_INET6) and address is not None:
                cls.require_loopback(address[0])
        elif event in ("socket.getaddrinfo", "socket.gethostbyname"):
            cls.require_loopback(args[0])

    @staticmethod
    def snapshot():
        try:
            loopback = _ip("addr", "show", "lo")
            if not any(address.get("local") == "127.0.0.1" for link in loopback for address in link.get("addr_info", [])):
                raise HostNetworkError("the loopback interface has no address 127.0.0.1")
            return {
                "loopback interface": loopback,
                "IPv4 routes": _routes(_ip("route", "show")),
                "IPv6 routes": _routes(_ip("-6", "route", "show")),
                "IPv4 rules": _ip("rule", "show"),
                "IPv6 rules": _ip("-6", "rule", "show"),
            }
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise HostNetworkError(f"cannot read the host network: {error}") from error

    def __enter__(self):
        self.before = self.snapshot()
        HostNetGuard.depth += 1
        return self

    def __exit__(self, kind, *_):
        HostNetGuard.depth -= 1
        if kind is not None:
            return  # The run already fails, and a termination must keep its exit code.
        after = self.snapshot()
        changed = [name for name, value in self.before.items() if after[name] != value]
        if changed:
            raise HostNetworkError(f"the host network changed: {', '.join(changed)}")


sys.addaudithook(HostNetGuard.audit)


@contextlib.contextmanager
def docker_peer(image, command, *, host="127.0.0.1", mounts=()):
    """Build peer arguments with command(host, port) and remove the named container on exit."""
    HostNetGuard.require_loopback(host)
    if host != "127.0.0.1":
        raise HostNetworkError("Docker peers require IPv4 loopback on 127.0.0.1")
    name = f"nexora-qual-{uuid.uuid4().hex}"
    with socket.socket() as sock:
        sock.bind((host, 0))
        port = sock.getsockname()[1]
    volumes = [arg for mount in mounts for arg in ("--volume", str(mount))]
    args = ["docker", "run", "--detach", "--pull=never", "--name", name, "--network", "host",
            *volumes, image, *command(host, port)]
    options = dict(env=clean_env(), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
    with unwind_on_termination():
        try:
            subprocess.run(args, check=True, **options)
            yield host, port
        finally:
            removed = subprocess.run(["docker", "rm", "-f", name], **options)
            if removed.returncode and "No such container" not in removed.stderr:
                removed.check_returncode()


# Specifications


def _read_json(name):
    return json.loads((ROOT / "spec" / name).read_text(encoding="utf-8"), object_pairs_hook=_unique_fields)


def _check_sums():
    expected = {SCHEMA, *MATRICES}
    present = {path.name for path in (ROOT / "spec").glob("*.json")}
    listed = {}
    for line in (ROOT / "spec/SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        if name in listed:
            raise SpecError(f"duplicate checksum for {name}")
        listed[name] = digest
    if not expected == present == listed.keys():
        raise SpecError("SHA256SUMS does not list exactly the frozen files")
    for name, digest in listed.items():
        if hashlib.sha256((ROOT / "spec" / name).read_bytes()).hexdigest() != digest:
            raise SpecError(f"checksum mismatch for {name}")


def rule_for(rule, mode):
    """The rule that applies in one mode. A rule can differ between the modes."""
    return rule[mode] if isinstance(rule, dict) and rule.keys() == set(MODES) else rule


def _is_number(value):
    return type(value) is int or type(value) is float and math.isfinite(value)


def _valid_rule(rule):
    if isinstance(rule, dict):
        return bool(rule) and rule.keys() <= {"min", "max"} and all(map(_is_number, rule.values()))
    return type(rule) is int


def _requires_work(rules):
    """Whether some count must be positive. Limits on errors alone also hold for a case that did nothing."""
    return any((rule.get("min", 0) if isinstance(rule, dict) else rule) > 0 for rule in rules)


def _check_requirements(suite, needs):
    if needs.keys() != {"commands", "images", "corpora"}:
        raise SpecError(f"invalid requirements for {suite}")
    for pattern in needs["commands"].values():
        re.compile(pattern)
    for name, source in needs["corpora"].items():
        pin = {("commit", "repository"): ("commit", 40), ("sha256", "url"): ("sha256", 64)}.get(tuple(sorted(source)))
        if pin is None or not re.fullmatch(rf"[0-9a-f]{{{pin[1]}}}", source[pin[0]]):
            raise SpecError(f"{name} has no pinned source")


def _check_suite(suite, spec):
    if spec.keys() != {"requirements", "parameters", "cases", "negative_controls"}:
        raise SpecError(f"unexpected sections for {suite}")
    controls = spec["negative_controls"]
    _check_requirements(suite, spec["requirements"])
    if not spec["cases"] or len(controls) != SUITES[suite] or spec["cases"].keys() & controls.keys():
        raise SpecError(f"invalid cases for {suite}")
    if not all(control.keys() == {"violation", "metrics"} and control["violation"] for control in controls.values()):
        raise SpecError(f"invalid negative controls for {suite}")
    metrics = {**spec["cases"], **{case: control["metrics"] for case, control in controls.items()}}
    for case, rules in metrics.items():
        if not re.fullmatch(rf"{suite}\.[a-z0-9_]+", case):
            raise SpecError(f"invalid case name {case}")
        for mode in MODES:
            selected = [rule_for(rule, mode) for rule in rules.values()]
            if not all(map(_valid_rule, selected)) or not _requires_work(selected):
                raise SpecError(f"invalid metrics for {case} in {mode} mode")


def check_specs():
    """Verify the checksums and the consistency of all specifications, then return one entry per suite."""
    try:
        _check_sums()
        specs = {}
        for name in MATRICES:
            data = _read_json(name)
            if specs.keys() & data.keys():
                raise SpecError(f"{name} repeats a suite")
            specs.update(data)
        fields = _read_json(SCHEMA)["properties"]
        if (fields["repo"]["const"] != "nexora-rs" or fields["schema_version"]["const"] != 1
                or fields["status"]["enum"] != ["PASS", "FAIL", "NEG_CAUGHT"]):
            raise SpecError("invalid ledger identity or status vocabulary")
        if specs.keys() != SUITES.keys() or fields["suite"]["enum"] != list(SUITES) or fields["mode"]["enum"] != list(MODES):
            raise SpecError("the specifications do not cover the six suites")
        for suite, spec in specs.items():
            _check_suite(suite, spec)
        return {suite: specs[suite] for suite in SUITES}
    except SpecError:
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError, re.error) as error:
        raise SpecError(f"unreadable specification: {error!r}") from error


# Records


_JSON_TYPES = {
    "integer": lambda value: type(value) is int,
    "number": _is_number,
    "string": lambda value: isinstance(value, str),
    "object": lambda value: isinstance(value, dict),
    "null": lambda value: value is None,
}


def validate_record(row):
    """Raise ValueError unless the row satisfies the frozen schema."""
    schema = _read_json(SCHEMA)
    if not isinstance(row, dict) or row.keys() != set(schema["required"]):
        raise ValueError("a record must have exactly the fields of the schema")
    for name, rule in schema["properties"].items():
        value = row[name]
        types = [rule["type"]] if isinstance(rule["type"], str) else rule["type"]
        if (not any(_JSON_TYPES[kind](value) for kind in types)
                or value != rule.get("const", value) or value not in rule.get("enum", [value])
                or ("minLength" in rule and len(value) < rule["minLength"])
                or ("minimum" in rule and value < rule["minimum"])):
            raise ValueError(f"invalid {name}: {value!r}")
    json.dumps(row, allow_nan=False)


def record(case_id, mode, status, duration_ms=0, metrics=None, error=None):
    row = {"schema_version": 1, "repo": "nexora-rs", "suite": case_id.partition(".")[0], "case_id": case_id, "mode": mode,
           "status": status, "duration_ms": duration_ms, "metrics": {} if metrics is None else metrics, "error": error}
    validate_record(row)
    return row


def failed_rows(suite, mode, reason):
    """One FAIL for every required case, for a suite that cannot produce its own records."""
    spec = check_specs()[suite]
    return [record(case, mode, "FAIL", error=reason) for case in (*spec["cases"], *spec["negative_controls"])]


def _unique_fields(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise ValueError("duplicate JSON key")
    return result


def read_ledger(path):
    rows = []
    # JSON strings may contain U+2028 and other characters that str.splitlines() treats as line ends.
    with Path(path).open(encoding="utf-8", newline="\n") as lines:
        for number, line in enumerate(lines, 1):
            try:
                row = json.loads(line, object_pairs_hook=_unique_fields)
                validate_record(row)
            except ValueError as error:
                raise ValueError(f"{path}:{number}: {error}") from error
            rows.append(row)
    if not rows:
        raise ValueError(f"{path}: empty ledger")
    return rows


def write_text(path, text):
    """Replace a file in one step, so a reader never sees a partial result."""
    path = Path(path)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf-8") as stream:
        staged = Path(stream.name)
        try:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
            staged.chmod(0o644)
            staged.replace(path)
        finally:
            staged.unlink(missing_ok=True)


def write_ledger(path, rows):
    rows = list(rows)
    for row in rows:
        validate_record(row)
    write_text(path, "".join(json.dumps(row, allow_nan=False) + "\n" for row in rows))


# Reconciliation


def _meets(value, rule):
    if not _is_number(value):
        return False
    if isinstance(rule, dict):
        return rule.get("min", value) <= value <= rule.get("max", value)
    return value == rule


def _case_problems(spec, case, mode, status, metrics):
    """Every reason why this outcome does not satisfy the specification of its case."""
    control = spec["negative_controls"].get(case)
    expected = "PASS" if control is None else "NEG_CAUGHT"
    if status != expected:
        # The metrics of a failed case are often incomplete and would only repeat the failure.
        return [f"expected {expected}, got {status}"]
    problems = []
    if control is not None and metrics.get("violation") != control["violation"]:
        problems.append(f"expected violation {control['violation']}, got {metrics.get('violation')}")
    for name, rule in (spec["cases"][case] if control is None else control["metrics"]).items():
        if not _meets(metrics.get(name), rule_for(rule, mode)):
            problems.append(f"metric {name} is {metrics.get(name)!r}, required {rule_for(rule, mode)}")
    return problems


def reconcile(rows, suite, mode, spec):
    """Compare the rows of one suite with its specification and return every reason to fail the run."""
    required = [*spec["cases"], *spec["negative_controls"]]
    problems, seen = [], set()
    for row in rows:
        try:
            validate_record(row)
        except ValueError as error:
            problems.append(f"{suite}: invalid record: {error}")
            continue
        case = row["case_id"]
        if row["status"] != "FAIL" and row["error"] is not None:
            problems.append(f"{case}: unexpected error on success")
        if (row["suite"], row["mode"]) != (suite, mode) or case not in required:
            problems.append(f"{case}: not a {mode} case of {suite}")
            continue
        if case in seen:
            problems.append(f"{case}: repeated")
        seen.add(case)
        reported = f" ({row['error']})" if row["error"] else ""
        problems += [f"{case}: {problem}{reported}"
                     for problem in _case_problems(spec, case, mode, row["status"], row["metrics"])]
    problems += [f"{case}: missing" for case in required if case not in seen]
    return problems


# Suite programs


def _run_case(ctx, spec, case, function):
    started = time.monotonic()
    metrics, error = {}, None
    status = "NEG_CAUGHT" if case in spec["negative_controls"] else "PASS"
    try:
        metrics = function(ctx)
        json.dumps(metrics, allow_nan=False)
        problems = _case_problems(spec, case, ctx.mode, status, metrics)
        error = "; ".join(problems) or None
    except HostNetworkError:
        raise
    except Exception as failure:  # One broken case must appear in the ledger and must not hide the others.
        metrics, error = {}, f"case aborted: {failure!r}"
    duration = round((time.monotonic() - started) * 1000, 3)
    return record(case, ctx.mode, "FAIL" if error else status, duration, metrics, error)


def suite_main(suite, functions, argv=None):
    """Command line of run_<suite>.py: run every case and write results.jsonl.

    The functions map each case identifier to a callable that takes a RunContext and returns the metrics. A negative
    control also returns the violation that its gate reported.
    """
    parser = argparse.ArgumentParser(description=f"Run the {suite} qualification suite.")
    parser.add_argument("--mode", choices=MODES, default="quick")
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--cache-dir", type=Path, default=default_cache_dir())
    parser.add_argument("--strict-tools", action="store_true")
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args(argv)
    spec = check_specs()[suite]
    out = args.out_dir.resolve()
    ctx = RunContext(args.mode, out, args.strict_tools, args.cache_dir.resolve(), spec["parameters"], args.seed)
    rows = []
    with unwind_on_termination(), heavy_lock():
        out.mkdir(parents=True, exist_ok=True)
        (out / RESULTS).unlink(missing_ok=True)
        try:
            with HostNetGuard():
                for case, function in functions.items():
                    rows.append(_run_case(ctx, spec, case, function))
                    write_ledger(out / RESULTS, rows)
        except HostNetworkError as error:
            # Results that were measured on a changed network prove nothing.
            rows = failed_rows(suite, args.mode, str(error))
            write_ledger(out / RESULTS, rows)
    problems = reconcile(rows, suite, args.mode, spec)
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


def build(*targets, release=True):
    """Build only the named Rust binaries and return their output directory."""
    if not targets or any(not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]*", name) for name in targets):
        raise ValueError("name individual qualification binaries")
    directory = ROOT / "target"
    env = clean_env({"CARGO_TARGET_DIR": str(directory)})
    if shutil.which("sccache"):
        env.setdefault("RUSTC_WRAPPER", "sccache")
    args = ["cargo", "build", "--manifest-path", "qualification/Cargo.toml", "--locked", "-p", "nexora-qualification"]
    if release:
        args.append("--release")
    for target in targets:
        args.extend(["--bin", target])
    subprocess.run(args, cwd=REPOSITORY, env=env, stdin=subprocess.DEVNULL, check=True)
    return directory / ("release" if release else "debug")
