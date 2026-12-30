"""Protocol conformance: Autobahn, h2spec, HPACK stories, HTTP/2 attacks and HTTP/1.1 framing vectors."""
import contextlib
import functools
import json
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ElementTree
from pathlib import Path

import ledger

SUITE = "proto_conformance"
DRIVERS = ("h2_server", "ws_server", "ws_client", "hpack_driver", "http1_garden_driver", "tls_driver")
IMAGE = "crossbario/autobahn-testsuite:25.10.1"
HOST = "127.0.0.1"
AGENT = "nexora"
AUTOBAHN_TIMEOUT = {"quick": 900, "full": 5400}

# docker_peer() runs a detached container, so this wrapper leaves the log, the start and the end of wstest in the mounted
# directory. wstest listens on every interface and shares the host network. The wrapper confines it to loopback.
WSTEST = """
import os, sys, traceback
sys.stdout = sys.stderr = open("/reports/wstest.log", "w", 0)
def leave(name, text):
    with open("/reports/partial", "w") as entry:
        entry.write(text)
    os.rename("/reports/partial", "/reports/" + name)
status = "failed"
try:
    from autobahntestsuite.wstest import run
    from twisted.internet import reactor
    listen = reactor.listenTCP
    def loopback(port, factory, backlog=50, interface=""):
        bound = listen(port, factory, backlog, "127.0.0.1")
        leave("started", "")
        return bound
    reactor.listenTCP = loopback
    run()
    status = "finished"
except BaseException:
    traceback.print_exc()
finally:
    leave("status", status)
"""


class WorkloadError(RuntimeError):
    """A program or a tool did not produce a usable result."""


# Programs and containers


@functools.cache
def _drivers():
    """Build all drivers at once. ledger.suite_main() holds the host lock while a case runs."""
    return ledger.build(*DRIVERS)


def driver(name):
    return _drivers() / name


def work_dir(ctx, name):
    """An empty directory for the evidence of one case."""
    path = ctx.out_dir.resolve() / name
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    return path


@contextlib.contextmanager
def child(command, log, **options):
    """Run a process that never outlives the block. Its diagnostics go to the log."""
    with Path(log).open("ab") as errors:
        options = {"stdin": subprocess.DEVNULL, "stdout": errors, **options}
        process = subprocess.Popen([str(part) for part in command], env=ledger.clean_env(), stderr=errors, **options)
    try:
        yield process
    finally:
        process.terminate()
        try:
            process.wait(10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        if process.stdout:
            process.stdout.close()


def announced_port(process, timeout=60):
    """Read the port that a server prints as its first line."""
    ready, _, _ = select.select([process.stdout], [], [], timeout)
    line = process.stdout.readline() if ready else b""
    if not line.strip().isdigit():
        raise WorkloadError(f"no port announced, exit status {process.poll()}")
    return int(line)


@contextlib.contextmanager
def serving(command, log):
    """Run a server on an ephemeral loopback port and require that it survives its clients."""
    with child(command, log, stdout=subprocess.PIPE) as process:
        yield process, announced_port(process)
        if process.poll() is not None:
            raise WorkloadError(f"the server exited with {process.returncode}")


def output_of(command, log, timeout, accept=(0,)):
    """Run a program and return its exit status and output."""
    with Path(log).open("ab") as errors:
        result = subprocess.run([str(part) for part in command], env=ledger.clean_env(), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=errors, timeout=timeout, check=False)
    if result.returncode not in accept:
        raise WorkloadError(f"{Path(command[0]).name} exited with {result.returncode}, see {Path(log).name}")
    return result.returncode, result.stdout.decode()


def negative_control(violation, gate, baseline, mutant):
    """Apply a gate to the unmodified program and to the mutant. The gate returns its violation, or None if it passes."""
    accepted, reported = gate(baseline), gate(mutant)
    return {"violation": reported, "baseline_accepted": int(accepted is None), "mutants_rejected": int(reported == violation)}


# WebSocket


@contextlib.contextmanager
def wstest(work, mode, configure):
    """Run wstest in a container. configure(url) states its task for the loopback address that the ledger chose."""
    reports = work / "reports"
    reports.mkdir(parents=True)

    def command(host, port):
        config = {"outdir": "/reports", "exclude-cases": [], "exclude-agent-cases": {}, **configure(f"ws://{host}:{port}")}
        (reports / "config.json").write_text(json.dumps(config), encoding="utf-8")
        return ["python", "-c", WSTEST, "--mode", mode, "--spec", "/reports/config.json", "--webport", "0"]

    with ledger.docker_peer(IMAGE, command, mounts=[f"{reports}:/reports"]) as (_, port):
        yield reports, port


def await_wstest(reports, name, timeout):
    """Wait until wstest leaves the named file. It must not fail or end before that."""
    deadline = time.monotonic() + timeout
    while not (reports / name).exists():
        if (reports / "status").exists() or time.monotonic() > deadline:
            raise WorkloadError(f"wstest left no file {name}, see wstest.log")
        time.sleep(0.05)
    if name == "status" and (status := (reports / name).read_text(encoding="ascii")) != "finished":
        raise WorkloadError(f"wstest {status}, see wstest.log")


def judge_autobahn(index, agent):
    """Count the verdicts of one agent. An informational case has no pass criterion, so it is neither passed nor failed."""
    metrics = {"executed": 0, "failed": 0, "non_strict": 0, "informational": 0}
    problems = []
    for case, result in sorted(index.get(agent, {}).items()):
        verdicts = {result["behavior"], result["behaviorClose"]}
        metrics["executed"] += 1
        if not verdicts <= {"OK", "NON-STRICT", "INFORMATIONAL"}:
            metrics["failed"] += 1
        elif "NON-STRICT" in verdicts:
            metrics["non_strict"] += 1
        elif "INFORMATIONAL" in verdicts:
            metrics["informational"] += 1
            continue
        else:
            continue
        problems.append(f"{case}: {'/'.join(sorted(verdicts))}")
    return metrics, problems


def autobahn_metrics(work, agent=AGENT):
    index = json.loads((work / "reports/index.json").read_text(encoding="utf-8"))
    metrics, problems = judge_autobahn(index, agent)
    for problem in problems:
        print(f"autobahn {agent}: {problem}", file=sys.stderr)
    return metrics


def fuzz_server(work, port, cases, timeout):
    server = {"agent": AGENT, "url": f"ws://{HOST}:{port}"}
    with wstest(work, "fuzzingclient", lambda _: {"servers": [server], "cases": cases}) as (reports, _):
        await_wstest(reports, "status", timeout)


def ws_autobahn_server(ctx):
    work = work_dir(ctx, "ws_autobahn_server")
    with serving([driver("ws_server")], work / "server.log") as (_, port):
        fuzz_server(work, port, ctx.parameters["autobahn_cases"][ctx.mode], AUTOBAHN_TIMEOUT[ctx.mode])
    return autobahn_metrics(work)


def ws_autobahn_client(ctx):
    work = work_dir(ctx, "ws_autobahn_client")
    cases = ctx.parameters["autobahn_cases"][ctx.mode]
    with wstest(work, "fuzzingserver", lambda url: {"url": url, "cases": cases}) as (reports, port):
        await_wstest(reports, "started", 60)
        command = [driver("ws_client"), "--port", port, "--agent", AGENT]
        _, driven = output_of(command, work / "client.log", AUTOBAHN_TIMEOUT[ctx.mode])
    metrics = autobahn_metrics(work)
    if int(driven) != metrics["executed"]:
        raise WorkloadError(f"the client ran {driven.strip()} cases, but the report contains {metrics['executed']}")
    return metrics


def neg_ws_unchecked_utf8(ctx):
    work = work_dir(ctx, "neg_ws_unchecked_utf8")

    def gate(flags):
        run = work / ("mutant" if flags else "baseline")
        run.mkdir()
        with serving([driver("ws_server"), *flags], run / "server.log") as (_, port):
            fuzz_server(run, port, ["6.3.1"], 120)
        metrics = autobahn_metrics(run)
        if metrics["executed"] != 1:
            raise WorkloadError("Autobahn did not run the case")
        return "autobahn_utf8_failure" if metrics["failed"] else None

    return negative_control("autobahn_utf8_failure", gate, [], ["--mutant-unchecked-utf8"])


# h2spec


def judge_h2spec(report):
    cases = [(f"{case.get('package')}: {case.get('classname')}", {item.tag for item in case})
             for case in report.iter("testcase")]
    failed = [name for name, tags in cases if tags & {"failure", "error"}]
    skipped = [name for name, tags in cases if "skipped" in tags]
    return {"executed": len(cases) - len(skipped), "failed": len(failed), "skipped": len(skipped)}, failed + skipped


def run_h2spec(ctx, work, flags, *sections):
    report = work / "h2spec.xml"
    with serving([driver("h2_server"), *flags], work / "server.log") as (_, port):
        command = ["h2spec", *sections, "-h", HOST, "-p", port, *ctx.parameters["h2spec_arguments"], "-j", report]
        (work / "h2spec.txt").write_text(output_of(command, work / "h2spec.log", 600, accept=(0, 1))[1], encoding="utf-8")
    metrics, problems = judge_h2spec(ElementTree.parse(report))
    for problem in problems:
        print(f"h2spec: {problem}", file=sys.stderr)
    return metrics


def h2spec(ctx):
    return run_h2spec(ctx, work_dir(ctx, "h2spec"), ())


def neg_h2_zero_window_update(ctx):
    work = work_dir(ctx, "neg_h2_zero_window_update")

    def gate(flags):
        run = work / ("mutant" if flags else "baseline")
        run.mkdir()
        metrics = run_h2spec(ctx, run, flags, "http2/6.9/2")
        if metrics["executed"] != 1:
            raise WorkloadError("h2spec did not run the case")
        return "h2spec_window_update_zero" if metrics["failed"] else None

    return negative_control("h2spec_window_update_zero", gate, [], ["--mutant-accept-zero-window-update"])


# HPACK


def select_stories(corpus, rules):
    """The stories of every encoder, or the frozen subset. The directory raw-data only contains the plain headers."""
    chosen = []
    for encoder in sorted(path for path in corpus.iterdir() if path.is_dir() and path.name != "raw-data"):
        stories = sorted(encoder.glob("story_*.json"))
        partial = rules != "all" and encoder.name not in rules["complete_encoders"]
        chosen += stories[:rules["first_of_other_encoders"]] if partial else stories
    return chosen


def hpack_fields(headers):
    """The driver commands for a header list, which the corpus states as one object for each field."""
    return [f"field {name.encode().hex()} {value.encode().hex()}" for field in headers for name, value in field.items()]


def story_commands(story):
    lines = ["story"]
    for block in story["cases"]:
        lines += [*hpack_fields(block["headers"]), f"block {block['wire'].lower()}"]
    return lines


def table_commands(sizes):
    """Header blocks around changes of the table size, and the updates that must start each encoded block."""
    def block(number):
        shared = [{"x-tenant": "a" * 40}, {"x-region": "b" * 40}]
        return [*hpack_fields([{":status": "200"}, *shared, {"x-block": f"{number:040}"}]), "block "]

    lines, expected = ["story", *block(0)], [[]]
    for number, size in enumerate(sizes[1:], 1):
        # The second block only refers to entries that survived the change.
        lines += [f"resize {size}", *block(number), *block(number)]
        expected += [[size], []]
    # RFC 7541 section 4.2: changes between two blocks require the smallest size and then the final size.
    lines += [*(f"resize {size}" for size in sizes[1:]), *block(0)]
    expected.append([min(sizes), sizes[-1]])
    return lines, expected


def leading_updates(block):
    """The table size updates at the start of a header block."""
    updates, position = [], 0
    while position < len(block) and block[position] & 0xE0 == 0x20:
        value, shift = block[position] & 31, 0
        position += 1
        while value >= 31 and (shift == 0 or block[position - 1] & 128):
            value += (block[position] & 127) << shift
            shift += 7
            position += 1
        updates.append(value)
    return updates


def replay_hpack(work, name, lines):
    """Run driver commands and return the encoded block and the verdict for each block."""
    commands = work / f"{name}.txt"
    commands.write_text("".join(f"{line}\n" for line in lines), encoding="ascii")
    _, output = output_of([driver("hpack_driver"), commands], work / f"{name}.log", 600)
    results = [line.split(" ", 1) for line in output.splitlines()]
    if len(results) != sum(line.startswith("block") for line in lines):
        raise WorkloadError("the driver did not answer every block")
    return [(bytes.fromhex(wire), verdict) for wire, verdict in results]


def hpack(ctx):
    work = work_dir(ctx, "hpack")
    stories = select_stories(ctx.cache_dir / "hpack-test-case", ctx.parameters["hpack_stories"][ctx.mode])
    mismatches = 0
    lines, origins = [], []
    for path in stories:
        story = json.loads(path.read_text(encoding="utf-8"))
        lines += story_commands(story)
        origins += [f"{path.parent.name}/{path.name} block {number}" for number in range(len(story["cases"]))]
    for origin, (_, verdict) in zip(origins, replay_hpack(work, "stories", lines), strict=True):
        if verdict != "ok":
            mismatches += 1
            print(f"hpack {origin}: {verdict}", file=sys.stderr)
    lines, expected = table_commands(ctx.parameters["hpack_table_sizes"])
    updates = 0
    for number, (wanted, (wire, verdict)) in enumerate(zip(expected, replay_hpack(work, "table", lines), strict=True)):
        observed = leading_updates(wire)
        updates += len(observed)
        if (observed, verdict) != (wanted, "ok"):
            mismatches += 1
            print(f"hpack table block {number}: updates {observed} instead of {wanted}, {verdict}", file=sys.stderr)
    return {"stories": len(stories), "blocks": len(origins), "mismatches": mismatches, "table_size_updates": updates}


# HTTP/2 attacks


PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, RST_STREAM, SETTINGS, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION = 0, 1, 3, 4, 6, 7, 8, 9
END_STREAM, ACK, END_HEADERS = 1, 1, 4
CANCEL = struct.pack(">I", 8)
PROTOCOL_ERROR, ENHANCE_YOUR_CALM = 1, 11
# :method GET, :scheme http and :path / from the static table, then :authority a.
REQUEST = b"\x82\x86\x84\x01\x01a"
RESETS_PER_CONNECTION = 100
# One connection may lose 512 streams more than it completes.
RESETS_ABOVE_LIMIT = 2000
STEP_FOUR_STREAMS = 20_000
FLOOD_FRAMES = 200_000
# An attack must not make the server keep more memory than its buffers.
MEMORY_LIMIT_KIB = 32 * 1024


def frame(kind, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + struct.pack(">BBI", kind, flags, stream) + payload


class PeerClosed(ConnectionError):
    """The server ended the connection. The code comes from its GOAWAY frame, if it sent one."""

    def __init__(self, code):
        super().__init__(f"connection closed, error code {code}")
        self.code = code


class H2Peer:
    """A raw HTTP/2 client that can break the protocol on purpose."""

    def __init__(self, port, timeout=15):
        self.sock = socket.create_connection((HOST, port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buffer = b""
        self.sock.sendall(PREFACE + frame(SETTINGS, 0, 0))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()

    def send(self, data):
        # The server may close the connection first. Its GOAWAY frame is still readable then.
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            self.sock.sendall(data)

    def _read(self, size):
        while len(self.buffer) < size:
            try:
                chunk = self.sock.recv(65536)
            except ConnectionResetError:
                chunk = b""
            if not chunk:
                raise PeerClosed(None)
            self.buffer += chunk
        data, self.buffer = self.buffer[:size], self.buffer[size:]
        return data

    def next_frame(self):
        header = self._read(9)
        payload = self._read(int.from_bytes(header[:3], "big"))
        kind, flags = header[3], header[4]
        if kind == SETTINGS and not flags & ACK:
            self.send(frame(SETTINGS, ACK, 0))
        if kind == GOAWAY:
            raise PeerClosed(int.from_bytes(payload[4:8], "big"))
        return kind, flags, int.from_bytes(header[5:], "big") & 0x7FFFFFFF, payload

    def barrier(self, token=b"barrier."):
        """Return once the server has processed everything sent before this PING."""
        self.send(frame(PING, 0, 0, token))
        while True:
            kind, flags, _, payload = self.next_frame()
            if kind == PING and flags & ACK and payload == token:
                return

    def serves(self, *streams):
        """Whether the server answers a clean request on every stream with status 200 and a body."""
        self.send(b"".join(frame(HEADERS, END_HEADERS | END_STREAM, stream, REQUEST) for stream in streams))
        waiting, accepted, answered = set(streams), set(), set()
        while waiting:
            kind, flags, stream, payload = self.next_frame()
            if stream not in waiting:
                continue
            # 0x20 announces an empty dynamic table, and 0x88 is the static entry for status 200.
            if kind == HEADERS and payload.lstrip(b"\x20").startswith(b"\x88"):
                accepted.add(stream)
            elif kind == DATA and stream in accepted:
                answered |= {stream} if payload else set()
            else:
                return False
            if flags & END_STREAM:
                if stream not in answered:
                    return False
                waiting.remove(stream)
        return True

    def closing_code(self):
        """The error code with which the server ends the connection. None means that it stays open or says nothing."""
        try:
            while True:
                self.next_frame()
        except PeerClosed as closed:
            return closed.code
        except TimeoutError:
            return None


def is_healthy(port):
    try:
        with H2Peer(port) as peer:
            return peer.serves(1)
    except (OSError, TimeoutError):
        return False


def cancelled_requests(count):
    return b"".join(frame(HEADERS, END_HEADERS | END_STREAM, stream, REQUEST) + frame(RST_STREAM, 0, stream, CANCEL)
                    for stream in range(1, 2 * count + 1, 2))


def rapid_reset(port, target):
    """Reset many streams below the limit of one connection, then exceed it. Return the resets and the verdict."""
    processed, contained = 0, True
    while processed < target:
        with H2Peer(port) as peer:
            peer.send(cancelled_requests(RESETS_PER_CONNECTION))
            peer.barrier()
            contained &= peer.serves(2 * RESETS_PER_CONNECTION + 1)
        processed += RESETS_PER_CONNECTION
    with H2Peer(port) as peer:
        peer.barrier()
        peer.send(cancelled_requests(RESETS_ABOVE_LIMIT))
        contained &= peer.closing_code() == ENHANCE_YOUR_CALM
    return processed, contained


def refuses_continuations(port, payload, count, timeout=15):
    """Whether the server ends a connection with an endless header block."""
    with H2Peer(port, timeout) as peer:
        # An acknowledgement of SETTINGS inside an open header block is a different error.
        peer.barrier()
        peer.send(frame(HEADERS, END_STREAM, 1, REQUEST) + frame(CONTINUATION, 0, 1, payload) * count)
        return peer.closing_code() == ENHANCE_YOUR_CALM


def continuation_flood(port):
    # Each byte is the static entry for :method GET, so the block itself stays decodable.
    return refuses_continuations(port, b"\x82", 1024) and refuses_continuations(port, b"", 1024)


def hpack_bomb(port):
    """One table entry of 4000 bytes and 12,000 references to it expand to 48 MB."""
    value = b"v" * 3960
    literal = b"\x40\x01x" + b"\x7f" + bytes([(len(value) - 127) & 127 | 128, (len(value) - 127) >> 7]) + value
    with H2Peer(port) as peer:
        peer.barrier()
        peer.send(frame(HEADERS, END_HEADERS | END_STREAM, 1, REQUEST + literal + b"\xbe" * 12_000))
        try:
            while True:
                kind, _, stream, payload = peer.next_frame()
                if stream == 1:
                    return kind == RST_STREAM and int.from_bytes(payload, "big") == ENHANCE_YOUR_CALM
        except PeerClosed as closed:
            return closed.code == ENHANCE_YOUR_CALM


def acknowledged_flood(port, flood, kind):
    """Send frames that require an answer without reading. The server must answer all of them or end the connection."""
    answers = 0
    with H2Peer(port, timeout=30) as peer:
        peer.barrier()
        batch = flood * 1000
        try:
            for _ in range(FLOOD_FRAMES // 1000):
                peer.sock.sendall(batch)
        except (BrokenPipeError, ConnectionResetError):
            return True
        try:
            while answers < FLOOD_FRAMES:
                received, flags, _, _ = peer.next_frame()
                answers += received == kind and bool(flags & ACK)
        except PeerClosed:
            return True
    return answers == FLOOD_FRAMES


def ping_and_settings_flood(port):
    return all([acknowledged_flood(port, frame(PING, 0, 0, b"pingping"), PING),
                acknowledged_flood(port, frame(SETTINGS, 0, 0), SETTINGS)])


def step_four_stream_ids(port):
    """Use every second client stream. The skipped ones count as closed: they cost no memory and cannot be used later."""
    batch = 100
    with H2Peer(port) as peer:
        peer.send(frame(WINDOW_UPDATE, 0, 0, struct.pack(">I", 1 << 30)))
        for first in range(1, 4 * STEP_FOUR_STREAMS, 4 * batch):
            if not peer.serves(*range(first, first + 4 * batch, 4)):
                return False
        peer.send(frame(HEADERS, END_HEADERS | END_STREAM, 3, REQUEST))
        return peer.closing_code() == PROTOCOL_ERROR


def peak_memory_kib(pid):
    status = Path(f"/proc/{pid}/status").read_text(encoding="ascii")
    return int(re.search(r"^VmHWM:\s+(\d+) kB$", status, re.MULTILINE)[1])


def h2_resilience(ctx):
    work = work_dir(ctx, "h2_resilience")
    metrics = {"attacks": 0, "rapid_reset_streams": 0, "healthy_after_attack": 0, "memory_growth_kib": 0}

    def reset_attack(port):
        metrics["rapid_reset_streams"], contained = rapid_reset(port, 2000)
        return contained

    attacks = {"rapid_reset": reset_attack, "continuation_one_byte_and_empty": continuation_flood,
               "hpack_bomb": hpack_bomb, "ping_and_settings_flood": ping_and_settings_flood,
               "step_four_stream_ids": step_four_stream_ids}
    with serving([driver("h2_server")], work / "server.log") as (process, port):
        if not is_healthy(port):
            raise WorkloadError("the server does not answer a clean request")
        for name in ctx.parameters["h2_attacks"]:
            before = peak_memory_kib(process.pid)
            started = time.monotonic()
            contained = attacks[name](port)
            growth = peak_memory_kib(process.pid) - before
            print(f"h2 {name}: contained={contained}, memory growth {growth} KiB, {time.monotonic() - started:.1f} s",
                  file=sys.stderr)
            metrics["memory_growth_kib"] = max(metrics["memory_growth_kib"], growth)
            metrics["attacks"] += contained and growth <= MEMORY_LIMIT_KIB
            metrics["healthy_after_attack"] += is_healthy(port)
    return metrics


def neg_h2_continuation_flood(ctx):
    work = work_dir(ctx, "neg_h2_continuation_flood")

    def gate(flags):
        with serving([driver("h2_server"), *flags], work / "server.log") as (_, port):
            if not is_healthy(port):
                raise WorkloadError("the server does not answer a clean request")
            return None if refuses_continuations(port, b"\x82", 4096, timeout=3) else "h2_continuation_flood_unbounded"

    return negative_control("h2_continuation_flood_unbounded", gate, [], ["--mutant-unbounded-continuation"])


# HTTP/1.1


def garden_command(vector):
    wire = vector["wire"].encode("latin-1").hex()
    if vector["kind"] == "request":
        return f"request {vector['id']} {wire}"
    return f"response {vector['id']} {wire} {vector['request_method']} {int(vector['eof'])}"


def judge_vector(vector, observed, reject_includes_incomplete):
    """Compare one line of the driver with its vector. Return the difference, or None."""
    verdict, *details = observed
    if vector["expected"] == "reject":
        refused = {"reject", "incomplete"} if reject_includes_incomplete else {"reject"}
        return None if verdict in refused else f"{verdict} instead of a rejection"
    if verdict != "accept":
        return " ".join(observed)
    body, remaining, connection, trailers, *start_line = details
    pairs = {"body_len": int(body), "remaining_bytes": int(remaining), "trailers": int(trailers)}
    wanted = {"body_len": vector["body_len"], "remaining_bytes": vector["remaining_bytes"],
              "trailers": vector.get("trailers", 0)}
    if "connection" in vector:
        pairs["connection"], wanted["connection"] = connection, vector["connection"]
    if vector["kind"] == "response":
        pairs["status"], wanted["status"] = int(start_line[0]), vector["status"]
    else:
        method, uri, authority, path = start_line
        target = vector["target"]
        # The library keeps a normalized URI. Its form depends on the form of the request target.
        form = uri if "://" in target else authority if vector["method"] == "CONNECT" else path
        pairs["method"], wanted["method"] = method, vector["method"]
        pairs["target"], wanted["target"] = form, "/*" if target == "*" else target
    return None if pairs == wanted else f"{pairs} instead of {wanted}"


def http1_garden(ctx):
    work = work_dir(ctx, "http1_garden")
    vectors, round_trips = ctx.parameters["http1_garden_vectors"], ctx.parameters["http1_round_trips"]
    commands = work / "commands.txt"
    lines = [*map(garden_command, vectors), *(f"round_trip {name}" for name in round_trips)]
    commands.write_text("".join(f"{line}\n" for line in lines), encoding="ascii")
    _, output = output_of([driver("http1_garden_driver"), commands], work / "driver.log", 60)
    results = [line.split() for line in output.splitlines()]
    # Every vector arrives in one piece and byte by byte.
    expected = [*(vector["id"] for vector in vectors for _ in range(2)), *round_trips]
    if [result[0] for result in results] != expected:
        raise WorkloadError("the driver did not answer every command")
    problems = {}
    for index, result in enumerate(results[:2 * len(vectors)]):
        vector = vectors[index // 2]
        if problem := judge_vector(vector, result[1:], ctx.parameters["http1_reject_includes_incomplete"]):
            problems[vector["id"]] = f"{'byte by byte' if index % 2 else 'in one piece'}: {problem}"
    problems |= {name: verdict for name, verdict in results[2 * len(vectors):] if verdict != "ok"}
    for name, problem in problems.items():
        print(f"http1 {name}: {problem}", file=sys.stderr)
    return {"vectors": len(vectors), "round_trips": len(round_trips), "mismatches": len(problems)}


CASES = (ws_autobahn_server, ws_autobahn_client, h2spec, hpack, h2_resilience, http1_garden, neg_ws_unchecked_utf8,
         neg_h2_zero_window_update, neg_h2_continuation_flood)


if __name__ == "__main__":
    sys.exit(ledger.suite_main(SUITE, {f"{SUITE}.{case.__name__}": case for case in CASES}))
