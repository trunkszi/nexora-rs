"""Offline tests for the protocol and TLS runners. They start no server, no container and no compiler."""
import contextlib
import io
import json
import ssl
import subprocess
import tomllib
import xml.etree.ElementTree as ElementTree

import pytest

import ledger
import run_proto_conformance as proto
import run_tls_interop as tls

PROTO = json.loads((ledger.ROOT / "spec/proto_matrix.json").read_text(encoding="utf-8"))["proto_conformance"]
TLS = json.loads((ledger.ROOT / "spec/tls_interop_matrix.json").read_text(encoding="utf-8"))["tls_interop"]
LIMBO = TLS["parameters"]["x509_limbo"]
PEERS = ledger.ROOT / "peers"
DRIVERS = [ledger.ROOT / f"src/bin/{name}.rs" for name in proto.DRIVERS]
SOURCES = [*DRIVERS, *sorted((ledger.ROOT / "src/proto_tls").glob("*.rs")), PEERS / "go_tls_peer.go",
           PEERS / "rustls_peer/src/main.rs"]


@pytest.mark.parametrize(("suite", "implemented"), [
    (PROTO, {f"proto_conformance.{case.__name__}" for case in proto.CASES}),
    (TLS, {f"tls_interop.{name}" for name in tls.CASES})])
def test_suite_implements_every_case(suite, implemented):
    assert implemented == set(suite["cases"]) | set(suite["negative_controls"])


@pytest.mark.parametrize("path", SOURCES, ids=lambda path: path.name)
def test_sources_stay_small_ascii(path):
    text = path.read_text(encoding="utf-8")
    assert text.isascii()
    assert len(text.splitlines()) <= 800


@pytest.mark.parametrize("path", [*DRIVERS, PEERS / "rustls_peer/src/main.rs"], ids=lambda path: path.stem)
def test_programs_bind_allocator(path):
    text = path.read_text(encoding="ascii")
    assert "#[global_allocator]\nstatic GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;\n" in text


def test_rustls_peer_is_isolated():
    manifest = tomllib.loads((PEERS / "rustls_peer/Cargo.toml").read_text(encoding="utf-8"))
    locked = tomllib.loads((PEERS / "rustls_peer/Cargo.lock").read_text(encoding="utf-8"))["package"]
    names = {package["name"] for package in locked}
    assert manifest["workspace"] == {}
    # A peer that shared the cryptography of the library would test it against itself.
    assert "rustls" in names and not names & {"aws-lc-rs", "aws-lc-sys", "nexora", "nexora-proto"}


def test_images_match_requirements():
    assert PROTO["requirements"]["images"] == [proto.IMAGE]
    assert TLS["requirements"]["images"] == [tls.IMAGE]


# Negative controls


def test_control_catches_mutant():
    metrics = proto.negative_control("leak", {"good": None, "bad": "leak"}.get, "good", "bad")
    assert metrics == {"violation": "leak", "baseline_accepted": 1, "mutants_rejected": 1}


@pytest.mark.parametrize(("verdicts", "accepted", "rejected"), [
    ({"good": None, "bad": None}, 1, 0),
    ({"good": "leak", "bad": "leak"}, 0, 1),
    ({"good": None, "bad": "other"}, 1, 0)], ids=["mutant passes", "baseline fails", "wrong violation"])
def test_control_rejects_weak_gate(verdicts, accepted, rejected):
    metrics = proto.negative_control("leak", verdicts.get, "good", "bad")
    assert (metrics["baseline_accepted"], metrics["mutants_rejected"]) == (accepted, rejected)


# Autobahn and h2spec


def autobahn_index(*verdicts):
    return {"nexora": {f"1.1.{number}": {"behavior": behavior, "behaviorClose": close}
                       for number, (behavior, close) in enumerate(verdicts)}}


@pytest.mark.parametrize(("behavior", "close", "counter"), [
    ("OK", "OK", None),
    ("INFORMATIONAL", "OK", "informational"),
    ("OK", "INFORMATIONAL", "informational"),
    ("NON-STRICT", "OK", "non_strict"),
    ("NON-STRICT", "INFORMATIONAL", "non_strict"),
    ("FAILED", "OK", "failed"),
    ("OK", "FAILED", "failed"),
    ("INFORMATIONAL", "UNCLEAN", "failed"),
    ("OK", "WRONG CODE", "failed"),
    ("UNIMPLEMENTED", "OK", "failed")])
def test_autobahn_counts_each_verdict(behavior, close, counter):
    metrics, problems = proto.judge_autobahn(autobahn_index((behavior, close)), "nexora")
    expected = {"executed": 1, "failed": 0, "non_strict": 0, "informational": 0}
    assert metrics == (expected | {counter: 1} if counter else expected)
    assert bool(problems) == (counter in {"failed", "non_strict"})


def test_autobahn_missing_agent():
    metrics, _ = proto.judge_autobahn(autobahn_index(("OK", "OK")), "another")
    assert metrics["executed"] == 0


def test_h2spec_counts_each_outcome():
    report = ElementTree.parse(io.StringIO("""<testsuites><testsuite>
        <testcase package="http2/6.9" classname="passes"/>
        <testcase package="http2/6.9" classname="fails"><failure>text</failure></testcase>
        <testcase package="http2/6.9" classname="breaks"><error>text</error></testcase>
        <testcase package="http2/6.9" classname="skips"><skipped/></testcase></testsuite></testsuites>"""))
    metrics, problems = proto.judge_h2spec(report)
    assert metrics == {"executed": 3, "failed": 2, "skipped": 1}
    assert problems == ["http2/6.9: fails", "http2/6.9: breaks", "http2/6.9: skips"]


# HTTP/2


class ScriptedPeer(proto.H2Peer):
    """A client whose server has already written its answer."""

    def __init__(self, *frames):
        self.buffer, self.sent = b"".join(frames), b""

    def send(self, data):
        self.sent += data

    def _read(self, size):
        if len(self.buffer) < size:
            raise proto.PeerClosed(None)
        return super()._read(size)


ENDED = proto.END_HEADERS | proto.END_STREAM
ACCEPTED = proto.frame(proto.HEADERS, proto.END_HEADERS, 1, b"\x88")
ANSWERED = ACCEPTED + proto.frame(proto.DATA, proto.END_STREAM, 1, b"body")


@pytest.mark.parametrize(("answer", "served"), [
    (ANSWERED, True),
    (proto.frame(proto.SETTINGS, 0, 0) + proto.frame(proto.PING, 1, 0, bytes(8)) + ANSWERED, True),
    (proto.frame(proto.HEADERS, proto.END_HEADERS, 1, b"\x20\x88") + ANSWERED[len(ACCEPTED):], True),
    (ACCEPTED + proto.frame(proto.DATA, proto.END_STREAM, 1), False),
    (proto.frame(proto.HEADERS, ENDED, 1, b"\x88"), False),
    (proto.frame(proto.HEADERS, ENDED, 1, b"\x8d"), False),
    (proto.frame(proto.RST_STREAM, 0, 1, proto.CANCEL), False)],
    ids=["body", "other frames", "empty table", "empty body", "no body", "status 404", "reset"])
def test_served_needs_status_and_body(answer, served):
    assert ScriptedPeer(answer).serves(1) == served


def test_served_needs_every_stream():
    with pytest.raises(proto.PeerClosed):
        ScriptedPeer(ANSWERED).serves(1, 5)


@pytest.mark.parametrize(("frames", "code"), [
    ([proto.frame(proto.GOAWAY, 0, 0, bytes(7) + b"\x0b")], proto.ENHANCE_YOUR_CALM),
    ([proto.frame(proto.PING, 1, 0, bytes(8))], None)], ids=["goaway", "silent"])
def test_closing_code(frames, code):
    assert ScriptedPeer(*frames).closing_code() == code


def test_attacks_cover_parameters(monkeypatch, tmp_path):
    """Every frozen attack runs once, and an attack that is not contained does not count."""
    context = ledger.RunContext(mode="quick", out_dir=tmp_path, strict_tools=True, cache_dir=None,
                                parameters=PROTO["parameters"])
    process = type("Process", (), {"pid": 0})
    monkeypatch.setattr(proto, "driver", lambda name: name)
    monkeypatch.setattr(proto, "serving", lambda *_: contextlib.nullcontext((process, 0)))
    monkeypatch.setattr(proto, "is_healthy", lambda port: True)
    monkeypatch.setattr(proto, "peak_memory_kib", lambda pid: 0)
    monkeypatch.setattr(proto, "rapid_reset", lambda port, target: (target, True))
    for name in ("continuation_flood", "hpack_bomb", "ping_and_settings_flood"):
        monkeypatch.setattr(proto, name, lambda port: True)
    monkeypatch.setattr(proto, "step_four_stream_ids", lambda port: False)
    assert proto.h2_resilience(context) == {"attacks": 4, "rapid_reset_streams": 2000, "healthy_after_attack": 5,
                                            "memory_growth_kib": 0}


# HPACK


@pytest.mark.parametrize(("block", "updates"), [
    ("88", []), ("20", [0]), ("3e88", [30]), ("3f00", [31]), ("3fe11f88", [4096]), ("203fe11f82", [0, 4096]), ("8820", [])])
def test_leading_updates(block, updates):
    assert proto.leading_updates(bytes.fromhex(block)) == updates


def test_table_commands_cover_changes():
    sizes = PROTO["parameters"]["hpack_table_sizes"]
    lines, expected = proto.table_commands(sizes)
    assert sum(line.startswith("block") for line in lines) == len(expected)
    assert [f"resize {size}" for size in sizes[1:]] * 2 == [line for line in lines if line.startswith("resize")]
    assert expected[-1] == [min(sizes), sizes[-1]]
    assert sum(map(len, expected)) >= PROTO["cases"]["proto_conformance.hpack"]["table_size_updates"]["min"]


def test_story_selection(tmp_path):
    for encoder in ("go-hpack", "node-http2-hpack", "raw-data"):
        (tmp_path / encoder).mkdir()
        for number in range(8):
            (tmp_path / encoder / f"story_{number:02}.json").write_text("{}", encoding="ascii")
    rules = PROTO["parameters"]["hpack_stories"]
    quick = [path.parent.name for path in proto.select_stories(tmp_path, rules["quick"])]
    assert quick == ["go-hpack"] * 8 + ["node-http2-hpack"] * 6
    assert len(proto.select_stories(tmp_path, rules["full"])) == 16


# HTTP/1.1


REQUEST = {"id": "get", "kind": "request", "expected": "accept", "method": "GET", "target": "/a", "body_len": 0,
           "remaining_bytes": 0}
REJECTED = {"id": "bad", "kind": "request", "expected": "reject"}


@pytest.mark.parametrize(("vector", "observed", "accepted"), [
    (REQUEST, "accept 0 0 keep_alive 0 GET /a - /a", True),
    (REQUEST, "accept 0 0 keep_alive 0 GET /b - /b", False),
    (REQUEST, "accept 3 0 keep_alive 0 GET /a - /a", False),
    (REQUEST, "accept 0 7 keep_alive 0 GET /a - /a", False),
    (REQUEST, "accept 0 0 keep_alive 1 GET /a - /a", False),
    (REQUEST | {"connection": "close"}, "accept 0 0 keep_alive 0 GET /a - /a", False),
    (REQUEST, "incomplete", False),
    (REJECTED, "reject invalid", True),
    (REJECTED, "incomplete", True),
    (REJECTED, "accept 0 0 keep_alive 0 GET /a - /a", False)])
def test_vector_verdict(vector, observed, accepted):
    assert (proto.judge_vector(vector, observed.split(), True) is None) == accepted


def test_incomplete_needs_permission():
    assert proto.judge_vector(REJECTED, ["incomplete"], False) is not None


# Programs and containers


def test_announced_port_requires_number():
    command = ["printf", "ready\\n"]
    with subprocess.Popen(command, stdout=subprocess.PIPE) as process, pytest.raises(proto.WorkloadError):
        proto.announced_port(process, timeout=5)


@pytest.fixture
def docker(monkeypatch):
    """Record the container that a runner asks for, instead of starting it."""
    started = {}

    @contextlib.contextmanager
    def docker_peer(image, command, *, mounts=()):
        started.update(image=image, mounts=list(mounts), command=command(proto.HOST, 4321))
        yield proto.HOST, 4321

    monkeypatch.setattr(ledger, "docker_peer", docker_peer)
    return started


def test_wstest_uses_ledger_container(docker, tmp_path):
    with proto.wstest(tmp_path, "fuzzingserver", lambda url: {"url": url, "cases": ["1.*"]}) as (reports, port):
        config = json.loads((reports / "config.json").read_text(encoding="utf-8"))
    assert port == 4321
    assert (config["url"], config["cases"], config["outdir"]) == ("ws://127.0.0.1:4321", ["1.*"], "/reports")
    assert (docker["image"], docker["mounts"]) == (proto.IMAGE, [f"{tmp_path}/reports:/reports"])
    assert docker["command"][-6:] == ["--mode", "fuzzingserver", "--spec", "/reports/config.json", "--webport", "0"]


def test_wstest_stays_on_loopback():
    assert 'listen(port, factory, backlog, "127.0.0.1")' in proto.WSTEST


@pytest.mark.parametrize(("files", "awaited", "accepted"), [
    ({"started": ""}, "started", True), ({"status": "finished"}, "status", True), ({"status": "failed"}, "status", False),
    ({"status": "finished"}, "started", False), ({}, "status", False)])
def test_wstest_outcome(tmp_path, files, awaited, accepted):
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="ascii")
    with contextlib.nullcontext() if accepted else pytest.raises(proto.WorkloadError):
        proto.await_wstest(tmp_path, awaited, 0)


def test_runners_leave_containers_to_ledger():
    for module in (proto, tls):
        text = (ledger.ROOT / "scripts" / f"{module.__name__}.py").read_text(encoding="utf-8")
        assert '"docker"' not in text


# TLS


@pytest.mark.parametrize(("peer", "count"), [("openssl", 12), ("rustls", 12), ("nginx", 12), ("go", 4)])
def test_matrix_size(peer, count):
    context = ledger.RunContext(mode="quick", out_dir=None, strict_tools=True, cache_dir=None, parameters=TLS["parameters"])
    combos = tls.combinations(context, peer)
    assert len(set(combos)) == count
    assert all((combo.cipher is None) == (peer == "go") for combo in combos)


def test_nginx_configuration():
    text = tls.nginx_config(4321, tls.Combo("TLS_AES_128_GCM_SHA256", mtls=True))
    for line in ("listen 127.0.0.1:4321 ssl;", "ssl_protocols TLSv1.3;", "ssl_verify_client on;",
                 "ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;"):
        assert line in text
    assert "ssl_verify_client off;" in tls.nginx_config(4321, tls.Combo("TLS_AES_128_GCM_SHA256"))
    assert text.count("{") == text.count("}")


def test_matrix_counts_failures():
    def session(combo):
        if combo.mtls:
            raise proto.WorkloadError("refused")

    combos = [tls.Combo("TLS_AES_128_GCM_SHA256", mtls=mtls) for mtls in (False, True, True)]
    assert tls.run_matrix(combos, session) == {"handshakes": 1, "failures": 2}


def test_session_check_is_exact():
    report = tls.session_report("stage=complete error=none alpn=h2 received=40000\n")
    tls.check_session(tls.Combo(None), report)
    for change in ({"stage": "closing"}, {"error": "TLS_I/O_error"}, {"alpn": "http/1.1"}, {"received": 39_999}):
        with pytest.raises(proto.WorkloadError):
            tls.check_session(tls.Combo(None), report | change)


@pytest.mark.parametrize(("report", "accepted"), [
    ({"stage": "handshake", "error": "TLS_error:_UNSUPPORTED_PROTOCOL", "received": 0}, 0),
    ({"stage": "complete", "error": "none", "received": 7}, 1),
    ({"stage": "exchange", "error": "TLS_error:_UNSUPPORTED_PROTOCOL", "received": 0}, 1),
    ({"stage": "handshake", "error": "TLS_error:_UNSUPPORTED_PROTOCOL", "received": 1}, 1),
    ({"stage": "handshake", "error": "TLS_error:_CERTIFICATE_VERIFY_FAILED", "received": 0}, 1)])
def test_refusal_needs_its_reason(report, accepted):
    attempts = {"attempt": ("UNSUPPORTED_PROTOCOL", lambda: (None, report))}
    assert tls.count_accepted(attempts) == {"attempts": 1, "accepted": accepted}


@pytest.mark.parametrize("name", ["localhost", "a.example.test"])
def test_server_name_of_client_hello(name):
    outgoing = ssl.MemoryBIO()
    session = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=name)
    with pytest.raises(ssl.SSLWantReadError):
        session.do_handshake()
    assert tls.server_name_of(outgoing.read()) == name


def test_client_hello_without_name():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    outgoing = ssl.MemoryBIO()
    with pytest.raises(ssl.SSLWantReadError):
        context.wrap_bio(ssl.MemoryBIO(), outgoing).do_handshake()
    assert tls.server_name_of(outgoing.read()) is None


# x509-limbo


def limbo_case(name, expected="SUCCESS", **changes):
    return {"id": name, "expected_result": expected, "features": [], "validation_kind": "SERVER", "validation_time": None,
            "max_chain_depth": None, "expected_peer_name": {"kind": "DNS", "value": "a.test"}, "peer_certificate": "leaf",
            "trusted_certs": ["root"], "untrusted_intermediates": []} | changes


def limbo_entry(name="rfc5280::a", **changes):
    return {"case_id": name, "expected": "FAILURE", "actual": "SUCCESS", "verify_error": "ok", "reason": "documented"} | changes


def judge(register, reason="ok"):
    metrics, _ = tls.judge_limbo([limbo_case("rfc5280::a", "FAILURE")], [("rfc5280::a", reason)], register)
    return metrics["registered_divergences"], metrics["unregistered_divergences"], metrics["stale_register_entries"]


def test_register_follows_schema():
    rules = LIMBO["divergence_register"]
    register = json.loads((ledger.ROOT / rules["path"]).read_text(encoding="utf-8"))
    fields = rules["entry"]["properties"]
    for entry in register:
        assert set(entry) == set(rules["entry"]["required"])
        assert all(isinstance(value, str) and value for value in entry.values())
        assert all(entry[name] in fields[name]["enum"] for name in ("expected", "actual"))
        assert entry["expected"] != entry["actual"]
        assert (entry["actual"] == "SUCCESS") == (entry["verify_error"] == "ok")
        assert entry["case_id"].split("::")[0] in LIMBO["namespaces"]["full"]
    names = [entry["case_id"] for entry in register]
    assert names == sorted(set(names))


def test_limbo_accepts_registered_divergence():
    assert judge([limbo_entry()]) == (1, 0, 0)


def test_limbo_reports_new_divergence():
    assert judge([]) == (0, 1, 0)


def test_limbo_reports_stale_entry():
    assert judge([limbo_entry()], reason="certificate has expired") == (0, 0, 1)


def test_limbo_reports_changed_divergence():
    changed = limbo_entry(expected="SUCCESS", actual="FAILURE", verify_error="certificate has expired")
    metrics, _ = tls.judge_limbo([limbo_case("rfc5280::a")], [("rfc5280::a", "invalid CA certificate")], [changed])
    assert (metrics["unregistered_divergences"], metrics["stale_register_entries"]) == (1, 1)


def test_limbo_ignores_unselected_entry():
    assert judge([limbo_entry(), limbo_entry("bettertls::b")]) == (1, 0, 0)


def test_limbo_rejects_duplicate_entry():
    with pytest.raises(proto.WorkloadError):
        judge([limbo_entry(), limbo_entry()])


def test_limbo_requires_every_verdict():
    with pytest.raises(proto.WorkloadError):
        tls.judge_limbo([limbo_case("rfc5280::a"), limbo_case("rfc5280::b")], [("rfc5280::a", "ok")], [])


def test_limbo_selection():
    cases = [limbo_case("rfc5280::a"), limbo_case("bettertls::b"), limbo_case("online::c"),
             limbo_case("rfc5280::d", validation_kind="CLIENT"), limbo_case("rfc5280::e", features=["has-crl"])]
    selected = {mode: [case["id"] for case in tls.select_limbo_cases(cases, LIMBO, mode)] for mode in ("quick", "full")}
    assert selected == {"quick": ["rfc5280::a"], "full": ["rfc5280::a", "bettertls::b"]}


@pytest.mark.parametrize(("changes", "prefix"), [
    ({}, "x - - a.test"),
    ({"validation_time": "2024-04-01T00:00:00.005+00:00", "max_chain_depth": 0}, "x 1711929600 0 a.test"),
    ({"validation_time": "1970-01-01T00:00:01Z", "expected_peer_name": None}, "x 1 - -")])
def test_limbo_line(changes, prefix):
    assert tls.limbo_line(limbo_case("x", **changes)) == f"{prefix} {b'leaf\n'.hex()} {b'root\n'.hex()} -"
