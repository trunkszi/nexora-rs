"""TLS 1.3 interoperability with OpenSSL, Go, rustls and nginx, refused sessions, and X.509 path validation."""
import contextlib
import dataclasses
import datetime
import functools
import itertools
import json
import os
import select
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import ledger
from run_proto_conformance import (HOST, WorkloadError, announced_port, child, driver, frame, negative_control, output_of,
                                   work_dir)

SUITE = "tls_interop"
IMAGE = "nginx:1.28.0-alpine"
PEERS = ledger.ROOT / "peers"
TIMEOUT = 30
BUILD_TIMEOUT = 600
WRONG_NAME = "wrong.example.test"
NGINX_BODY = "nexora qualification"
FAILURES = (WorkloadError, OSError, ValueError, subprocess.SubprocessError)

# Three records in each direction. No byte is an interactive command of the openssl programs.
PAYLOAD = bytes(128 + (i * 31 + (i >> 7)) % 128 for i in range(40_000))
RECORD = PAYLOAD[:4096]

LEAF = """basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = {usage}
subjectAltName = {names}
"""
CERTIFICATE_CONFIG = f"""
[req]
distinguished_name = name
[name]
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[server]
{LEAF.format(usage="serverAuth", names="DNS:localhost, IP:127.0.0.1")}
[wrong]
{LEAF.format(usage="serverAuth", names=f"DNS:{WRONG_NAME}")}
[client]
{LEAF.format(usage="clientAuth", names="DNS:client.example.test")}
[wildcard]
{LEAF.format(usage="serverAuth", names="DNS:*.example.test")}
[partial_wildcard]
{LEAF.format(usage="serverAuth", names="DNS:loc*.example.test")}
"""
EC_KEY = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256")


def require(actual, expected, what):
    if actual != expected:
        raise WorkloadError(f"{what}: {actual!r} instead of {expected!r}")


@dataclasses.dataclass(frozen=True)
class Combo:
    """One cell of the matrix. No cipher means that the peer cannot restrict its suites."""

    cipher: str | None
    alpn: str = "h2"
    mtls: bool = False

    def __str__(self):
        return f"{self.cipher or 'any cipher'}, {self.alpn}, client certificate {self.mtls}"

    @property
    def server_name(self):
        """Both kinds of identity take part: a DNS name, which SNI carries, and an IP address, which it does not."""
        return "localhost" if self.alpn == "h2" else HOST


def combinations(ctx, peer):
    matrix = ctx.parameters["matrix"]
    ciphers = [None] if peer in matrix["peers_without_cipher_choice"] else matrix["ciphers"]
    return list(itertools.starmap(Combo, itertools.product(ciphers, matrix["alpn"], matrix["mtls"])))


def run_matrix(combos, session):
    """Run one session for each combination and count the ones that did not work as requested."""
    failures = 0
    for combo in combos:
        try:
            session(combo)
        except FAILURES as error:
            failures += 1
            print(f"tls {combo}: {type(error).__name__}: {error}", file=sys.stderr)
    return {"handshakes": len(combos) - failures, "failures": failures}


def session_report(line):
    """The last line of the driver, such as stage=complete error=none alpn=h2 received=40000."""
    report = dict(word.split("=", 1) for word in line.split())
    return {**report, "received": int(report["received"])}


def last_line(process):
    output, _ = process.communicate(timeout=TIMEOUT)
    if not output.strip():
        raise WorkloadError(f"exit status {process.returncode} and no report")
    return output.decode().splitlines()[-1]


class Lab:
    """Certificates, files and logs of one case, and the commands of the TLS driver."""

    def __init__(self, ctx, case):
        self.work = work_dir(ctx, case)
        self.log = self.work / "peers.log"
        self.payload = self.file("payload", PAYLOAD)
        self.config = self.file("openssl.cnf", CERTIFICATE_CONFIG.encode())
        self.issue("ca", issuer=None)
        for name in ("server", "wrong", "client"):
            self.issue(name)

    def path(self, name):
        return self.work / name

    def file(self, name, content):
        self.path(name).write_bytes(content)
        return self.path(name)

    def tool(self, *command, cwd=None, timeout=TIMEOUT, **env):
        with self.log.open("ab") as log:
            subprocess.run([str(part) for part in command], cwd=cwd, env=ledger.clean_env(env), stdin=subprocess.DEVNULL,
                           stdout=log, stderr=log, timeout=timeout, check=True)

    def issue(self, name, issuer="ca", key=EC_KEY, digest="sha256", section=None):
        """Create a certificate and its key. A certificate without an issuer signs itself."""
        signer = ["-CA", self.path(f"{issuer}.crt"), "-CAkey", self.path(f"{issuer}.key")] if issuer else []
        self.tool("openssl", "req", "-x509", *key, "-nodes", "-days", "2", f"-{digest}", "-config", self.config,
                  "-extensions", section or name, "-subj", f"/CN=nexora qualification {name}",
                  "-keyout", self.path(f"{name}.key"), "-out", self.path(f"{name}.crt"), *signer)

    def identity(self, name, dash="--"):
        return [f"{dash}cert", self.path(f"{name}.crt"), f"{dash}key", self.path(f"{name}.key")]

    def client(self, combo, port, *extra, name=None, ca="ca"):
        return [driver("tls_driver"), "client", "--port", port, "--server-name", name or combo.server_name,
                "--ca", self.path(f"{ca}.crt"), "--alpn", combo.alpn, *(self.identity("client") if combo.mtls else []), *extra]

    def exchange(self, combo, port):
        """Send the payload to a peer and require its echo and its close_notify."""
        command = self.client(combo, port, "--send", self.payload, "--expect", self.payload)
        _, output = output_of(command, self.log, TIMEOUT, accept=(0, 1))
        check_session(combo, session_report(output))

    @contextlib.contextmanager
    def server(self, combo):
        client_ca = ["--ca", self.path("ca.crt")] if combo.mtls else []
        command = [driver("tls_driver"), "server", *self.identity("server"), "--alpn", combo.alpn, *client_ca]
        with child(command, self.log, stdout=subprocess.PIPE) as process:
            yield process, announced_port(process)

    def rejection(self, leaf, name, ca="ca"):
        """Why the verifier of the library rejects a server certificate, or "ok"."""
        certificates = [self.path(f"{part}.crt").read_bytes().hex() for part in (leaf, ca)]
        chains = self.file("chain.txt", " ".join(["chain", "-", "-", name, *certificates, "-"]).encode() + b"\n")
        _, output = output_of([driver("tls_driver"), "chains", chains], self.log, TIMEOUT)
        return output.strip().split(" ", 1)[1]


def check_session(combo, report, received=len(PAYLOAD)):
    require(report, {"stage": "complete", "error": "none", "alpn": combo.alpn, "received": received}, "session of the library")


# OpenSSL


def openssl_policy(combo):
    return ["-tls1_3", "-ciphersuites", combo.cipher, "-alpn", combo.alpn, "-quiet"]


def read_bytes(process, size):
    """Read up to size bytes. The result is shorter when the program ends its output early."""
    data, deadline = bytearray(), time.monotonic() + TIMEOUT
    while len(data) < size:
        ready, _, _ = select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))
        if not ready:
            raise WorkloadError(f"timeout after {len(data)} bytes")
        chunk = os.read(process.stdout.fileno(), 65536)
        if not chunk:
            break
        data += chunk
    return bytes(data)


def openssl_client(ctx):
    lab = Lab(ctx, "openssl_client")

    def session(combo):
        name = combo.server_name
        expected = ["-noservername", "-verify_ip", name] if name == HOST else ["-servername", name, "-verify_hostname", name]
        source, sink = os.pipe()
        with open(source, "rb") as entry, open(sink, "wb", buffering=0) as payload, lab.server(combo) as (server, port):
            # The payload fits into the pipe. The end of its input ends the client, so the pipe stays open for the echo.
            payload.write(PAYLOAD)
            # -quiet makes the client ignore the end of its input, so -no_ign_eof has to follow it.
            command = ["openssl", "s_client", "-connect", f"{HOST}:{port}", *openssl_policy(combo), "-no_ign_eof", *expected,
                       "-verify_return_error", "-CAfile", lab.path("ca.crt"),
                       *(lab.identity("client", "-") if combo.mtls else [])]
            with child(command, lab.log, stdin=entry, stdout=subprocess.PIPE) as client:
                echo = read_bytes(client, len(PAYLOAD))
                payload.close()
                require(client.wait(TIMEOUT), 0, "exit status of openssl")
            require(echo == PAYLOAD, True, "echo to openssl")
            check_session(combo, session_report(last_line(server)))

    return run_matrix(combinations(ctx, "openssl"), session)


def listening_port(process):
    """Find the port of a server that cannot announce it. A probe would use up its only session."""
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline and process.poll() is None:
        sockets = set()
        for entry in Path(f"/proc/{process.pid}/fd").iterdir():
            with contextlib.suppress(FileNotFoundError):
                sockets.add(os.readlink(entry).removeprefix("socket:[").removesuffix("]"))
        for line in Path("/proc/net/tcp").read_text(encoding="ascii").splitlines()[1:]:
            fields = line.split()
            if fields[3] == "0A" and fields[9] in sockets:
                return int(fields[1].rpartition(":")[2], 16)
        time.sleep(0.01)
    raise WorkloadError(f"the server does not listen, exit status {process.poll()}")


def openssl_server(ctx):
    lab = Lab(ctx, "openssl_server")

    def session(combo):
        client_ca = ["-Verify", "1", "-verify_return_error", "-CAfile", lab.path("ca.crt")] if combo.mtls else []
        command = ["openssl", "s_server", "-accept", f"{HOST}:0", "-naccept", "1", *openssl_policy(combo),
                   *lab.identity("server", "-"), *client_ca]
        # The output of the program is its own input, so it returns every byte.
        source, sink = os.pipe()
        with open(source, "rb") as entry, open(sink, "wb") as echo, child(command, lab.log, stdin=entry, stdout=echo) as server:
            entry.close()
            echo.close()
            lab.exchange(combo, listening_port(server))
            require(server.wait(TIMEOUT), 0, "exit status of openssl")

    return run_matrix(combinations(ctx, "openssl"), session)


# Go and rustls


def build_peer(ctx, lab, name):
    """Build a peer program outside the source tree and without network access. Later cases reuse the build."""
    out = ctx.cache_dir.resolve() / "peers"
    out.mkdir(parents=True, exist_ok=True)
    if name == "go":
        lab.tool("go", "build", "-o", out / "go_tls_peer", "go_tls_peer.go", cwd=PEERS, timeout=BUILD_TIMEOUT,
                 CGO_ENABLED="0", GOTOOLCHAIN="local", GOWORK="off", GOPROXY="off")
        return out / "go_tls_peer"
    target = out / "rustls_peer-target"
    lab.tool("cargo", "build", "--release", "--offline", "--locked", cwd=PEERS / "rustls_peer", timeout=BUILD_TIMEOUT,
             CARGO_TARGET_DIR=str(target), CARGO_BUILD_JOBS=ledger.BUILD_JOBS)
    return target / "release/rustls-peer"


def check_peer(ctx, combo, line, certificates):
    report = json.loads(line)
    # A peer that cannot restrict its suites still has to report one of the matrix.
    cipher = combo.cipher or (report["cipher"] if report["cipher"] in ctx.parameters["matrix"]["ciphers"] else None)
    require(report, {"version": f"TLS {ctx.parameters['matrix']['version']}", "cipher": cipher, "alpn": combo.alpn,
                     "peer_certificates": certificates, "received": len(PAYLOAD)}, "session of the peer")


def peer_policy(lab, combo):
    return ["--alpn", combo.alpn, "--payload", lab.payload, *(["--cipher", combo.cipher] if combo.cipher else [])]


def peer_client(ctx, peer):
    """Sessions between a server of the library and the client of a peer program."""
    lab = Lab(ctx, f"{peer}_client")
    program = build_peer(ctx, lab, peer)

    def session(combo):
        with lab.server(combo) as (server, port):
            command = [program, "client", *peer_policy(lab, combo), "--port", port, "--server-name", combo.server_name,
                       "--ca", lab.path("ca.crt"), *(lab.identity("client") if combo.mtls else [])]
            _, output = output_of(command, lab.log, TIMEOUT)
            check_peer(ctx, combo, output, 1)
            check_session(combo, session_report(last_line(server)))

    return run_matrix(combinations(ctx, peer), session)


def peer_server(ctx, peer):
    """Sessions between a client of the library and the server of a peer program."""
    lab = Lab(ctx, f"{peer}_server")
    program = build_peer(ctx, lab, peer)

    def session(combo):
        command = [program, "server", *peer_policy(lab, combo), *lab.identity("server"),
                   *(["--ca", lab.path("ca.crt")] if combo.mtls else [])]
        with child(command, lab.log, stdout=subprocess.PIPE) as server:
            lab.exchange(combo, announced_port(server))
            check_peer(ctx, combo, last_line(server), int(combo.mtls))
            require(server.returncode, 0, "exit status of the peer")

    return run_matrix(combinations(ctx, peer), session)


# nginx


def nginx_config(port, combo):
    return f"""worker_processes 1;
error_log /etc/qualification/error.log warn;
pid /tmp/nginx.pid;
events {{}}
http {{
  access_log off;
  server {{
    listen {HOST}:{port} ssl;
    http2 on;
    ssl_certificate /etc/qualification/server.crt;
    ssl_certificate_key /etc/qualification/server.key;
    ssl_protocols TLSv1.3;
    ssl_conf_command Ciphersuites {combo.cipher};
    ssl_client_certificate /etc/qualification/ca.crt;
    ssl_verify_client {"on" if combo.mtls else "off"};
    location / {{
      return 200 "{NGINX_BODY} $ssl_protocol $ssl_cipher $server_protocol $ssl_client_verify\n";
    }}
  }}
}}
"""


def http_request(alpn):
    if alpn == "http/1.1":
        return b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
    # GET, https and / from the static table, then :authority as a literal. The stream ends with its header block.
    return b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0) + frame(1, 5, 1, b"\x82\x87\x84\x41\x09localhost")


def await_server(port):
    deadline = time.monotonic() + TIMEOUT
    while True:
        try:
            socket.create_connection((HOST, port), 1).close()
            return
        except ConnectionRefusedError:
            if time.monotonic() > deadline:
                raise WorkloadError("nginx does not listen") from None
        time.sleep(0.05)


def nginx(ctx):
    lab = Lab(ctx, "nginx")
    shared = lab.path("shared")
    shared.mkdir()
    for name in ("server.crt", "server.key", "ca.crt"):
        (shared / name).write_bytes(lab.path(name).read_bytes())

    def session(combo):
        def command(_, port):
            (shared / "nginx.conf").write_text(nginx_config(port, combo), encoding="ascii")
            return ["nginx", "-c", "/etc/qualification/nginx.conf", "-g", "daemon off;"]

        protocol = "HTTP/2.0" if combo.alpn == "h2" else "HTTP/1.1"
        verified = "SUCCESS" if combo.mtls else "NONE"
        request = lab.file("request", http_request(combo.alpn))
        # The body states what the server negotiated.
        reply = lab.file("reply", f"{NGINX_BODY} TLSv1.3 {combo.cipher} {protocol} {verified}\n".encode())
        with ledger.docker_peer(IMAGE, command, mounts=[f"{shared}:/etc/qualification"]) as (_, port):
            await_server(port)
            client = lab.client(combo, port, "--send", request, "--expect", reply)
            report = session_report(output_of(client, lab.log, TIMEOUT, accept=(0, 1))[1])
        # The driver is in this stage once the reply is complete. nginx does not have to answer close_notify.
        if report["stage"] not in ("closing", "complete") or report["alpn"] != combo.alpn:
            raise WorkloadError(f"session of the library: {report}")

    return run_matrix(combinations(ctx, "nginx"), session)


# Refused sessions and broken connections


def context(lab, server, identity=None, alpn=("h2",), version=ssl.TLSVersion.TLSv1_3, weak=False):
    """An OpenSSL configuration for one side. A weak one also accepts keys and signatures below its security level."""
    result = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    result.minimum_version = result.maximum_version = version
    if weak:
        result.set_ciphers("DEFAULT@SECLEVEL=0")
    if alpn:
        result.set_alpn_protocols(list(alpn))
    if identity:
        result.load_cert_chain(lab.path(f"{identity}.crt"), lab.path(f"{identity}.key"))
    if not server:
        result.load_verify_locations(lab.path("ca.crt"))
    return result


class WirePeer:
    """An OpenSSL session that keeps the bytes of the library and can cut its own records."""

    def __init__(self, sock, configuration):
        sock.settimeout(TIMEOUT)
        server = configuration.protocol == ssl.PROTOCOL_TLS_SERVER
        self.sock, self.wire = sock, b""
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = configuration.wrap_bio(self.incoming, self.outgoing, server_side=server,
                                          server_hostname=None if server else "localhost")

    def flush(self):
        if self.outgoing.pending:
            # The library may have closed the connection. Its alert is still readable then.
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.sock.sendall(self.outgoing.read())

    def run(self, operation, *arguments):
        """Drive one operation until it ends. An alert of the library raises an SSLError that names it."""
        while True:
            try:
                return operation(*arguments)
            except ssl.SSLWantReadError:
                self.flush()
                data = self.sock.recv(65536)
                self.wire += data
                if data:
                    self.incoming.write(data)
                else:
                    self.incoming.write_eof()
            finally:
                self.flush()

    def refusal(self):
        """The reason with which the session ends. None means that the library accepted it."""
        try:
            self.run(self.tls.do_handshake)
            # A TLS 1.3 client completes its handshake before the server has checked its certificate.
            self.run(self.tls.write, b"accepted")
            self.run(self.tls.read, 1)
        except ssl.SSLError as error:
            return error.reason or type(error).__name__
        except ConnectionResetError:
            return "CONNECTION_RESET"
        return None

    def end_input(self):
        """End the TCP stream without close_notify, and wait until the library has closed it too."""
        self.sock.shutdown(socket.SHUT_WR)
        with contextlib.suppress(ConnectionResetError):
            while self.sock.recv(65536):
                pass


@contextlib.contextmanager
def library_client(lab, *extra, combo=Combo(None), **options):
    """A client of the library that is connected to this process."""
    with socket.create_server((HOST, 0)) as listener:
        listener.settimeout(TIMEOUT)
        command = lab.client(combo, listener.getsockname()[1], *extra, **options)
        with child(command, lab.log, stdout=subprocess.PIPE) as process:
            connection, _ = listener.accept()
            with connection:
                yield process, connection


def meet_client(lab, configuration, *extra, **options):
    """Serve one client of the library. Return the refusal that the peer saw and the report of the library."""
    with library_client(lab, "--send", lab.file("request", b"request"), "--expect", lab.path("request"), *extra,
                        **options) as (process, connection):
        peer = WirePeer(connection, configuration)
        try:
            peer.run(peer.tls.do_handshake)
            peer.run(peer.tls.write, peer.run(peer.tls.read, 100))
            peer.run(peer.tls.unwrap)
            refusal = None
        except (ssl.SSLError, ConnectionResetError) as error:
            refusal = getattr(error, "reason", None) or type(error).__name__
        connection.close()
        return refusal, session_report(last_line(process)), peer.wire


def meet_server(lab, configuration, combo=Combo(None)):
    """Connect to a server of the library. Return the refusal that the peer saw and the report of the library."""
    with lab.server(combo) as (process, port), socket.create_connection((HOST, port), TIMEOUT) as connection:
        refusal = WirePeer(connection, configuration).refusal()
        connection.close()
        return refusal, session_report(last_line(process))


def count_accepted(attempts):
    """Run every attempt. The library must refuse each handshake for the stated reason."""
    accepted = 0
    for name, (reason, attempt) in attempts.items():
        refusal, report, *_ = attempt()
        print(f"tls {name}: peer saw {refusal}, library reports {report}", file=sys.stderr)
        if (report["stage"], report["received"]) != ("handshake", 0) or reason not in report["error"]:
            accepted += 1
    return {"attempts": len(attempts), "accepted": accepted}


def forged_server_hello(lab):
    """Answer a TLS 1.3 ClientHello as if the server only knew TLS 1.2."""
    with library_client(lab) as (process, connection):
        connection.settimeout(TIMEOUT)
        connection.recv(65536)
        # Version 3.3, a random value, no session, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 and no compression.
        hello = b"\x03\x03" + bytes(range(32)) + b"\x00\xc0\x2b\x00"
        connection.sendall(b"\x16\x03\x03" + (len(hello) + 4).to_bytes(2) + b"\x02" + len(hello).to_bytes(3) + hello)
        answer = connection.recv(65536)
        return f"record {answer[:7].hex()}", session_report(last_line(process))


def tls12_downgrade(ctx):
    lab = Lab(ctx, "tls12_downgrade")
    tls12 = ssl.TLSVersion.TLSv1_2
    return count_accepted({
        "client with a TLS 1.2 server": (
            "TLSV1_ALERT_PROTOCOL_VERSION", lambda: meet_client(lab, context(lab, True, "server", version=tls12))),
        "client with a forged ServerHello": ("UNSUPPORTED_PROTOCOL", lambda: forged_server_hello(lab)),
        "server with a TLS 1.2 client": (
            "UNSUPPORTED_PROTOCOL", lambda: meet_server(lab, context(lab, False, version=tls12)))})


def missing_alpn(ctx):
    """Only a server can insist on ALPN. A client of the library reports the outcome and leaves the decision to its user."""
    lab = Lab(ctx, "missing_alpn")
    return count_accepted({
        "server with a client without ALPN": (
            "client_omitted_ALPN", lambda: meet_server(lab, context(lab, False, alpn=()))),
        "server with a client for another protocol": (
            "NO_APPLICATION_PROTOCOL", lambda: meet_server(lab, context(lab, False, alpn=("http/1.1",))))})


def server_name_of(wire):
    """The host name in the server_name extension of a ClientHello, or None."""
    # Record header, message header, version and random value, then the session, the suites and the compression methods.
    position = 5 + 4 + 2 + 32
    for size in (1, 2, 1):
        position += size + int.from_bytes(wire[position:position + size])
    end = position + 2 + int.from_bytes(wire[position:position + 2])
    position += 2
    while position < end:
        kind, size = int.from_bytes(wire[position:position + 2]), int.from_bytes(wire[position + 2:position + 4])
        if kind == 0:
            # The list has one entry: two bytes for its size, one for the type and two for the size of the name.
            return wire[position + 9:position + 4 + size].decode()
        position += 4 + size
    return None


def trailing_dot_sni(ctx):
    lab = Lab(ctx, "trailing_dot_sni")
    metrics = {"handshakes": 0, "names_sent_with_dot": 0, "failures": 0}
    for name in ("localhost", "localhost."):
        refusal, report, wire = meet_client(lab, context(lab, True, "server"), name=name)
        sent = server_name_of(wire)
        print(f"tls name {name}: sent {sent}, peer saw {refusal}, library reports {report}", file=sys.stderr)
        metrics["names_sent_with_dot"] += bool(sent and sent.endswith("."))
        if refusal is None and report["error"] == "none" and sent and sent.rstrip(".") == "localhost":
            metrics["handshakes"] += 1
        else:
            metrics["failures"] += 1
    return metrics


def fatal_alert_flush(ctx):
    """Every refusal of the library must reach the peer as the matching alert before the connection ends."""
    lab = Lab(ctx, "fatal_alert_flush")
    lab.issue("other_ca", issuer=None, section="ca")
    lab.issue("stranger", issuer="other_ca", section="client")
    mutual = Combo(None, mtls=True)
    provoked = {
        "TLSV1_ALERT_UNKNOWN_CA": [lambda: meet_client(lab, context(lab, True, "server"), ca="other_ca"),
                                   lambda: meet_server(lab, context(lab, False, "stranger"), mutual)],
        "SSLV3_ALERT_BAD_CERTIFICATE": [lambda: meet_client(lab, context(lab, True, "wrong"))],
        "TLSV13_ALERT_CERTIFICATE_REQUIRED": [lambda: meet_server(lab, context(lab, False), mutual)],
        "TLSV1_ALERT_NO_APPLICATION_PROTOCOL": [lambda: meet_server(lab, context(lab, False, alpn=("http/1.1",)))],
        "TLSV1_ALERT_PROTOCOL_VERSION": [lambda: meet_server(lab, context(lab, False, version=ssl.TLSVersion.TLSv1_2))]}
    metrics = {"provoked_alerts": 0, "missing_alerts": 0}
    for alert, attempts in provoked.items():
        for attempt in attempts:
            refusal, report, *_ = attempt()
            metrics["provoked_alerts"] += 1
            if refusal != alert or report["error"] == "none":
                metrics["missing_alerts"] += 1
                print(f"tls {alert}: peer saw {refusal}, library reports {report}", file=sys.stderr)
    return metrics


def truncated_eof(ctx):
    """End the TCP stream at different places of the second record. Only the first record may surface, with an error."""
    lab = Lab(ctx, "truncated_eof")
    kept = {"record_boundary": lambda record: 0, "inside_tag": lambda record: len(record) - 8,
            "inside_content": lambda record: len(record) // 2}

    def send(connection, configuration, cut):
        peer = WirePeer(connection, configuration)
        peer.run(peer.tls.do_handshake)
        peer.run(peer.tls.write, RECORD)
        if cut is None:
            with contextlib.suppress(ssl.SSLWantReadError):
                peer.tls.unwrap()
            peer.flush()
        else:
            peer.tls.write(RECORD)
            record = peer.outgoing.read()
            connection.sendall(record[:kept[cut](record)])
        peer.end_input()

    def client(cut):
        with library_client(lab, "--until-peer-closes") as (process, connection):
            send(connection, context(lab, True, "server"), cut)
            return session_report(last_line(process))

    def server(cut):
        with lab.server(Combo(None)) as (process, port), socket.create_connection((HOST, port), TIMEOUT) as connection:
            send(connection, context(lab, False), cut)
            return session_report(last_line(process))

    for role in (client, server):
        # With close_notify, the first record is a complete session.
        check_session(Combo(None), role(None), len(RECORD))
    undetected = 0
    for cut in ctx.parameters["truncated_eof_cuts"]:
        reports = [client(cut), server(cut)]
        print(f"tls cut {cut}: {reports}", file=sys.stderr)
        undetected += any(report["error"] == "none" or report["received"] != len(RECORD) for report in reports)
    return {"cuts": len(ctx.parameters["truncated_eof_cuts"]), "undetected": undetected}


# Certificates


def weak_credentials(ctx):
    """Each weak credential differs from an accepted one in a single property."""
    lab = Lab(ctx, "weak_credentials")
    rsa = functools.partial("rsa:{}".format)
    lab.issue("rsa_ca", issuer=None, key=("-newkey", rsa(2048)), section="ca")
    lab.tool("openssl", "dsaparam", "-out", lab.path("dsa.pem"), "2048", timeout=BUILD_TIMEOUT)
    lab.issue("dsa_ca", issuer=None, key=("-newkey", f"dsa:{lab.path('dsa.pem')}"), section="ca")
    for name, options in {"rsa_2048": {"key": ("-newkey", rsa(2048))}, "rsa_1024": {"key": ("-newkey", rsa(1024))},
                          "rsa_2047": {"key": ("-newkey", rsa(2047))}, "dsa_2048": {"issuer": "dsa_ca"},
                          "sha256_signature": {"issuer": "rsa_ca"}, "md5_signature": {"issuer": "rsa_ca", "digest": "md5"},
                          "sha1_signature": {"issuer": "rsa_ca", "digest": "sha1"}}.items():
        lab.issue(name, section="server", **options)
    lab.issue("wildcard")
    lab.issue("partial_wildcard")
    anchor = lab.path("ca.crt").read_bytes()
    lab.file("two_anchors.crt", anchor + lab.path("rsa_ca.crt").read_bytes())
    lab.file("corrupt_pem_tail.crt", anchor + lab.path("rsa_ca.crt").read_bytes()[:300])

    def attempt(leaf, name="localhost", ca="ca"):
        _, report, _ = meet_client(lab, context(lab, True, leaf, weak=True), name=name, ca=ca)
        return report

    wildcard_name = "local.example.test"
    for leaf, name, ca in (("server", "localhost", "two_anchors"), ("rsa_2048", "localhost", "ca"),
                           ("sha256_signature", "localhost", "rsa_ca"), ("wildcard", wildcard_name, "ca")):
        require(attempt(leaf, name, ca)["error"], "none", f"error for the strong credential {leaf}")
    # The last element is the expected reason of the verifier. AWS-LC itself cannot verify a signature with MD5.
    chains = {"rsa_1024": ("localhost", "ca", "certificate rejected"),
              "rsa_2047": ("localhost", "ca", "certificate rejected"),
              "dsa_2048": ("localhost", "dsa_ca", "certificate rejected"),
              "md5_signature": ("localhost", "rsa_ca", "certificate signature failure"),
              "sha1_signature": ("localhost", "rsa_ca", "certificate rejected"),
              "partial_wildcard": (wildcard_name, "ca", "Hostname mismatch")}
    accepted = 0
    for credential in ctx.parameters["weak_credentials"]:
        if credential == "corrupt_pem_tail":
            command = lab.client(Combo(None), 1, ca=credential)
            report = session_report(output_of(command, lab.log, TIMEOUT, accept=(0, 1))[1])
            refused, reason = report["stage"] == "config" and report["error"] != "none", report["error"]
        else:
            name, ca, expected = chains[credential]
            report, reason = attempt(credential, name, ca), lab.rejection(credential, name, ca)
            refused = report["stage"] == "handshake" and report["error"] != "none" and reason == expected
        accepted += not refused
        print(f"tls credential {credential}: refused={refused}, {reason}, library reports {report}", file=sys.stderr)
    return {"attempts": len(ctx.parameters["weak_credentials"]), "accepted": accepted}


def select_limbo_cases(testcases, rules, mode):
    """The test cases of the frozen namespaces, without the features that the library does not offer."""
    excluded = set(rules["excluded_features"])
    return [case for case in testcases if case["id"].split("::")[0] in rules["namespaces"][mode]
            and case["validation_kind"] == rules["validation_kind"] and not excluded & set(case["features"])]


def limbo_line(case):
    """The line that describes one chain to the driver."""
    moment = case["validation_time"]
    moment = "-" if moment is None else int(datetime.datetime.fromisoformat(moment).timestamp())
    depth = "-" if case["max_chain_depth"] is None else case["max_chain_depth"]
    name = (case["expected_peer_name"] or {"value": "-"})["value"]
    pem = ("".join(f"{part}\n" for part in parts).encode().hex() or "-"
           for parts in ([case["peer_certificate"]], case["trusted_certs"], case["untrusted_intermediates"]))
    return " ".join([case["id"], str(moment), str(depth), name, *pem])


def judge_limbo(cases, verdicts, register):
    """Compare the verdicts with the corpus. A divergence must be registered, and its entry must match exactly."""
    require([case for case, _ in verdicts], [case["id"] for case in cases], "order of the verdicts")
    entries = {entry["case_id"]: entry for entry in register}
    require(len(entries), len(register), "number of registered cases")
    metrics = {"executed": len(cases), "registered_divergences": 0, "unregistered_divergences": 0, "stale_register_entries": 0}
    problems = []
    for case, (name, reason) in zip(cases, verdicts, strict=True):
        observed = {"case_id": name, "expected": case["expected_result"], "actual": "SUCCESS" if reason == "ok" else "FAILURE",
                    "verify_error": reason}
        entry = entries.get(name)
        matches = entry is not None and all(entry[key] == value for key, value in observed.items())
        if observed["actual"] == observed["expected"]:
            kind = "stale_register_entries" if entry else None
        else:
            kind = "registered_divergences" if matches else "unregistered_divergences"
            if entry and not matches:
                metrics["stale_register_entries"] += 1
        if kind:
            metrics[kind] += 1
        if kind in ("stale_register_entries", "unregistered_divergences"):
            problems.append(f"{kind} {name}: {observed['actual']} instead of {observed['expected']}, {reason}")
    return metrics, problems


def x509_limbo(ctx):
    work = work_dir(ctx, "x509_limbo")
    rules = ctx.parameters["x509_limbo"]
    testcases = json.loads((ctx.cache_dir / "x509-limbo/limbo.json").read_text(encoding="utf-8"))["testcases"]
    known = {case["id"] for case in testcases}
    register = json.loads((ledger.ROOT / rules["divergence_register"]["path"]).read_text(encoding="utf-8"))
    cases = select_limbo_cases(testcases, rules, ctx.mode)
    chains = work / "chains.txt"
    chains.write_text("".join(f"{limbo_line(case)}\n" for case in cases), encoding="ascii")
    _, output = output_of([driver("tls_driver"), "chains", chains], work / "verifier.log", BUILD_TIMEOUT)
    chains.unlink()
    (work / "verdicts.txt").write_text(output, encoding="ascii")
    metrics, problems = judge_limbo(cases, [tuple(line.split(" ", 1)) for line in output.splitlines()], register)
    unknown = [entry["case_id"] for entry in register if entry["case_id"] not in known]
    metrics["stale_register_entries"] += len(unknown)
    for problem in [*problems, *(f"unknown registered case {name}" for name in unknown)]:
        print(f"x509-limbo {problem}", file=sys.stderr)
    return metrics


# Negative controls


def neg_skip_hostname_check(ctx):
    lab = Lab(ctx, "neg_skip_hostname_check")
    # Everything but the name is acceptable, so a refusal can only concern the name.
    require(lab.rejection("wrong", WRONG_NAME), "ok", "verdict for the right name")
    require(lab.rejection("wrong", "localhost"), "Hostname mismatch", "verdict for the wrong name")

    def gate(flags):
        _, report, _ = meet_client(lab, context(lab, True, "wrong"), *flags)
        return "tls_hostname_bypass_caught" if report["stage"] == "complete" else None

    return negative_control("tls_hostname_bypass_caught", gate, [], ["--mutant", "skip-hostname-check"])


def neg_accept_tls12_downgrade(ctx):
    lab = Lab(ctx, "neg_accept_tls12_downgrade")

    def gate(flags):
        configuration = context(lab, True, "server", version=ssl.TLSVersion.TLSv1_2)
        _, report, _ = meet_client(lab, configuration, *flags)
        return "tls12_downgrade_caught" if report["stage"] == "complete" else None

    return negative_control("tls12_downgrade_caught", gate, [], ["--mutant", "accept-tls12"])


CASES = {
    "openssl_client": openssl_client, "openssl_server": openssl_server,
    "go_client": functools.partial(peer_client, peer="go"), "go_server": functools.partial(peer_server, peer="go"),
    "rustls_client": functools.partial(peer_client, peer="rustls"),
    "rustls_server": functools.partial(peer_server, peer="rustls"),
    "nginx": nginx, "tls12_downgrade": tls12_downgrade, "missing_alpn": missing_alpn, "trailing_dot_sni": trailing_dot_sni,
    "fatal_alert_flush": fatal_alert_flush, "truncated_eof": truncated_eof, "x509_limbo": x509_limbo,
    "weak_credentials": weak_credentials, "neg_skip_hostname_check": neg_skip_hostname_check,
    "neg_accept_tls12_downgrade": neg_accept_tls12_downgrade}


if __name__ == "__main__":
    sys.exit(ledger.suite_main(SUITE, {f"{SUITE}.{name}": case for name, case in CASES.items()}))
