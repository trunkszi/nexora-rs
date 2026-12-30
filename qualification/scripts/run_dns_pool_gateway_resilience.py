"""Run loopback gateway checks and challenge the same gates with compiled faults."""

import functools
import socket
import subprocess
import sys

import ledger

SUITE = "dns_pool_gateway_resilience"
FIELDS = {
    "dns_dual_stack": "scenarios failures fd_delta",
    "origin_pool": "scenarios failures origins fd_delta",
    "redirect_security": "scenarios failures exposed_credentials followed_downgrades",
    "server_isolation": "bad_peers healthy_requests healthy_failures fd_delta",
    "responder_lifecycle": "scenarios failures fd_delta",
}


@functools.cache
def driver():
    return ledger.build("gateway_resilience_driver") / "gateway_resilience_driver"


def run(ctx, case, inject=False):
    cmd = [driver(), case, ctx.mode]
    if inject:
        cmd.append("inject")
    if case == "dns_dual_stack":
        # Some hosts route ::1 off the machine when IPv6 is disabled on lo.
        try:
            with socket.socket(socket.AF_INET6) as probe:
                probe.bind(("::1", 0))
        except OSError:
            cmd = ["unshare", "--net", sys.executable, "-B", __file__, "--dns-child"]
    raw = subprocess.check_output(cmd, env=ledger.clean_env(), text=True, timeout=30)
    return dict(zip(FIELDS[case].split(), map(int, raw.split()), strict=True))


def control(baseline, caught, violation):
    if not baseline or not caught:
        raise ValueError(f"negative control did not isolate {violation}")
    return {"baseline_accepted": 1, "mutants_rejected": 1, "violation": violation}


def challenge(ctx, case, metric, violation):
    base = run(ctx, case)
    mutant = run(ctx, case, True)
    spec = ledger.check_specs()[SUITE]
    valid = not ledger._case_problems(spec, SUITE + "." + case, ctx.mode, "PASS", base)
    return control(valid, mutant == {**base, metric: 1}, violation)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--dns-child"]:
        import os

        # Only change the private namespace created by unshare.
        if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
            raise RuntimeError("expected private DNS namespace")
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        with ledger.HostNetGuard():
            subprocess.run(
                [
                    ledger.ROOT / "target/release/gateway_resilience_driver",
                    "dns_dual_stack",
                ],
                check=True,
            )
        sys.exit(0)
    cases = {k: functools.partial(run, case=k) for k in FIELDS}
    cases["neg_bad_peer_aborts_server"] = functools.partial(
        challenge,
        case="server_isolation",
        metric="healthy_failures",
        violation="healthy_peer_dropped",
    )
    cases["neg_redirect_https_downgrade"] = functools.partial(
        challenge,
        case="redirect_security",
        metric="followed_downgrades",
        violation="https_downgrade_followed",
    )
    sys.exit(ledger.suite_main(SUITE, {SUITE + "." + k: v for k, v in cases.items()}))
