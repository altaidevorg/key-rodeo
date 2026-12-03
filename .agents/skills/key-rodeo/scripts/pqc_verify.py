#!/usr/bin/env python3
"""Observe one authorized TLS endpoint and record evidence for the current scan."""
import argparse
import ipaddress
from pathlib import Path
import re
import subprocess

from pqc_common import evidence_time, now, read_json, report_lock, report_paths, trusted_executable, write_json

GROUP = re.compile(r"^Negotiated TLS1\.3 group:\s*([A-Za-z0-9_.-]{1,100})\s*$", re.M)
DNS_NAME = re.compile(r"(?=.{1,253}\.?$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
                      r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?")


def endpoint(value):
    host, separator, port = value.rpartition(":")
    if not separator or not port.isascii() or not port.isdecimal() or len(port) > 5 or not 1 <= int(port) <= 65535:
        raise argparse.ArgumentTypeError("Use HOST:PORT or [IPv6]:PORT.")
    if host.startswith("[") and host.endswith("]"):
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError as error:
            raise argparse.ArgumentTypeError("Invalid IPv6 address.") from error
    elif not DNS_NAME.fullmatch(host):
        raise argparse.ArgumentTypeError("Invalid endpoint host.")
    return value


def observe(openssl, args):
    command = [openssl, "s_client", "-brief", "-nocommands", "-tls1_3", "-connect", args.connect,
               "-servername", args.server_name, "-verify_hostname", args.server_name, "-verify_return_error"]
    if args.ca_file:
        ca = Path(args.ca_file).expanduser().resolve(strict=True)
        if not ca.is_file():
            raise ValueError("The CA bundle must be a regular file.")
        command.extend(["-CAfile", str(ca), "-no-CApath", "-no-CAstore"])
    # Offer the client's configured defaults so the receipt reflects normal
    # negotiation rather than a forced hybrid-only ClientHello.
    try:
        probe = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, errors="replace", timeout=args.timeout, check=False)
    except subprocess.TimeoutExpired:
        return "", False, "timeout"
    output = probe.stdout + "\n" + probe.stderr
    group = GROUP.search(output)
    peer = probe.returncode == 0 and bool(re.search(r"^Verification: OK\s*$", output, re.M))
    return group[1] if group else "", peer, "" if peer else "handshake-or-peer-verification-failed"


def select_target(report, state, target_id, target):
    if (report["target_dir"] != str(target) or state["target_dir"] != str(target)
            or report["profile"] != state["profile"] or not state["score_history"]
            or state["score_history"][-1]["scan_id"] != report["scan_id"]):
        raise ValueError("Scan and score this target with the same output directory before verifying.")
    targets = [item for item in state["verification_targets"] if item["kind"] == "tls"]
    if target_id:
        targets = [item for item in targets if item["id"] == target_id]
    if len(targets) != 1:
        raise ValueError("Select one TLS verification target with --target-id (see state.json).")
    return targets[0]


def verify(args):
    target, output = report_paths(args.target, args.output_dir)
    with report_lock(output):
        report = read_json(output / "findings.json")
        selected = select_target(report, read_json(output / "state.json"), args.target_id, target)
    if args.effective_config_failed:
        group, peer, failure = "", False, "effective-config-failed"
    else:
        openssl = trusted_executable("openssl", target)
        if not openssl:
            raise ValueError("A trusted OpenSSL executable is required.")
        version = subprocess.run([openssl, "version"], capture_output=True, text=True,
                                 timeout=args.timeout, check=True)
        match = re.match(r"OpenSSL (\d+)\.(\d+)", version.stdout)
        if not match or tuple(map(int, match.groups())) < (3, 5):
            raise ValueError("OpenSSL 3.5 or newer is required to observe hybrid TLS groups.")
        group, peer, failure = observe(openssl, args)
    expected = {item.casefold() for item in selected["groups"]}
    if not failure and (not group or expected and group.casefold() not in expected):
        failure = "unexpected-or-unreported-group"
    if not failure and not args.effective_config_verified:
        failure = "effective-config-unverified"
    pending = not failure and not expected
    result = "fail" if failure else "pending" if pending else "pass"
    check = {"id": selected["id"], "result": result, "group": group,
             "peer_authentication": peer, "effective_config": args.effective_config_verified,
             "build": args.build, "reference": args.reference, "observed_at": now(timespec="microseconds")}
    if failure:
        check["failure"] = failure
    elif pending:
        check["reason"] = "expected-group-unconfigured"
    with report_lock(output):
        current = read_json(output / "findings.json")
        if current["scan_id"] != report["scan_id"]:
            raise ValueError("The scan changed during verification. Score the new scan and retry.")
        select_target(current, read_json(output / "state.json"), selected["id"], target)
        receipt_file = output / "receipt.json"
        checks = {}
        if receipt_file.exists():
            previous = read_json(receipt_file)
            if previous["scan_id"] == current["scan_id"]:
                if previous["environment"] != args.environment:
                    raise ValueError("Use one evidence environment per scan. Move the existing receipt or rescan.")
                checks = {item["id"]: dict(item, observed_at=item.get("observed_at", previous["observed_at"]))
                          for item in previous["checks"]}
        existing = checks.get(check["id"])
        if existing and evidence_time(check["observed_at"]) < evidence_time(existing["observed_at"]):
            raise ValueError("The receipt already contains a newer observation for this target.")
        checks[check["id"]] = check
        latest = max((item["observed_at"] for item in checks.values()), key=evidence_time)
        write_json(receipt_file, {"scan_id": current["scan_id"], "observed_at": latest,
                                  "environment": args.environment, "checks": list(checks.values())})
    note = check.get("failure") or check.get("reason")
    print(f"TLS {result} | target {selected['id']} | group {group or 'unavailable'}"
          + (f" | {note}" if note else ""))
    print(f"Receipt: {receipt_file}")
    return 2 if failure else 3 if pending else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output-dir")
    parser.add_argument("--target-id", help="TLS ID from state.json when multiple listeners are in scope.")
    parser.add_argument("--connect", type=endpoint, required=True, help="Explicitly authorized HOST:PORT.")
    parser.add_argument("--server-name", required=True, help="DNS name to send as SNI and verify.")
    parser.add_argument("--ca-file", help="Use a specific public CA bundle for peer authentication.")
    parser.add_argument("--environment", choices=("local", "synthetic", "staging"), required=True)
    config = parser.add_mutually_exclusive_group()
    config.add_argument("--effective-config-verified", action="store_true",
                        help="Attest that you checked the effective config for this deployment and scan.")
    config.add_argument("--effective-config-failed", action="store_true",
                        help="Record a failed config check without attempting a handshake.")
    parser.add_argument("--build", required=True, help="Short label for the deployed TLS build.")
    parser.add_argument("--reference", required=True, help="Short reference to the reviewed run.")
    parser.add_argument("--timeout", type=int, default=8)
    args = parser.parse_args()
    if not DNS_NAME.fullmatch(args.server_name):
        parser.error("--server-name must be a DNS name.")
    if not (1 <= args.timeout <= 60 and 1 <= len(args.build.strip()) <= 120
            and 1 <= len(args.reference.strip()) <= 240):
        parser.error("Use a 1–60 second timeout and short nonempty build and reference labels.")
    try:
        return verify(args)
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Verification failed: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
