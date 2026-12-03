#!/usr/bin/env python3
"""Record scan-bound evidence from an authorized TLS, SSH or application check."""
import argparse
import ipaddress
import os
from pathlib import Path
import re
import subprocess

from pqc_common import evidence_time, now, read_json, report_lock, report_paths, trusted_executable, write_json

GROUP = re.compile(r"^Negotiated TLS1\.3 group:\s*([A-Za-z0-9_.-]{1,100})\s*$", re.M)
SSH_GROUP = re.compile(r"^debug1: kex: algorithm: ([A-Za-z0-9_.@-]{1,100})$", re.M)
SSH_MATCH = re.compile(r"^debug1: Host '.+' is known and matches the .+ host (?:key|certificate)\.$", re.M)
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


def tool(name, target):
    executable = trusted_executable(name, target)
    if not executable:
        raise ValueError(f"A trusted {name} executable is required.")
    return executable


def observe_ssh(target, args):
    config = Path(args.sshd_config).expanduser().resolve(strict=True)
    known_hosts = Path(args.known_hosts).expanduser().resolve(strict=True)
    if not config.is_file() or not known_hosts.is_file():
        raise ValueError("The sshd configuration and pinned known_hosts must be regular files.")
    if any(character in str(known_hosts) for character in '"$%\\\r\n'):
        raise ValueError("The known_hosts path must not contain OpenSSH expansion or quoting characters.")
    host, port = args.connect.rsplit(":", 1)
    host = host[1:-1] if host.startswith("[") else host
    sshd = [tool("sshd", target), "-T", "-f", str(config)]
    if args.ssh_context:
        sshd.extend(["-C", args.ssh_context])
    ssh = [tool("ssh", target), "-vv", "-nNT", "-F", os.devnull, "-p", port, "-l", args.ssh_user,
           "-o", "StrictHostKeyChecking=yes", "-o", f'UserKnownHostsFile="{known_hosts}"',
           "-o", f"GlobalKnownHostsFile={os.devnull}", "-o", "UpdateHostKeys=no",
           "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none", "-o", "IdentityAgent=none",
           "-o", "IdentityFile=none", "-o", "SecurityKeyProvider=internal", "-o", "NumberOfPasswordPrompts=0",
           "-o", "ClearAllForwardings=yes", "-o", "ConnectionAttempts=1", "--", host]
    options = dict(stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                   timeout=args.timeout, check=False, env=dict(os.environ, LC_ALL="C"))
    try:
        effective = subprocess.run(sshd, **options)
    except subprocess.TimeoutExpired:
        return "", False, False, "effective-config-timeout"
    allowed = re.search(r"^kexalgorithms\s+(\S+)$", effective.stdout, re.M | re.I)
    if effective.returncode or not allowed:
        return "", False, False, "effective-config-failed"
    try:
        probe = subprocess.run(ssh, **options)
    except subprocess.TimeoutExpired:
        return "", False, False, "timeout"
    negotiated = SSH_GROUP.search(probe.stderr)
    group = negotiated[1] if negotiated else ""
    # OpenSSH reaches user authentication only after verifying the host key signature
    # and deriving session keys. The probe never launches a remote command or sends credentials.
    peer = bool(SSH_MATCH.search(probe.stderr) and re.search(r"^debug1: SSH2_MSG_NEWKEYS received$",
                                                            probe.stderr, re.M))
    config_ok = group in allowed[1].split(",")
    failure = "handshake-or-peer-verification-failed" if not peer else ""
    if not failure and not config_ok:
        failure = "effective-config-kex-mismatch"
    return group, peer, config_ok, failure


def run_change(target, args):
    executable, *arguments = args.test_command
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+", executable) or executable.startswith("-"):
        raise ValueError("Use a named test executable on a trusted PATH.")
    command = [tool(executable, target), *arguments]
    try:
        result = subprocess.run(command, cwd=target, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=args.timeout, check=False)
    except subprocess.TimeoutExpired:
        return "test-timeout"
    return "test-failed" if result.returncode else ""


def select_target(report, state, target_id, target, kind):
    if (report["target_dir"] != str(target) or state["target_dir"] != str(target)
            or report["profile"] != state["profile"] or not state["score_history"]
            or state["score_history"][-1]["scan_id"] != report["scan_id"]):
        raise ValueError("Scan and score this target with the same output directory before verifying.")
    targets = [item for item in state["verification_targets"] if item["kind"] == kind]
    if target_id:
        targets = [item for item in targets if item["id"] == target_id]
    if len(targets) != 1:
        raise ValueError(f"Select one {kind} verification target with --target-id (see state.json).")
    return targets[0]


def verify_tls(target, args):
    if args.effective_config_failed:
        group, peer, failure = "", False, "effective-config-failed"
    else:
        openssl = tool("openssl", target)
        version = subprocess.run([openssl, "version"], capture_output=True, text=True,
                                 timeout=args.timeout, check=True)
        match = re.match(r"OpenSSL (\d+)\.(\d+)", version.stdout)
        if not match or tuple(map(int, match.groups())) < (3, 5):
            raise ValueError("OpenSSL 3.5 or newer is required to observe hybrid TLS groups.")
        group, peer, failure = observe(openssl, args)
    return group, peer, args.effective_config_verified, failure


def verify(args):
    target, output = report_paths(args.target, args.output_dir)
    kind = args.kind
    with report_lock(output):
        report = read_json(output / "findings.json")
        selected = select_target(report, read_json(output / "state.json"), args.target_id, target, kind)
    check = {"id": selected["id"], "build": args.build, "reference": args.reference}
    pending = False
    if kind == "change":
        failure = run_change(target, args)
    else:
        group, peer, effective, failure = (verify_tls if kind == "tls" else observe_ssh)(target, args)
        expected = selected["groups"]
        accepted = group
        if kind == "tls":
            expected = [item.casefold() for item in expected]
            accepted = group.casefold()
        if not failure and (not group or (expected or kind == "ssh") and accepted not in expected):
            failure = "unexpected-or-unreported-group"
        if not failure and kind == "tls" and not effective:
            failure = "effective-config-unverified"
        pending = not failure and not expected
        check.update(group=group, peer_authentication=peer, effective_config=effective)
    result = "fail" if failure else "pending" if pending else "pass"
    check.update(result=result, observed_at=now(timespec="microseconds"))
    if failure:
        check["failure"] = failure
    elif pending:
        check["reason"] = "expected-group-unconfigured"
    with report_lock(output):
        current = read_json(output / "findings.json")
        if current["scan_id"] != report["scan_id"]:
            raise ValueError("The scan changed during verification. Score the new scan and retry.")
        current_state = read_json(output / "state.json")
        if select_target(current, current_state, selected["id"], target, kind) != selected:
            raise ValueError("The verification target changed. Refresh the current state and retry.")
        receipt_file = output / "receipt.json"
        checks = {}
        if receipt_file.exists():
            previous = read_json(receipt_file)
            if previous["scan_id"] == current["scan_id"]:
                if previous["environment"] != args.environment:
                    raise ValueError("Use one evidence environment per scan. Move the existing receipt or rescan.")
                target_ids = {item["id"] for item in current_state["verification_targets"]}
                checks = {item["id"]: dict(item, observed_at=item.get("observed_at", previous["observed_at"]))
                          for item in previous["checks"] if item["id"] in target_ids}
        existing = checks.get(check["id"])
        if existing and evidence_time(check["observed_at"]) < evidence_time(existing["observed_at"]):
            raise ValueError("The receipt already contains a newer observation for this target.")
        checks[check["id"]] = check
        latest = max((item["observed_at"] for item in checks.values()), key=evidence_time)
        write_json(receipt_file, {"scan_id": current["scan_id"], "observed_at": latest,
                                  "environment": args.environment, "checks": list(checks.values())})
    note = check.get("failure") or check.get("reason")
    group_text = f" | group {check['group'] or 'unavailable'}" if kind != "change" else ""
    print(f"{kind.upper()} {result} | target {selected['id']}{group_text}"
          + (f" | {note}" if note else ""))
    print(f"Receipt: {receipt_file}")
    return 2 if failure else 3 if pending else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output-dir")
    parser.add_argument("--kind", choices=("tls", "ssh", "change"), default="tls")
    parser.add_argument("--target-id", help="ID from state.json when multiple targets of this kind are in scope.")
    parser.add_argument("--connect", type=endpoint, help="Explicitly authorized HOST:PORT for TLS or SSH.")
    parser.add_argument("--server-name", help="TLS DNS name to send as SNI and verify.")
    parser.add_argument("--ca-file", help="Use a specific public CA bundle for peer authentication.")
    parser.add_argument("--ssh-user", help="OpenSSH login name for the authentication-free SSH check.")
    parser.add_argument("--known-hosts", help="Explicit file with the expected SSH host key or CA.")
    parser.add_argument("--sshd-config", help="Trusted configuration from the same SSH deployment.")
    parser.add_argument("--ssh-context", help="Connection parameters for sshd -T -C when Match is used.")
    parser.add_argument("--environment", choices=("local", "synthetic", "staging"), required=True)
    config = parser.add_mutually_exclusive_group()
    config.add_argument("--effective-config-verified", action="store_true",
                        help="Attest that you checked the effective config for this deployment and scan.")
    config.add_argument("--effective-config-failed", action="store_true",
                        help="Record a failed config check without attempting a handshake.")
    parser.add_argument("--build", required=True, help="Short label for the tested build.")
    parser.add_argument("--reference", required=True, help="Short reference to the reviewed run.")
    parser.add_argument("--timeout", type=int, default=8)
    parser.add_argument("--test-command", nargs=argparse.REMAINDER, help="Approved test executable and arguments. Pass last.")
    args = parser.parse_args()
    tls_options = (args.server_name, args.ca_file, args.effective_config_verified, args.effective_config_failed)
    ssh_options = (args.ssh_user, args.known_hosts, args.sshd_config, args.ssh_context)
    if args.kind == "tls" and (not args.connect or not DNS_NAME.fullmatch(args.server_name or "")):
        parser.error("TLS requires --connect and a DNS --server-name.")
    if args.kind == "ssh" and (not all((args.connect, args.known_hosts, args.sshd_config))
                               or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", args.ssh_user or "")):
        parser.error("SSH requires --connect, --ssh-user, --known-hosts and --sshd-config.")
    if args.kind == "change" and (not args.test_command or not args.test_command[0]):
        parser.error("A change check requires --test-command EXECUTABLE [ARGS ...] at the end.")
    if ((args.kind != "tls" and any(tls_options)) or (args.kind != "ssh" and any(ssh_options))
            or (args.kind != "change" and args.test_command is not None)
            or (args.kind == "change" and args.connect)):
        parser.error("Use only the options that belong to the selected verification kind.")
    timeout_limit = 1800 if args.kind == "change" else 60
    if not (1 <= args.timeout <= timeout_limit and 1 <= len(args.build.strip()) <= 120
            and 1 <= len(args.reference.strip()) <= 240):
        parser.error(f"Use a 1–{timeout_limit} second timeout and short nonempty build and reference labels.")
    try:
        return verify(args)
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Verification failed: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
