"""Regression tests for TLS receipts and scan comparison."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import getpass
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".agents/skills/key-rodeo/scripts"))
import pqc_verify
from pqc_common import now, trusted_executable
from pqc_report import comparison, runtime_rows
from pqc_score import runtime_evidence


class TLSVerificationTests(unittest.TestCase):
    def args(self, temporary):
        return argparse.Namespace(target=str(temporary), output_dir="reports", target_id=None, kind="tls",
                                  connect="127.0.0.1:8443", server_name="key-rodeo.test", ca_file=None,
                                  timeout=1, effective_config_verified=True, effective_config_failed=False,
                                  environment="synthetic",
                                  build="fixture", reference="fixture run")

    def test_endpoint_requires_a_single_tcp_address(self):
        for invalid in ("", "host", "host:0", "host:999999", "http://host:443", "/tmp/socket:443"):
            with self.subTest(invalid=invalid), self.assertRaises(argparse.ArgumentTypeError):
                pqc_verify.endpoint(invalid)
        self.assertEqual(pqc_verify.endpoint("[::1]:443"), "[::1]:443")

    @patch("pqc_verify.subprocess.run")
    def test_handshake_requires_peer_validation_and_extracts_negotiated_group(self, process):
        args = self.args(Path("/tmp"))
        process.return_value = subprocess.CompletedProcess(
            [], 0, "", "Verification: OK\nNegotiated TLS1.3 group: X25519MLKEM768\n")
        self.assertEqual(pqc_verify.observe("openssl", args), ("X25519MLKEM768", True, ""))
        command = process.call_args.args[0]
        self.assertIn("-verify_return_error", command)
        self.assertEqual(command[command.index("-verify_hostname") + 1], args.server_name)
        process.return_value = subprocess.CompletedProcess([], 1, "", "Verification error: hostname mismatch")
        self.assertEqual(pqc_verify.observe("openssl", args),
                         ("", False, "handshake-or-peer-verification-failed"))
        process.side_effect = subprocess.TimeoutExpired(command, args.timeout)
        self.assertEqual(pqc_verify.observe("openssl", args), ("", False, "timeout"))

    def test_receipt_updates_the_current_target_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory).resolve()
            args = self.args(target)
            output = target / args.output_dir
            output.mkdir()
            report = {"target_dir": str(target), "scan_id": "current", "profile": "nist-8547",
                      "scan_timestamp": now()}
            scan = {"scan_id": "current", "score": 100, "resolved_ids": [], "findings_remaining": 0}
            targets = [{"id": "tls1", "kind": "tls", "file": "nginx.conf", "line": 8,
                        "groups": ["X25519MLKEM768"]},
                       {"id": "tls2", "kind": "tls", "file": "nginx.conf", "line": 18,
                        "groups": ["X25519MLKEM768"]}]
            state = dict(report, score_history=[scan], verification_targets=targets)
            (output / "findings.json").write_text(json.dumps(report))
            (output / "state.json").write_text(json.dumps(state))
            receipt_path = output / "receipt.json"
            with patch("pqc_verify.trusted_executable", return_value="/trusted/openssl"), \
                    patch("pqc_verify.subprocess.run", return_value=subprocess.CompletedProcess(
                        [], 0, "OpenSSL 3.5.1", "")), \
                    patch("pqc_verify.observe", return_value=("X25519MLKEM768", True, "")) as observe, \
                    patch("builtins.print"):
                with self.assertRaisesRegex(ValueError, "target-id"):
                    pqc_verify.verify(args)
                observe.assert_not_called()
                args.target_id = "tls1"
                self.assertEqual(pqc_verify.verify(args), 0)
                first_receipt = json.loads(receipt_path.read_text())
                first_observed = first_receipt["checks"][0]["observed_at"]
                args.target_id = "tls2"
                args.effective_config_verified = False
                self.assertEqual(pqc_verify.verify(args), 2)
                receipt = json.loads(receipt_path.read_text())
                self.assertEqual(receipt["scan_id"], "current")
                self.assertEqual(receipt["checks"][0]["observed_at"], first_observed)
                self.assertEqual(receipt["observed_at"], receipt["checks"][1]["observed_at"])
                self.assertEqual([entry["result"] for entry in receipt["checks"]], ["pass", "fail"])
                self.assertEqual(receipt["checks"][1]["failure"], "effective-config-unverified")
                observe.return_value = ("X25519", True, "")
                args.effective_config_verified = True
                self.assertEqual(pqc_verify.verify(args), 2)
                receipt = json.loads(receipt_path.read_text())
                self.assertEqual(receipt["checks"][1]["failure"], "unexpected-or-unreported-group")

                targets[1]["groups"] = []
                (output / "state.json").write_text(json.dumps(state))
                self.assertEqual(pqc_verify.verify(args), 3)
                receipt = json.loads(receipt_path.read_text())
                observation = receipt["checks"][1]
                self.assertEqual(observation["result"], "pending")
                self.assertEqual(observation["group"], "X25519")
                self.assertTrue(observation["peer_authentication"])
                self.assertNotIn("failure", observation)
                imported = runtime_evidence(argparse.Namespace(evidence=str(receipt_path), append_evidence=None),
                                            report, state, targets)
                self.assertEqual(imported["checks"]["tls2"]["result"], "pending")
                self.assertFalse(imported["checks"]["tls2"]["passed"])
                observe.return_value = ("", True, "")
                self.assertEqual(pqc_verify.verify(args), 2)
                targets[1]["groups"] = ["X25519MLKEM768"]
                (output / "state.json").write_text(json.dumps(state))

                def replace_scan(*_):
                    (output / "findings.json").write_text(json.dumps(dict(report, scan_id="new")))
                    return ("X25519MLKEM768", True, "")

                args.effective_config_verified = False
                args.effective_config_failed = True
                observe.reset_mock()
                self.assertEqual(pqc_verify.verify(args), 2)
                observe.assert_not_called()
                receipt = json.loads(receipt_path.read_text())
                self.assertEqual(receipt["checks"][1]["failure"], "effective-config-failed")
                args.effective_config_failed = False
                args.effective_config_verified = True
                observe.side_effect = replace_scan
                with self.assertRaisesRegex(ValueError, "changed during verification"):
                    pqc_verify.verify(args)
                self.assertEqual(json.loads(receipt_path.read_text()), receipt)

    def test_comparison_reports_legacy_history_and_runtime_result(self):
        state = {"score_history": [{"score": 30}, {"score": 90, "resolved_ids": ["PQC-1", "PQC-2"]}],
                 "records": {"PQC-1": {"rule_id": "legacy", "file": "nginx.conf", "line": 4}},
                 "verification_targets": [
                     {"id": "x", "kind": "tls", "file": "nginx.conf", "line": 9},
                     {"id": "y", "kind": "ssh", "file": "sshd_config", "line": 3},
                     {"id": "z", "kind": "tls", "file": "nginx.conf", "line": 21}],
                 "runtime_evidence": {"environment": "staging", "checks": {
                     "x": {"passed": False, "group": "X25519", "peer_authentication": True,
                           "effective_config": False},
                     "z": {"passed": False, "result": "pending", "group": "X25519",
                           "peer_authentication": True, "effective_config": True}}},
                 "full_remediation_blockers": {"coverage": {}, "findings": {"open": 1},
                                               "verification": ["x", "y"]}, "stop_reason": "continue"}
        report = comparison(state)
        self.assertIn("| Findings remaining | — | 1 |", report)
        self.assertIn("| PQC-1 | legacy | nginx.conf:4 |", report)
        self.assertIn("| PQC-2 | Stored record unavailable | — |", report)
        self.assertIn("| pending | X25519 | yes | yes | staging |", report)
        self.assertIn("| fail | X25519 | yes | no | staging |", report)
        self.assertIn("| pending | — | — | — | — |", report)


class OtherVerificationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.target = Path(temporary.name).resolve()
        self.output = self.target / "reports"
        self.output.mkdir()
        self.report = {"target_dir": str(self.target), "scan_id": "current", "profile": "nist-8547",
                       "scan_timestamp": now()}
        self.targets = [{"id": "ssh1", "kind": "ssh", "groups": ["mlkem768x25519-sha256"],
                         "file": "sshd_config", "line": 1},
                        {"id": "app1", "kind": "change", "groups": [], "file": "app.py", "line": 0}]
        self.state = dict(self.report, score_history=[{"scan_id": "current"}], verification_targets=self.targets)
        (self.output / "findings.json").write_text(json.dumps(self.report))
        self.write_state()
        self.receipt = self.output / "receipt.json"
        self.args = argparse.Namespace(target=str(self.target), output_dir=str(self.output), target_id=None,
                                       timeout=5, environment="synthetic", build="fixture", reference="fixture test")

    def write_state(self):
        (self.output / "state.json").write_text(json.dumps(self.state))

    def ssh_args(self):
        self.args.kind = "ssh"
        self.args.connect = "127.0.0.1:2222"
        self.args.ssh_user = getpass.getuser()
        self.args.ssh_context = None
        self.args.sshd_config = self.target / "sshd_config"
        self.args.known_hosts = self.target / "pinned hosts"
        self.args.sshd_config.touch()
        self.args.known_hosts.touch()

    def import_receipt(self):
        args = argparse.Namespace(evidence=str(self.receipt), append_evidence=None)
        return runtime_evidence(args, self.report, self.state, self.targets)["checks"]

    @patch("pqc_verify.trusted_executable", side_effect=lambda name, _: f"/trusted/{name}")
    @patch("pqc_verify.subprocess.run")
    def test_ssh_checks_effective_kex_and_requires_a_verified_host_key(self, process, _tool):
        self.ssh_args()
        group = self.targets[0]["groups"][0]
        config = subprocess.CompletedProcess([], 0, f"kexalgorithms {group},curve25519-sha256\n", "")
        handshake = (f"debug1: kex: algorithm: {group}\n"
                     "debug1: Host '[127.0.0.1]:2222' is known and matches the ED25519 host key.\n"
                     "debug1: SSH2_MSG_NEWKEYS received\nfixture sensitive raw output\n")
        process.side_effect = [config, subprocess.CompletedProcess([], 255, "", handshake)]
        self.assertEqual(pqc_verify.verify(self.args), 0)
        command = process.call_args.args[0]
        self.assertIn("StrictHostKeyChecking=yes", command)
        self.assertIn("PreferredAuthentications=none", command)
        self.assertIn("IdentityAgent=none", command)
        self.assertIn("-nNT", command)
        self.assertEqual(command[-2:], ["--", "127.0.0.1"])
        self.assertNotIn("fixture sensitive raw output", self.receipt.read_text())
        self.assertTrue(self.import_receipt()["ssh1"]["passed"])

        mismatch = subprocess.CompletedProcess([], 0, "kexalgorithms curve25519-sha256\n", "")
        process.side_effect = [mismatch, subprocess.CompletedProcess([], 255, "", handshake)]
        self.assertEqual(pqc_verify.verify(self.args), 2)
        self.assertFalse(self.import_receipt()["ssh1"]["effective_config"])
        partial = handshake.replace("debug1: SSH2_MSG_NEWKEYS received\n", "")
        process.side_effect = [config, subprocess.CompletedProcess([], 255, "", partial)]
        self.assertEqual(pqc_verify.verify(self.args), 2)
        self.assertFalse(self.import_receipt()["ssh1"]["peer_authentication"])

    def test_change_cli_executes_only_the_explicit_test_and_preserves_checks(self):
        self.ssh_args()
        group = self.targets[0]["groups"][0]
        with patch("pqc_verify.observe_ssh", return_value=(group, True, True, "")):
            self.assertEqual(pqc_verify.verify(self.args), 0)
        launcher = Path(__file__).resolve().parents[1] / "key-rodeo"
        invocation = [sys.executable, "-B", str(launcher), "verify", "--kind", "change", "--target",
                      str(self.target), "--output-dir", str(self.output), "--environment", "synthetic",
                      "--build", "fixture", "--reference", "unit test", "--test-command", "python3", "-c"]
        code = f"import os; assert os.getcwd() == {str(self.target)!r}; print('synthetic raw command output')"
        result = subprocess.run([*invocation, code], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("synthetic raw command output", result.stdout + result.stderr + self.receipt.read_text())
        evidence = self.import_receipt()
        self.assertTrue(all(item["passed"] for item in evidence.values()))
        _, app = runtime_rows(dict(self.state, runtime_evidence={"checks": evidence, "environment": "synthetic"}))
        self.assertEqual(app[2:6], ("pass", "—", "—", "—"))
        result = subprocess.run([*invocation, "raise SystemExit(4)"], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 2, result.stderr)
        evidence = self.import_receipt()
        self.assertTrue(evidence["ssh1"]["passed"])
        self.assertEqual(evidence["app1"]["result"], "fail")
        invalid = subprocess.run([*invocation[:-2], ""], capture_output=True, text=True, check=False)
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("requires --test-command EXECUTABLE", invalid.stderr)

    @unittest.skipUnless(os.environ.get("KEY_RODEO_LIVE_SSH") == "1", "opt-in loopback sshd")
    def test_loopback_ssh_positive_and_wrong_pinned_key(self):
        self.ssh_args()
        ssh, sshd = (trusted_executable(name) for name in ("ssh", "sshd"))
        ssh_keygen = shutil.which("ssh-keygen")
        self.assertTrue(ssh and sshd and ssh_keygen)
        capabilities = subprocess.check_output([ssh, "-Q", "kex"], text=True).splitlines()
        hybrid = next(group for group in ("mlkem768x25519-sha256", "sntrup761x25519-sha512",
                                          "sntrup761x25519-sha512@openssh.com") if group in capabilities)
        self.targets[0]["groups"] = [hybrid]
        self.write_state()
        keys = [self.target / name for name in ("hostkey", "wrongkey")]
        for key in keys:
            subprocess.run([ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as server:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(8)
            port = listener.getsockname()[1]
            self.args.connect = f"127.0.0.1:{port}"
            self.args.sshd_config.write_text(f"ListenAddress 127.0.0.1\nPort {port}\nHostKey {keys[0]}\n"
                                            f"KexAlgorithms {hybrid}\nUsePAM no\nPasswordAuthentication no\n")

            def serve():
                connection, _ = listener.accept()
                with connection:
                    return subprocess.run([sshd, "-i", "-e", "-f", str(self.args.sshd_config)],
                                          stdin=connection, stdout=connection, stderr=subprocess.PIPE,
                                          text=True, timeout=8, check=False)

            for key, expected in zip(keys, (0, 2)):
                public = key.with_suffix(".pub").read_text()
                self.args.known_hosts.write_text(f"[127.0.0.1]:{port} {public}")
                session = server.submit(serve)
                observed = pqc_verify.verify(self.args)
                self.assertEqual(observed, expected, session.result().stderr)
                self.assertEqual(self.import_receipt()["ssh1"]["passed"], expected == 0)
