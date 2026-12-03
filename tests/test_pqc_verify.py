"""Regression tests for TLS receipts and scan comparison."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".agents/skills/key-rodeo/scripts"))
import pqc_verify
from pqc_common import now
from pqc_report import comparison
from pqc_score import runtime_evidence


class TLSVerificationTests(unittest.TestCase):
    def args(self, temporary):
        return argparse.Namespace(target=str(temporary), output_dir="reports", target_id=None,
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
