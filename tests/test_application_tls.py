"""Exercise source TLS detection and the score loop on temporary fixtures."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ApplicationTLSTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.target = self.work / "project"
        self.target.mkdir()
        self.output = self.work / "reports"

    def write(self, name, text):
        path = self.target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def run_cli(self, command, *arguments):
        subprocess.run([sys.executable, "-B", str(ROOT / "key-rodeo"), command, "--target",
                        str(self.target), "--output-dir", str(self.output), *arguments],
                       capture_output=True, text=True, check=True)
        report = "findings.json" if command == "scan" else "state.json"
        return json.loads((self.output / report).read_text())

    def test_legacy_protocols_are_detected_only_in_settings(self):
        self.write("server.py", """import ssl as s
from ssl import TLSVersion
a = s.SSLContext(s.PROTOCOL_TLSv1)
b = s.SSLContext(protocol=s.PROTOCOL_TLSv1_1)
c = s.SSLContext(s.PROTOCOL_SSLv23)
a.minimum_version = TLSVersion.TLSv1
a.minimum_version = TLSVersion.TLSv1_2
b = s.SSLContext(s.PROTOCOL_TLS_SERVER)
description = "s.SSLContext(s.PROTOCOL_TLSv1)"
# a.minimum_version = TLSVersion.TLSv1
""")
        self.write("Server.java", """class Server {
    void configure() {
        SSLContext.getInstance("TLSv1.1");
        socket.setEnabledProtocols(
            new String[] {"TLSv1.2", "TLSv1"});
        SSLContext.getInstance("TLSv1.2");
        socket.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.3"});
        // SSLContext.getInstance("TLSv1.1");
        /* socket.setEnabledProtocols(new String[] {"TLSv1"}); */
        String notes = "SSLContext.getInstance(\\"TLSv1.1\\")";
    }
}
""")
        self.write("server.go", """package main
import "crypto/tls"
var before = tls.Config{MinVersion: tls.VersionTLS10}
var other = tls.Config{
    MinVersion: tls.VersionTLS11,
}
var after = tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}
var docs = `tls.Config{MinVersion: tls.VersionTLS10}`
// var example = tls.Config{MinVersion: tls.VersionTLS11}
func negotiated(v uint16) bool { return v == tls.VersionTLS11 }
""")
        self.write("k8s/ingress.yaml", """apiVersion: v1
kind: ConfigMap
data:
  ssl-protocols: "TLSv1 TLSv1.1"
  ssl-ciphers: "HIGH:!aNULL"
---
kind: ConfigMap
data:
  'ssl-protocols': 'TLSv1.2 TLSv1.3'
  # ssl-protocols: "TLSv1.1"
---
kind: Deployment
data:
  ssl-protocols: TLSv1.1
""")
        report = self.run_cli("scan", "--engines", "builtin")
        legacy = {(hit["file"], hit["line"], hit["layer"])
                  for hit in report["findings"] if hit["rule_id"] == "legacy-tls"}
        self.assertEqual(legacy, {("server.py", line, "code") for line in (3, 4, 5, 6)}
                         | {("Server.java", line, "code") for line in (3, 4)}
                         | {("server.go", line, "code") for line in (3, 5)}
                         | {("k8s/ingress.yaml", 4, "config")})

    def test_static_hybrid_upgrade_resolves_findings_with_runtime_evidence_pending(self):
        configs = {
            "server.go": ("package main\nimport \"crypto/tls\"\n"
                          "var cfg = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n"),
            "Server.java": 'class C { void f() { params.setNamedGroups(new String[] {"X25519"}); } }',
            "server.py": 'import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\nc.set_ecdh_curve("X25519")',
        }
        for filename, source in configs.items():
            self.write(filename, source)
        baseline_report = self.run_cli("scan", "--engines", "builtin")
        hits = {hit["id"] for hit in baseline_report["findings"] if hit["rule_id"] == "tls-missing-1.3-hybrid"}
        self.assertEqual(len(hits), len(configs))
        baseline = self.run_cli("score", "--target-score", "100")
        for filename, source in configs.items():
            self.write(filename, source.replace("X25519", "X25519MLKEM768"))
        current_report = self.run_cli("scan", "--engines", "builtin")
        self.assertIn("pqc-kex-configured", current_report["signals"])
        self.assertEqual({target["file"] for target in current_report["verification_targets"]}, set(configs))
        self.assertTrue(all(target["groups"] == ["X25519MLKEM768"]
                            for target in current_report["verification_targets"]))
        current = self.run_cli("score")
        self.assertGreater(current["score_history"][-1]["score"], baseline["score_history"][-1]["score"])
        self.assertTrue(hits.issubset(current["score_history"][-1]["resolved_ids"]))
        self.assertTrue(current["full_remediation_blockers"]["verification"])
        self.assertEqual(current["stop_reason"], "continue")
