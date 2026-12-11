"""Unit and command-line acceptance tests using disposable local fixtures."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / ".agents/skills/key-rodeo/scripts"
FIXTURE = ROOT / "tests/fixtures/legacy-demo-app"
OPENSSL = shutil.which("openssl")

MODERN_NGINX = """events {}
http {
    server {
        listen 443 ssl;
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve X25519MLKEM768;
        ssl_certificate certs/demo.crt;
        ssl_certificate_key certs/demo.key;
        location / { return 204; }
    }
}
"""
MODERN_SSH = """Port 2222
HostKey /etc/ssh/ssh_host_ed25519_key
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
PasswordAuthentication no
"""


class PQCShieldTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name).resolve()
        self.target = self.work / "fixture"
        shutil.copytree(FIXTURE, self.target)
        self.output = self.work / "reports"

    def invoke(self, script, *args, output=None, env=None, code=0):
        result = subprocess.run([sys.executable, "-B", str(SCRIPTS / script),
                                 "--target", str(self.target), "--output-dir",
                                 str(output or self.output), *args],
                                cwd=ROOT, text=True, capture_output=True, check=False, env=env)
        self.assertEqual(result.returncode, code, result.stderr + result.stdout)
        return result

    def scan(self, *args, output=None, env=None):
        self.invoke("pqc_scan.py", *args, output=output, env=env)
        return self.report("findings.json", output=output)

    def score(self, *args, output=None, code=0, log=False):
        result = self.invoke("pqc_score.py", *args, output=output, code=code)
        if log:
            print("\n" + result.stdout.splitlines()[0])
        return self.report("state.json", output=output)

    def report(self, name, *, output=None):
        return json.loads(((output or self.output) / name).read_text())

    def write(self, path, text):
        file = self.target / path
        file.parent.mkdir(exist_ok=True, parents=True)
        file.write_text(text)

    def modernize(self):
        self.write("nginx.conf", MODERN_NGINX)
        self.write("sshd_config", MODERN_SSH)

    def certificate(self, with_key=False):
        key = self.work / "demo.key"
        cert = self.target / "certs/demo.crt"
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=fixture.invalid", "-days", "3", "-keyout", str(key),
                        "-out", str(cert)], capture_output=True, check=True)
        if with_key:
            shutil.copy(key, self.target / "certs/demo.key")
        return key, cert

    def test_quoted_pgp_marker_is_not_a_private_key(self):
        self.write("marker.py", 'marker = b"-----BEGIN PGP PRIVATE KEY BLOCK-----"\n')
        self.write("sample.asc", "comment\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nfixture\n")
        report = self.scan("--engines", "builtin")
        pgp = [(hit["file"], hit["line"]) for hit in report["findings"] if hit["rule_id"] == "private-key"]
        self.assertEqual(pgp, [("sample.asc", 2)])

    def test_npm_lockfiles_report_resolved_versions_and_dependency_relationship(self):
        self.write("package.json", json.dumps({"dependencies": {"jsonwebtoken": "^8.0.0"}}))
        self.write("packages/worker/package.json",
                   json.dumps({"dependencies": {"jsonwebtoken": "^7.0.0"}}))
        packages = {
            "": {"dependencies": {"jsonwebtoken": "^8.0.0"}},
            "node_modules/wrapper": {"version": "1.0.0"},
            "node_modules/wrapper/node_modules/jsonwebtoken": {"version": "6.0.0"},
            "node_modules/jsonwebtoken": {"version": "8.5.1"},
            "packages/worker": {"dependencies": {"jsonwebtoken": "^7.0.0"}},
            "packages/worker/node_modules/jsonwebtoken": {"version": "7.1.0"},
            "node_modules/worker": {"link": True, "resolved": "packages/worker"},
            "node_modules/unknown": {},
        }
        for version in (2, 3):
            with self.subTest(lockfile_version=version):
                self.write("package-lock.json", json.dumps(
                    {"lockfileVersion": version, "packages": packages}, indent=2))
                report = self.scan("--engines", "builtin")
                dependencies = [hit for hit in report["findings"]
                                if hit["rule_id"] == "legacy-crypto-dependency"]
                self.assertEqual(len(dependencies), 3)
                self.assertTrue(all(hit["file"] == "package-lock.json" and hit["line"] > 1
                                    for hit in dependencies))
                self.assertEqual({hit["dependency"]["version"]: hit["dependency"]["relationship"]
                                  for hit in dependencies},
                                 {"8.5.1": "direct", "7.1.0": "direct", "6.0.0": "transitive"})
                self.assertTrue(any("2 npm lockfile or package entries" in note
                                    for note in report["notes"]))
        self.write("package-lock.json", "{invalid")
        report = self.scan("--engines", "builtin")
        self.assertTrue(any("package-lock.json:" in note for note in report["notes"]))
        self.assertTrue(any(hit["file"] == "package.json" and hit["rule_id"] == "legacy-crypto-dependency"
                            for hit in report["findings"]))

    def test_npm_scan_without_legacy_dependency_rule(self):
        skill = self.work / "skill"
        shutil.copytree(SCRIPTS.parent, skill)
        rules = skill / "resources/pqc-patterns.json"
        catalog = json.loads(rules.read_text())
        catalog["rules"] = [rule for rule in catalog["rules"]
                            if rule["rule_id"] != "legacy-crypto-dependency"]
        rules.write_text(json.dumps(catalog))
        self.write("package-lock.json", json.dumps({
            "lockfileVersion": 3,
            "packages": {"node_modules/jsonwebtoken": {"version": "8.5.1"}},
        }))
        self.invoke(skill / "scripts/pqc_scan.py", "--engines", "builtin")
        report = self.report("findings.json")
        self.assertGreater(report["coverage"]["dependency"], 0)
        self.assertFalse(any(hit["rule_id"] == "legacy-crypto-dependency"
                             for hit in report["findings"]))

    def test_workflow_signal_recognizes_action_and_gate_invocations(self):
        cases = (
            ('- uses: altaidevorg/key-rodeo/.github/actions/pqc-gate@v0.2.1', True),
            ('- uses: altaidevorg/key-rodeo@v0.3.1', True),
            ('- run: ./key-rodeo score --target . --gate', True),
            ('- run: |\n    python3 scripts/pqc_score.py --gate', True),
            ('# - uses: altaidevorg/key-rodeo/.github/actions/pqc-gate@v0.2.1', False),
            ('- run: echo "./key-rodeo score --gate"', False),
            ('- run: ./key-rodeo score --gate-disabled', False),
        )
        for workflow, detected in cases:
            with self.subTest(workflow=workflow):
                source = "jobs:\n  inventory:\n    steps:\n"
                source += "\n".join("      " + line for line in workflow.splitlines())
                self.write(".github/workflows/pqc.yml", source + "\n")
                report = self.scan("--engines", "builtin")
                self.assertEqual("ci-gate-configured" in report["signals"], detected)

    def test_sarif_tracks_current_findings_and_preserves_identity_after_line_shift(self):
        name = "feature code/legacy#digest.py"
        self.write(name, (self.target / "app.py").read_text())
        locations = []
        fingerprints = []
        for source in ("", "# Shift the finding without changing its context.\n"):
            if source:
                file = self.target / name
                file.write_text(source + file.read_text())
            self.scan("--engines", "builtin")
            self.score("--sarif", "--gate", code=2)
            result = self.report("results.sarif")
            self.assertEqual(result["version"], "2.1.0")
            run = result["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "Key Rodeo")
            self.assertEqual(len({rule["id"] for rule in run["tool"]["driver"]["rules"]}),
                             len(run["tool"]["driver"]["rules"]))
            uri = "feature%20code/legacy%23digest.py"
            finding = next(item for item in run["results"] if item["ruleId"] == "weak-md5" and
                           item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == uri)
            location = finding["locations"][0]["physicalLocation"]
            self.assertEqual(set(location["artifactLocation"]), {"uri"})
            self.assertEqual(finding["level"], "error")
            self.assertNotIn("hashlib", json.dumps(finding))
            locations.append(location["region"]["startLine"])
            fingerprints.append(finding["partialFingerprints"])
        self.assertEqual(locations, [9, 10])
        self.assertEqual(fingerprints[0], fingerprints[1])

    def test_report_compares_reviewed_baseline_without_replaying_exceptions(self):
        self.scan("--engines", "builtin")
        initial = self.score()
        baseline = self.work / "baseline.json"
        shutil.copyfile(self.output / "state.json", baseline)
        after = self.work / "after"
        self.modernize()
        self.scan("--engines", "builtin", output=after)
        self.score(output=after)
        saved_state = (after / "state.json").read_bytes()
        report = self.invoke("pqc_report.py", "--baseline", str(baseline), output=after).stdout
        self.assertIn("| Metric | Reviewed baseline | After |", report)
        self.assertIn(f"| Readiness score | {initial['score_history'][0]['score']} |", report)
        self.assertIn("| tls-rsa-key-transport |", report)
        self.assertEqual((after / "state.json").read_bytes(), saved_state)

        (self.target / "uncovered.py").symlink_to(self.target / "app.py")
        self.scan("--engines", "builtin", output=after)
        self.score(output=after)
        incomplete = self.invoke("pqc_report.py", "--baseline", str(baseline), output=after).stdout
        self.assertIn("Coverage gaps prevent confirming closures", incomplete)
        self.assertNotIn("| tls-rsa-key-transport |", incomplete)

    def test_baseline_closure_uses_same_application_check_and_persists_it(self):
        shutil.rmtree(self.target)
        self.target.mkdir()
        self.write("app.py", "import hashlib\nresult = hashlib.md5(data)\n")
        self.scan("--engines", "builtin")
        initial = self.score()
        baseline = self.work / "baseline.json"
        shutil.copyfile(self.output / "state.json", baseline)

        self.write("app.py", "import hashlib\nresult = hashlib.sha256(data)\n")
        self.scan("--engines", "builtin")
        local = self.score()
        head = self.work / "head"
        self.scan("--engines", "builtin", output=head)
        pr = self.score("--gate", "--baseline", str(baseline), output=head)
        self.assertEqual(pr["verification_targets"], local["verification_targets"])
        self.assertEqual(len(pr["verification_targets"]), 1)
        identity = pr["verification_targets"][0]["id"]
        self.assertEqual(pr["full_remediation_blockers"]["verification"], [identity])
        self.assertIsNone(pr["runtime_evidence"])
        self.assertTrue(set(initial["records"]).isdisjoint(pr["records"]))

        failed = self.score("--require-closure", output=head, code=3)
        self.assertEqual(failed["verification_targets"], pr["verification_targets"])
        summary = self.invoke("pqc_report.py", "--baseline", str(baseline), output=head).stdout
        self.assertIn("| weak-md5 | app.py:2 | pending |", summary)
        receipt = head / "receipt.json"
        self.invoke("pqc_verify.py", "--kind", "change", "--target-id", identity,
                    "--environment", "local", "--build", "fixture", "--reference", "syntax check",
                    "--test-command", "python3", "-B", "-c",
                    "import ast; ast.parse(open('app.py').read())", output=head)
        closed = self.score("--require-closure", "--append-evidence", str(receipt), output=head)
        self.assertEqual(closed["full_remediation_blockers"]["verification"], [])
        summary = self.invoke("pqc_report.py", "--baseline", str(baseline), output=head).stdout
        self.assertIn("| weak-md5 | app.py:2 | passed |", summary)
        self.scan("--engines", "builtin", output=head)
        self.score("--baseline", str(baseline), "--append-evidence", str(receipt), output=head, code=1)
        self.score("--require-closure", output=head, code=3)

    def test_closure_gate_blocks_tls_and_incomplete_artifact_coverage(self):
        shutil.rmtree(self.target)
        self.target.mkdir()
        self.scan("--engines", "builtin")
        self.score("--gate", "--require-closure", code=1)
        self.write("nginx.conf", MODERN_NGINX)
        self.scan("--engines", "builtin")
        pending = self.score("--gate", "--target-score", "100")
        self.assertEqual(pending["score_history"][-1]["score"], 100)
        self.score("--gate", "--require-closure", code=3)

        (self.target / "nginx.conf").unlink()
        self.write("unparsed.der", "Not a DER certificate")
        self.scan("--engines", "builtin")
        opaque = self.score("--gate", "--target-score", "85")
        self.assertEqual(opaque["stop_reason"], "continue")
        self.assertEqual(opaque["full_remediation_blockers"]["coverage"]["unparsed_artifacts"], 1)
        self.score("--require-closure", code=3)
        self.write("app.py", "import hashlib\nresult = hashlib.md5(data)\n")
        self.scan("--engines", "builtin")
        self.score("--gate", "--require-closure", code=2)


    def test_resume_keeps_scans_read_only_and_prioritizes_non_fixture_candidates(self):
        self.write("a/tests/fixtures/legacy.py", (self.target / "app.py").read_text())
        report = self.scan("--engines", "builtin")
        result = self.invoke("pqc_score.py")
        candidate = next(line for line in result.stdout.splitlines() if line.startswith("Suggested next finding"))
        self.assertIn(" | app.py:9 | deployment context unverified", candidate)
        state = self.report("state.json")
        files = {path.name: path.read_bytes() for path in self.output.iterdir()}

        brief = self.invoke("pqc_report.py", "--resume").stdout
        self.assertIn(report["scan_id"], brief)
        self.assertIn("Candidate to review:", brief)
        self.assertIn("app.py:9", brief)
        self.assertIn("requesting patch approval", brief)
        self.assertTrue(all(target["id"] in brief for target in state["verification_targets"]))
        self.assertEqual({path.name: path.read_bytes() for path in self.output.iterdir()}, files)
        self.invoke("pqc_score.py", "--gate", code=2)

        self.scan("--engines", "builtin")
        stale = self.invoke("pqc_report.py", "--resume", code=1)
        self.assertIn("Score the current scan", stale.stderr)
        self.assertNotIn("Candidate to review", stale.stdout)

    def test_resume_labels_test_only_candidates_and_shows_prior_approval_scope(self):
        self.write("examples/legacy.py", (self.target / "app.py").read_text())
        for name in ("app.py", "nginx.conf", "sshd_config", "package.json", "Dockerfile"):
            (self.target / name).unlink()
        report = self.scan("--engines", "builtin")
        self.score("--target-score", "100")
        hit = next(hit for hit in report["findings"] if hit["rule_id"] == "weak-md5")
        before = self.invoke("pqc_report.py", "--resume").stdout
        self.assertIn("examples/legacy.py:9 · test/example path", before)
        self.score("--approve", hit["id"])
        after = self.invoke("pqc_report.py", "--resume").stdout
        self.assertIn("exact intended patch still matches the recorded approval", after)

    @unittest.skipUnless(shutil.which("git"), "Git required for patch applicability")
    def test_resume_verifies_the_exact_approved_patch_without_writing_files(self):
        shutil.rmtree(self.target)
        self.target.mkdir()
        source = "import hashlib\nresult = hashlib.md5(data)\n"
        self.write("app.py", source)
        report = self.scan("--engines", "builtin")
        hit = next(hit for hit in report["findings"] if hit["rule_id"] == "weak-md5")
        self.score("--target-score", "100")
        patch = self.work / "approved.patch"
        text = ("diff --git a/app.py b/app.py\n"
                "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n"
                " import hashlib\n-result = hashlib.md5(data)\n"
                "+result = hashlib.sha256(data)\n")
        patch.write_text(text)
        approved = self.score("--approve", hit["id"], "--patch-file", str(patch))
        self.assertEqual(approved["records"][hit["id"]]["decision"]["patch"],
                         {"sha256": sha256(patch.read_bytes()).hexdigest(), "paths": ["app.py"]})
        snapshot = (self.output / "state.json").read_bytes()
        self.assertNotIn(text.encode(), snapshot)

        def resume():
            return self.invoke("pqc_report.py", "--resume", "--patch-file", str(patch)).stdout

        self.write("unrelated.txt", "New unrelated content")
        self.assertIn("Patch matches the recorded approval and applies", resume())
        self.assertEqual((self.target / "app.py").read_text(), source)
        patch.write_text(text.replace("sha256", "sha384"))
        self.assertIn("Patch changed since approval", resume())
        patch.write_text(text)
        self.write("app.py", source.replace("md5", "sha512"))
        self.assertIn("Approved patch no longer applies", resume())
        self.assertEqual((self.output / "state.json").read_bytes(), snapshot)

    def test_builtin_inventory_with_no_external_executables(self):
        report = self.scan("--engines", "auto", env=dict(os.environ, PATH=str(self.work)))
        self.assertEqual(report["engines_used"], ["builtin-python"])
        self.assertEqual({item["severity"] for item in report["findings"]}, {"P0", "P1", "P2", "P3"})
        self.assertEqual(report["coverage"]["code"], 1)
        self.assertEqual(report["coverage"]["dependency"], 2)
        self.assertTrue(all(item["snippet"] == "[redacted]" for item in report["findings"]))

    def test_abbreviated_inline_pem_example_preserves_private_key_detection(self):
        label = "RSA PRIVATE KEY"
        header, footer = f"-----BEGIN {label}-----", f"-----END {label}-----"
        placeholder = r"\nMIIBOgIBAAJBAK...\nabcd1234\n"
        self.write("redaction_example.rs", f'let pem = "{header}{placeholder}{footer}";\n')
        self.write("possible_key.rs", f'let pem = "{header}\\n{"M" * 96}\\n{footer}";\n')
        self.write("possible.key", f"{header}\nMIIBOgIBAAJBAK...\nabcd1234\n{footer}\n")
        report = self.scan("--engines", "builtin")
        self.assertEqual({hit["file"] for hit in report["findings"] if hit["rule_id"] == "private-key"},
                         {"possible_key.rs", "possible.key"})

    @unittest.skipUnless(OPENSSL, "OpenSSL CLI required for certificate fixtures")
    def test_pem_key_redaction_certificate_metadata_and_cbom_schema(self):
        key, _ = self.certificate(with_key=True)
        report = self.scan("--engines", "builtin")
        self.assertTrue(any(hit["rule_id"] == "private-key" for hit in report["findings"]))
        cert = next(asset for asset in report["assets"] if asset["asset_type"] == "certificate")
        self.assertEqual((cert["algorithm"], cert["bits"]), ("RSA", 2048))
        self.assertEqual(len(cert["public_fingerprint"]), 64)
        self.assertTrue(cert["expires_at"].endswith("Z"))
        self.score()
        cbom = self.report("cbom.json")
        self.assertEqual((cbom["bomFormat"], cbom["specVersion"]), ("CycloneDX", "1.6"))
        refs = {component["bom-ref"] for component in cbom["components"]}
        self.assertEqual(len(refs), len(cbom["components"]))
        self.assertTrue(all(item["type"] == "cryptographic-asset" for item in cbom["components"]))
        self.assertIn("certificate", {item["cryptoProperties"]["assetType"] for item in cbom["components"]})
        self.assertIn("related-crypto-material",
                      {item["cryptoProperties"]["assetType"] for item in cbom["components"]})
        for path in self.output.glob("*.json"):
            content = path.read_text()
            self.assertNotIn(key.read_text().splitlines()[1], content)
            self.assertNotIn("BEGIN PRIVATE KEY", content)
        schema_dir = os.environ.get("PQC_CYCLONEDX_SCHEMA_DIR")
        if schema_dir:
            from jsonschema import Draft7Validator, FormatChecker
            from referencing import Registry, Resource
            folder = Path(schema_dir)
            documents = [json.loads(path.read_text()) for path in folder.glob("*.schema.json")]
            registry = Registry().with_resources((item["$id"], Resource.from_contents(item))
                                                  for item in documents)
            schema = json.loads((folder / "bom-1.6.schema.json").read_text())
            Draft7Validator(schema, registry=registry, format_checker=FormatChecker()).validate(cbom)

    @unittest.skipUnless(OPENSSL, "OpenSSL CLI required for certificate fixtures")
    def test_password_protected_pkcs12_only_exports_public_inventory(self):
        key, cert = self.certificate()
        env = dict(os.environ, FIXTURE_STORE_PASSWORD="local-synthetic-passphrase")
        store = self.target / "certs/demo.p12"
        subprocess.run([OPENSSL, "pkcs12", "-export", "-in", str(cert), "-inkey", str(key),
                        "-out", str(store), "-passout", "env:FIXTURE_STORE_PASSWORD"],
                       env=env, capture_output=True, check=True)
        report = self.scan("--engines", "builtin", "--keystore-password-env",
                           "FIXTURE_STORE_PASSWORD", env=env)
        matches = [item for item in report["assets"] if item["file"] == "certs/demo.p12"]
        self.assertEqual([hit["asset_type"] for hit in matches], ["certificate"])
        self.assertNotIn(env["FIXTURE_STORE_PASSWORD"], json.dumps(report))

    def test_profiles_differ_for_hybrid(self):
        self.modernize()
        commercial = self.scan("--engines", "builtin")
        strict = self.scan("--profile", "cnsa2", "--engines", "builtin", output=self.work / "strict")
        self.assertIn("pqc-kex-configured", commercial["signals"])
        self.assertNotIn("pqc-kex-configured", strict["signals"])
        self.assertNotIn("cnsa-kex-selection", {item["rule_id"] for item in commercial["findings"]})
        rejected = {item["file"] for item in strict["findings"] if item["rule_id"] == "cnsa-kex-selection"}
        self.assertEqual(rejected, {"nginx.conf", "sshd_config"})

    def test_strict_cipher_and_short_rsa_are_contextual(self):
        self.write("app.py", "aes = AESGCM.generate_key(key_size=128)\n"
                             "key = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n")
        self.write("nginx.conf", "ssl_protocols TLSv1.3;\nssl_ecdh_curve MLKEM1024;\n"
                                 "ssl_conf_command Ciphersuites TLS_CHACHA20_POLY1305_SHA256;\n")
        commercial = self.scan("--engines", "builtin")
        strict = self.scan("--engines", "builtin", "--profile", "cnsa2", output=self.work / "strict")
        self.assertEqual([hit["line"] for hit in commercial["findings"] if
                          hit["rule_id"] == "short-rsa-key"], [2])
        self.assertNotIn("cnsa-configured-cipher", {hit["rule_id"] for hit in commercial["findings"]})
        self.assertIn("cnsa-configured-cipher", {hit["rule_id"] for hit in strict["findings"]})

    @unittest.skipUnless(OPENSSL, "OpenSSL CLI required for the two-round certificate fixture")
    def test_two_round_transport_remediation(self):
        self.certificate()
        first = self.scan("--engines", "builtin")
        start = self.score(log=True)
        self.modernize()
        second = self.scan("--engines", "builtin")
        finish = self.score(log=True)
        self.assertEqual(finish["iteration"], 2)
        self.assertEqual(len(finish["score_history"]), 2)
        self.assertGreater(finish["score_history"][-1]["delta"], 0)
        self.assertEqual(finish["score_history"][-1]["score"], 56)
        breakdown = finish["score_breakdown"]
        self.assertEqual((breakdown["penalty_points"], breakdown["bonus_points"]), (49, 5))
        self.assertEqual(breakdown["deductions_by_rule"], {
            "weak-md5": 15, "weak-sha1": 15, "classical-certificate": 5,
            "classical-jwt-signature": 5, "rsa-key-generation": 5,
            "legacy-crypto-dependency": 2, "legacy-tls-runtime": 2,
        })
        self.assertLess(len(second["findings"]), len(first["findings"]))
        self.assertTrue(any(hit["rule_id"] == "tls-rsa-key-transport" and hit["status"] == "resolved"
                            for hit in finish["records"].values()))
        self.assertEqual(self.score()["score_history"], finish["score_history"])
        self.assertEqual(start["iteration"], 1)

    def test_score_cap_exposes_remaining_finding(self):
        for name in ("nginx.conf", "sshd_config", "app.py", "Dockerfile"):
            (self.target / name).unlink()
        self.write("sshd_config", "KexAlgorithms mlkem768nistp256-sha256,mlkem1024nistp384-sha384\n")
        report = self.scan("--engines", "builtin")
        self.assertIn("pqc-kex-configured", report["signals"])
        state = self.score("--target-score", "100")
        self.assertEqual(state["score_history"][-1]["score"], 99)
        self.assertEqual(state["stop_reason"], "continue")
        self.assertEqual(state["score_breakdown"]["findings_by_unresolved_status"], {"open": 1})
        self.assertEqual(state["score_breakdown"]["deductions_by_rule"], {"legacy-crypto-dependency": 2})
        identifier = next(iter(state["records"]))
        deferred = self.score("--defer", identifier, "--reason", "Fixture migration pending")
        self.assertEqual(deferred["target_score"], 100)
        self.assertEqual(deferred["stop_reason"], "continue")
        self.assertEqual(deferred["full_remediation_blockers"]["findings"], {"deferred": 1})
        self.write("package.json", '{"dependencies": {"jose": "^6.2.0"}}\n')
        report = self.scan("--engines", "builtin")
        upgraded = self.score()
        self.assertEqual(upgraded["score_history"][-1]["score"], 100)
        self.assertEqual(upgraded["stop_reason"], "continue")
        self.assertEqual(upgraded["score_breakdown"]["findings_by_unresolved_status"], {})
        self.assertEqual({item["kind"] for item in upgraded["verification_targets"]}, {"ssh", "change"})
        evidence = self.work / "evidence.json"
        checks = [{"id": item["id"], "result": "pass", "build": "test fixture",
                   "reference": "synthetic evidence input for scorer unit test",
                   "effective_config": True, "peer_authentication": True,
                   "group": item["groups"][0] if item["groups"] else ""}
                  for item in upgraded["verification_targets"]]
        receipt = {"scan_id": report["scan_id"], "observed_at": report["scan_timestamp"],
                   "environment": "synthetic", "checks": checks}
        evidence.write_text(json.dumps(dict(receipt, checks=[
            dict(item, peer_authentication=False) for item in checks])))
        self.assertEqual(self.score("--evidence", str(evidence))["stop_reason"], "continue")
        evidence.write_text(json.dumps(receipt))
        complete = self.score("--evidence", str(evidence))
        self.assertEqual(complete["stop_reason"], "target-reached")
        self.assertEqual(complete["full_remediation_blockers"],
                         {"findings": {}, "coverage": {}, "verification": []})
        self.scan("--engines", "builtin")
        self.assertEqual(self.score()["stop_reason"], "continue")
        self.invoke("pqc_score.py", "--evidence", str(evidence), code=1)

    def test_append_evidence_preserves_other_targets_and_rejects_stale_updates(self):
        for name in ("sshd_config", "app.py", "Dockerfile"):
            (self.target / name).unlink()
        self.write("nginx.conf", MODERN_NGINX)
        self.scan("--engines", "builtin")
        self.score("--target-score", "100")
        self.write("package.json", '{"dependencies": {"jose": "^6.2.0"}}\n')
        report = self.scan("--engines", "builtin")
        start = datetime.now(timezone.utc) - timedelta(minutes=1)

        def stamp(seconds):
            return (start + timedelta(seconds=seconds)).isoformat()

        report["scan_timestamp"] = stamp(0)
        (self.output / "findings.json").write_text(json.dumps(report))
        updated = self.score()
        targets = {target["kind"]: target["id"] for target in updated["verification_targets"]}
        self.assertEqual(set(targets), {"tls", "change"})
        tls_id = targets["tls"]
        change_id = targets["change"]
        tls = {"id": tls_id, "build": "TLS fixture", "reference": "handshake",
               "result": "pass", "group": "X25519MLKEM768", "peer_authentication": True,
               "effective_config": True}
        app = {"id": change_id, "build": "application fixture", "reference": "application tests",
               "result": "pass", "observed_at": stamp(2)}
        receipt = self.work / "evidence.json"

        def write_receipt(checks, seconds, environment="synthetic"):
            receipt.write_text(json.dumps({"scan_id": report["scan_id"], "observed_at": stamp(seconds),
                                           "environment": environment, "checks": checks}))

        state_path = self.output / "state.json"
        write_receipt([tls], 4)
        legacy = self.score("--evidence", str(receipt))
        legacy["runtime_evidence"]["checks"][tls_id].pop("observed_at")
        state_path.write_text(json.dumps(legacy))

        write_receipt([app], 3)
        complete = self.score("--append-evidence", str(receipt))
        self.assertEqual(complete["stop_reason"], "target-reached")
        evidence = complete["runtime_evidence"]
        self.assertEqual(evidence["observed_at"], stamp(4))
        self.assertEqual(evidence["checks"][tls_id]["observed_at"], stamp(4))
        self.assertEqual(evidence["checks"][change_id]["observed_at"], stamp(2))
        self.assertEqual(self.score("--append-evidence", str(receipt)), complete)

        unchanged = state_path.read_bytes()
        for checks, seconds, environment, message in (
            ([dict(app, observed_at=stamp(5)), dict(tls, observed_at=stamp(3))], 6,
             "synthetic", "older than the stored observation"),
            ([dict(tls, observed_at=stamp(7))], 6, "synthetic", "between the scan and its receipt"),
            ([tls], 6, "staging", "same environment"),
        ):
            with self.subTest(message=message):
                write_receipt(checks, seconds, environment)
                failed = self.invoke("pqc_score.py", "--append-evidence", str(receipt), code=1)
                self.assertIn(message, failed.stderr)
                self.assertEqual(state_path.read_bytes(), unchanged)

        write_receipt([dict(tls, result="fail")], 4)
        failed = self.score("--append-evidence", str(receipt))
        self.assertEqual(failed["stop_reason"], "continue")
        self.assertEqual(failed["full_remediation_blockers"]["verification"], [tls_id])
        self.assertTrue(failed["runtime_evidence"]["checks"][change_id]["passed"])
        brief = self.invoke("pqc_report.py", "--resume").stdout
        self.assertIn(f"{tls_id} (tls, fail)", brief)
        self.assertIn("Review the failed check first", brief)

        write_receipt([dict(tls, observed_at=stamp(4)), dict(app, observed_at=stamp(5))], 5)
        still_failed = self.score("--append-evidence", str(receipt))
        self.assertEqual(still_failed["runtime_evidence"]["checks"][tls_id],
                         failed["runtime_evidence"]["checks"][tls_id])
        self.assertEqual(still_failed["runtime_evidence"]["checks"][change_id]["observed_at"], stamp(5))
        self.assertEqual(still_failed["full_remediation_blockers"]["verification"], [tls_id])

        write_receipt([tls], 5)
        recovered = self.score("--append-evidence", str(receipt))
        self.assertEqual(recovered["stop_reason"], "target-reached")
        write_receipt([dict(tls, result="fail")], 6)
        failed_again = self.score("--append-evidence", str(receipt))
        self.assertEqual(failed_again["full_remediation_blockers"]["verification"], [tls_id])
        self.assertEqual(failed_again["runtime_evidence"]["checks"][tls_id]["observed_at"], stamp(6))
        write_receipt([tls], 5)
        self.invoke("pqc_score.py", "--evidence", str(receipt), "--append-evidence", str(receipt), code=2)
        replacement = self.score("--evidence", str(receipt))
        self.assertEqual(set(replacement["runtime_evidence"]["checks"]), {tls_id})
        self.assertEqual(replacement["full_remediation_blockers"]["verification"], [change_id])
        self.scan("--engines", "builtin")
        self.assertIsNone(self.score()["runtime_evidence"])
        stale = self.invoke("pqc_score.py", "--append-evidence", str(receipt), code=1)
        self.assertIn("current scan_id", stale.stderr)

    def test_full_remediation_reports_unparsed_artifact_and_empty_target(self):
        for name in ("nginx.conf", "sshd_config", "app.py", "Dockerfile", "package.json"):
            (self.target / name).unlink()
        self.scan("--engines", "builtin")
        empty = self.score("--target-score", "100")
        self.assertEqual(empty["full_remediation_blockers"]["coverage"], {"no_eligible_files": True})
        self.assertEqual(empty["stop_reason"], "continue")
        self.write("certs/unparsed.crt", "fixture metadata unavailable")
        self.write("sshd_config", "KexAlgorithms mlkem768x25519-sha256\n")
        self.scan("--engines", "builtin")
        opaque = self.score()
        self.assertEqual(opaque["score_history"][-1]["score"], 99)
        self.assertEqual(opaque["full_remediation_blockers"]["coverage"], {"unparsed_artifacts": 1})
        self.assertEqual(opaque["stop_reason"], "continue")

    def test_decisions_survive_line_shift_and_without_rescan(self):
        self.scan("--engines", "builtin")
        state = self.score("--max-iterations", "1")
        self.assertEqual(state["stop_reason"], "iteration-limit")
        item = next(item for item in state["records"].values() if item["rule_id"] == "ssh-rsa")
        identifier = item["id"]
        self.score("--approve", identifier)
        self.score("--defer", identifier, "--reason", "Canary scheduled")
        self.score("--contain", identifier, "--reason", "Backend ACL verified", "--owner", "Platform",
                   "--due", "2030-01-01")
        ssh = self.target / "sshd_config"
        ssh.write_text("# unrelated line\n" + ssh.read_text())
        self.scan("--engines", "builtin")
        final = self.score()
        self.assertEqual(final["iteration"], 2)
        self.assertEqual(final["records"][identifier]["status"], "contained")
        self.assertIn("Backend ACL verified", (self.output / "POAM.md").read_text())
        self.assertEqual(self.score("--reopen", identifier)["records"][identifier]["status"], "open")

    def test_gate_and_baseline(self):
        self.scan("--engines", "builtin")
        self.score("--gate", code=2)
        baseline = self.work / "baseline.json"
        shutil.copy(self.output / "state.json", baseline)
        self.score("--gate", "--baseline", str(baseline))
        self.write("new.py", 'hashlib.md5(b"new fixture")\n')
        self.scan("--engines", "builtin")
        self.score("--gate", "--baseline", str(baseline), code=2)

    def test_containment_does_not_transfer_between_findings_or_ambiguous_twins(self):
        first = "hashlib.md5(first_record)\n"
        second = "hashlib.md5(second_record)\n"
        for before, after in ((first + second, second), (first + first, first)):
            with self.subTest(duplicate=before == first + first):
                self.write("app.py", before)
                self.scan("--engines", "builtin")
                records = self.score()["records"]
                first_id = next(hit["id"] for hit in records.values() if hit["rule_id"] == "weak-md5"
                                and hit["line"] == 1 and hit["status"] == "open")
                self.score("--contain", first_id, "--reason", "Synthetic review", "--owner", "QA",
                           "--due", "2099-01-01")
                self.write("app.py", after)
                self.scan("--engines", "builtin")
                active = [hit for hit in self.score()["records"].values()
                          if hit["rule_id"] == "weak-md5" and hit["status"] != "resolved"]
                self.assertEqual([item["status"] for item in active], ["open"])

    def test_ssh_names_and_first_active_directive(self):
        self.write("sshd_config", "KexAlgorithms MLKEM1024\n")
        strict = self.scan("--engines", "builtin", "--profile", "cnsa2", output=self.work / "strict")
        self.assertIn("ssh-invalid-kex", {hit["rule_id"] for hit in strict["findings"]})
        self.assertFalse(any(target["kind"] == "ssh" and target["groups"]
                             for target in strict["verification_targets"]))
        self.write("sshd_config", "KexAlgorithms curve25519-sha256\n"
                                 "KexAlgorithms mlkem768x25519-sha256\n")
        self.write("nginx.conf", "")
        report = self.scan("--engines", "builtin")
        self.assertIn("ssh-missing-pqc-kex", {hit["rule_id"] for hit in report["findings"]})
        self.assertNotIn("pqc-kex-configured", report["signals"])
        self.write("sshd_config", "KexAlgorithms mlkem768x25519-sha256,diffie-hellman-group1-sha1\n")
        report = self.scan("--engines", "builtin")
        self.assertIn("ssh-weak-kex", {hit["rule_id"] for hit in report["findings"]})

    def test_proxy_profiles_and_weak_cipher_context(self):
        self.write("haproxy.cfg", "global\n    ssl-default-bind-options ssl-min-ver TLSv1.3\n"
                                 "    ssl-default-bind-curves X25519MLKEM768\n")
        self.write("envoy.yaml", "common_tls_context:\n  tls_params:\n"
                                 "    tls_minimum_protocol_version: TLSv1_3\n"
                                 "    ecdh_curves:\n      - X25519MLKEM768\n")
        self.write("general.yaml", "minimum: 1\nmax_version: 2\nGroups: unrelated\ncurves: unrelated\n")
        self.write("crypto.c", "EVP_rc4(); /* ML-DSA-87 */\nEVP_des_ede3_cbc();\n")
        self.write("data.py", "des.append(item)  # ML-DSA-65\n")
        report = self.scan("--engines", "builtin")
        self.assertFalse(any(hit["file"] in {"haproxy.cfg", "envoy.yaml", "general.yaml", "data.py"}
                             for hit in report["findings"]))
        self.assertNotIn("signature-transition", report["signals"])
        self.assertEqual([hit["line"] for hit in report["findings"]
                          if hit["file"] == "crypto.c" and hit["rule_id"] == "weak-cipher"], [1, 2])

    def test_lost_coverage_keeps_a_prior_risk_unverified(self):
        self.scan("--engines", "builtin")
        self.score()
        self.write("app.py", " " * (2 * 1024 * 1024 + 1))
        report = self.scan("--engines", "builtin")
        self.assertEqual(report["coverage"]["oversized"], 1)
        state = self.score("--gate", code=1)
        self.assertTrue(any(hit["file"] == "app.py" and hit["status"] == "unverified"
                            for hit in state["records"].values()))

    def test_report_directory_requires_normal_paths_and_symlink_files_are_coverage_gaps(self):
        self.scan("--engines", "builtin")
        self.score()
        directory = self.work / "reports-alias"
        directory.symlink_to(self.output, target_is_directory=True)
        self.invoke("pqc_scan.py", "--engines", "builtin", output=directory / "nested", code=1)
        app = self.target / "app.py"
        saved = self.work / "fixture.py"
        app.rename(saved)
        app.symlink_to(saved)
        self.scan("--engines", "builtin")
        state = self.score("--gate", code=1)
        self.assertEqual(state["full_remediation_blockers"]["coverage"]["symlink_files"], 1)
        self.assertTrue(any(hit["file"] == "app.py" and hit["status"] == "unverified"
                            for hit in state["records"].values()))

    @unittest.skipUnless(OPENSSL, "OpenSSL CLI required for certificate bundle")
    def test_certificate_bundle_has_separate_findings(self):
        _, cert = self.certificate()
        first = cert.read_bytes()
        _, cert = self.certificate()
        cert.write_bytes(first + cert.read_bytes())
        report = self.scan("--engines", "builtin")
        certs = [hit for hit in report["findings"] if hit["rule_id"] == "classical-certificate"]
        self.assertEqual(len(certs), 2)
        self.assertEqual(len({hit["id"] for hit in certs}), 2)

    def test_gate_baseline_accepts_current_reviewed_containment(self):
        self.scan("--engines", "builtin")
        state = self.score()
        risk = next(hit for hit in state["records"].values() if hit["rule_id"] == "weak-md5")
        self.score("--contain", risk["id"], "--reason", "Fixture scope verified", "--owner", "QA",
                   "--due", "2099-01-01")
        baseline = self.work / "baseline.json"
        shutil.copy(self.output / "state.json", baseline)
        fresh = self.work / "fresh"
        self.scan("--engines", "builtin", output=fresh)
        self.score("--gate", "--baseline", str(baseline), output=fresh)

    def test_ignored_paths_and_negative_configs(self):
        self.write("vendor/ignored.py", 'hashlib.md5(b"forbidden")')
        (self.target / "link.py").symlink_to(self.target / "vendor/ignored.py")
        self.write("nginx.conf", "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n"
                                "ssl_ciphers HIGH:!RC4:!3DES:!RSA;\n")
        self.write("sshd_config", "HostKeyAlgorithms -ssh-rsa\nKexAlgorithms -mlkem768x25519-sha256\n")
        results = self.scan("--engines", "builtin")["findings"]
        self.assertTrue(all(hit["file"] not in {"vendor/ignored.py", "link.py"} for hit in results))
        self.assertTrue(all(hit["rule_id"] not in {"weak-tls-ciphers", "tls-rsa-key-transport", "ssh-rsa"}
                            for hit in results))
        self.assertTrue(any(hit["rule_id"] == "ssh-missing-pqc-kex" for hit in results))

    def test_separate_tls_listeners(self):
        self.write("nginx.conf", """http {
    ssl_protocols TLSv1.3;
    server {
        listen 443 ssl;
        ssl_ecdh_curve X25519MLKEM768;
    }
    server {
        listen 1443 ssl;
        ssl_ecdh_curve X25519;
    }
}
""")
        results = self.scan("--engines", "builtin")["findings"]
        self.assertEqual([hit["line"] for hit in results if hit["rule_id"] == "tls-missing-1.3-hybrid"],
                         [8])

    def test_adapter_orchestration_normalizes_only_eligible_sarif_locations(self):
        bin_dir = self.work / "bin"
        bin_dir.mkdir()
        config = self.work / "rules.yml"
        config.write_text("rules: []\n")
        backend = """import json, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
where = next(pathlib.Path(s) for s in sys.argv[1:] if s.endswith('/input'))
assert not (where / 'vendor' / 'fake.py').exists()
assert not (where / 'certs' / 'leaked.key').exists()
assert not (where / 'secrets.yaml').exists()
assert not (where / 'keyset.json').exists()
assert not (where / 'sample.js').exists()
if name == 'cbomkit-theia':
    print(json.dumps({'bomFormat': 'CycloneDX', 'components': [{
        'name': 'TLSv1.2', 'cryptoProperties': {'assetType': 'protocol'},
        'evidence': {'occurrences': [{'location': 'nginx.conf'}]}
    }]}))
    sys.exit(0)
results = [{'ruleId': rule, 'message': {'text': 'discard upstream evidence'},
            'locations': [{'physicalLocation': {'artifactLocation': {'uri': uri},
                                                 'region': {'startLine': line}}}]}
           for rule, uri, line in [('crypto.md5', 'app.py', 9), ('crypto.md5', '../outside.py', 9),
                                   ('pqc.rsa.detect-crypto', 'provider.py', 1)]]
data = json.dumps({'version': '2.1.0', 'runs': [{'results': results}]})
if name == 'cryptoscan':
    pathlib.Path('report.json').write_text(data)
else:
    print(data)
"""
        for name in ("qscan", "cryptoscan", "cbomkit-theia", "semgrep"):
            tool = bin_dir / name
            tool.write_text(f"#!{sys.executable}\n" + backend)
            tool.chmod(0o700)
        self.write("vendor/fake.py", "hashlib.md5(data)\n")
        # Construct the test envelope without putting a PEM block in this source file.
        armor = "PRIVATE KEY-----"
        self.write("certs/leaked.key", f"-----BEGIN {armor}\nFAKE-FIXTURE\n-----END {armor}\n")
        self.write("secrets.yaml", "kind: Secret\n")
        self.write("keyset.json", '{"kty":"OKP","d":"synthetic"}')
        self.write("sample.js", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nfixture\n")
        self.write("provider.py", "key = provider.create_signing_key()\n")
        env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ.get("PATH", ""))
        report = self.scan("--engines", "all", "--semgrep-config", str(config), env=env)
        matches = [hit for hit in report["findings"] if hit["rule_id"] == "weak-md5"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(set(matches[0]["engines"]), {"builtin-python", "qscan", "cryptoscan", "semgrep"})
        self.assertIn("cbomkit-theia", report["engines_used"])
        self.assertTrue(any(hit["file"] == "provider.py" and hit["rule_id"] == "rsa-key-generation"
                            for hit in report["findings"]))
        self.assertTrue(any(item["engine"] == "cbomkit-theia" for item in report["assets"]))
        self.assertNotIn("discard upstream evidence", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
