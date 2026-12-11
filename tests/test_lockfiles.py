"""Verify resolved dependency evidence from non-npm lockfiles."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
LOCKS = {
    "pnpm-lock.yaml": """lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      jsonwebtoken:
        specifier: ^8.0.0
        version: 8.5.1

packages:
  jsonwebtoken@8.5.1:
    resolution: {integrity: sha512-omitted}
  jose@5.1.0:
    resolution: {integrity: sha512-omitted}
  jsonwebtoken@9.0.2:
    resolution: {integrity: sha512-omitted}
snapshots:
  jsonwebtoken@8.5.1: {}
""",
    "yarn.lock": """# yarn lockfile v1

jsonwebtoken@^8.0.0, jsonwebtoken@~8.5.1:
  version "8.5.1"
  resolved "https://registry.example/ignored.tgz"
  dependencies:
    node-forge "^0.9.0"

node-forge@^0.9.0:
  version "0.9.1"

jsonwebtoken@^9.0.0:
  version "9.0.2"
""",
    "poetry.lock": """[[package]]
name = "cryptography"
version = "3.3"
description = "Synthetic example"

[package.dependencies]
version = "unrelated"

[[package]]
name = "cryptography"
version = "45.0.0"
""",
    "uv.lock": """version = 1

[[package]]
name = "pyjwt"
version = "1.7.1"
source = { registry = "https://registry.example/simple" }

[[package]]
name = "cryptography"
version = "46.0.0"
""",
    "go.sum": """golang.org/x/crypto v0.2.0 h1:historical
golang.org/x/crypto v0.39.0/go.mod h1:current
github.com/cloudflare/circl v1.1.0/go.mod h1:current
github.com/cloudflare/circl v1.1.0 h1:current
""",
    "go.mod": """module example.invalid/test

require (
    golang.org/x/crypto v0.39.0
    github.com/cloudflare/circl v1.1.0 // indirect
)
""",
    "Cargo.lock": """version = 4

[[package]]
name = "openssl"
version = "0.9.1"

[[package]]
name = "openssl"
version = "0.10.74"
""",
    "package.json": '{"dependencies":{"jsonwebtoken":"^8.0.0"}}',
}


class LockfileTests(unittest.TestCase):
    def scan(self, files):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "project"
            target.mkdir()
            for name, body in files.items():
                file = target / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(body)
            reports = Path(temporary) / "reports"
            proc = subprocess.run([sys.executable, "-B", str(ROOT / "key-rodeo"), "scan", "--target",
                                   str(target), "--output-dir", str(reports), "--engines", "builtin"],
                                  text=True, capture_output=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return json.loads((reports / "findings.json").read_text())

    def test_lockfiles_supply_exact_versions_paths_and_known_relationships(self):
        report = self.scan(LOCKS)
        entries = {(hit["file"], hit["dependency"]["name"]):
                   (hit["dependency"]["version"], hit["dependency"]["path"],
                    hit["dependency"]["relationship"], hit["line"])
                   for hit in report["findings"] if "dependency" in hit}
        self.assertEqual(entries, {
            ("pnpm-lock.yaml", "jsonwebtoken"): ("8.5.1", "packages/jsonwebtoken@8.5.1", "direct", 11),
            ("pnpm-lock.yaml", "jose"): ("5.1.0", "packages/jose@5.1.0", "transitive", 13),
            ("yarn.lock", "jsonwebtoken"): ("8.5.1", "packages/jsonwebtoken@8.5.1", "direct", 3),
            ("yarn.lock", "node-forge"): ("0.9.1", "packages/node-forge@0.9.1", "transitive", 9),
            ("poetry.lock", "cryptography"): ("3.3", "package/cryptography@3.3", "unknown", 1),
            ("uv.lock", "pyjwt"): ("1.7.1", "package/pyjwt@1.7.1", "unknown", 3),
            ("go.sum", "github.com/cloudflare/circl"): ("v1.1.0", "github.com/cloudflare/circl@v1.1.0", "transitive", 3),
            ("Cargo.lock", "openssl"): ("0.9.1", "package/openssl@0.9.1", "unknown", 3),
        })
        self.assertEqual(report["coverage"]["dependency"], len(LOCKS))
        self.assertNotIn("registry.example", json.dumps(report))

    def test_unsupported_or_unresolved_entries_are_reported_without_guessing(self):
        report = self.scan({"pnpm-lock.yaml": LOCKS["pnpm-lock.yaml"].replace("'9.0'", "'13.0'"),
                            "go.sum": LOCKS["go.sum"],
                            "poetry.lock": '[[package]]\nname = "cryptography"\nversion = "^3.3"\n'})
        self.assertEqual(report["findings"], [])
        self.assertEqual(len([note for note in report["notes"] if "could not be resolved" in note]), 3)

    def test_package_manager_variants_keep_their_line_and_workspace_context(self):
        pnpm = """lockfileVersion: '6.0'
dependencies:
  jsonwebtoken:
    specifier: ^8
    version: 8.5.1
packages:
  /jsonwebtoken@8.5.1:
    resolution: {}
"""
        yarn = """__metadata:
  version: 8

"jsonwebtoken@npm:^8.0.0":
  version: 8.5.1
  resolution: "jsonwebtoken@npm:8.5.1"
"""
        report = self.scan({"pnpm-lock.yaml": pnpm, "yarn.lock": yarn, "package.json": LOCKS["package.json"]})
        self.assertEqual([(hit["file"], hit["line"], hit["dependency"]["relationship"])
                          for hit in report["findings"] if "dependency" in hit],
                         [("pnpm-lock.yaml", 7, "direct"), ("yarn.lock", 4, "direct")])
