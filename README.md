<p align="center">
  <img src="assets/key-rodeo-hero.webp" width="960" alt="Key Rodeo. Q-Day Minus One with a braided lasso forming a Q, with a vermilion countdown marker.">
</p>

# Key Rodeo

**Round up legacy cryptography before Q-Day.**

Point Key Rodeo at a repository to find migration work in TLS, SSH, application code, dependencies and certificates. Review the evidence, fix one thing, and rerun the scan. Keep the cryptographic inventory, exceptions and runtime test results together.

[![CI](https://github.com/altaidevorg/key-rodeo/actions/workflows/ci.yml/badge.svg)](https://github.com/altaidevorg/key-rodeo/actions/workflows/ci.yml)

[Run the demo](#run-the-demo) · [How it works](#how-it-works) · [Scan a repository](#scan-your-repository) · [Use the agent skill](#use-the-agent-skill) · [Runtime evidence](.agents/skills/key-rodeo/references/runtime-evidence.md)

## Run the demo

From a clone, run the offline demo. Python 3.10+ is required. The built-in source and configuration checks use the standard library.

```sh
git clone https://github.com/altaidevorg/key-rodeo.git
cd key-rodeo
./key-rodeo demo
```

<p>
  <img src="assets/demo-run.png" width="790" alt="Synthetic TLS and SSH migration. Baseline 0 out of 100, then 61 out of 100 after changing configuration. Runtime evidence is still pending.">
</p>

The demo changes Nginx and SSH settings in a disposable fixture. The scanner still reports application and dependency findings and lists the runtime checks that remain.

To install the CLI in an isolated environment with pipx:

```sh
pipx install git+https://github.com/altaidevorg/key-rodeo.git
key-rodeo demo
```

## Run the TLS pilot

With OpenSSL 3.5+ and a compatible Nginx build on `PATH`, run:

```sh
./key-rodeo tls-pilot --save-to /tmp/key-rodeo-tls-reports
```

The pilot binds to loopback, generates a temporary CA and leaf certificate, then moves an isolated Nginx service from TLS 1.2 with static RSA to TLS 1.3 with hybrid key exchange. It checks that an incorrect hostname blocks closure before importing a passing handshake. The exported comparison shows resolved findings, the negotiated group and remaining blockers. The pilot covers key exchange and uses classical certificate signatures.

With Docker, use the same environment as the CI pilot:

```sh
docker build -t key-rodeo-tls-pilot examples/tls-pilot
mkdir -p /tmp/key-rodeo-tls-reports
docker run --rm --network none --user "$(id -u):$(id -g)" \
  -v "$PWD:/key-rodeo:ro" -v /tmp/key-rodeo-tls-reports:/reports \
  key-rodeo-tls-pilot --save-to /reports
```

## How it works

[![Key Rodeo architecture. A local scan produces findings and coverage. Scoring combines the scan record with reviewed runtime evidence to write migration state, a cryptographic inventory and an action plan.](assets/key-rodeo-architecture.png)](assets/key-rodeo-architecture.png)

[![Key Rodeo migration loop. Scan, apply one approved change, rescan and import runtime test results. Full closure requires a score of 100 with no unresolved findings, coverage blockers or verification blockers.](assets/key-rodeo-migration-loop.png)](assets/key-rodeo-migration-loop.png)

[Editable diagrams and details](docs/architecture.md)

## Why Q-Day Minus One?

Q-Day is shorthand for the point when a sufficiently capable quantum computer could break widely deployed public-key cryptography. Inventory today so you can prioritize systems by data lifetime and start testing replacements while you control the timetable. [NIST's transition roadmap](https://csrc.nist.gov/pubs/ir/8547/final)

## Scan your repository

```sh
./key-rodeo scan --target /path/to/repo --engines builtin
./key-rodeo score --target /path/to/repo
```

Use the same `--output-dir` on both commands to keep results outside the target. The default report location is `.pqc-shield/` in the target. Add `--profile cnsa2` to `scan` to use the focused CNSA policy checks. [Read about profile coverage](.agents/skills/key-rodeo/references/standards-matrix.md).

| Artifact | Use it to |
| --- | --- |
| `findings.json` | See the file, rule, severity and recommendation, with sensitive snippets redacted |
| `cbom.json` | Share a CycloneDX 1.6 cryptographic bill of materials after reviewing it |
| `state.json` | Compare scores, review exceptions and see what blocks closure |
| `POAM.md` | Track mitigations, owners and target dates |
| `results.sarif` | Export the current scan for GitHub Code Scanning with `score --sarif` |

### Close the loop

- Review one finding and pick an upgrade that fits the deployed providers, peers and policy.
- Apply the approved change and rescan. Use `score --target-score 100` to require full remediation.
- Capture actual runtime tests for the affected builds and protocols. Import a complete reviewed receipt with `score --evidence`, or combine separate checks with `score --append-evidence`. A score of 100 can still have runtime verification pending. Use `score --require-closure` in a release job to fail while any remediation blocker remains. [Evidence format and workflow](.agents/skills/key-rodeo/references/runtime-evidence.md).
- Add `score --gate` to fail CI on open P0/P1 findings. A trusted `--baseline` lets an existing project gate new findings while it works through known ones. [CI example](.agents/skills/key-rodeo/references/remediation-playbooks.md#local-ci-gate).

Use `./key-rodeo verify --help` to collect [TLS, SSH or application test evidence](.agents/skills/key-rodeo/references/runtime-evidence.md) and `./key-rodeo report --help` to export the before/after comparison. The [GitHub Actions guide](docs/github-actions.md) covers reviewed baseline comparisons, downloadable reports and optional Code Scanning integration.

## Use the agent skill

Open the repository in an Agent Skills-compatible agent, or copy [`.agents/skills/key-rodeo`](.agents/skills/key-rodeo/) into your agent’s skill directory. The skill folder includes the Python scripts and references.

With Node.js 22.20+ and the Skills installer, run this in your project and choose your agent:

```sh
npx skills add altaidevorg/key-rodeo --skill key-rodeo
```

Try one of these prompts:

- **First review** “Use Key Rodeo to scan this repo and propose one change. Confirm it applies to the deployed service, show a verification plan and wait for my approval.”
- **Resume** “Use Key Rodeo to resume the scan in `.pqc-shield/`. Show what is still pending and the next decision.”
- **Legacy service** “Use Key Rodeo to review this service. It cannot be upgraded this quarter. Describe what evidence and owner an interim control would need.”

From a Key Rodeo clone, use `./key-rodeo report --target /path/to/repo --resume` to read the latest scored round. Add the same `--output-dir` if reports live outside the target.

## Scope

The built-in dependency scan uses resolved versions from npm package locks,
pnpm lockfiles (v6/v9), Yarn Classic and modern npm lock entries, Poetry,
uv, Go and Cargo. Findings include the lockfile location and package locator.
Direct and transitive relationships are reported when the lockfile or companion
manifest establishes them. For Go, the scanner matches checksums to versions
required by the adjacent `go.mod`. Unsupported formats and unresolved entries
appear in the report notes.

The built-in engine is a local static scanner. For npm lockfiles v2 and v3, it reports resolved versions of packages covered by the dependency rules and identifies direct and transitive instances. Unresolved lockfile entries appear in scan notes. OpenSSL or LibreSSL adds certificate metadata, and optional local adapters extend coverage. The scanner's score measures progress under the chosen rules and observed inputs. Production readiness depends on the effective configuration, tested peers and the policy that applies to the deployment. [Scanner coverage and optional engines](.agents/skills/key-rodeo/references/external-tools.md).

## Related tools

[Gitleaks](https://github.com/gitleaks/gitleaks) scans for exposed secrets. [Trivy](https://github.com/aquasecurity/trivy) scans packages and configurations. [Syft](https://github.com/anchore/syft) generates SBOMs. [CryptoScan](https://github.com/csnp/cryptoscan) and [qScan](https://github.com/quantakrypto/pqc-tools) also inventory cryptography and support optional adapter workflows.

[Contribute](CONTRIBUTING.md) · [Report a security issue](SECURITY.md) · [MIT License](LICENSE) · [Download the Q-Day Minus One artwork](assets/q-day-minus-one.png)
