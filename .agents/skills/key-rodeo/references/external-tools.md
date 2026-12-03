# Local scanner adapters

The built-in scanner and scorer use the Python standard library. The local OpenSSL or LibreSSL CLI provides PEM, DER and accessible PKCS#12 metadata. `ssh-keygen` handles SSH public fingerprints. A Java `keytool` plus OpenSSL can inventory certificates exposed by an accessible JKS. The optional password input is an existing environment variable named via `--keystore-password-env NAME`. The scanner passes it to the local store parser and reports only public metadata. Locked or unsupported stores become an inventory gap.

| Tool | Adapter command | Integrated evidence |
|---|---|---|
| qScan | `qscan LOCAL_COPY --format sarif`, with `--mandate cnsa-2.0` for the strict profile | Mapped crypto observations and corroborating source locations |
| CryptoScan | `cryptoscan scan LOCAL_COPY --format sarif --output report.json` | Mapped crypto observations and corroborating source locations |
| CBOMkit Theia | `cbomkit-theia dir LOCAL_COPY --plugins certificates,opensslconf` | Source-located, allowlisted protocol and algorithm entries. Built-in parsers inventory certificates and keys |
| Semgrep | `semgrep scan LOCAL_COPY --config REVIEWED_LOCAL_RULES --sarif --metrics=off --disable-version-check --no-git-ignore` | Local rule locations mapped to a shared risk classification |

`--engines auto` uses installed and configured adapters. `--engines builtin` skips them. `--engines all` also reports missing adapters. The adapter passes a temporary copy of recognized files to installed tools, excludes private key files and paths containing key markers, drops arbitrary report messages/snippets, and records unavailable or incompatible engines. Use trusted executables and rules. For source that must stay under the smallest possible processing scope, use `builtin`. These commands do not invoke remote repo scanning, remote rule lookup, endpoint probes, tool updates, LLM analysis or target build scripts.

## Optional install

Run `bash scripts/setup_tools.sh --check` from the skill directory. For a pinned install, set `PQC_QSCAN_VERSION`, `PQC_CRYPTOSCAN_VERSION`, `PQC_THEIA_VERSION`, `PQC_SEMGREP_VERSION` and `PQC_SEMGREP_RULES_COMMIT` to release versions and the full reviewed rules commit, then run `bash scripts/setup_tools.sh --install`. This needs npm with supported Node, supported Go for both tools, git, Python with venv, and network access to the upstream registries. Add the chosen prefix's `bin` to `PATH`. The default prefix is `~/.local/share/pqc-shield-tools`. For a custom prefix, also set `PQC_SHIELD_SEMGREP_CONFIG` or pass `--semgrep-config` with its local `pqc-rules/rules` directory outside the target.

[qScan](https://github.com/quantakrypto/pqc-tools) · [CryptoScan](https://github.com/csnp/cryptoscan) · [CBOMkit Theia](https://github.com/cbomkit/cbomkit-theia) · [Digital Catapult PQC rules](https://github.com/digicatapult/pqc-rules)

## Coverage and live evidence

The built-in patterns approximate source and configuration semantics. Resolve aliases, inherited includes, runtime policy, resolved dependency versions, certificate chains, and actual deployment exposure when triaging. Track unavailable binaries or parse gaps in the inventory. The regular scan accepts local directories only. For an explicitly approved staging hostname, use the single normal TLS handshake in [remediation playbooks](remediation-playbooks.md). Tools such as qProbe, QuantumHello and testssl.sh are separate operator tooling and are never invoked by this workflow.
