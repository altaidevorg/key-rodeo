---
name: key-rodeo
description: "Use for defensive post-quantum cryptography audits and migrations in local repositories or folders. Inventory code, dependencies, configuration and public key metadata, generate a CycloneDX CBOM, triage NIST IR 8547 or CNSA 2.0 migration risks, and propose, verify and track one change at a time."
---

# Key Rodeo

Resolve script paths relative to this skill. Work on the user-authorized local directory. Default to `propose`, the `nist-8547` profile and a dedicated `TARGET/.pqc-shield` output directory. Use another output directory when changing profiles. Parse `--auto-safe` as an explicit opt-in for the limited automatic actions below.

At the start of every run, including a resumed loop, read [current PQC recommendations](references/current-pqc-recommendations.md). Before each proposed change that depends on a standard, release or compatibility claim, check current official sources. Carry forward the verification date, links and affected platforms. Reuse verified evidence from the same run when it still covers the exact protocol, build and profile.

## 1. Discover

Run [pqc_scan.py](scripts/pqc_scan.py) with `--target TARGET --profile nist-8547` or `--profile cnsa2`. Add `--engines builtin` for a reproducible first pass, or let installed local adapters extend coverage. Read `findings.json` for engines, file coverage and observations. Never print private key bytes, raw scanner output, keystore passwords or source passages carrying secrets. Review the file and line locally when context matters.

## 2. Triage

Run [pqc_score.py](scripts/pqc_score.py) with `--target TARGET` and the same `--output-dir` if supplied. Read `state.json` and `POAM.md`. Treat findings as static evidence and score as a comparison within one target and profile. Check effective deployment defaults, callers and the certificate chain before accepting a finding as applicable.

Explain the score from `score_breakdown`, including penalties, bonuses and residual findings. For full remediation or a 100/100 target, invoke the scorer with `--target-score 100` to enable the full-remediation check. Keep the persisted target on later scans and decisions. Read `full_remediation_blockers` for residual findings and coverage gaps. Report any policy-approved containment or deferral with its evidence and outstanding work.

Prioritize P0 hygiene, then P1 transport, P2 signing and trust, and P3 migration or containment. Within a priority, start with the greatest demonstrated exposure and longest data or trust lifetime. For a private key exposure, coordinate revocation and rotation with the owner. For static RSA key transport, include review and rotation of still-valid credentials and long-lived secrets exposed through those sessions.

## 3. Propose

Use the scorer’s suggested next finding as a starting point. Confirm its exposure and compatibility, then present one atomic measure with the files and lines, exact patch or config, client and protocol compatibility, size and MTU impact, reproducible verification commands, and a rollback procedure. Include owners and milestones for legacy isolation. Consult the [standards matrix](references/standards-matrix.md) and [remediation playbooks](references/remediation-playbooks.md).

Choose recommendations for the target's protocol, deployed runtime, client versions, data lifetime and policy. Use NIST, IETF/IANA and, for CNSA, applicable NSA guidance for algorithm and protocol status. Use vendor release notes, support schedules and advisories for implementation and patch status. Confirm features against the actual linked provider and peer support. Recommend the newest supported patch on a compatible production branch and give the sources and verification date. Mark draft or vendor-specific options as pilots with interoperability and policy checks. When offline, use the dated reference, label current release and advisory status as unverified, and record what requires a fresh check before deployment.

Review these independently across the loop. For weak digests, choose an approved digest, MAC or password KDF based on the actual use. For TLS and SSH, verify key exchange and peer authentication separately. For JWT, X.509 and CMS, select the applicable format and verify key and signature interoperability through the full trust chain. For runtimes and dependencies, check supported branches, resolved versions, backports and the installed provider.

Wait for explicit approval of that measure before editing the target. With `--auto-safe`, automatically generate the local POA&M and add a narrowly scoped, local PQC CI gate only after checking the CI trust model and verifying that the gate passes against the approved baseline. A dead-code or P0 hash cleanup qualifies only when search and tests establish that the change affects no persistent representation, security protocol, externally consumed value or public API and all existing tests pass. Changes to listeners, key material, cryptographic protocols, token formats, authentication, signing, deployments and credentials require proposal approval.

## 4. Apply and verify

Record approval with `pqc_score.py --target TARGET --approve ID` when applicable. Capture a baseline and preserve unrelated edits. Apply only the agreed diff. Run target tests and the appropriate config validation in a safe environment. Use an authorized staging handshake only when the user names and approves a specific endpoint. Verify the negotiated group, certificate chain, and expected behavior of both modern and legacy clients. Verify application signing, verification and serialization where affected. Rerun the same scan and score. If verification fails, revert the approved patch narrowly and record the observed failure. Compare the score, its breakdown and pending findings. Record which standard, version and runtime tests the change actually satisfied.

For deferral, use `--defer ID --reason TEXT`. For deployed and verified containment, use `--contain ID --reason CONTROL_AND_EVIDENCE --owner OWNER --due YYYY-MM-DD`. Keep secrets out of these fields. Use `--reopen ID` if the evidence or exception changes. An unapplied proposal stays open.

After rescanning and scoring, use [pqc_verify.py](scripts/pqc_verify.py) for a named and authorized TLS endpoint. Check the effective config for the deployed build and pass the attestation only after reviewing it. Follow [runtime evidence](references/runtime-evidence.md) for SSH and application checks. Import a complete reviewed receipt with `--evidence RECEIPT.json` or add a separate receipt with `--append-evidence RECEIPT.json`, then run [pqc_report.py](scripts/pqc_report.py) with the same target and report directory. Failed TLS checks produce a failure receipt and exit 2. If the approved patch caused the failure, record the result before rolling back that patch and checking service recovery.

## 5. Loop or close

Use `stop_reason` from the scoring state. The default score target requires resolved or contained P0/P1 findings, scan coverage and recorded runtime checks. An administrative stop can record deferral or containment decisions. With a 100 target, `target-reached` requires 100 points, no remaining findings, coverage of eligible inputs and passing results for the required runtime checks on this scan. Deferrals, containment, coverage gaps and missing test evidence keep full remediation open. An iteration-limit stop leaves work outstanding.

Verify the affected runtime behavior before declaring migration complete. Report the stop reason, initial and final score, findings and coverage, changed files, standard and release evidence, and links to the CBOM and POA&M. Recommend the local CI gate when recurring changes warrant it.

For installed scanner setup or report format details, read [external tools](references/external-tools.md).
