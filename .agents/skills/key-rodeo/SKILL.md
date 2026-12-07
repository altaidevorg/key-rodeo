---
name: key-rodeo
description: "Use for defensive post-quantum cryptography audits and migrations in local repositories or folders. Inventory crypto assets, triage NIST IR 8547 or CNSA 2.0 findings, and propose, verify and track one approved change at a time."
---

# Key Rodeo

Work within the user-authorized local scope. Resolve script and reference paths from this skill directory. Use the same target, report directory and profile throughout a loop. Use absolute paths for `--target` and a custom `--output-dir` because relative report paths are interpreted under the target. Default to propose, the `nist-8547` profile and `TARGET/.pqc-shield`. Keep secrets, private key bytes, passwords and raw scanner or handshake output out of reports and replies.

## 1. Discover or resume

For a fresh loop, run [pqc_scan.py](scripts/pqc_scan.py) and [pqc_score.py](scripts/pqc_score.py) with `--target TARGET` and the same `--output-dir` if supplied. Start with `--engines builtin` for a reproducible scan. Use a separate output directory for a different profile.

For a resumed loop, run [pqc_report.py](scripts/pqc_report.py) with `--resume`. If the inventory is unscored, score it first. If the working tree or deployed build has changed since the inventory, refresh the affected evidence before acting. Use `stop_reason`, coverage and verification blockers to decide whether work can continue.

## 2. Triage and challenge

Select one finding for review. Prioritize confirmed exposure and data or trust lifetime within P0–P3. The suggested finding is a starting point. Before proposing a change, establish all three:

1. **Usage.** Identify the deployed path or actual caller. Check whether the file is active, inherited, generated, illustrative or a test fixture.
2. **Compatibility.** Confirm the installed provider, runtime, peers and policy support the change. Read [current PQC recommendations](references/current-pqc-recommendations.md) and verify time-sensitive claims against primary sources.
3. **Verification.** Identify an executable test or authorized runtime check and its success condition. When evidence is missing, say what remains uncertain and make the smallest review step the next action.

## 3. Propose one change

Provide the files and lines, exact patch, compatibility impact, verification and rollback. Wait for approval of that patch before editing. Record approval with the reviewed Git patch via `score --approve ID --patch-file FILE`. On resume, supply the same patch via `report --resume --patch-file FILE`. Confirm it still applies. If the patch changed, request a new approval. If the scope cannot be verified, inspect the current files and obtain approval for the exact proposal. See [change policy](references/change-policy.md) for exceptions, `--auto-safe` and rollout considerations.

## 4. Apply and verify

Preserve unrelated edits and apply only the agreed diff. Rescan and score using the same scope and profile, then use [pqc_verify.py](scripts/pqc_verify.py) to record the appropriate [TLS, SSH or application check](references/runtime-evidence.md). Use only the endpoint or local test command the user authorized. Import reviewed evidence with `--evidence` for a complete receipt or `--append-evidence` for a separate one. If the approved change causes verification to fail, record the observed failure, revert only that change, and check recovery. Use [pqc_report.py](scripts/pqc_report.py) to compare rounds.

## 5. Loop or close

Follow the scorer’s `stop_reason`. For full remediation, persist `--target-score 100` and require complete coverage, no unresolved findings and passing runtime evidence. Discuss deferral, containment and iteration limits using [change policy](references/change-policy.md). Report verified changes, remaining blockers and the local CBOM and POA&M paths.
