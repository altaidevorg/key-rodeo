# Key Rodeo change policy

## Review one change

Use the [standards matrix](standards-matrix.md) for profile requirements and [playbooks](remediation-playbooks.md) for protocol-specific migration and rollback. Check implementation compatibility against the installed provider and peer versions. Include affected clients, size or MTU effects where relevant, data or trust lifetime, and a test the operator can reproduce. Use current official vendor release, support and advisory information for version-sensitive claims. When offline, identify facts that need a fresh check before deployment.

Review weak digests in context before choosing a digest, MAC or password KDF. Verify TLS and SSH key exchange separately from peer authentication. Check signing and trust chains for JWT, X.509 and CMS changes. Confirm resolved versions and backports for runtime and dependency changes.

For private key exposure, coordinate revocation and rotation with the owner. For static RSA key transport, review still-valid credentials and long-lived secrets exposed through those sessions. Keep secret material out of reports and replies.

## Approval and rollback

Record the reviewed Git patch with `pqc_score.py --target TARGET --approve ID --patch-file FILE`. The record includes the patch SHA-256 and affected paths. Keep the actual patch separately. On resume use `pqc_report.py --target TARGET --resume --patch-file FILE` to compare it and check whether it applies to the current files without changing them. Legacy approvals without patch metadata require review of the exact proposal. An unapplied proposal stays open. After a runtime failure, roll back only the approved diff and verify that the previous behavior returned. A failed receipt applies to the scan that produced it. A new scan requires fresh evidence for its own ID.

With explicit `--auto-safe` opt-in, generate a local POA&M and add a narrowly scoped CI gate after reviewing its trust model and testing it against the approved baseline. A dead-code or P0 hash cleanup qualifies only when tests and usage checks establish that it affects no persistent representation, security protocol, externally consumed value or public API. Requests that change listeners, key material, protocols, authentication, signing, deployment or credentials require approval of the specific proposal.

## Deferral, containment and stop reasons

Use `--defer ID --reason TEXT` when the owner agrees to postpone the work. Use `--contain ID --reason CONTROL_AND_EVIDENCE --owner OWNER --due YYYY-MM-DD` for a deployed, verified interim control. Record owners and milestones for legacy isolation. Use `--reopen ID` when an exception or evidence changes. Keep secrets out of decision fields.

`target-reached` under the default threshold is a scoped readiness result. A target of 100 requires complete coverage, no unresolved findings and passing checks for required runtime targets. `decisions-recorded` means an administrative stop with documented deferrals or containment. `iteration-limit` leaves work outstanding. Report the stop reason, scores available for comparison, remaining findings, coverage, verified behavior and local CBOM and POA&M paths.
