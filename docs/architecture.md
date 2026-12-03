# Key Rodeo architecture

## Scan and report

The local scanner inventories source, dependencies, configuration and cryptographic artifacts. It writes its findings and coverage together with a scan ID. The scorer reads that record, reconciles findings with prior state when available, and accepts reviewed runtime evidence tied to the current scan ID.

```mermaid
flowchart TD
    Repo["Repository"] --> Scan["Local scan"]
    Scan --> Record["findings.json"]
    Record --> Score["Score and reconcile"]
    Evidence["Reviewed runtime receipt"] --> Score
    Score --> State["state.json"]
    Score --> CBOM["cbom.json"]
    Score --> Plan["POAM.md"]
```

## Full remediation

Review the findings and coverage, approve one change with a rollback plan, then rescan the same scope and profile. Test the changed behavior in a controlled environment and attach the reviewed results to the new scan ID. With `--target-score 100`, closure requires a score of 100 and no unresolved findings, coverage blockers or runtime verification blockers.

```mermaid
flowchart TD
    Review["Scan and score"] --> Apply["Approve and apply one change"]
    Apply --> Rescan["Rescan the same scope"]
    Rescan --> Test["Run and review runtime checks"]
    Test --> Receipt["Import receipt and score"]
    Receipt --> Ready{"Ready to close?"}
    Ready -->|Yes| Close["Target reached"]
    Ready -->|No| Retry{"Iterations remaining?"}
    Retry -->|Yes| Review
    Retry -->|No| Limit["Record blockers and stop"]
```

[Runtime evidence format and example](../.agents/skills/key-rodeo/references/runtime-evidence.md)
