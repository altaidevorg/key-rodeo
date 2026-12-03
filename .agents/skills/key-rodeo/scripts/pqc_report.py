#!/usr/bin/env python3
"""Render a compact comparison of the latest two scored scans."""
import argparse
from pathlib import Path

from pqc_common import atomic_write, deduplicate, read_baseline, read_json, reject_symlinks, report_lock, report_paths
from pqc_score import covered_files, render_table, update_records

MANAGED_FILES = {".lock", "findings.json", "state.json", "cbom.json", "POAM.md", "receipt.json", "results.sarif"}


def runtime_rows(state):
    evidence = state.get("runtime_evidence") or {}
    checks = evidence.get("checks", {})
    for target in state["verification_targets"]:
        check = checks.get(target["id"], {})
        result = "pending"
        if check:
            result = check.get("result") or ("pass" if check["passed"] else "fail")
        observed = check.get("observed_at", evidence.get("observed_at")) if check else None
        yield (target["id"], f"{target['kind']} · {target['file']}:{target['line']}",
               result, check.get("group") or "—", flag(check.get("peer_authentication")),
               flag(check.get("effective_config")), evidence["environment"] if check else "—", observed or "—")


def flag(value):
    return "yes" if value is True else "no" if value is False else "—"


def baseline_changes(state, inventory, baseline):
    history = baseline["score_history"]
    if not history:
        raise ValueError("Score the reviewed baseline before comparing it.")
    previous = baseline["records"]
    before = dict(history[-1], findings_remaining=sum(hit["status"] != "resolved" for hit in previous.values()))
    # Use the scorer's evidence-reconciliation rules across checkouts.
    records = update_records(inventory, deduplicate(inventory["findings"]), previous, same_scan=False)
    resolved = sorted(identity for identity, hit in previous.items() if hit["status"] != "resolved"
                      and records[identity]["status"] == "resolved")
    if not covered_files(inventory) or state["full_remediation_blockers"]["coverage"]:
        resolved = []
    return before, records, resolved


def comparison(state, inventory=None, baseline=None):
    history = state["score_history"]
    if not history:
        raise ValueError("Score a scan before generating a comparison.")
    current = history[-1]
    before = history[-2] if len(history) > 1 else {}
    blockers = state["full_remediation_blockers"]
    records = state.get("records", {})
    resolved = current.get("resolved_ids")
    if baseline is not None:
        before, records, resolved = baseline_changes(state, inventory, baseline)
    table = render_table([
        ("Metric", "Before" if baseline is None else "Reviewed baseline", "After"), ("---", "---", "---"),
        ("Readiness score", before.get("score", "—"), current["score"]),
        ("Findings remaining", before.get("findings_remaining", "—"), sum(blockers["findings"].values())),
    ])
    lines = ["# Key Rodeo · Before / after", "", table, "", "## Findings closed by the latest scan", ""]
    if resolved:
        closed_rows = [("ID", "Finding", "Source"), ("---", "---", "---")]
        for identity in resolved[:12]:
            hit = records.get(identity)
            if hit is None:
                closed_rows.append((identity, "Stored record unavailable", "—"))
            else:
                closed_rows.append((identity, hit["rule_id"], f"{hit['file']}:{hit['line']}"))
        lines.append(render_table(closed_rows))
        if len(resolved) > 12:
            lines.append(f"\n{len(resolved) - 12} additional closures beyond this summary.")
    elif baseline is not None and (not covered_files(inventory) or blockers["coverage"]):
        lines.append("Coverage gaps prevent confirming closures against the reviewed baseline.")
    else:
        lines.append("No closures in this scan." if resolved is not None else "Older state has no closure history.")
    lines.extend(["", "## Runtime evidence", ""])
    rows = list(runtime_rows(state))
    if rows:
        lines.append(render_table([
            ("ID", "Target", "Result", "Group", "Peer verified", "Config checked", "Environment", "Observed at"),
            ("---", "---", "---", "---", "---", "---", "---", "---"),
        ] + rows[:12]))
        if len(rows) > 12:
            lines.append(f"\n{len(rows) - 12} more in state.json.")
    else:
        lines.append("No runtime targets recorded.")
    lines.extend(["", "## Remaining blockers", "",
                  f"- Findings: {counts(blockers['findings'])}",
                  f"- Coverage: {counts(blockers['coverage'])}",
                  f"- Runtime: {len(blockers['verification'])} pending or failed",
                  f"- Loop: {state['stop_reason']}"])
    return "\n".join(lines) + "\n"


def counts(values):
    return ", ".join(f"{key}={value}" for key, value in sorted(values.items())) or "None"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output-dir")
    parser.add_argument("--baseline", help="Compare with a reviewed state.json from the same scope and profile.")
    parser.add_argument("--markdown-out", help="Also write the Markdown comparison to a file.")
    args = parser.parse_args()
    try:
        target, output = report_paths(args.target, args.output_dir)
        destination = Path(args.markdown_out).expanduser().absolute() if args.markdown_out else None
        if destination:
            reject_symlinks(destination)
            destination = destination.resolve()
            if destination.parent == output and destination.name in MANAGED_FILES:
                raise ValueError("The Markdown report must have its own path.")
        with report_lock(output):
            report = read_json(output / "findings.json")
            state = read_json(output / "state.json")
            if (report["target_dir"] != str(target) or state["target_dir"] != str(target)
                    or report["profile"] != state["profile"] or not state["score_history"]
                    or report["scan_id"] != state["score_history"][-1]["scan_id"]):
                raise ValueError("Score the current scan in this output directory first.")
            baseline = read_baseline(args.baseline, state["profile"]) if args.baseline else None
            markdown = comparison(state, report, baseline)
            if destination:
                atomic_write(destination, markdown)
        print(markdown, end="")
    except (ValueError, OSError, TypeError, KeyError) as error:
        parser.exit(1, f"Reporting failed: {error}\n")


if __name__ == "__main__":
    main()
