#!/usr/bin/env python3
"""Compare scored scans or summarize the current loop for a new session."""
import argparse
from contextlib import nullcontext
from pathlib import Path

from pqc_common import atomic_write, deduplicate, read_baseline, read_json, reject_symlinks, report_lock, report_paths
from pqc_patch import approval_status
from pqc_score import (baseline_closures, finding_context, next_candidate, render_cell, render_table,
                       verification_targets)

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
        transport = target["kind"] in {"tls", "ssh"}
        peer = check.get("peer_authentication") if transport else None
        config = check.get("effective_config") if transport else None
        yield (target["id"], f"{target['kind']} · {target['file']}:{target['line']}",
               result, check.get("group") or "—", flag(peer),
               flag(config), evidence["environment"] if check else "—", observed or "—")


def flag(value):
    return "yes" if value is True else "no" if value is False else "—"


def baseline_changes(state, inventory, baseline):
    closures = baseline_closures(inventory, deduplicate(inventory["findings"]), baseline,
                                 state["full_remediation_blockers"]["coverage"])
    previous = baseline["records"]
    before = dict(baseline["score_history"][-1],
                  findings_remaining=sum(hit["status"] != "resolved" for hit in previous.values()))
    return before, closures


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
        before, closures = baseline_changes(state, inventory, baseline)
        records = {**records, **closures}
        resolved = sorted(closures)
        # Older callers can still compare without first passing the baseline to score.
        targets = {item["id"]: item for item in state["verification_targets"]}
        targets.update((item["id"], item) for item in verification_targets(inventory, records))
        state = dict(state, verification_targets=list(targets.values()))
        checks = (state.get("runtime_evidence") or {}).get("checks", {})
        blockers = dict(blockers, verification=[identity for identity in targets
                                                if not checks.get(identity, {}).get("passed")])
    table = render_table([
        ("Metric", "Before" if baseline is None else "Reviewed baseline", "After"), ("---", "---", "---"),
        ("Readiness score", before.get("score", "—"), current["score"]),
        ("Findings remaining", before.get("findings_remaining", "—"), sum(blockers["findings"].values())),
    ])
    lines = ["# Key Rodeo · Before / after", "", table, "", "## Static findings resolved by the latest scan", ""]
    if resolved:
        results = {row[0]: row[2] for row in runtime_rows(state)}
        by_file = {}
        for target in state["verification_targets"]:
            by_file.setdefault(target["file"], []).append(results[target["id"]])
        closed_rows = [("ID", "Finding", "Source", "Runtime"), ("---", "---", "---", "---")]
        for identity in resolved[:12]:
            hit = records.get(identity)
            if hit is None:
                closed_rows.append((identity, "Stored record unavailable", "—", "—"))
            else:
                statuses = by_file.get(hit["file"], [])
                result = ("failed" if "fail" in statuses else "pending" if "pending" in statuses
                          else "passed" if statuses else "—")
                closed_rows.append((identity, hit["rule_id"], f"{hit['file']}:{hit['line']}", result))
        lines.append(render_table(closed_rows))
        if len(resolved) > 12:
            lines.append(f"\n{len(resolved) - 12} additional closures beyond this summary.")
    elif baseline is not None and blockers["coverage"]:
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


def resume_summary(state, target, patch_file=None):
    latest = state["score_history"][-1]
    blockers = state["full_remediation_blockers"]
    resolved = latest.get("resolved_ids")
    closed = ", ".join(render_cell(identity) for identity in (resolved or [])[:4]) or "—"
    if resolved and len(resolved) > 4:
        closed += f" and {len(resolved) - 4} more"
    pending = set(blockers["verification"])
    status = {row[0]: row[2] for row in runtime_rows(state)}
    targets = [item for item in state["verification_targets"] if item["id"] in pending]
    failed = any(status[item["id"]] == "fail" for item in targets)
    targets.sort(key=lambda item: status[item["id"]] != "fail")
    checks = [f"{render_cell(item['id'])} ({render_cell(item['kind'])}, {status[item['id']]})"
              for item in targets[:4]]
    pending_text = ", ".join(checks) or "—"
    if len(pending) > 4:
        pending_text += f" and {len(pending) - 4} more"
    candidate = next_candidate(state["records"]) if state["stop_reason"] == "continue" else None
    patch_status = None
    if patch_file or (candidate and candidate["status"] == "approved"):
        patch_status = approval_status(target, candidate, patch_file)
    suspect = "—"
    if candidate:
        suspect = (f"{candidate['id']} · {candidate['severity']} · {candidate['rule_id']} · "
                   f"{candidate['file']}:{candidate['line']} · {finding_context(candidate)}")
    if failed:
        next_step = "Review the failed check first. If the approved patch caused it, revert that patch and check recovery."
    elif state["stop_reason"] != "continue":
        next_step = "Review the recorded stop reason and report any remaining work."
    elif blockers["coverage"]:
        next_step = "Review the coverage gaps before drawing a closure conclusion."
    elif candidate and candidate["status"] == "approved":
        next_step = ("Continue with the approved patch." if patch_status.startswith("Patch matches")
                     else "Check that the exact intended patch still matches the recorded approval before applying it.")
    elif candidate:
        next_step = "Check usage, compatibility and a verification plan before requesting patch approval."
    elif pending:
        next_step = "Review the current scan's pending runtime targets and collect authorized evidence."
    else:
        next_step = "Review the remaining findings and any recorded policy decisions."
    return "\n".join([
        "# Key Rodeo · Resume", "",
        f"- Scope: {render_cell(state['target_dir'])}",
        f"- Profile: {render_cell(state['profile'])}",
        f"- Scan: {render_cell(latest['scan_id'])} (latest scored inventory)",
        f"- Round {state['iteration']} · score {latest['score']}/100 · stop: {render_cell(state['stop_reason'])}",
        f"- Closed this round: {closed}",
        f"- Findings remaining: {counts(blockers['findings'])}",
        f"- Coverage gaps: {counts(blockers['coverage'])}",
        f"- Pending or failed verification: {pending_text}",
        f"- Candidate to review: {render_cell(suspect)}",
        *([f"- Patch approval: {patch_status}"] if patch_status else []),
        f"- Next: {next_step}",
    ]) + "\n"


def counts(values):
    return ", ".join(f"{key}={value}" for key, value in sorted(values.items())) or "None"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output-dir")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--baseline", help="Compare with a reviewed state.json from the same scope and profile.")
    mode.add_argument("--resume", action="store_true", help="Show the current loop status without changing reports.")
    parser.add_argument("--patch-file", help="Previously reviewed Git patch to check during resume.")
    parser.add_argument("--markdown-out", help="Also write the Markdown comparison to a file.")
    args = parser.parse_args()
    if args.patch_file and not args.resume:
        parser.error("--patch-file requires --resume.")
    if args.resume and args.markdown_out:
        parser.error("--resume prints a read-only summary to stdout")
    try:
        target, output = report_paths(args.target, args.output_dir)
        destination = Path(args.markdown_out).expanduser().absolute() if args.markdown_out else None
        if destination:
            reject_symlinks(destination)
            destination = destination.resolve()
            if destination.parent == output and destination.name in MANAGED_FILES:
                raise ValueError("The Markdown report must have its own path.")
        with (nullcontext() if args.resume else report_lock(output)):
            report = read_json(output / "findings.json")
            state = read_json(output / "state.json")
            if (report["target_dir"] != str(target) or state["target_dir"] != str(target)
                    or report["profile"] != state["profile"] or not state["score_history"]
                    or report["scan_id"] != state["score_history"][-1]["scan_id"]):
                raise ValueError("Score the current scan in this output directory first.")
            if args.resume:
                markdown = resume_summary(state, target, args.patch_file)
            else:
                baseline = read_baseline(args.baseline, state["profile"]) if args.baseline else None
                markdown = comparison(state, report, baseline)
            if destination:
                atomic_write(destination, markdown)
        print(markdown, end="")
    except (ValueError, OSError, TypeError, KeyError) as error:
        parser.exit(1, f"Reporting failed: {error}\n")


if __name__ == "__main__":
    main()
