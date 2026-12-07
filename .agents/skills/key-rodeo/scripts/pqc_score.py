#!/usr/bin/env python3
"""Score a local PQC inventory and maintain migration decisions and a CycloneDX CBOM."""
import argparse
import re
from collections import Counter
from datetime import date, datetime, timezone
from html import escape
from pathlib import Path

from pqc_common import (atomic_write, deduplicate, evidence_time, now, read_baseline, read_json, report_lock, report_paths,
                        stable_hash, write_json)
from pqc_patch import approval_metadata
from pqc_sarif import sarif

WEIGHTS = {"P0": 15, "P1": 10, "P2": 5, "P3": 2}
BONUSES = {"pqc-kex-configured", "signature-transition", "ci-gate-configured"}
UNRESOLVED = {"open", "approved", "deferred", "unverified"}
PENDING = {"open", "approved", "unverified"}
NON_ASSETS = {"opaque-keystore", "opaque-binary", "legacy-crypto-dependency",
              "legacy-tls-runtime", "private-key", "adapter-review", "cnsa-kex-selection",
              "ssh-missing-pqc-kex", "tls-missing-1.3-hybrid", "certificate-expired", "legacy-tls",
              "ssh-invalid-kex", "ssh-weak-kex", "ssh-effective-config-unverified",
              "pqc-signature-selection", "cnsa-configured-cipher", "cnsa-symmetric-hash"}
SCAN_GAPS = ("unreadable", "oversized", "nonregular", "symlink_files", "symlink_dirs")
TEST_OR_EXAMPLE_DIRS = {"__tests__", "test", "tests", "fixture", "fixtures",
                        "example", "examples", "sample", "samples", "docs"}


def property_item(name, value):
    return {"name": "pqc-shield:" + name, "value": str(value)}


def cbom(report, findings):
    components = {}
    items = list(report["assets"])
    for hit in findings:
        if hit["rule_id"] not in NON_ASSETS and hit["layer"] != "artifact":
            items.append({"file": hit["file"], "line": hit["line"], "asset_type": "algorithm",
                          "algorithm": hit["algorithm"], "engine": ",".join(hit["engines"])})
    for item in items:
        kind, algorithm = item["asset_type"], item["algorithm"]
        public_digest = item.get("public_fingerprint")
        identity = stable_hash(kind, algorithm, public_digest or item["file"])
        if identity not in components:
            properties = {"assetType": kind}
            if kind == "certificate":
                properties["certificateProperties"] = {"certificateFormat": "X.509"}
                if item.get("expires_at"):
                    properties["certificateProperties"]["notValidAfter"] = item["expires_at"]
            elif kind in {"public-key", "private-key"}:
                properties = {"assetType": "related-crypto-material",
                              "relatedCryptoMaterialProperties": {"type": kind}}
                if item.get("bits"):
                    properties["relatedCryptoMaterialProperties"]["size"] = item["bits"]
            elif kind == "protocol":
                name = re.match(r"(?i)(TLS|SSL|SSH)", algorithm)
                if name:
                    protocol = name[0].lower()
                    properties["protocolProperties"] = {"type": "other" if protocol == "ssl" else protocol}
            components[identity] = {"type": "cryptographic-asset", "name": algorithm,
                                    "bom-ref": "crypto-" + identity, "cryptoProperties": properties,
                                    "evidence": {"occurrences": []}, "properties": []}
        component = components[identity]
        entry = {"location": item["file"]}
        if item.get("line"):
            entry["line"] = item["line"]
        if entry not in component["evidence"]["occurrences"]:
            component["evidence"]["occurrences"].append(entry)
        values = {"engine": item["engine"], "public-fingerprint": public_digest,
                  "key-bits": item.get("bits"), "signature-algorithm": item.get("signature_algorithm")}
        for key, value in values.items():
            if value and property_item(key, value) not in component["properties"]:
                component["properties"].append(property_item(key, value))
    return {"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "serialNumber": "urn:uuid:" + report["scan_id"], "version": 1,
            "metadata": {"timestamp": report["scan_timestamp"],
                         "properties": [property_item("profile", report["profile"])]},
            "components": list(components.values())}


def render_cell(value):
    clean = "".join(character if character.isprintable() else " " for character in str(value))
    return (escape(clean, quote=False).replace("|", "&#124;")
            .replace("[", "&#91;").replace("]", "&#93;").replace("\\", "&#92;"))


def render_table(rows):
    return "\n".join("| " + " | ".join(render_cell(item) for item in row) + " |" for row in rows)


def build_poam(records):
    rows = [("ID", "Priority", "Location", "Status", "Owner", "Target date", "Mitigation and evidence"),
            ("---", "---", "---", "---", "---", "---", "---")]
    for hit in sorted(records.values(), key=lambda item: (item["severity"], item["file"], item["id"])):
        status = hit["status"]
        if status in {"deferred", "contained"} or hit["severity"] == "P3" and status != "resolved":
            decision = hit.get("decision", {})
            rows.append((hit["id"], hit["severity"], f"{hit['file']}:{hit['line']}", status,
                         decision.get("owner", "Assign owner"), decision.get("due", "Set date"),
                         decision.get("reason", hit["recommendation"])))
    return (
        "# Plan of Action & Milestones\n\n"
        "Track legacy exceptions, interim controls, accountable owners, validation evidence and "
        "replacement dates. Review each entry on its target date or when scope changes.\n\n"
        + render_table(rows) + "\n"
    )


def update_records(report, findings, prior, same_scan):
    records = dict(prior)
    current = {hit["id"] for hit in findings}
    incomplete = any(report["coverage"].get(key) for key in SCAN_GAPS)
    for hit in findings:
        existing = prior.get(hit["id"], {})
        status = existing.get("status", "open")
        ambiguous = hit.get("identity_ambiguous") or existing.get("identity_ambiguous")
        if not same_scan and ambiguous and "decision" in existing:
            records[hit["id"]] = dict(hit, status="open", review_reason="ambiguous-finding-identity")
            continue
        if status in {"contained", "deferred"} and decision_expired(existing):
            records[hit["id"]] = dict(hit, status="open", review_reason="exception-expired")
            continue
        records[hit["id"]] = dict(hit, status="open" if status in {"resolved", "unverified"} else status)
        if "decision" in existing and status in {"deferred", "contained", "approved"}:
            records[hit["id"]]["decision"] = existing["decision"]
    for identifier, hit in prior.items():
        if identifier in current or hit["status"] == "resolved":
            continue
        vanished_engine = not set(hit["engines"]).intersection(report["engines_used"])
        if set(hit["engines"]).isdisjoint({"builtin-python"}) and report["coverage"].get("adapter_inputs_withheld"):
            vanished_engine = True
        needs_artifact = hit["layer"] == "artifact" and (
            report["coverage"].get("unparsed_artifacts") or "builtin-openssl" not in report["engines_used"])
        status = "unverified" if incomplete or vanished_engine or needs_artifact else "resolved"
        if status == "unverified" and hit["status"] in {"contained", "deferred"} and not decision_expired(hit):
            records[identifier] = dict(hit, scan_evidence="absent")
        else:
            records[identifier] = dict(hit, status=status, scan_evidence="absent")
    return records


def apply_decision(args, records, target):
    if not args.decision:
        return
    identifier, status = args.decision
    if identifier not in records or records[identifier]["status"] == "resolved":
        raise ValueError("Decision requires a current or unverified finding ID.")
    if status in {"contained", "deferred"} and not (args.reason or "").strip():
        raise ValueError("A concise decision reason is required for defer and contain.")
    if status == "contained" and (not (args.owner or "").strip() or not args.due):
        raise ValueError("Containment requires an owner, target date and evidence of the deployed control.")
    if args.due:
        if date.fromisoformat(args.due) < datetime.now(timezone.utc).date():
            raise ValueError("Decision target date must not be in the past.")
    hit = records[identifier]
    if status == "open":
        hit.pop("decision", None)
        hit["status"] = "unverified" if hit.get("scan_evidence") == "absent" else "open"
    else:
        hit["status"] = status
        hit["decision"] = {"reason": args.reason or "Approved for one proposed change", "at": now()}
        if args.patch_file:
            hit["decision"]["patch"] = approval_metadata(target, args.patch_file)
        if args.owner:
            hit["decision"]["owner"] = args.owner
        if args.due:
            hit["decision"]["due"] = args.due


def decision_expired(hit):
    due = hit.get("decision", {}).get("due")
    return bool(due and date.fromisoformat(due) < datetime.now(timezone.utc).date())


def score_breakdown(report, records):
    deductions = {}
    critical = {}
    residual = Counter()
    for hit in records.values():
        if hit["status"] != "resolved":
            residual[hit["status"]] += 1
        if hit["status"] in UNRESOLVED:
            rule = hit["rule_id"]
            deductions[rule] = max(deductions.get(rule, 0), WEIGHTS[hit["severity"]])
            if hit["severity"] in {"P0", "P1"}:
                critical[rule] = max(critical.get(rule, 0), WEIGHTS[hit["severity"]])
    bonuses = {signal: 5 for signal in sorted(set(report["signals"]).intersection(BONUSES))}
    return {
        "base_points": 100,
        "penalty_points": sum(deductions.values()),
        "bonus_points": sum(bonuses.values()),
        "critical_penalty_points": sum(critical.values()),
        "deductions_by_rule": dict(sorted(deductions.items(), key=lambda item: (-item[1], item[0]))),
        "bonuses_by_signal": bonuses,
        "findings_by_unresolved_status": dict(sorted(residual.items())),
    }


def exit_reason(records, score, target, iteration, maximum, blockers):
    active = [hit for hit in records.values() if hit["status"] != "resolved"]
    if target == 100:
        if score == 100 and not any(blockers.values()):
            return "target-reached"
    else:
        if active and not blockers["coverage"] and all(
            hit["status"] in {"deferred", "contained"} and hit.get("scan_evidence") != "absent"
            for hit in active
        ):
            return "decisions-recorded"
        critical = any(hit["severity"] in {"P0", "P1"} and hit["status"] != "contained" for hit in active)
        if not blockers["coverage"] and not critical and score >= target and not blockers["verification"]:
            return "target-reached"
    if iteration >= maximum:
        return "iteration-limit"
    return "continue"


def covered_files(report):
    return sum(report["coverage"].get(layer, 0) for layer in
               ("code", "config", "dependency", "artifact"))


def full_remediation_blockers(report, breakdown):
    coverage = {name: report["coverage"][name] for name in
                (*SCAN_GAPS, "unparsed_artifacts", "requested_adapter_gaps")
                if report["coverage"].get(name)}
    if not covered_files(report):
        coverage["no_eligible_files"] = True
    return {"findings": breakdown["findings_by_unresolved_status"], "coverage": coverage}


def baseline_closures(report, findings, baseline, coverage_gaps):
    if not baseline["score_history"]:
        raise ValueError("Score the reviewed baseline before comparing it.")
    if coverage_gaps:
        return {}
    previous = baseline["records"]
    reconciled = update_records(report, findings, previous, same_scan=False)
    return {identity: reconciled[identity] for identity, hit in previous.items()
            if hit["status"] != "resolved" and reconciled[identity]["status"] == "resolved"}


def verification_targets(report, records):
    targets = list(report.get("verification_targets", []))
    transport_files = {item["file"] for item in targets}
    changed_files = {hit["file"] for hit in records.values()
                     if hit["status"] == "resolved"
                     and (hit["layer"] != "config" or hit["file"] not in transport_files)}
    targets.extend({"kind": "change", "file": file, "line": 0, "groups": []}
                   for file in sorted(changed_files))
    counts = Counter()
    for entry in targets:
        scope = (entry["kind"], entry["file"], entry["line"])
        counts[scope] += 1
        yield dict(entry, id=stable_hash(*scope, counts[scope])[:16])


def merge_evidence(previous, incoming, target_ids):
    if not previous or previous["scan_id"] != incoming["scan_id"]:
        return incoming
    if previous["environment"] != incoming["environment"]:
        raise ValueError("Appended evidence must use the same environment as the current scan's evidence.")
    checks = {
        identity: dict(check, observed_at=evidence_time(
            check.get("observed_at", previous["observed_at"])).isoformat())
        for identity, check in previous["checks"].items() if identity in target_ids
    }
    for identity, check in incoming["checks"].items():
        existing = checks.get(identity)
        if existing:
            observed = evidence_time(check["observed_at"])
            prior = evidence_time(existing["observed_at"])
            if observed < prior:
                raise ValueError(f"Evidence for target {identity} is older than the stored observation.")
            if observed == prior and check != existing:
                # A tied pass must not erase a failure or block other checks in the receipt.
                if existing.get("result") == "fail" and check["passed"]:
                    continue
                if not (existing["passed"] and check["result"] == "fail"):
                    raise ValueError(f"Conflicting evidence for target {identity} has the same timestamp.")
        checks[identity] = check
    latest = max(previous["observed_at"], incoming["observed_at"], key=evidence_time)
    return dict(incoming, observed_at=latest, checks=checks)


def runtime_evidence(args, report, state, targets):
    previous = state.get("runtime_evidence")
    receipt = args.append_evidence or args.evidence
    if not receipt:
        return previous if previous and previous.get("scan_id") == report["scan_id"] else None
    evidence = read_json(Path(receipt).expanduser())
    if evidence.get("scan_id") != report["scan_id"]:
        raise ValueError("Evidence must identify the current scan_id.")
    if not isinstance(evidence.get("checks"), list):
        raise ValueError("Evidence requires a checks list.")
    observed = evidence_time(evidence["observed_at"])
    scanned = evidence_time(report["scan_timestamp"])
    if not scanned <= observed <= datetime.now(timezone.utc):
        raise ValueError("Evidence timestamp must be between the scan and the current time.")
    if evidence["environment"] not in {"local", "synthetic", "staging"}:
        raise ValueError("Evidence environment must be local, synthetic or staging.")
    by_id = {item["id"]: item for item in targets}
    verified = {}
    for check in evidence["checks"]:
        identity = check["id"]
        if identity not in by_id or identity in verified:
            raise ValueError("Evidence contains an unknown or duplicate verification target.")
        target = by_id[identity]
        check_time = evidence_time(check.get("observed_at", evidence["observed_at"]))
        if not scanned <= check_time <= observed:
            raise ValueError("Check timestamp must be between the scan and its receipt.")
        build, reference = check["build"].strip(), check["reference"].strip()
        if not build or not reference or len(build) > 120 or len(reference) > 240:
            raise ValueError("Evidence requires a short build and test reference.")
        passed = check.get("result") == "pass"
        group = check.get("group", "")
        if not isinstance(group, str) or len(group) > 100:
            raise ValueError("Evidence group must be a short algorithm name.")
        if target["kind"] in {"ssh", "tls"}:
            expected = target["groups"]
            if target["kind"] == "tls":
                expected = [item.casefold() for item in expected]
            accepted = group.casefold() if target["kind"] == "tls" else group
            passed = passed and accepted in expected and check.get("effective_config") is True \
                and check.get("peer_authentication") is True
        pending = check.get("result") == "pending" and target["kind"] == "tls" and not target["groups"]
        result = "pass" if passed else "pending" if pending else "fail"
        verified[identity] = {"passed": passed, "result": result, "build": build, "reference": reference,
                              "observed_at": check_time.isoformat(),
                              "group": group, "effective_config": check.get("effective_config") is True,
                              "peer_authentication": check.get("peer_authentication") is True}
    normalized = {"scan_id": report["scan_id"], "observed_at": evidence["observed_at"],
                  "environment": evidence["environment"], "checks": verified}
    return merge_evidence(previous, normalized, by_id) if args.append_evidence else normalized


def finding_context(hit):
    path = Path(hit["file"].casefold())
    parts, name = path.parts, path.name
    if (TEST_OR_EXAMPLE_DIRS.intersection(parts[:-1]) or name.startswith("test_")
            or any(marker in name for marker in (".test.", ".spec."))
            or Path(name).stem.endswith(("_test", "_spec"))):
        return "test/example path"
    return "deployment context unverified"


def next_candidate(records):
    candidates = (hit for hit in records.values() if hit["status"] in {"open", "approved"}
                  and not hit.get("identity_ambiguous") and hit.get("scan_evidence") != "absent")
    return min(candidates, key=lambda hit: (finding_context(hit) == "test/example path", hit["severity"],
                                           hit["file"], hit["line"], hit["id"]), default=None)


def show_summary(state, records, report, output):
    latest = state["score_history"][-1]
    breakdown = state["score_breakdown"]
    counts = Counter(hit["severity"] for hit in records.values() if hit["status"] in PENDING)
    print(f"Round {state['iteration']} | readiness {latest['score']}/100 ({latest['delta']:+d})"
          f" | {state['stop_reason']}")
    print(f"Score components: {breakdown['base_points']} base - {breakdown['penalty_points']} penalties"
          f" + {breakdown['bonus_points']} bonuses (bounded to 0–100).")
    exceptions = breakdown["findings_by_unresolved_status"]
    if exceptions:
        print("Remaining by status: " + ", ".join(f"{count} {name}" for name, count in exceptions.items()))
    coverage = state["full_remediation_blockers"]["coverage"]
    if coverage:
        print("Coverage gaps: " + ", ".join(f"{name}={value}" for name, value in coverage.items()))
    pending_evidence = state["full_remediation_blockers"]["verification"]
    if pending_evidence:
        print(f"Runtime evidence pending or failed: {len(pending_evidence)} targets (see state.json).")
    print(f"Profile: {report['profile']} | CBOM: {output / 'cbom.json'} | POA&M: {output / 'POAM.md'}")
    print("Pending: " + ", ".join(f"{priority} {counts[priority]}" for priority in WEIGHTS))
    ordered = sorted((hit for hit in records.values() if hit["status"] in PENDING),
                     key=lambda hit: (hit["severity"], hit["file"], hit["line"]))
    print(render_table([("ID", "Priority", "Source", "Finding", "Status"),
                        ("---", "---", "---", "---", "---")] +
                       [(hit["id"], hit["severity"], f"{hit['file']}:{hit['line']}", hit["rule_id"],
                         hit["status"]) for hit in ordered[:12]]))
    if len(ordered) > 12:
        print(f"{len(ordered) - 12} additional pending findings in state.json.")
    candidate = next_candidate(records)
    if candidate:
        print(f"Suggested next finding: {candidate['id']} | {candidate['rule_id']} "
              f"| {render_cell(candidate['file'])}:{candidate['line']} "
              f"| {finding_context(candidate)} (review before proposing a change)")


def score(args):
    target, output = report_paths(args.target, args.output_dir)
    with report_lock(output):
        report = read_json(output / "findings.json")
        if report["schema_version"] != "1.0" or report["target_dir"] != str(target):
            raise ValueError("Findings do not belong to this target or use an unsupported schema.")
        state_file = output / "state.json"
        state = read_json(state_file) if state_file.exists() else {
            "schema_version": "1.0", "target_dir": str(target), "profile": report["profile"],
            "iteration": 0, "score_history": [], "records": {},
        }
        if state["target_dir"] != str(target) or state["profile"] != report["profile"]:
            raise ValueError("Use a dedicated output directory for each target and profile.")
        target_score = args.target_score if args.target_score is not None else state.get("target_score", 85)
        history = state["score_history"]
        same_scan = bool(history) and history[-1]["scan_id"] == report["scan_id"]
        hits = deduplicate(report["findings"])
        reference = read_baseline(args.baseline, report["profile"]) if args.baseline else None
        records = update_records(report, hits, state["records"], same_scan)
        apply_decision(args, records, target)
        breakdown = score_breakdown(report, records)
        blockers = full_remediation_blockers(report, breakdown)
        base = breakdown["base_points"]
        value = max(0, min(base - breakdown["critical_penalty_points"],
                           base - breakdown["penalty_points"] + breakdown["bonus_points"]))
        if blockers["findings"] or blockers["coverage"]:
            value = min(value, 99)
        closures = {identity: hit for identity, hit in state.get("baseline_closures", {}).items()
                    if identity not in records}
        if reference is not None:
            closures.update(baseline_closures(report, hits, reference, blockers["coverage"]))
        targets = list(verification_targets(report, {**closures, **records}))
        evidence = runtime_evidence(args, report, state, targets)
        verified = evidence["checks"] if evidence else {}
        blockers["verification"] = [item["id"] for item in targets if
                                    not verified.get(item["id"], {}).get("passed")]
        resolved = history[-1].get("resolved_ids", []) if same_scan else sorted(
            identity for identity, hit in state["records"].items()
            if hit["status"] != "resolved" and records[identity]["status"] == "resolved"
        )
        if same_scan:
            history.pop()
        state["iteration"] += int(not same_scan)
        old_score = history[-1]["score"] if history else value
        history.append({"scan_id": report["scan_id"], "timestamp": report["scan_timestamp"],
                        "score": value, "delta": value - old_score, "resolved_ids": resolved,
                        "findings_remaining": sum(blockers["findings"].values())})
        state.update(records=records, score_breakdown=breakdown, target_score=target_score,
                     max_iterations=args.max_iterations, full_remediation_blockers=blockers,
                     verification_targets=targets, runtime_evidence=evidence, baseline_closures=closures,
                     stop_reason=exit_reason(records, value, target_score, state["iteration"],
                                             args.max_iterations, blockers))

        write_json(output / "cbom.json", cbom(report, hits))
        if args.sarif:
            write_json(output / "results.sarif", sarif(hits))
        atomic_write(output / "POAM.md", build_poam(records))
        write_json(state_file, state)
        show_summary(state, records, report, output)
        if args.gate:
            if not covered_files(report) or any(report["coverage"].get(key) for key in
                                                 (*SCAN_GAPS, "requested_adapter_gaps")):
                print("PQC gate failed: no eligible files or incomplete local file coverage.")
                return 1
            baseline = set()
            if reference is not None:
                baseline = {hit["id"] for hit in reference["records"].values()
                            if hit.get("identity_key") and not hit.get("identity_ambiguous")
                            and hit.get("scan_evidence") != "absent" and not decision_expired(hit)
                            and (hit["status"] in UNRESOLVED or hit["status"] == "contained"
                                 and hit.get("decision", {}).get("owner")
                                 and hit.get("decision", {}).get("due"))}
            active = [hit["id"] for hit in records.values() if hit["severity"] in {"P0", "P1"}
                      and (hit["status"] in UNRESOLVED or hit.get("scan_evidence") == "absent"
                           and hit["status"] != "resolved")
                      and (hit["id"] not in baseline or hit.get("identity_ambiguous"))]
            if active:
                print(f"PQC gate failed: {len(active)} in-scope P0/P1 findings.")
                return 2
        if args.require_closure and (value != 100 or any(blockers.values())):
            print("PQC closure check failed: review remaining findings, coverage and verification.")
            if blockers["verification"]:
                print("Pending or failed verification targets: " + ", ".join(blockers["verification"]))
            return 3
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output-dir")
    parser.add_argument("--target-score", type=int,
                        help="Persist the loop target (default: 85). Use 100 to require full remediation.")
    parser.add_argument("--max-iterations", type=int, default=10)
    decisions = parser.add_mutually_exclusive_group()
    for flag, status in (("--approve", "approved"), ("--defer", "deferred"),
                         ("--contain", "contained"), ("--reopen", "open")):
        decisions.add_argument(flag, metavar="ID", dest=status)
    parser.add_argument("--patch-file", help="Reviewed Git patch to bind to --approve.")
    parser.add_argument("--reason")
    parser.add_argument("--owner")
    parser.add_argument("--due", metavar="YYYY-MM-DD")
    parser.add_argument("--gate", action="store_true", help="Exit 2 on an outstanding P0/P1.")
    parser.add_argument("--require-closure", action="store_true",
                        help="Exit 3 unless the score is 100 and all remediation blockers are cleared.")
    parser.add_argument("--baseline", help="Reviewed state.json for comparison and optional gating.")
    parser.add_argument("--sarif", action="store_true", help="Write results.sarif for the current inventory.")
    evidence = parser.add_mutually_exclusive_group()
    evidence.add_argument("--evidence", help="Replace reviewed runtime evidence for the current scan.")
    evidence.add_argument("--append-evidence", help="Merge a reviewed receipt into the current scan's evidence.")
    args = parser.parse_args()
    if (args.target_score is not None and not 0 <= args.target_score <= 100) or args.max_iterations < 1:
        parser.error("Target score must be 0–100 and max iterations must be at least 1.")
    if args.patch_file and not args.approved:
        parser.error("--patch-file requires --approve.")
    args.decision = next(((getattr(args, status), status) for status in
                          ("approved", "deferred", "contained", "open") if getattr(args, status)), None)
    try:
        return score(args)
    except (ValueError, OSError, KeyError, TypeError, AttributeError) as error:
        parser.exit(1, f"Scoring failed: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
