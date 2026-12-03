"""Export the current Key Rodeo inventory as SARIF 2.1.0."""
from pathlib import PurePosixPath
from urllib.parse import quote

LEVEL = {"P0": "error", "P1": "error", "P2": "warning", "P3": "note"}


def source_location(finding):
    path = PurePosixPath(finding["file"])
    if path.is_absolute() or not path.parts or ".." in path.parts:
        raise ValueError("SARIF findings must use paths relative to the scan root.")
    location = {"artifactLocation": {"uri": quote(path.as_posix(), safe="/")}}
    if finding["line"] > 0:
        location["region"] = {"startLine": finding["line"]}
    return {"physicalLocation": location}


def sarif(findings):
    rules = {}
    results = []
    for hit in sorted(findings, key=lambda item: (item["rule_id"], item["file"], item["line"], item["id"])):
        rule = hit["rule_id"]
        priority = hit["severity"]
        title = rule.replace("-", " ").capitalize()
        rules.setdefault(rule, {"id": rule, "shortDescription": {"text": title}})
        results.append({
            "ruleId": rule,
            "level": LEVEL[priority],
            "message": {"text": f"{priority} · {title}. {hit['recommendation']}"},
            "locations": [source_location(hit)],
            "partialFingerprints": {"primaryLocationLineHash": f"{hit['fingerprint']}:1"},
            "properties": {"keyRodeoPriority": priority, "keyRodeoPqcStatus": hit["pqc_status"]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Key Rodeo", "informationUri": "https://github.com/altaidevorg/key-rodeo",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }
