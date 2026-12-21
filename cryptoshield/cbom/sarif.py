"""SARIF 2.1.0 Exporter & CI/CD 2027 Policy Gate Evaluator."""

from __future__ import annotations

from typing import Any, Dict, List


def to_sarif(scan_report: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a CryptoShield 2027 CBOM scan report into SARIF 2.1.0 JSON for CI/CD."""
    rules_seen: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    level_map = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "note",
    }

    for f in scan_report["findings"]:
        if f["quantum_status"] == "QUANTUM_SAFE":
            continue
        rid = f["rule_id"]
        if rid not in rules_seen:
            rules_seen[rid] = {
                "id": rid,
                "name": f["algorithm"],
                "shortDescription": {"text": f"{f['algorithm']} ({f['quantum_status']})"},
                "fullDescription": {
                    "text": f"AI-break risk: {f['ai_break_risk']}. Replace with: {f['recommended_replacement']} ({f['standard_ref']})."
                },
            }
        results.append(
            {
                "ruleId": rid,
                "level": level_map.get(f["severity"], "warning"),
                "message": {
                    "text": (
                        f"{f['algorithm']} detected [{f['deadline_status']}]. "
                        f"Migrate to {f['recommended_replacement']} before Microsoft Dec 2027 target."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file_path"]},
                            "region": {"startLine": f["line_number"]},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CryptoShield-2027",
                        "version": "2.0.0",
                        "informationUri": "https://www.microsoft.com/en-us/security/blog/2026/12/18/accelerating-the-transition-to-stronger-cryptography/",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def evaluate_ci_gate(
    scan_report: Dict[str, Any],
    min_score: int = 80,
    fail_on_critical: bool = True,
    max_hndl: int = 0,
) -> Dict[str, Any]:
    """Evaluate whether a repository passes the 2027 PQC CI/CD release gate."""
    reasons: List[str] = []
    score = scan_report["readiness_score"]
    critical = scan_report["severity_counts"]["CRITICAL"]
    hndl = scan_report["hndl_exposed_count"]

    if score < min_score:
        reasons.append(f"2027 readiness score {score}/100 is below gate minimum {min_score}/100")
    if fail_on_critical and critical > 0:
        reasons.append(f"Found {critical} CRITICAL classical/broken cryptographic asset(s)")
    if hndl > max_hndl:
        reasons.append(f"Found {hndl} HNDL-exposed asset(s) (max allowed: {max_hndl})")

    return {
        "passed": len(reasons) == 0,
        "readiness_score": score,
        "critical_count": critical,
        "hndl_exposed_count": hndl,
        "thresholds": {
            "min_score": min_score,
            "fail_on_critical": fail_on_critical,
            "max_hndl": max_hndl,
        },
        "failure_reasons": reasons,
    }
