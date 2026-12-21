"""Multi-Repo Enterprise Portfolio 2027 PQC Scanner & Executive Report Generator."""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any, Dict, List

from cryptoshield.cbom.scanner import IGNORED_DIRS, MS_2027_DEADLINE, scan_directory


def scan_portfolio(
    parent_dir: str | Path,
    max_repos: int = 12,
    repo_names: List[str] | None = None,
) -> Dict[str, Any]:
    """Scan multiple child repositories under parent_dir and rank by 2027 PQC urgency."""
    root = Path(parent_dir).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Portfolio root not found: {root}")

    if repo_names:
        candidates = [root / name for name in repo_names if (root / name).is_dir()]
    else:
        candidates = [
            p
            for p in sorted(root.iterdir())
            if p.is_dir() and not p.name.startswith(".") and p.name not in IGNORED_DIRS
        ][:max_repos]

    repo_summaries: List[Dict[str, Any]] = []
    for repo in candidates:
        rep = scan_directory(repo)
        repo_summaries.append(
            {
                "repo_name": repo.name,
                "path": str(repo),
                "files_scanned": rep["files_scanned"],
                "readiness_score": rep["readiness_score"],
                "critical": rep["severity_counts"]["CRITICAL"],
                "high": rep["severity_counts"]["HIGH"],
                "hndl_exposed": rep["hndl_exposed_count"],
                "quantum_safe": rep["quantum_safe_count"],
                "total_findings": rep["total_findings"],
            }
        )

    # Rank highest urgency first: lowest readiness score, then highest HNDL/critical count
    repo_summaries.sort(key=lambda r: (r["readiness_score"], -r["hndl_exposed"], -r["critical"]))

    avg_score = (
        round(sum(r["readiness_score"] for r in repo_summaries) / len(repo_summaries), 1)
        if repo_summaries
        else 100.0
    )
    total_critical = sum(r["critical"] for r in repo_summaries)
    total_hndl = sum(r["hndl_exposed"] for r in repo_summaries)
    total_pqc = sum(r["quantum_safe"] for r in repo_summaries)
    months_left = max(0.0, round((MS_2027_DEADLINE - dt.date.today()).days / 30.4375, 1))

    return {
        "portfolio_root": str(root),
        "scanned_at": dt.date.today().isoformat(),
        "ms_2027_deadline": MS_2027_DEADLINE.isoformat(),
        "months_remaining": months_left,
        "repos_scanned": len(repo_summaries),
        "org_readiness_score": avg_score,
        "total_critical": total_critical,
        "total_hndl_exposed": total_hndl,
        "total_quantum_safe": total_pqc,
        "repos": repo_summaries,
    }


def render_executive_markdown(portfolio: Dict[str, Any]) -> str:
    """Render a board-ready Executive 2027 PQC Readiness Briefing in Markdown."""
    lines = [
        "# Executive 2027 Post-Quantum Cryptography Readiness Briefing",
        "",
        f"- **Portfolio Root:** `{portfolio['portfolio_root']}`",
        f"- **Assessment Date:** {portfolio['scanned_at']}",
        f"- **Microsoft SFI Target Deadline:** {portfolio['ms_2027_deadline']} ({portfolio['months_remaining']} months remaining)",
        f"- **Organization Readiness Score:** **{portfolio['org_readiness_score']}/100** across {portfolio['repos_scanned']} repositories",
        f"- **Total CRITICAL Classical Findings:** {portfolio['total_critical']} | **HNDL-Exposed Assets:** {portfolio['total_hndl_exposed']} | **Quantum-Safe Assets:** {portfolio['total_quantum_safe']}",
        "",
        "## Priority Remediation Ranking (Highest 2027 Risk First)",
        "",
        "| Rank | Repository | Readiness | CRITICAL | HIGH | HNDL Exposed | Quantum-Safe | Files |",
        "|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    for idx, r in enumerate(portfolio["repos"], start=1):
        lines.append(
            f"| {idx} | `{r['repo_name']}` | **{r['readiness_score']}/100** | {r['critical']} | {r['high']} | {r['hndl_exposed']} | {r['quantum_safe']} | {r['files_scanned']} |"
        )
    lines.extend(
        [
            "",
            "## Recommended Immediate Actions (Aligned with Microsoft Dec 18, 2026 Guidance)",
            "1. **Run automated PQC codemod (`cryptoshield remediate`)** on all repositories scoring below 80/100.",
            "2. **Enable Hybrid `X25519MLKEM768` TLS 1.3** on external ingress and inter-service meshes to neutralize HNDL & AI-accelerated ECC breaks.",
            "3. **Rotate legacy KMS vaults (`cryptoshield kms-rotate`)** and enforce **Hybrid JWT (`Ed25519+WOTS+-Merkle`)** on privileged identity tokens.",
            "4. **Enforce CI/CD SARIF gate (`cryptoshield gate --min-score 80`)** to prevent classical-only regressions.",
        ]
    )
    return "\n".join(lines) + "\n"
