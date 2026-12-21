"""Thread-Safe Prometheus OpenMetrics Exporter & 2027 PQC Compliance Alert Evaluator."""

from __future__ import annotations

import threading
import time
from typing import Any, Dict, List


class MetricsRegistry:
    """In-process thread-safe telemetry registry exporting standard Prometheus text format."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started_at = time.time()
        self.api_requests_total: int = 0
        self.pqc_handshakes_total: int = 0
        self.downgrades_blocked_total: int = 0
        self.kms_pqc_coverage_ratio: float = 0.0
        self.last_scan_readiness_score: float = 100.0
        self.active_policy_compliant: bool = True

    def inc_request(self) -> None:
        with self._lock:
            self.api_requests_total += 1

    def inc_handshake(self) -> None:
        with self._lock:
            self.pqc_handshakes_total += 1

    def inc_downgrade_blocked(self) -> None:
        with self._lock:
            self.downgrades_blocked_total += 1

    def update_state(
        self,
        kms_coverage_pct: float | None = None,
        scan_score: float | None = None,
        policy_compliant: bool | None = None,
    ) -> None:
        with self._lock:
            if kms_coverage_pct is not None:
                self.kms_pqc_coverage_ratio = round(kms_coverage_pct / 100.0, 4)
            if scan_score is not None:
                self.last_scan_readiness_score = float(scan_score)
            if policy_compliant is not None:
                self.active_policy_compliant = bool(policy_compliant)

    def evaluate_alerts(self) -> Dict[str, Any]:
        """Evaluate live 2027 SFI compliance & security alerts."""
        with self._lock:
            alerts: List[Dict[str, str]] = []
            if not self.active_policy_compliant:
                alerts.append(
                    {
                        "id": "P0_NON_COMPLIANT_POLICY",
                        "severity": "CRITICAL",
                        "message": "Active crypto-agility policy is non-compliant with Microsoft Dec 2027 hybrid PQC target.",
                    }
                )
            if self.kms_pqc_coverage_ratio < 1.0:
                alerts.append(
                    {
                        "id": "P1_VAULT_BELOW_100_PQC",
                        "severity": "HIGH",
                        "message": f"KMS vault PQC coverage is {self.kms_pqc_coverage_ratio * 100:.1f}% (< 100%). Run fleet rotation.",
                    }
                )
            if self.last_scan_readiness_score < 80.0:
                alerts.append(
                    {
                        "id": "P1_REPO_BELOW_2027_GATE",
                        "severity": "HIGH",
                        "message": f"Latest CBOM readiness score is {self.last_scan_readiness_score:.0f}/100 (< 80 gate).",
                    }
                )
            if self.downgrades_blocked_total > 0:
                alerts.append(
                    {
                        "id": "INFO_DOWNGRADES_BLOCKED",
                        "severity": "INFO",
                        "message": f"Anti-downgrade guard blocked {self.downgrades_blocked_total} classical downgrade probe(s).",
                    }
                )
            return {
                "alert_count": len(alerts),
                "healthy": not any(a["severity"] in ("CRITICAL", "HIGH") for a in alerts),
                "alerts": alerts,
            }

    def render_prometheus_text(self) -> str:
        """Render standard Prometheus OpenMetrics text exposition format."""
        with self._lock:
            uptime = round(time.time() - self._started_at, 2)
            lines = [
                "# HELP cryptoshield_api_requests_total Total HTTP API requests served.",
                "# TYPE cryptoshield_api_requests_total counter",
                f"cryptoshield_api_requests_total {self.api_requests_total}",
                "# HELP cryptoshield_pqc_handshakes_total Total Hybrid PQC TLS 1.3 handshakes completed.",
                "# TYPE cryptoshield_pqc_handshakes_total counter",
                f"cryptoshield_pqc_handshakes_total {self.pqc_handshakes_total}",
                "# HELP cryptoshield_downgrades_blocked_total Total classical downgrade attempts blocked.",
                "# TYPE cryptoshield_downgrades_blocked_total counter",
                f"cryptoshield_downgrades_blocked_total {self.downgrades_blocked_total}",
                "# HELP cryptoshield_kms_pqc_coverage_ratio Fraction of KMS vault records protected by PQC (0.0-1.0).",
                "# TYPE cryptoshield_kms_pqc_coverage_ratio gauge",
                f"cryptoshield_kms_pqc_coverage_ratio {self.kms_pqc_coverage_ratio}",
                "# HELP cryptoshield_last_scan_readiness_score Latest CBOM 2027 readiness score (0-100).",
                "# TYPE cryptoshield_last_scan_readiness_score gauge",
                f"cryptoshield_last_scan_readiness_score {self.last_scan_readiness_score}",
                "# HELP cryptoshield_active_policy_compliant 1 if active policy meets Dec 2027 target else 0.",
                "# TYPE cryptoshield_active_policy_compliant gauge",
                f"cryptoshield_active_policy_compliant {1 if self.active_policy_compliant else 0}",
                "# HELP cryptoshield_uptime_seconds Control plane uptime in seconds.",
                "# TYPE cryptoshield_uptime_seconds gauge",
                f"cryptoshield_uptime_seconds {uptime}",
            ]
            return "\n".join(lines) + "\n"
