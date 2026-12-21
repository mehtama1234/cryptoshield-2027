"""Generate Production 2027 PQC IaC Bundles (GitHub Actions, Kubernetes Sidecar, Nginx TLS 1.3)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict


def generate_iac_templates(
    service_name: str = "core-treasury-api",
    min_readiness_score: int = 80,
) -> Dict[str, str]:
    """Return production-ready 2027 PQC IaC manifests keyed by relative file path."""
    gh_actions = f"""name: CryptoShield 2027 PQC Readiness Gate
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  pqc-2027-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Run CryptoShield 2027 CBOM & Policy Gate (MS Dec 2027 SFI Target)
        run: |
          python -m cryptoshield scan . --out cbom-2027.cdx.json
          python -m cryptoshield gate . --min-score {min_readiness_score} --sarif-out cryptoshield.sarif.json
      - name: Upload SARIF 2.1.0 to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: cryptoshield.sarif.json
"""

    k8s_sidecar = f"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: {service_name}
  labels:
    app: {service_name}
    security.cryptoshield.io/pqc-policy: "hybrid-pqc-2027"
spec:
  replicas: 2
  selector:
    matchLabels:
      app: {service_name}
  template:
    metadata:
      labels:
        app: {service_name}
    spec:
      containers:
        - name: legacy-app
          image: registry.internal/{service_name}:latest
          ports:
            - containerPort: 8080
          env:
            - name: BIND_HOST
              value: "127.0.0.1"
        - name: cryptoshield-pqc-sidecar
          image: registry.internal/cryptoshield-2027:latest
          args:
            - "--mode=egress"
            - "--suite=X25519MLKEM768-ChaCha20Poly1305"
            - "--auth=ML-DSA-44"
            - "--anti-downgrade=strict"
            - "--upstream=127.0.0.1:8080"
          ports:
            - name: pqc-tunnel
              containerPort: 8443
          securityContext:
            runAsNonRoot: true
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
"""

    nginx_conf = f"""# Hardened 2027 Hybrid Post-Quantum TLS 1.3 Ingress ({service_name})
# Aligned with Microsoft Dec 18, 2026 SFI Target & NIST FIPS 203 (ML-KEM-768)
server {{
    listen 443 ssl http2;
    server_name {service_name}.corp.internal;

    # Strictly disable legacy TLS 1.0/1.1/1.2 (blocks classical downgrade)
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519;
    ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
    ssl_prefer_server_ciphers off;

    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    add_header X-CryptoShield-2027-Policy "X25519MLKEM768-Hybrid" always;

    location / {{
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
    }}
}}
"""

    return {
        ".github/workflows/cryptoshield-2027-gate.yml": gh_actions,
        f"k8s/{service_name}-pqc-sidecar.yaml": k8s_sidecar,
        f"nginx/{service_name}-pqc-2027-tls13.conf": nginx_conf,
    }


def write_iac_pack(
    output_dir: str | Path,
    service_name: str = "core-treasury-api",
    min_readiness_score: int = 80,
) -> Dict[str, Any]:
    """Write all production 2027 PQC IaC templates to output_dir and return manifest."""
    root = Path(output_dir).resolve()
    templates = generate_iac_templates(service_name=service_name, min_readiness_score=min_readiness_score)
    written: list[str] = []
    for rel_path, content in templates.items():
        dest = root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        written.append(str(dest))
    return {
        "output_dir": str(root),
        "service_name": service_name,
        "files_written": written,
        "templates": templates,
    }
