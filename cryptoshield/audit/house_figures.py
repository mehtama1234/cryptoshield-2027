"""Hand-made figures in the house ink, built from real run results (standard library only).

Used by the report generator (``html_report.py``) and by ``tools/house_style/build.py``, which writes the same
figure into the workbench page. Every figure carries exactly one evidence label from ``EVIDENCE_LABELS``.
"""

from __future__ import annotations

import html
from typing import Any, Dict

# The evidence labels a figure may carry (tools/house_style/labels.txt). "Illustrative" is for drawings only.
EVIDENCE_LABELS = ("Measured", "Simulated", "Planning estimate", "Assumed", "Not known", "Illustrative")

# The first burst of data a new connection may send before it must wait for a reply, in bytes.
# It is the same value the code checks against (cryptoshield/crypto/mtc_pki.py, TCP_IW10_BYTES).
FIRST_BURST_BYTES = 14600


def _fmt(n: int) -> str:
    return f"{int(n):,}"


def connection_size_figure(mtc_comp: Dict[str, Any], n: int = 1, label: str = "Measured") -> str:
    """Two bars drawn to one scale: the connection with a three-file chain and the connection with a compact
    server ID, against the first-burst limit (a dashed line). ``mtc_comp`` is the result of
    ``tls13_mtc.compare_live_x509_vs_mtc_tls13()``; no number here is typed in by hand."""
    if label not in EVIDENCE_LABELS:
        raise ValueError(f"evidence label {label!r} is not one of {EVIDENCE_LABELS}")
    old = int(mtc_comp["x509_hybrid_tls13"]["total_wire_bytes"])
    new = int(mtc_comp["mtc_hybrid_tls13"]["total_wire_bytes"])
    pct = mtc_comp["wire_reduction_pct"]
    top = max(old, new, FIRST_BURST_BYTES)
    W, H = 1000.0, 36.0

    def x(v: int) -> float:
        return round(v / top * W, 1)

    lim = x(FIRST_BURST_BYTES)

    def bar(value: int, focus: bool) -> str:
        cls = "cs-bar__fill cs-bar__fill--focus" if focus else "cs-bar__fill"
        return (
            f'<svg class="dk cs-bar__svg" viewBox="0 0 {W:.0f} {H:.0f}" preserveAspectRatio="none" aria-hidden="true">'
            f'<rect class="cs-bar__track" x="0" y="6" width="{W:.0f}" height="24"/>'
            f'<rect class="{cls}" x="0" y="6" width="{x(value)}" height="24"/>'
            f'<line class="cs-bar__limit" x1="{lim}" y1="0" x2="{lim}" y2="{H:.0f}"/>'
            "</svg>"
        )

    title = (
        f"Connection size: {_fmt(old)} bytes with a three-file chain, {_fmt(new)} bytes with a compact server ID. "
        f"The first burst holds {_fmt(FIRST_BURST_BYTES)} bytes."
    )
    return (
        f'<figure class="hk-figure cs-chart" aria-label="{html.escape(title)}">'
        '<div class="cs-chart__body">'
        '<div class="cs-bar">'
        f'<p class="cs-bar__name"><b>With a three-file chain</b><span class="hk-mono">{_fmt(old)} bytes</span></p>'
        f"{bar(old, False)}"
        '<p class="cs-bar__note">Over the first burst: the connection must wait for a reply.</p>'
        "</div>"
        '<div class="cs-bar">'
        f'<p class="cs-bar__name"><b>With a compact server ID</b><span class="hk-mono">{_fmt(new)} bytes</span></p>'
        f"{bar(new, True)}"
        f'<p class="cs-bar__note">Inside the first burst; {pct}% smaller.</p>'
        "</div>"
        '<p class="cs-chart__key"><svg class="cs-chart__keyline" viewBox="0 0 24 24" aria-hidden="true">'
        '<line x1="12" y1="2" x2="12" y2="22"/></svg>'
        f"Dashed line: the first burst a new connection may send, {_fmt(FIRST_BURST_BYTES)} bytes.</p>"
        "</div>"
        '<figcaption class="hk-figplate">'
        f'<b class="hk-figplate__n">FIG. {int(n)}</b>'
        '<span class="hk-figplate__t">Both bars use one scale. The numbers come from running the code.</span>'
        f'<span class="hk-pill hk-label" data-hk-label>{html.escape(label)}</span>'
        "</figcaption></figure>"
    )


# Page CSS for the figure, from the tokens only (light and dark both work).
CONNECTION_FIGURE_CSS = """
.cs-chart{margin:0;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:var(--s3)}
.cs-chart__body{display:flex;flex-direction:column;gap:var(--s3)}
.cs-bar__name{display:flex;flex-wrap:wrap;justify-content:space-between;gap:var(--s1);margin:0 0 var(--s1);max-width:none;font:400 var(--t-body)/1.35 var(--font-ui)}
.cs-bar__name b{font-weight:600}
.cs-bar__svg{display:block;width:100%;height:36px;overflow:visible}
.cs-bar__track{fill:var(--sand)}
.cs-bar__fill{fill:var(--line-strong);stroke:var(--ink);stroke-width:1.25;vector-effect:non-scaling-stroke}
.cs-bar__fill--focus{fill:var(--rust-wash);stroke:var(--rust)}
.cs-bar__limit,.cs-chart__keyline line{stroke:var(--ink);stroke-width:1.5;stroke-dasharray:4 4;vector-effect:non-scaling-stroke}
.cs-bar__note{margin:var(--s1) 0 0;font:400 var(--t-label)/1.45 var(--font-ui);color:var(--mute)}
.cs-chart__key{display:flex;align-items:center;gap:var(--s1);margin:0;max-width:none;font:400 var(--t-label)/1.45 var(--font-ui);color:var(--mute)}
.cs-chart__keyline{width:24px;height:24px;flex:none}
.cs-chart .hk-figplate{margin-top:var(--s3)}
"""
