"""Build the house-style figures into the pages that show them, and regenerate the sample report.

    python tools/house_style/build.py

1. academy/index.html   FIG. 1, an isometric drawing of the four system layers (from ARCHITECTURE.md, section 1).
2. web/index.html       FIG. 1, connection size against the first burst, from a live run of the code.
3. examples/generated-reports/executive-readiness-dossier.html, rewritten by the report generator itself.

Each figure goes between <!--HK:FIG:name--> and <!--/HK:FIG:name--> in its page; the drawing patterns go between
<!--HK:DEFS--> and <!--/HK:DEFS-->. Run it again after changing a figure: never edit the generated markup by hand.
Standard library only. The drawing library is tools/drawkit (house kit, MIT).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT))

from drawkit.scene import Scene, defs  # noqa: E402

from cryptoshield.audit.house_figures import CONNECTION_FIGURE_CSS, EVIDENCE_LABELS, connection_size_figure  # noqa: E402

LABELS = tuple(l.strip() for l in (ROOT / "tools/house_style/labels.txt").read_text(encoding="utf-8").splitlines()
               if l.strip() and not l.startswith("#"))
assert LABELS == EVIDENCE_LABELS, "labels.txt and house_figures.EVIDENCE_LABELS must list the same labels"


def layers_scene() -> Scene:
    """The four layers of ARCHITECTURE.md, lifted apart. Each layer only talks to the one below it.
    The layer in focus is the live connection layer: the part that must change to two methods by 2027.
    Parts sit near each plate's front edges, so the plate above does not hide them."""
    S = Scene(15, gp=False)
    W, D, gap, t = 10, 8, 5.4, .5
    S.shadow(0, 0, W, D, 1.4, 1.4)
    for (px, py) in ((0, D), (W, D), (W, 0)):
        S.line((px, py, t), (px, py, 3 * gap), "dash", key=-5)

    # Layer 1: three independent math families
    z = 0
    S.sub("layer 1, three math families")
    S.box(0, 0, z, W, D, t, key=0)
    S.box(1.2, 5.2, z + t, 2.2, 2.0, 1.4, key=10)
    for i in range(3):
        S.line((1.2 + .55 * (i + 1), 5.2, z + t + 1.4), (1.2 + .55 * (i + 1), 7.2, z + t + 1.4), "ln", key=11)
    S.cyl("z", (5.4, 6.1), 1.0, z + t, z + t + 1.4, key=12, rings=((.55, "ln"),))
    S.box(7.4, 5.2, z + t, 1.8, 2.0, 1.4, key=13)
    S.flat([(7.7, 7.2 + .001, z + t + .35), (8.9, 7.2 + .001, z + t + .35), (8.9, 7.2 + .001, z + t + 1.05), (7.7, 7.2 + .001, z + t + 1.05)], "fd", key=14)

    # Layer 2: live connections and server IDs (the one in focus)
    z = gap
    S.sub("layer 2, two-method connections")
    S.box(0, 0, z, W, D, t, cls="focus", key=100)
    S.sub("layer 2 parts")
    S.cyl("z", (2.6, 6.0), 1.1, z + t, z + t + 1.6, key=110, rings=((.55, "ln"),))
    S.cyl("z", (7.4, 6.0), 1.1, z + t, z + t + 1.6, key=112, rings=((.55, "ln"),))
    S.box(3.7, 5.7, z + t + .6, 2.6, .6, .5, key=111)

    # Layer 3: scanning, automatic repair and proof
    z = 2 * gap
    S.sub("layer 3, scan, repair and prove")
    S.box(0, 0, z, W, D, t, key=200)
    S.box(1.2, 4.6, z + t, 3.6, 2.6, 1.6, key=210)
    S.flat([(4.8 + .001, 5.1, z + t + .4), (4.8 + .001, 6.7, z + t + .4), (4.8 + .001, 6.7, z + t + 1.2), (4.8 + .001, 5.1, z + t + 1.2)], "win", key=211)
    S.box(6.0, 4.8, z + t, 3.2, 2.4, .12, key=212)
    for i in range(3):
        S.line((6.4, 5.3 + i * .6, z + t + .13), (8.8 - (i == 2) * .9, 5.3 + i * .6, z + t + .13), "ln", key=213)

    # Layer 4: what people use: pages, decks and the workbench
    z = 3 * gap
    S.sub("layer 4, pages and workbench")
    S.box(0, 0, z, W, D, t, key=300)
    S.box(1.4, 4.4, z + t, 6.0, .4, 3.2, key=310)
    S.flat([(1.8, 4.8 + .001, z + t + .4), (7.0, 4.8 + .001, z + t + .4), (7.0, 4.8 + .001, z + t + 2.8), (1.8, 4.8 + .001, z + t + 2.8)], "win", key=311)
    S.box(7.8, 5.6, z + t, 1.6, 2.0, .8, key=312)

    S.callout((W, D / 2, 3 * gap + .3), 60, -6, "4", "Pages and workbench", "what you use", side="right")
    S.callout((W, D / 2, gap + .3), 60, 6, "2", "Two-method connections", "must change", state="focus", side="right")
    S.callout((0, D, 2 * gap + .3), -60, 0, "3", "Scan, repair, prove", "", side="left")
    S.callout((0, D, .3), -60, 8, "1", "Three math families", "independent", side="left")
    S.callout((W, 6.0, 2 * gap + .3), 60, 0, "D", "Live demo", "Not run here", state="notrun", side="right")
    return S


def replace_block(text: str, name: str, body: str, css: bool = False) -> str:
    o, c = ("/*", "*/") if css else ("<!--", "-->")
    pat = re.compile(rf"({re.escape(o)}HK:{re.escape(name)}{re.escape(c)}).*?({re.escape(o)}/HK:{re.escape(name)}{re.escape(c)})", re.S)
    if not pat.search(text):
        raise SystemExit(f"marker HK:{name} not found")
    return pat.sub(lambda m: m.group(1) + body + m.group(2), text, count=1)


def build_landing() -> None:
    page = ROOT / "academy/index.html"
    fig = layers_scene().figure(
        "The four layers of CryptoShield 2027, lifted apart. Each layer only talks to the layer below it.",
        "Illustrative", n=1, caption="Four layers; each talks only to the one below", labels_ok=LABELS)
    text = page.read_text(encoding="utf-8")
    text = replace_block(text, "DEFS", defs())
    text = replace_block(text, "FIG:landing", fig)
    page.write_text(text, encoding="utf-8")
    print("wrote", page.relative_to(ROOT))


def build_workbench() -> None:
    from cryptoshield.crypto import tls13_mtc

    page = ROOT / "web/index.html"
    comp = tls13_mtc.compare_live_x509_vs_mtc_tls13()
    text = page.read_text(encoding="utf-8")
    text = replace_block(text, "FIG:connection", connection_size_figure(comp, n=1, label="Measured here"))
    page.write_text(text, encoding="utf-8")
    print("wrote", page.relative_to(ROOT), comp["x509_hybrid_tls13"]["total_wire_bytes"], comp["mtc_hybrid_tls13"]["total_wire_bytes"])


def build_css() -> None:
    css = ROOT / "academy/house-style.css"
    css.write_text(replace_block(css.read_text(encoding="utf-8"), "FIGCSS", CONNECTION_FIGURE_CSS, css=True), encoding="utf-8")
    print("wrote", css.relative_to(ROOT))


def build_report() -> None:
    from cryptoshield.audit.html_report import generate_executive_html_dossier

    out = ROOT / "examples/generated-reports/executive-readiness-dossier.html"
    generate_executive_html_dossier(ROOT / "sample_enterprise_repo", output_path=out)
    print("wrote", out.relative_to(ROOT))


if __name__ == "__main__":
    build_css()
    build_landing()
    build_workbench()
    build_report()
