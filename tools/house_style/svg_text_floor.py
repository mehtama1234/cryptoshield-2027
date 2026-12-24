"""Hold the text inside the older academy diagrams at 14px or more.

    python tools/house_style/svg_text_floor.py academy/whitepaper.html academy/course.html academy/deck.html

For each diagram (an <svg> with a viewBox and width="100%"):
1. every font-size attribute under 14 becomes 14, so at its drawn size the text is at least 14px;
2. the diagram gets class "cs-wide-svg" and a minimum width equal to its viewBox width, so a phone never shrinks it.
   It is wrapped in <div class="cs-svg-scroll">: on a narrow screen the diagram scrolls sideways inside that box
   (coffee-cream.css); the page itself never does.
Running it twice changes nothing. Small icons (fixed width and height) are left alone.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

FLOOR = 14.0
SVG = re.compile(r"<svg\b[^>]*>.*?</svg>", re.S | re.I)


def fix_svg(block: str) -> str:
    head_end = block.index(">") + 1
    head, body = block[:head_end], block[head_end:]
    vb = re.search(r'viewBox="0 0 ([0-9.]+) [0-9.]+"', head)
    if not vb or 'width="100%"' not in head:
        return block
    width = int(float(vb.group(1)))
    body = re.sub(r'font-size="([0-9.]+)"', lambda m: f'font-size="{max(float(m.group(1)), FLOOR):g}"', body)
    if "cs-wide-svg" not in head:
        if 'class="' in head:
            head = head.replace('class="', 'class="cs-wide-svg ', 1)
        else:
            head = head.replace("<svg", '<svg class="cs-wide-svg"', 1)
        head = head.replace("<svg", f'<svg style="min-width:{width}px"', 1)
        return f'<div class="cs-svg-scroll">{head}{body}</div>'
    return head + body


def main(paths: list[str]) -> None:
    for p in paths:
        f = Path(p)
        text = f.read_text(encoding="utf-8")
        new = SVG.sub(lambda m: fix_svg(m.group(0)), text)
        if new != text:
            f.write_text(new, encoding="utf-8")
        print(f, "changed" if new != text else "unchanged")


if __name__ == "__main__":
    main(sys.argv[1:])
