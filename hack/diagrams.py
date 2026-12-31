#!/usr/bin/env python3
"""Hand-drawn diagrams for the ssh-enclave-agent docs, in light and dark variants.

    python3 hack/diagrams.py                 # rewrites every diagram in docs/img/
    python3 hack/diagrams.py overview        # just one
    python3 hack/diagrams.py --svg-dir /tmp  # also keep the intermediate SVGs

Each diagram is drawn as an SVG for GitHub's light and dark themes, then
rendered with rsvg-convert (librsvg) to docs/img/<name>@2x.png and
docs/img/<name>-dark@2x.png. The docs embed the PNGs at half their pixel
width, so the text looks the same for every reader. The SVGs are an
intermediate format and aren't committed.

Text markup inside labels: `mono` for commands and API names, *accent* for
emphasis. File names stay in the regular font.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Inter, Helvetica, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'DejaVu Sans Mono', monospace"

THEMES = {
    "light": {
        "bg": "#ffffff", "dot": "#e5e3de",
        "ink": "#1f1e1b", "muted": "#66625a",
        "region": "#eceae5", "region_label": "#66625a",
        "actor": "#2b2a27", "actor_hdr": "#f5b841", "actor_title": "#ffffff", "actor_body": "#d9d5cc",
        "shadow": "#d6d3cb",
        "data": "#fdfcfa", "data_stroke": "#2b2a27", "data_hdr": "#92560a", "data_title": "#1f1e1b", "data_body": "#5c5850",
        "accent": "#d9480f",
        "arrow": "#1f1e1b",
    },
    "dark": {
        "bg": "#121211", "dot": "#282724",
        "ink": "#f0eee9", "muted": "#aba69b",
        "region": "#23221f", "region_label": "#aba69b",
        "actor": "#e4e0d7", "actor_hdr": "#85490a", "actor_title": "#1a1916", "actor_body": "#48453e",
        "shadow": "#080807",
        "data": "#181816", "data_stroke": "#d8d3c8", "data_hdr": "#f5b841", "data_title": "#f0eee9", "data_body": "#b8b3a8",
        "accent": "#fb923c",
        "arrow": "#e4e0d7",
    },
}

# Type scale, shared by every diagram.
TITLE = 32
SUB = 16
HDR = 12
CTITLE = 20
BODY = 15
MONO_BODY = 14
LABEL = 16
LH = 21


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class D:
    """One diagram being drawn in one theme."""

    def __init__(self, w, h, theme):
        self.w, self.h, self.t = w, h, THEMES[theme]
        self.out = []

    def add(self, s):
        self.out.append(s)

    # ---- text -----------------------------------------------------------
    def rich(self, s, size, color, weight=400, mono_size=None):
        """Turn `mono` and *accent* markup into tspans."""
        mono_size = mono_size or round(size * 0.93, 1)
        parts = re.split(r"(`[^`]*`|\*[^*]*\*)", s)
        out = []
        for p in parts:
            if not p:
                continue
            if p.startswith("`"):
                out.append(f'<tspan font-family="{MONO}" font-size="{mono_size}" font-weight="{max(weight, 500)}">{esc(p[1:-1])}</tspan>')
            elif p.startswith("*"):
                out.append(f'<tspan fill="{self.t["accent"]}" font-weight="650">{esc(p[1:-1])}</tspan>')
            else:
                out.append(esc(p))
        return "".join(out)

    def text(self, x, y, s, size=LABEL, color=None, weight=400, anchor="start", mono=False, spacing=None, mono_size=None):
        color = color or self.t["muted"]
        fam = MONO if mono else SANS
        ls = f' letter-spacing="{spacing}"' if spacing else ""
        self.add(f'<text x="{x}" y="{y}" font-family="{fam}" font-size="{size}" font-weight="{weight}" '
                 f'fill="{color}" text-anchor="{anchor}"{ls}>{self.rich(s, size, color, weight, mono_size)}</text>')

    def lines(self, x, y, items, size=LABEL, color=None, anchor="start", lh=LH, weight=400):
        for i, s in enumerate(items):
            self.text(x, y + i * lh, s, size=size, color=color, anchor=anchor, weight=weight)

    # ---- frame ------------------------------------------------------------
    def frame(self, title, subtitle):
        t = self.t
        self.add(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" role="img">')
        self.add('<defs>')
        self.add(f'<pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">'
                 f'<circle cx="2" cy="2" r="1.1" fill="{t["dot"]}"/></pattern>')
        self.add(f'<marker id="ah" viewBox="0 0 12 12" refX="10" refY="6" markerWidth="12" markerHeight="12" '
                 f'markerUnits="userSpaceOnUse" orient="auto-start-reverse">'
                 f'<path d="M1,1.5 L11,6 L1,10.5 L3.6,6 z" fill="{t["arrow"]}"/></marker>')
        self.add('</defs>')
        self.add(f'<rect width="{self.w}" height="{self.h}" fill="{t["bg"]}"/>')
        self.add(f'<rect width="{self.w}" height="{self.h}" fill="url(#dots)"/>')
        self.text(60, 82, title, size=TITLE, color=t["ink"], weight=700, mono_size=TITLE)
        self.lines(60, 118, subtitle, size=SUB, color=t["muted"], lh=24)

    def end(self):
        self.add("</svg>")
        return "\n".join(self.out) + "\n"

    # ---- shapes ---------------------------------------------------------
    def region(self, x, y, w, h, label, icon=None):
        t = self.t
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="22" fill="{t["region"]}"/>')
        if icon == "laptop":
            ix, iy, c = x + 30, y + 17, t["region_label"]
            self.add(f'<g fill="none" stroke="{c}" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round">'
                     f'<rect x="{ix + 2.5}" y="{iy}" width="17" height="12" rx="2"/><path d="M{ix},{iy + 15.5} H{ix + 22}"/></g>')
            self.text(x + 62, y + 32, label.upper(), size=HDR, color=c, weight=650, spacing=1.4)
        else:
            self.text(x + 22, y + 32, label.upper(), size=HDR, color=t["region_label"], weight=650, spacing=1.4)

    def card(self, x, y, w, kind, header, title, body=(), h=None, icon=True, title_size=CTITLE, pad=24):
        """kind: actor (runs) or data (at rest). Returns (x, y, w, h)."""
        t = self.t
        actor = kind == "actor"
        n = len(body)
        cy = y + 36
        title_y = cy + 30 if header else y + 34  # no header: a compact step card
        body_y = title_y + (27 if header else 25)
        auto_h = (body_y + (n - 1) * LH if n else title_y) + 22
        h = h or (auto_h - y)
        if actor:
            self.add(f'<rect x="{x}" y="{y + 5}" width="{w}" height="{h}" rx="16" fill="{t["shadow"]}"/>')
            self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="16" fill="{t["actor"]}"/>')
        else:
            self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="16" fill="{t["data"]}" '
                     f'stroke="{t["data_stroke"]}" stroke-width="2"/>')
        hdr_c = t["actor_hdr"] if actor else t["data_hdr"]
        if header:
            self.text(x + pad, cy, header.upper(), size=HDR, color=hdr_c, weight=650, spacing=1.4, mono_size=HDR)
        if icon:
            ix, iy = x + w - pad - 14, y + 22
            if icon == "server":  # a rack unit with three bays
                ix, iy = x + w - pad - 22, y + 20
                self.add(f'<g fill="none" stroke="{hdr_c}" stroke-width="1.8">'
                         f'<rect x="{ix}" y="{iy}" width="22" height="19" rx="3.5"/>'
                         f'<path d="M{ix},{iy + 6.33} H{ix + 22} M{ix},{iy + 12.67} H{ix + 22}"/></g>'
                         + "".join(f'<circle cx="{ix + 4.5}" cy="{iy + 3.17 + k * 6.33:.2f}" r="1.2" fill="{hdr_c}"/>'
                                   for k in range(3)))
            elif icon == "chip":  # a square package with pins on each side
                ix, iy = x + w - pad - 22, y + 17
                pins = "".join(f"M{ix + 7 + k * 4},{iy} V{iy + 3} M{ix + 7 + k * 4},{iy + 19} V{iy + 22} "
                               f"M{ix},{iy + 7 + k * 4} H{ix + 3} M{ix + 19},{iy + 7 + k * 4} H{ix + 22} " for k in range(3))
                self.add(f'<g fill="none" stroke="{hdr_c}" stroke-width="1.8" stroke-linecap="round">'
                         f'<rect x="{ix + 3}" y="{iy + 3}" width="16" height="16" rx="2.5"/>'
                         f'<rect x="{ix + 8}" y="{iy + 8}" width="6" height="6" rx="1"/><path d="{pins}"/></g>')
            elif icon == "braces":
                self.braces(x + w - pad - 24, y + 20, h=22, color=hdr_c)
            elif icon == "key":  # a ring, a shaft, and two teeth
                kx, ky = x + w - pad - 13, y + 30
                self.add(f'<g transform="translate({kx},{ky})" fill="none" stroke="{hdr_c}" stroke-width="1.9" '
                         f'stroke-linecap="round" stroke-linejoin="round"><circle cx="-7.5" cy="0" r="5"/>'
                         f'<path d="M-2.5,0 H13 V5 M7.5,0 V4"/></g>')
            else:  # ./, for something that runs
                self.add(f'<circle cx="{ix + 1}" cy="{iy + 14}" r="1.9" fill="{hdr_c}"/>'
                         f'<path d="M{ix + 6},{iy + 16} L{ix + 13},{iy - 1}" stroke="{hdr_c}" stroke-width="2.2" '
                         f'stroke-linecap="round"/>')
        self.text(x + pad, title_y, title, size=title_size, color=t["actor_title"] if actor else t["data_title"],
                  weight=650, mono_size=title_size - 1)
        for i, s in enumerate(body):
            ind = 0
            m = re.match(r"^(\d+\.) (.*)$", s)
            if m:  # numbered item: number in the gutter, text indented
                self.text(x + pad, body_y + i * LH, m.group(1), size=BODY,
                          color=t["actor_hdr"] if actor else t["data_hdr"], weight=650)
                s, ind = m.group(2), 22
            elif s.startswith("  "):
                s, ind = s.strip(), 22
            self.text(x + pad + ind, body_y + i * LH, s, size=BODY, color=t["actor_body"] if actor else t["data_body"],
                      mono_size=MONO_BODY)
        return (x, y, w, h)

    def braces(self, x, y, h=24, color=None):
        """A {} mark, for JSON. (x, y) is the top-left; about 26 wide."""
        c = color or self.t["data_hdr"]
        m = h / 2
        left = (f"M{x + 7},{y} C{x + 3},{y} {x + 3},{y + 2.5} {x + 3},{y + 5.5} V{y + m - 3} "
                f"C{x + 3},{y + m - 1} {x + 1.5},{y + m} {x},{y + m} C{x + 1.5},{y + m} {x + 3},{y + m + 1} {x + 3},{y + m + 3} "
                f"V{y + h - 5.5} C{x + 3},{y + h - 2.5} {x + 3},{y + h} {x + 7},{y + h}")
        rx = x + 26
        right = (f"M{rx - 7},{y} C{rx - 3},{y} {rx - 3},{y + 2.5} {rx - 3},{y + 5.5} V{y + m - 3} "
                 f"C{rx - 3},{y + m - 1} {rx - 1.5},{y + m} {rx},{y + m} C{rx - 1.5},{y + m} {rx - 3},{y + m + 1} {rx - 3},{y + m + 3} "
                 f"V{y + h - 5.5} C{rx - 3},{y + h - 2.5} {rx - 3},{y + h} {rx - 7},{y + h}")
        self.add(f'<path d="{left} {right}" fill="none" stroke="{c}" stroke-width="2.2" stroke-linecap="round" '
                 f'stroke-linejoin="round"/>')

    def user(self, cx, cy, r):
        """The person at the Mac: a circle with a head and shoulders, centered on (cx, cy)."""
        t = self.t
        self.add(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{t["data"]}" stroke="{t["accent"]}" stroke-width="2"/>')
        self.add(f'<g fill="none" stroke="{t["accent"]}" stroke-width="2.2" stroke-linecap="round">'
                 f'<circle cx="{cx}" cy="{cy - 19}" r="8.5"/><path d="M{cx - 15},{cy + 7} a15,12 0 0 1 30,0"/></g>')
        self.text(cx, cy + 30, "User", size=18, color=t["ink"], weight=650, anchor="middle")

    def fingerprint(self, x, y, size, color):
        """Nested ridges, drawn on a 24-unit square whose top-left is (x, y)."""
        self.add(f'<path transform="translate({x},{y}) scale({size / 24:.3f})" fill="none" stroke="{color}" '
                 f'stroke-width="1.9" stroke-linecap="round" d="'
                 'M2.4,15 V11.6 A9.6,9.6 0 0 1 17.5,3.7 M19.9,6.2 A9.6,9.6 0 0 1 21.6,11.6 V15.5 '
                 'M5.6,19 V11.6 A6.4,6.4 0 0 1 18.4,11.6 V14 C18.4,16 18.2,17.6 17.8,19.2 '
                 'M8.8,21.3 V11.6 A3.2,3.2 0 0 1 15.2,11.6 V15 C15.2,17.6 14.8,20 14,22.2 '
                 'M12,11.6 V15.5 C12,18 11.8,20 11.2,22"/>')

    def arrow(self, start, end, style="solid"):
        dash = ' stroke-dasharray="7 6"' if style == "dashed" else ""
        self.add(f'<path d="M{start[0]},{start[1]} L{end[0]},{end[1]}" fill="none" stroke="{self.t["arrow"]}" '
                 f'stroke-width="2"{dash} marker-end="url(#ah)"/>')


# ---------------------------------------------------------------------------
# README overview
# ---------------------------------------------------------------------------
def overview(theme):
    """The signing path down the center of the Mac to its Secure Enclave, with the key's two files on the
    right. The remote host and the user are on the left, outside the Mac."""
    W, H = 960, 852
    d = D(W, H, theme)
    t = d.t
    d.frame("ssh-enclave-agent", ["SSH with a private key that never leaves the Mac's Secure Enclave"])

    BW, BH = 226, 140  # every box, close to the golden ratio
    GAP = 84  # between boxes on the signing path
    OX = 24  # left column: outside the Mac
    LX = (W - BW) / 2  # center column: the signing path
    PAD = 30  # from the Mac's sides to the boxes in it
    RX = W - 24 - PAD - BW  # right column: the key's files
    MAC = LX - PAD  # left edge of the Mac
    IN, OUT = W / 2 - 14, W / 2 + 14  # request and reply arrows on the signing path

    def box(x, y, *args, icon=True):
        return d.card(x, y, BW, *args, h=BH, pad=20, icon=icon)

    def bottom(c):
        return c[1] + c[3]

    def middle(c):
        return c[1] + c[3] / 2

    region_y = 158
    d.region(MAC, region_y, RX + BW + PAD - MAC, H - 30 - region_y, "Mac", icon="laptop")

    y = region_y + 52
    host = box(OX, y, "actor", "remote", "SSH or git server", ["checks the signature", "against my-key.pub"],
               icon="server")
    cl = box(LX, y, "actor", "clients", "ssh and git", ["log in to hosts", "and sign commits"])
    box(RX, y, "data", "public key", "my-key.pub", ["added to", "the remote once"], icon="key")
    y += BH + GAP
    ag = box(LX, y, "actor", "LaunchAgent", "ssh-enclave-agent", ["signs only", "for this user"])
    box(RX, y, "data", "key record", "my-key.json", ["a key handle only", "this Mac can use"], icon="braces")
    y += BH + GAP
    se = box(LX, y, "actor", "hardware", "Secure Enclave", ["holds the private key", "and signs with it"], icon="chip")

    # The signature's path: data down, signature back up, then out to the remote host
    for upper, lower in ((cl, ag), (ag, se)):
        y0, y1 = bottom(upper), lower[1]
        d.arrow((IN, y0), (IN, y1 - 3))
        d.arrow((OUT, y1), (OUT, y0 + 3))
        d.text(IN - 12, (y0 + y1) / 2 + 5, "data to sign", anchor="end", color=t["ink"])
        d.text(OUT + 12, (y0 + y1) / 2 + 5, "signature", color=t["ink"])
    d.arrow((LX, middle(host)), (OX + BW + 3, middle(host)))
    d.text((OX + BW + MAC) / 2, middle(host) - 12, "signature", anchor="middle", color=t["ink"])

    for reader in (cl, ag):  # each reads the file beside it
        d.arrow((LX + BW, middle(reader)), (RX - 3, middle(reader)), style="dashed")
        d.text((LX + BW + RX) / 2, middle(reader) - 12, "reads", anchor="middle", color=t["ink"])

    # The user approves a signature with Touch ID
    x, y, radius = OX + BW / 2, middle(se), 50
    d.user(x, y, radius)
    d.arrow((x + radius, y), (LX - 3, y))
    mid = (x + radius + MAC) / 2
    d.fingerprint(mid - 14, y - 62, 28, t["accent"])
    d.text(mid, y - 12, "Touch ID", anchor="middle", color=t["ink"])
    return d.end()


DIAGRAMS = {"overview": overview}


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser(description="Draw the docs diagrams and render them to PNG.")
    ap.add_argument("names", nargs="*", metavar="NAME",
                    help=f"diagrams to draw (default: all of {', '.join(DIAGRAMS)})")
    ap.add_argument("--out-dir", default=os.path.join(root, "docs", "img"), help="where the PNGs go")
    ap.add_argument("--svg-dir", help="keep the intermediate SVGs here (default: a temporary directory)")
    ap.add_argument("--no-png", action="store_true", help="only draw the SVGs; needs --svg-dir")
    args = ap.parse_args()
    unknown = [n for n in args.names if n not in DIAGRAMS]
    if unknown:
        ap.error(f"unknown diagram {', '.join(unknown)}; choose from {', '.join(DIAGRAMS)}")
    if args.no_png and not args.svg_dir:
        ap.error("--no-png needs --svg-dir")
    rsvg = None if args.no_png else shutil.which("rsvg-convert")
    if not args.no_png and not rsvg:
        sys.exit("rsvg-convert not found; install librsvg (brew install librsvg, apt install librsvg2-bin)")

    with tempfile.TemporaryDirectory() as tmp:
        svg_dir = args.svg_dir or tmp
        os.makedirs(svg_dir, exist_ok=True)
        os.makedirs(args.out_dir, exist_ok=True)
        for name in args.names or DIAGRAMS:
            for theme in ("light", "dark"):
                suffix = "" if theme == "light" else "-dark"
                svg = os.path.join(svg_dir, f"{name}{suffix}.svg")
                with open(svg, "w") as f:
                    f.write(DIAGRAMS[name](theme))
                if args.svg_dir:
                    print(svg)
                if rsvg:
                    png = os.path.join(args.out_dir, f"{name}{suffix}@2x.png")
                    subprocess.run([rsvg, "-z", "2", svg, "-o", png], check=True)
                    print(png)


if __name__ == "__main__":
    main()
