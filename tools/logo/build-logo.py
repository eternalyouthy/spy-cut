"""
Builds the SpyCut logo sources from the reference geometry (developer tool, not needed to install).

    python tools/logo/build-logo.py --font <path to SpaceGrotesk[wght].ttf>

Writes (all text, no binaries):
    assets/logo/spycut-mark.svg, spycut-mark-dark.svg
    assets/logo/spycut-lockup.svg, spycut-lockup-dark.svg   (wordmark converted to outlines)
    src/LogoGeometry.psd1                                     (the only source the installer draws the icon from)

The font is only read here (Space Grotesk, SIL OFL 1.1); it is never committed. Needs fonttools.

Geometry (64 x 64 units): the shield
    M32 5 L55 13 V30 C55 45 45 54 32 59 C19 54 9 45 9 30 V13 Z
is cut by two parallel diagonals, y = 47 - x/2 and y = 53 - x/2. The upper part is the shield above
the first line, the lower part the shield below the second; the parts are not moved, so the gap is
6 units measured vertically. The parts are precomputed paths (no clipPath / mask) so every renderer
draws them the same way. A "small" variant with an 8-unit gap is used for icons of 20 px and less,
where 6 units would be thinner than 1.5 px.
"""
import argparse
import math
import os

INK, PAPER, ACCENT = '#141414', '#F4F4F2', '#0090FF'

# left lower curve of the shield, from the bottom tip up to the left side
LEFT = [(32.0, 59.0), (19.0, 54.0), (9.0, 45.0), (9.0, 30.0)]
RIGHT = [(55.0, 30.0), (55.0, 45.0), (45.0, 54.0), (32.0, 59.0)]


def bez(p, t):
    u = 1 - t
    return tuple(u ** 3 * p[0][i] + 3 * u * u * t * p[1][i] + 3 * u * t * t * p[2][i] + t ** 3 * p[3][i] for i in (0, 1))


def split(p, t):
    """de Casteljau: returns (first half, second half)."""
    lerp = lambda a, b: (a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t)
    a, b, c = lerp(p[0], p[1]), lerp(p[1], p[2]), lerp(p[2], p[3])
    d, e = lerp(a, b), lerp(b, c)
    f = lerp(d, e)
    return [p[0], a, d, f], [f, e, c, p[3]]


def cut_t(p, k):
    """t on the curve where y + x/2 = k (monotonic on the left curve)."""
    g = lambda t: bez(p, t)[1] + bez(p, t)[0] / 2 - k
    lo, hi = 0.0, 1.0
    if g(lo) * g(hi) > 0:
        raise ValueError('line does not cross the curve')
    for _ in range(80):
        mid = (lo + hi) / 2
        if g(lo) * g(mid) <= 0:
            hi = mid
        else:
            lo = mid
    return (lo + hi) / 2


def parts(gap):
    """Upper and lower part as segment lists for a vertical gap (centred on y = 50 - x/2)."""
    k1, k2 = 50 - gap / 2, 50 + gap / 2
    right1, right2 = (55.0, k1 - 27.5), (55.0, k2 - 27.5)
    t1 = cut_t(LEFT, k1)
    t2 = cut_t(LEFT, k2)
    _, left_upper = split(LEFT, t1)          # from the cut point up to (9,30)
    left_lower, _ = split(LEFT, t2)          # from the tip (32,59) to the cut point
    up = left_upper[::-1]                    # (9,30) -> cut point
    upper = [('M', [right1]), ('L', [(55.0, 13.0)]), ('L', [(32.0, 5.0)]), ('L', [(9.0, 13.0)]), ('L', [(9.0, 30.0)]),
             ('C', up[1:]), ('Z', [])]
    lower = [('M', [right2]), ('L', [(55.0, 30.0)]), ('C', RIGHT[1:]), ('C', left_lower[1:]), ('Z', [])]
    return upper, lower


def fmt(v):
    s = ('%.3f' % v).rstrip('0').rstrip('.')
    return '0' if s == '-0' else s


def svg_d(segs, dx=0.0, dy=0.0):
    out = []
    for op, pts in segs:
        out.append(op + ' '.join('%s %s' % (fmt(x + dx), fmt(y + dy)) for x, y in pts))
    return ''.join(out)


def psd1_part(name, segs):
    lines = ['        %s = @(' % name]
    for op, pts in segs:
        flat = ', '.join('%s, %s' % (fmt(x), fmt(y)) for x, y in pts)
        lines.append("            @{ Op = '%s'; P = @(%s) }" % (op, flat) if pts else "            @{ Op = '%s'; P = @() }" % op)
    lines.append('        )')
    return '\n'.join(lines)


def wordmark(font_path, size, letter_spacing_em):
    """Outlines of 'SpyCut' in Space Grotesk 600 as one SVG path (origin = baseline start), plus metrics."""
    from fontTools.ttLib import TTFont
    from fontTools.varLib import instancer
    from fontTools.pens.svgPathPen import SVGPathPen
    from fontTools.pens.transformPen import TransformPen

    font = TTFont(font_path)
    if 'fvar' in font:
        font = instancer.instantiateVariableFont(font, {'wght': 600})
    upm = font['head'].unitsPerEm
    cmap = font.getBestCmap()
    gs = font.getGlyphSet()
    names = [cmap[ord(c)] for c in 'SpyCut']
    kern = pair_kerning(font)
    s = size / upm
    pen = SVGPathPen(gs, ntos=fmt)
    x = 0.0
    for i, n in enumerate(names):
        gs[n].draw(TransformPen(pen, (s, 0, 0, -s, x, 0)))
        x += gs[n].width * s
        if i < len(names) - 1:
            x += kern.get((n, names[i + 1]), 0) * s + letter_spacing_em * size
    cap = font['OS/2'].sCapHeight * s
    return pen.getCommands(), x, cap


def pair_kerning(font):
    """Pair kerning from GPOS 'kern' (PairPos formats 1 and 2, incl. extension lookups)."""
    out = {}
    if 'GPOS' not in font:
        return out
    gpos = font['GPOS'].table
    idx = set()
    for fr in gpos.FeatureList.FeatureRecord:
        if fr.FeatureTag == 'kern':
            idx.update(fr.Feature.LookupListIndex)
    glyphs = font.getGlyphOrder()
    for li in sorted(idx):
        lk = gpos.LookupList.Lookup[li]
        for st in lk.SubTable:
            if lk.LookupType == 9:
                st = st.ExtSubTable
            if getattr(st, 'LookupType', 2) != 2 and lk.LookupType not in (2, 9):
                continue
            cov = st.Coverage.glyphs
            if st.Format == 1:
                for g1, ps in zip(cov, st.PairSet):
                    for pvr in ps.PairValueRecord:
                        v = getattr(pvr.Value1, 'XAdvance', 0) if pvr.Value1 else 0
                        out.setdefault((g1, pvr.SecondGlyph), v)
            elif st.Format == 2:
                c1 = st.ClassDef1.classDefs if st.ClassDef1 else {}
                c2 = st.ClassDef2.classDefs if st.ClassDef2 else {}
                for g1 in cov:
                    r = st.Class1Record[c1.get(g1, 0)]
                    for g2 in glyphs:
                        v = r.Class2Record[c2.get(g2, 0)].Value1
                        xa = getattr(v, 'XAdvance', 0) if v else 0
                        if xa:
                            out.setdefault((g1, g2), xa)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--font', required=True, help='Space Grotesk variable or SemiBold TTF (not committed)')
    a = ap.parse_args()
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
    up, lo = parts(6.0)
    sup, slo = parts(8.0)

    out_dir = os.path.join(root, 'assets', 'logo')
    os.makedirs(out_dir, exist_ok=True)

    def write(name, text):
        with open(os.path.join(out_dir, name), 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)

    def mark_svg(top, label):
        return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64" role="img" aria-label="SpyCut">\n'
                '  <title>SpyCut</title>\n'
                '  <path fill="%s" d="%s"/>\n'
                '  <path fill="%s" d="%s"/>\n'
                '</svg>\n') % (top, svg_d(up), ACCENT, svg_d(lo))

    write('spycut-mark.svg', mark_svg(INK, 'light'))
    write('spycut-mark-dark.svg', mark_svg(PAPER, 'dark'))

    fs = 36.0
    d, width, cap = wordmark(a.font, fs, -0.02)
    tx = 64 + 10
    baseline = 32 + cap / 2
    total = math.ceil(tx + width + 6)
    # translate the outline commands with a group transform (the commands are already in px units)
    def lockup(top, text):
        return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %s 64" width="%s" height="64" role="img" aria-label="SpyCut">\n'
                '  <title>SpyCut</title>\n'
                '  <path fill="%s" d="%s"/>\n'
                '  <path fill="%s" d="%s"/>\n'
                '  <path fill="%s" transform="translate(%s %s)" d="%s"/>\n'
                '</svg>\n') % (fmt(total), fmt(total), top, svg_d(up), ACCENT, svg_d(lo), text, fmt(tx), fmt(baseline), d)

    write('spycut-lockup.svg', lockup(INK, INK))
    write('spycut-lockup-dark.svg', lockup(PAPER, PAPER))

    psd1 = '\n'.join([
        '# SpyCut logo geometry: generated by tools/logo/build-logo.py from the reference shield. Do not edit by hand.',
        '# 64 x 64 units, y down. Each part is a closed path: M = move, L = line, C = cubic Bezier (3 points), Z = close.',
        '# Small is the variant for icons of 20 px and less (8-unit gap instead of 6, so the cut stays >= 1.5 px).',
        '@{',
        "    Version = 1",
        "    ViewBox = @(0, 0, 64, 64)",
        "    Colors  = @{ Ink = '%s'; Paper = '%s'; Accent = '%s'; AccentText = '#0B6BCB' }" % (INK, PAPER, ACCENT),
        '    Regular = @{',
        '        Gap = 6',
        psd1_part('Upper', up),
        psd1_part('Lower', lo),
        '    }',
        '    Small = @{',
        '        Gap = 8',
        psd1_part('Upper', sup),
        psd1_part('Lower', slo),
        '    }',
        '}',
        ''])
    with open(os.path.join(root, 'src', 'LogoGeometry.psd1'), 'w', encoding='utf-8', newline='\n') as f:
        f.write(psd1)
    print('ok: assets/logo/*.svg, src/LogoGeometry.psd1 (wordmark %.1f units wide, cap %.1f)' % (width, cap))


if __name__ == '__main__':
    main()
