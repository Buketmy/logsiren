"""Terminal, JSON and HTML output."""

from __future__ import annotations

import html
import json
import os
import sys
from datetime import datetime, timedelta

LEVEL_COLOR = {"high": "31", "medium": "33", "low": "36"}


def _paint(on: bool, code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if on else text


def _clean(text: str) -> str:
    # log lines come from the internet: drop control characters before printing
    return "".join(ch for ch in str(text) if ord(ch) >= 32 and ch != "\x7f" and not 0x80 <= ord(ch) < 0xA0)


def _fmt(t) -> str:
    return t.strftime("%Y-%m-%d %H:%M") if t else "-"


def text_report(s, t: dict, color: bool = False, top: int = 10) -> str:
    sus = s.suspicious()
    out = [
        _paint(color, "1", t["title"]),
        f"{t['lines']}: {s.lines} ({t['parsed']}: {s.parsed})   {t['ips']}: {len(s.hosts)}   {t['suspicious']}: {len(sus)}",
        f"{t['range']}: {_fmt(s.first)}  ->  {_fmt(s.last)}",
    ]
    if s.lines - s.parsed > 0:
        out.append(t["skipped"].format(n=s.lines - s.parsed))
    out.append("")
    if not sus:
        out.append(t["none"])
        return "\n".join(out)

    out.append(_paint(color, "1", t["attacks"]))
    for name, count in s.attacks.most_common():
        out.append(f"  {count:>6}  {t['names'][name]}")
    out.append("")
    out.append(_paint(color, "1", t["top"]))
    for h in sus[:top]:
        label = f"{t['level'][h.level]:<7}"
        out.append(f"  {_paint(color, LEVEL_COLOR[h.level], label)} {h.ip}   {h.requests} {t['requests']}, "
                   f"{t['score']} {h.score}   {t['first_last']}: {_fmt(h.first)} / {_fmt(h.last)}")
        kinds = ", ".join(f"{t['names'][n]} x{c}" for n, c in h.attacks.most_common())
        out.append(f"          {kinds}")
        for line in h.succeeded[:3]:
            out.append(_paint(color, "31", f"          ! {_clean(line)[:150]}"))
        shown = set(h.succeeded[:3])
        for lines in list(h.samples.values()):
            if lines[0] not in shown and len(shown) < 5:
                shown.add(lines[0])
                out.append(f"          - {_clean(lines[0])[:150]}")
    if len(sus) > top:
        out.append("  " + t["more"].format(n=len(sus) - top))
    succeeded = [l for h in sus for l in h.succeeded]
    if succeeded:
        out += ["", _paint(color, "1;31", t["succeeded"])]
        out += [f"  {_clean(l)[:180]}" for l in succeeded[:15]]
    return "\n".join(out)


def json_report(s) -> str:
    return json.dumps({
        "lines": s.lines,
        "parsed": s.parsed,
        "first": s.first.isoformat() if s.first else None,
        "last": s.last.isoformat() if s.last else None,
        "unique_ips": len(s.hosts),
        "attacks": dict(s.attacks.most_common()),
        "suspicious": [{
            "ip": h.ip, "score": h.score, "level": h.level, "requests": h.requests,
            "first": h.first.isoformat() if h.first else None,
            "last": h.last.isoformat() if h.last else None,
            "attacks": dict(h.attacks.most_common()),
            "succeeded": h.succeeded,
            "samples": {k: v for k, v in h.samples.items()},
        } for h in s.suspicious()],
    }, ensure_ascii=False, indent=2)


def _chart(by_hour, width=760, height=150) -> str:
    """Small inline SVG bar chart of attack requests per hour."""
    if not by_hour:
        return ""
    # every hour between the first and last attack, empty hours included
    stamps = sorted(datetime.strptime(k, "%Y-%m-%d %H:%M") for k in by_hour)
    hours, t = [], stamps[0]
    while t <= stamps[-1] and len(hours) < 24 * 31:
        hours.append(t.strftime("%Y-%m-%d %H:00"))
        t += timedelta(hours=1)
    by_hour = {h: by_hour.get(h, 0) for h in hours}
    peak = max(by_hour.values())
    bar = max(2.0, (width - 40) / len(hours))
    gap = 1 if bar > 4 else 0
    rects = []
    for i, hr in enumerate(hours):
        h = (height - 30) * by_hour[hr] / peak
        x = 30 + i * bar
        rects.append(f'<rect x="{x:.1f}" y="{height - 20 - h:.1f}" width="{bar - gap:.1f}" height="{h:.1f}">'
                     f"<title>{html.escape(hr)}: {by_hour[hr]}</title></rect>")
    return (f'<svg viewBox="0 0 {width} {height}" role="img">'
            f'<text x="0" y="12" class="axis">{peak}</text>'
            f'<line x1="30" y1="{height - 20}" x2="{width}" y2="{height - 20}" class="base"/>'
            f'<g class="bars">{"".join(rects)}</g>'
            f'<text x="30" y="{height - 4}" class="axis">{html.escape(hours[0])}</text>'
            f'<text x="{width}" y="{height - 4}" class="axis" text-anchor="end">{html.escape(hours[-1])}</text>'
            "</svg>")


PAGE = """<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>logsiren: {title}</title>
<style>
  :root {{ --bg:#f5f3ee; --card:#fdfcf9; --text:#24221e; --muted:#6f6a61; --line:#e3dfd6;
          --high:#b4402e; --medium:#b07a12; --low:#3a7385; }}
  @media (prefers-color-scheme: dark) {{
    :root {{ --bg:#1c1b19; --card:#242320; --text:#ebe7df; --muted:#a29d93; --line:#363430;
            --high:#e0745f; --medium:#d9a441; --low:#7fb3c4; }}
  }}
  body {{ margin:0; background:var(--bg); color:var(--text); font:15px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; }}
  main {{ max-width:900px; margin:0 auto; padding:40px 20px 60px; }}
  h1 {{ font-size:26px; margin:0 0 8px; }}
  h2 {{ font-size:16px; margin:34px 0 10px; }}
  .stats {{ color:var(--muted); }}
  .stats b {{ color:var(--text); }}
  svg {{ width:100%; height:auto; background:var(--card); border:1px solid var(--line); border-radius:8px; padding:10px; box-sizing:border-box; }}
  .bars rect {{ fill:var(--high); }}
  .base {{ stroke:var(--line); }}
  .axis {{ fill:var(--muted); font-size:11px; }}
  .kind {{ display:flex; justify-content:space-between; border-top:1px solid var(--line); padding:6px 0; }}
  .host {{ border-top:1px solid var(--line); padding:14px 0; }}
  .lvl {{ font-family:ui-monospace, Consolas, monospace; font-size:13px; margin-right:8px; }}
  .high {{ color:var(--high); }} .medium {{ color:var(--medium); }} .low {{ color:var(--low); }}
  .host p {{ margin:4px 0 0; color:var(--muted); }}
  code, li {{ font-family:ui-monospace, Consolas, monospace; font-size:12.5px; overflow-wrap:anywhere; }}
  ul {{ margin:6px 0 0; padding-left:18px; }}
  li.ok {{ color:var(--high); }}
  footer {{ margin-top:40px; color:var(--muted); font-size:13px; }}
</style>
</head>
<body><main>
<h1>{heading}</h1>
<div class="stats">{stats}</div>
{body}
<footer>logsiren</footer>
</main></body></html>
"""


def html_report(s, t: dict, lang: str, source: str = "") -> str:
    e = html.escape
    sus = s.suspicious()
    stats = (f"{e(t['lines'])}: <b>{s.lines}</b> &nbsp; {e(t['ips'])}: <b>{len(s.hosts)}</b> &nbsp; "
             f"{e(t['suspicious'])}: <b>{len(sus)}</b><br>{e(t['range'])}: {_fmt(s.first)} &rarr; {_fmt(s.last)}")
    parts = []
    if not sus:
        parts.append(f"<p>{e(t['none'])}</p>")
    else:
        chart = _chart(s.by_hour)
        if chart:
            parts.append(f"<h2>{e(t['timeline'])}</h2>{chart}")
        parts.append(f"<h2>{e(t['attacks'])}</h2>")
        parts += [f'<div class="kind"><span>{e(t["names"][n])}</span><b>{c}</b></div>' for n, c in s.attacks.most_common()]
        parts.append(f"<h2>{e(t['top'])}</h2>")
        for h in sus[:50]:
            kinds = ", ".join(f"{t['names'][n]} x{c}" for n, c in h.attacks.most_common())
            lines = "".join(f'<li class="ok">{e(_clean(l))}</li>' for l in h.succeeded[:5])
            extra = []
            for v in h.samples.values():
                if v[0] not in h.succeeded and v[0] not in extra:
                    extra.append(v[0])
            lines += "".join(f"<li>{e(_clean(l))}</li>" for l in extra[:3])
            parts.append(
                f'<div class="host"><span class="lvl {h.level}">{e(t["level"][h.level])}</span><b>{e(h.ip)}</b>'
                f" &nbsp; {h.requests} {e(t['requests'])}, {e(t['score'])} {h.score}"
                f"<p>{e(kinds)}</p><p>{e(t['first_last'])}: {_fmt(h.first)} / {_fmt(h.last)}</p>"
                f"{'<ul>' + lines + '</ul>' if lines else ''}</div>")
    return PAGE.format(lang=lang, title=e(os.path.basename(source) or t["title"]), heading=e(t["title"]),
                       stats=stats, body="".join(parts))


def use_color(stream) -> bool:
    if os.environ.get("NO_COLOR") or not getattr(stream, "isatty", lambda: False)():
        return False
    if sys.platform == "win32":
        os.system("")  # turns on ANSI colors in the Windows console
    return True
