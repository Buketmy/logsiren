"""logsiren: reads web server access logs and lists the IPs that attacked the site."""

from __future__ import annotations

import argparse
import itertools
import locale
import os
import sys

from . import __version__, analyze, parse, report
from .texts import TEXTS


def pick_lang(flag):
    if flag:
        return flag
    for key in ("LOGSIREN_LANG", "LC_ALL", "LANG"):
        val = os.environ.get(key, "").lower()
        if val:
            return "tr" if val.startswith("tr") else "en"
    try:
        loc = (locale.getlocale()[0] or "").lower()
    except ValueError:
        loc = ""
    return "tr" if loc.startswith("tr") else "en"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="logsiren",
        description="Finds attacks in Apache, Nginx or IIS access logs and shows which IPs made them.",
    )
    p.add_argument("logs", nargs="+", help="access log file(s), .gz works too")
    p.add_argument("--html", metavar="FILE", help="also write an HTML report")
    p.add_argument("--json", action="store_true", help="print JSON instead of text")
    p.add_argument("--top", type=int, default=10, help="how many IPs to show (default 10)")
    p.add_argument("--lang", choices=["tr", "en"], help="report language (default: system language)")
    p.add_argument("--no-color", action="store_true", help="plain output")
    p.add_argument("--version", action="version", version=f"logsiren {__version__}")
    args = p.parse_args(argv)

    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    for path in args.logs:
        if not os.path.isfile(path):
            print(f"logsiren: {path}: dosya bulunamadı / file not found", file=sys.stderr)
            return 2

    lang = pick_lang(args.lang)
    t = TEXTS[lang]
    summary = analyze.analyze(itertools.chain.from_iterable(parse.read(f) for f in args.logs))

    if args.json:
        print(report.json_report(summary))
    else:
        color = not args.no_color and report.use_color(sys.stdout)
        print(report.text_report(summary, t, color, args.top))
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(report.html_report(summary, t, lang, ", ".join(args.logs)))
        print(f"\n{t['report_saved']}: {args.html}", file=sys.stderr)
    # 1 when at least one IP looks like a real attacker
    return 1 if any(h.level == "high" for h in summary.suspicious()) else 0


if __name__ == "__main__":
    sys.exit(main())
