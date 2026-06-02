"""Command-line entrypoint: `brutewatch`."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Optional, Sequence

from .core import Report, Severity, detect, parse_lines, worst_severity

_EXIT = {None: 0, Severity.LOW: 1, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 2}
_EMOJI = {"LOW": "🟡", "MEDIUM": "🟠", "HIGH": "🔴", "CRITICAL": "🚨"}


def _render(rep: Report) -> str:
    out = [f"\nbrutewatch — parsed {rep.events_parsed} auth events"]
    if not rep.incidents:
        out.append("🟢 No attack patterns detected.\n")
        return "\n".join(out)
    out.append(f"Found {len(rep.incidents)} incident(s):\n")
    for i in rep.incidents:
        out.append(f"  {_EMOJI[i.severity.value]} [{i.severity.value}] {i.type}  ({i.entity}, x{i.count})")
        out.append(f"        {i.detail}")
    out.append("")
    return "\n".join(out)


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="brutewatch",
        description="Detect SSH brute-force, spraying & compromise in auth.log — offline.")
    p.add_argument("logfile", nargs="?", help="auth.log path ('-' or omit reads stdin)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--brute", type=int, default=10, help="failed-login threshold (default 10)")
    p.add_argument("--spray", type=int, default=5, help="distinct-user threshold (default 5)")
    args = p.parse_args(argv)

    if args.logfile and args.logfile != "-":
        try:
            with open(args.logfile, encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
        except FileNotFoundError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 3
    else:
        lines = sys.stdin.read().splitlines()

    rep = detect(parse_lines(lines), brute=args.brute, spray=args.spray)
    print(json.dumps(rep.to_dict(), indent=2) if args.json else _render(rep))
    return _EXIT[worst_severity(rep)]


if __name__ == "__main__":
    sys.exit(main())
