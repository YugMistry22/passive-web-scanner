import argparse
import ssl
import sys
from pathlib import Path

from . import __version__
from .reporting import save_report, terminal_report
from .scanner import scan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Review a page's HTTP response headers, HTTPS transport and cookie attributes.",
        epilog="Use on sites you own or are authorized to assess. REVIEW items need manual interpretation.")
    parser.add_argument("url", help="Full http:// or https:// URL")
    parser.add_argument("--timeout", type=float, default=5, help="Socket timeout in seconds (default: 5)")
    parser.add_argument("--max-redirects", type=int, default=5, help="Maximum redirects, 0-10 (default: 5)")
    parser.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                        help="Additional exact hostname permitted in redirects; repeat as needed")
    parser.add_argument("--ca-file", help="Optional PEM CA file for a trusted private lab certificate")
    parser.add_argument("--json", type=Path, metavar="PATH", help="Write a JSON report")
    parser.add_argument("--html", type=Path, metavar="PATH", help="Write a standalone HTML report")
    parser.add_argument("--fail-on-review", action="store_true", help="Exit 1 if a completed scan has REVIEW items")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)
    if args.json and args.html and args.json.resolve() == args.html.resolve():
        parser.error("JSON and HTML outputs must have different paths.")
    try:
        report = scan(args.url, timeout=args.timeout, max_redirects=args.max_redirects,
                      allow_hosts=tuple(args.allow_host), ca_file=args.ca_file)
        print(terminal_report(report))
        for kind, path in (("json", args.json), ("html", args.html)):
            if path:
                save_report(report, path, kind)
                print(f"\nSaved {kind.upper()} report: {path}")
    except (ValueError, OSError, ssl.SSLError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if not report.completed:
        return 2
    return 1 if args.fail_on_review and report.counts["REVIEW"] else 0
