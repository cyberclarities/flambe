"""`flambe` command-line client. A thin wrapper over the REST API, for developers and
CI pipelines. Configure with FLAMBE_URL and FLAMBE_TOKEN.

    flambe ingest --app payroll sbom.spdx.json
    flambe findings --app payroll --min-priority P2
    flambe who-has pkg:maven/org.apache.logging.log4j/log4j-core
    flambe who-has CVE-2021-44228
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import httpx


def _client(args) -> httpx.Client:
    url = args.url or os.environ.get("FLAMBE_URL")
    token = os.environ.get("FLAMBE_TOKEN")
    if not url or not token:
        sys.exit("Set FLAMBE_URL and FLAMBE_TOKEN (a personal or per-app token).")
    verify: bool | str = os.environ.get("FLAMBE_CA_BUNDLE") or True
    return httpx.Client(base_url=url.rstrip("/"), headers={"Authorization": f"Bearer {token}"},
                        timeout=120, verify=verify)


def _fail(r: httpx.Response) -> None:
    try:
        detail = r.json().get("detail")
    except ValueError:
        detail = r.text[:500]
    sys.exit(f"Flambe said {r.status_code}: {detail}")


def cmd_ingest(args) -> int:
    data = Path(args.file).read_bytes()
    with _client(args) as c:
        r = c.post(f"/api/v1/apps/{args.app}/sboms", content=data, headers={"Content-Type": "application/json"})
    if r.status_code >= 400:
        _fail(r)
    res = r.json()
    if args.json:
        print(json.dumps(res, indent=2))
    elif res["duplicate"]:
        print(f"{args.app}: same SBOM as the current one; marked fresh.")
    else:
        f = res["findings"]
        print(f"{args.app}: stored SBOM #{res['sbom_id']} with {res['package_count']} packages. "
              f"Findings {f['opened']} new, {f['closed']} closed, {f['open_total']} open.")
        if res.get("new_ecosystems"):
            print(f"Advisories for {', '.join(res['new_ecosystems'])} are loading; the app re-matches when done.")
    if not args.json and isinstance(res.get("open_by_priority"), dict):
        by_p = res["open_by_priority"]
        print("Open: " + ", ".join(f"{k} {by_p.get(k, 0)}" for k in ("P1", "P2", "P3", "P4"))
              + f" ({res.get('open_kev', 0)} on KEV)")
    if args.fail_on:
        return _gate(res, args.fail_on)
    return 0


def _gate(res: dict, level: int) -> int:
    """Fail the build when the app has open findings at `level` or more urgent.
    Reads the counts from the upload's own response, so an ingest-only token can
    gate, a duplicate upload still gates, and a missing answer fails closed."""
    counts = res.get("open_by_priority")
    if not isinstance(counts, dict):
        print("Failing: Flambe didn't report open findings by priority, so --fail-on can't be "
              "checked. Is the server older than this CLI?", file=sys.stderr)
        return 3
    if res.get("new_ecosystems"):
        print(f"Failing: advisories for {', '.join(res['new_ecosystems'])} are still loading, so the "
              "counts aren't complete yet. Re-run in a few minutes.", file=sys.stderr)
        return 3
    try:
        n = sum(int(counts.get(f"P{p}", 0)) for p in range(1, level + 1))
    except (TypeError, ValueError):
        print("Failing: Flambe's open-finding counts were unreadable.", file=sys.stderr)
        return 3
    if n > 0:
        print(f"Failing: {n} open finding(s) at P{level} or higher.", file=sys.stderr)
        return 2
    return 0


def _priority(v: str) -> int:
    m = v.strip().upper().lstrip("P")
    if m not in ("1", "2", "3", "4"):
        raise argparse.ArgumentTypeError("use P1, P2, P3 or P4")
    return int(m)


def cmd_findings(args) -> int:
    params = {"status": args.status, "limit": args.limit}
    if args.app:
        params["app"] = args.app
    if args.min_priority:
        params["min_priority"] = args.min_priority
    if args.kev:
        params["kev"] = "true"
    if args.csv:
        params["format"] = "csv"
    with _client(args) as c:
        r = c.get("/api/v1/findings", params=params)
    if r.status_code >= 400:
        _fail(r)
    if args.csv:
        sys.stdout.write(r.text)
        return 0
    body = r.json()
    if args.json:
        print(json.dumps(body, indent=2))
        return 0
    for f in body["items"]:
        fix = f["fixed_versions"][0] if f["fixed_versions"] else "no fix yet"
        kev = " KEV" if f["kev"] else ""
        print(f"{f['priority']}{kev:4} {f['app']:20} {f['package']}@{f['installed_version']} "
              f"{f['vulnerability']} -> {fix}")
    print(f"{body['total']} finding(s).", file=sys.stderr)
    return 0


def cmd_who_has(args) -> int:
    with _client(args) as c:
        r = c.get("/api/v1/search", params={"q": args.query})
    if r.status_code >= 400:
        _fail(r)
    body = r.json()
    if args.json:
        print(json.dumps(body, indent=2))
        return 0
    if body.get("note"):
        print(body["note"], file=sys.stderr)
    for k in body["kev"]:
        print(f"{k['cve']} is on CISA KEV (due {k['due_date']}).")
    for h in body["hits"]:
        fs = ", ".join(f"{x['priority']}{' KEV' if x['kev'] else ''} {x['vulnerability']}" for x in h["findings"])
        print(f"{h['app']:20} {h['purl']}  {fs}")
    print(f"{len(body['hits'])} match(es).", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="flambe", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", help="defaults to $FLAMBE_URL")
    ap.add_argument("--json", action="store_true", help="print raw JSON")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("ingest", help="upload an SPDX JSON SBOM for an app")
    p.add_argument("--app", required=True)
    p.add_argument("--fail-on", metavar="P1..P4", type=_priority,
                   help="exit 2 if the app has open findings at this priority or higher; "
                        "exit 3 if Flambe can't say")
    p.add_argument("file")
    p.set_defaults(fn=cmd_ingest)

    p = sub.add_parser("findings", help="list findings")
    p.add_argument("--app")
    p.add_argument("--min-priority", metavar="P1..P4")
    p.add_argument("--kev", action="store_true")
    p.add_argument("--status", default="open")
    p.add_argument("--limit", type=int, default=500)
    p.add_argument("--csv", action="store_true")
    p.set_defaults(fn=cmd_findings)

    p = sub.add_parser("who-has", help="which apps carry a package, purl, CVE or GHSA")
    p.add_argument("query")
    p.set_defaults(fn=cmd_who_has)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
