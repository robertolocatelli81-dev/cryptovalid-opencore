#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Roberto Locatelli
"""
CryptoValid — self-updating regulatory profiles.

Status: EXPERIMENTAL. Outside the maintained core of cryptovalid-opencore (README, "Core and experimental
modules"): kept, installed and tested, no new scope is added here.

Keeps `spec/regulatory_profiles.json` HONEST over time. It:
  1. re-checks each regulation's source URL is reachable (provenance still lives);
  2. stamps `last_checked_utc`;
  3. FLAGS any entry whose `as_of` is older than the staleness window as `needs_review`.

HONEST SCOPE (the important part): this does NOT auto-interpret legal text — laws change in ways a
scraper cannot safely read. A stale or unreachable entry is FLAGGED for a human to re-verify against
the PRIMARY source, never silently trusted. That is the disciplined meaning of "self-updating": the
mapping keeps itself fresh and provenance-honest and refuses to hide staleness — it does not pretend
to practise law. Exit code 1 if anything needs review (so CI surfaces stale regulatory mappings).

  python3 refresh_regulatory.py                 # check + flag (no network HEAD unless --check-urls)
  python3 refresh_regulatory.py --check-urls     # also verify each source URL is reachable
"""
from __future__ import annotations

import sys as _sys_0203
if __name__ == "__main__":   # 0.20.3: run as a command, never write the bytecode cache: CPython 3.9 and 3.11 write
    _sys_0203.dont_write_bytecode = True   # a .pyc with one raw write; cut by a file size limit, every later run died (13/10/2026)
    _L0210 = type(__loader__)   # 0.21.0: a .pyc already cut (CPython 3.9/3.11 installed one) is compiled from the source
    if _L0210.__name__ == "SourceFileLoader":   # instead of failing every later run (EOFError: marshal data too short)
        def _get_code_0210(self, fullname, _get_code=_L0210.get_code):
            try:
                return _get_code(self, fullname)
            except (EOFError, ValueError):
                path = self.get_filename(fullname)
                return self.source_to_code(self.get_data(path), path)
        _L0210.get_code = _get_code_0210
import json
import os
import re
import sys
from datetime import datetime, timezone
from typing import Dict, Optional
try:   # SPEC §30: one nesting bound for every JSON text, on every Python
    from verifier import json_loads_bounded as json_loads
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import json_loads_bounded as json_loads

_HERE = os.path.dirname(os.path.abspath(__file__))
PROFILES = os.path.join(_HERE, "spec", "regulatory_profiles.json")
STALE_DAYS = 90   # after this, an entry MUST be re-verified against its primary source by a human


def _days_since(iso_date: str, now: datetime) -> int:
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", iso_date):   # Python 3.11 reads 20261226 and 2026-W52-6 too
        raise ValueError(f"as_of {iso_date!r}: not YYYY-MM-DD")
    d = datetime.fromisoformat(iso_date + "T00:00:00+00:00")
    return (now - d).days


def _reachable(url: str, timeout: int = 15) -> bool:
    import urllib.request
    import cryptovalid_net as _net
    try:
        _net.check_url(url, _net.ALLOW_HTTP_OR_HTTPS)   # no file:// etc.
    except ValueError:
        return False
    try:
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "cryptovalid-reg/1.0"})
        with _net.open_url(req, timeout, _net.ALLOW_HTTP_OR_HTTPS) as r:
            return 200 <= r.status < 400
    except Exception:  # noqa: BLE001
        return False


def refresh(profiles_path: str = PROFILES, check_urls: bool = False, now: Optional[datetime] = None) -> Dict:
    """`now` (timezone-aware) defaults to the system clock; tests pass a fixed instant so their verdict does not
    depend on the calendar. The command line always uses the clock: staleness is what it reports."""
    prof = json_loads(read_text_regular(profiles_path))   # SPEC §5 step 0: a regular file, opened once without blocking
    if now is None:
        now = datetime.now(timezone.utc)
    elif now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    needs_review = []
    for r in prof.get("regulations", []):
        stale = _days_since(r.get("as_of", "1970-01-01"), now) > STALE_DAYS
        r["needs_review"] = bool(stale)
        if check_urls and r.get("source_url"):
            r["source_reachable"] = _reachable(r["source_url"])
            if not r["source_reachable"]:
                r["needs_review"] = True
        if r["needs_review"]:
            needs_review.append(r["id"])
    prof["last_checked_utc"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    prof["needs_review"] = sorted(needs_review)
    write_output(profiles_path, json.dumps(prof, ensure_ascii=False, indent=1, sort_keys=True))   # whole, or not at all (0.20.3)
    return {"last_checked_utc": prof["last_checked_utc"], "total": len(prof.get("regulations", [])),
            "needs_review": prof["needs_review"], "stale_window_days": STALE_DAYS}


try:   # 0.20.3: the one writer of every command (verifier.py): an outcome is written whole, or exit 74
    from verifier import emit, Parser, read_text_regular, receipt_cli, write_output
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import emit, Parser, read_text_regular, receipt_cli, write_output


@receipt_cli
def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    p = Parser(prog="cryptovalid-refresh-regulatory")
    p.add_argument("--check-urls", action="store_true", help="also HEAD each source URL")
    p.add_argument("--profiles", default=PROFILES)
    a = p.parse_args(argv)
    r = refresh(a.profiles, check_urls=a.check_urls)
    emit(json.dumps(r, ensure_ascii=False, indent=1))
    return 1 if r["needs_review"] else 0   # CI red if any regulatory mapping is stale/unreachable


if __name__ == "__main__":
    raise SystemExit(main())
