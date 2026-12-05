"""
Known vulnerabilities and releases of the PrestaShop core
(docs/research/prestashop_audit.md §2.1, §2.4; contract PS3).

- Advisories: the PrestaShop repository's own security advisories (GitHub,
  public, no key) merged by GHSA id with OSV.dev's records of the Packagist
  package prestashop/prestashop. Each source misses something: in November
  2026 eighteen advisories were only in the repository, and OSV holds a
  CVE-2018 record the repository does not (research §2.1).
- The range policy (research §2.1, rules 1-7, review #pass 1-3): a record
  GitHub has reviewed into OSV is read by OSV's structured ECOSYSTEM ranges;
  any other by the repository's text. A lower bound only is closed on a
  later release line only when git shows the fix release inside that line's
  first release (FIX_IN_LINES); a date is never evidence. What cannot be
  compared is "ambiguous" and reported next to the matches, never "not
  affected"; an empty record is a gap.
- Releases: GitHub releases and tags, for the newest patch of a line and for
  the versions the cookie name is matched against; a snapshot below keeps
  both working when GitHub does not answer.
- The copy: one JSON file next to the database, 0600, refreshed at most
  daily; a failed or implausible answer never replaces it; a copy up to 7
  days old is used and its age said; after a failure the next try waits an
  hour. GitHub pages are followed only on api.github.com.

Free, no key. Nothing about the shop leaves NetAudit: the requests name only
the PrestaShop project.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

import httpx

from . import storage, wordpress_org

ADVISORIES_URL = ('https://api.github.com/repos/PrestaShop/PrestaShop/security-advisories'
                  '?per_page=100&state=published')
RELEASES_URL = 'https://api.github.com/repos/PrestaShop/PrestaShop/releases?per_page=100'
TAGS_URL = 'https://api.github.com/repos/PrestaShop/PrestaShop/tags?per_page=100'
OSV_QUERY_URL = 'https://api.osv.dev/v1/query'
OSV_LINK = 'https://osv.dev/vulnerability/{id}'
PACKAGE = 'prestashop/prestashop'
TIMEOUT = 20
MAX_PAGES = 10
MAX_AGE = 86400            # refreshed at most daily
STALE_MAX = 7 * 86400      # a copy older than this is not used
RETRY_AFTER = 3600         # after a failure the next try waits
CACHE_NAME = 'prestashop_data.json'

NOTICES = [
    {'name': 'PrestaShop security advisories',
     'notice': 'Core advisories published by the PrestaShop project on GitHub '
               '(github.com/PrestaShop/PrestaShop/security/advisories).',
     'license': '', 'license_url': 'https://github.com/PrestaShop/PrestaShop/security/advisories'},
    {'name': 'OSV.dev', 'notice': 'Vulnerability data from OSV.dev (osv.dev), the Packagist ecosystem; '
                                  'each record keeps the licence of its source.',
     'license': '', 'license_url': 'https://google.github.io/osv.dev/faq/'},
    {'name': 'GitHub Advisory Database',
     'notice': 'Advisories from the GitHub Advisory Database (github.com/advisories).',
     'license': 'CC BY 4.0', 'license_url': 'https://creativecommons.org/licenses/by/4.0/'},
]

# What the project itself states about a line's support (research §2.4);
# a line not named here gets "not stated by PrestaShop".
SUPPORT_STATED = {
    '8.2': 'security and critical fixes only (PrestaShop, 8.2.9 release notes: "extended support phase")',
}

_SEVERITY = {'critical': 'critical', 'high': 'high', 'moderate': 'medium', 'medium': 'medium', 'low': 'low'}
_VERSION = re.compile(r'\d+(?:\.\d+)*')
_GHSA = re.compile(r'GHSA(?:-[0-9a-z]{4}){3}')
_TAG = re.compile(r'[0-9][0-9A-Za-z.-]{0,30}')

# --- reviewed data (research §2.1 rule 5, §3.2) -------------------------------------------
# Built 2026-11-30 from github.com/PrestaShop/PrestaShop: `git merge-base
# --is-ancestor <fix tag> <line .0 tag>` for every patched version named by
# the repository's advisories; a fix release maps to the first releases of
# the later lines that contain it (GPT/Codex re-checked all 117 pairs,
# REVIEW pass 3). Residual risk: a later revert. Fixes absent here close no
# later line.
KNOWN_VERSIONS = (
    '1.5.0.0', '1.5.0.1', '1.5.0.2', '1.5.0.3', '1.5.0.5', '1.5.0.9', '1.5.0.13', '1.5.0.15', '1.5.0.17',
    '1.5.1.0', '1.5.2.0', '1.5.3.0', '1.5.3.1', '1.5.4.0', '1.5.4.1', '1.5.5.0', '1.5.6.0', '1.5.6.1', '1.5.6.2',
    '1.6.0.1', '1.6.0.2', '1.6.0.3', '1.6.0.4', '1.6.0.5', '1.6.0.6', '1.6.0.7', '1.6.0.8', '1.6.0.9', '1.6.0.10',
    '1.6.0.11', '1.6.0.12', '1.6.0.13', '1.6.0.14', '1.6.1.0', '1.6.1.1', '1.6.1.2', '1.6.1.2-RC3', '1.6.1.2-RC4',
    '1.6.1.3', '1.6.1.4', '1.6.1.5', '1.6.1.6', '1.6.1.7', '1.6.1.8', '1.6.1.9', '1.6.1.10', '1.6.1.11',
    '1.6.1.11-beta.1.0', '1.6.1.12', '1.6.1.13', '1.6.1.14', '1.6.1.15', '1.6.1.16', '1.6.1.17', '1.6.1.18',
    '1.6.1.19', '1.6.1.20', '1.6.1.21', '1.6.1.22', '1.6.1.23', '1.6.1.24', '1.7.0.0', '1.7.0.0-beta.1.0',
    '1.7.0.0-beta.2.0', '1.7.0.0-beta.3.0', '1.7.0.0-beta.4.0', '1.7.0.0-rc.0.0', '1.7.0.0-rc.1.0',
    '1.7.0.0-rc.2.0', '1.7.0.1', '1.7.0.2', '1.7.0.3', '1.7.0.4', '1.7.0.5', '1.7.0.6', '1.7.1.0', '1.7.1.1',
    '1.7.1.2', '1.7.2.0', '1.7.2.0-rc.1.0', '1.7.2.1', '1.7.2.2', '1.7.2.3', '1.7.2.4', '1.7.2.5', '1.7.3.0',
    '1.7.3.1', '1.7.3.2', '1.7.3.3', '1.7.3.4', '1.7.4.0', '1.7.4.0-beta.1', '1.7.4.1', '1.7.4.2', '1.7.4.3',
    '1.7.4.4', '1.7.5.0', '1.7.5.0-beta.1', '1.7.5.0-rc.1', '1.7.5.1', '1.7.5.2', '1.7.6.0', '1.7.6.0-beta.1',
    '1.7.6.0-rc.1', '1.7.6.0-rc.2', '1.7.6.1', '1.7.6.2', '1.7.6.3', '1.7.6.4', '1.7.6.5', '1.7.6.6', '1.7.6.7',
    '1.7.6.8', '1.7.6.9', '1.7.7.0', '1.7.7.0-beta.1', '1.7.7.0-beta.2', '1.7.7.0-rc.1', '1.7.7.1', '1.7.7.2',
    '1.7.7.3', '1.7.7.4', '1.7.7.5', '1.7.7.6', '1.7.7.7', '1.7.7.8', '1.7.8.0', '1.7.8.0-beta.1', '1.7.8.0-rc.1',
    '1.7.8.1', '1.7.8.2', '1.7.8.3', '1.7.8.4', '1.7.8.5', '1.7.8.6', '1.7.8.7', '1.7.8.8', '1.7.8.9', '1.7.8.10',
    '1.7.8.11', '8.0.0', '8.0.0-beta.1', '8.0.0-rc.1', '8.0.1', '8.0.2', '8.0.3', '8.0.4', '8.0.5', '8.1.0',
    '8.1.0-beta.1', '8.1.0-rc.1', '8.1.1', '8.1.2', '8.1.3', '8.1.4', '8.1.5', '8.1.6', '8.1.7', '8.2.0', '8.2.1',
    '8.2.2', '8.2.3', '8.2.4', '8.2.5', '8.2.6', '8.2.7', '8.2.8', '8.2.9', '9.0.0', '9.0.0-alpha.1',
    '9.0.0-beta.1', '9.0.0-rc.1', '9.0.1', '9.0.2', '9.0.3', '9.1.0', '9.1.0-beta.1', '9.1.0-rc.1', '9.1.1',
    '9.1.2', '9.1.3', '9.1.4', '9.1.5', '9.2.0', '9.2.0-beta.1', '9.2.0-rc.1', '9.2.1',
)

RELEASES_SNAPSHOT = {
    '1.5.6.0': '2013-10-18', '1.5.6.1': '2013-11-20', '1.5.6.2': '2014-01-20', '1.6.0.1': '2013-11-19', '1.6.0.2':
    '2013-12-19', '1.6.0.3': '2014-02-03', '1.6.0.4': '2014-03-06', '1.6.0.5': '2014-04-10', '1.6.0.6':
    '2014-04-10', '1.6.0.7': '2014-11-12', '1.6.0.8': '2014-06-20', '1.6.0.9': '2014-07-31', '1.6.0.10':
    '2014-11-14', '1.6.0.11': '2015-01-07', '1.6.0.12': '2015-02-23', '1.6.0.13': '2015-02-24', '1.6.0.14':
    '2015-03-11', '1.6.1.0': '2015-07-02', '1.6.1.1': '2015-08-20', '1.6.1.2': '2015-10-29', '1.6.1.3':
    '2015-12-08', '1.6.1.4': '2016-01-07', '1.6.1.5': '2016-06-15', '1.6.1.6': '2016-06-15', '1.6.1.7':
    '2016-10-10', '1.6.1.8': '2016-10-25', '1.6.1.9': '2016-11-08', '1.6.1.10': '2016-12-01', '1.6.1.11':
    '2017-01-16', '1.6.1.12': '2017-03-23', '1.6.1.13': '2017-04-25', '1.6.1.14': '2017-06-05', '1.6.1.15':
    '2017-06-28', '1.6.1.16': '2017-08-01', '1.6.1.17': '2017-09-07', '1.6.1.18': '2018-02-05', '1.6.1.19':
    '2018-05-28', '1.6.1.20': '2018-06-28', '1.6.1.21': '2018-10-03', '1.6.1.22': '2018-10-10', '1.6.1.23':
    '2018-11-07', '1.6.1.24': '2019-05-02', '1.7.0.0': '2016-11-08', '1.7.0.1': '2016-11-22', '1.7.0.2':
    '2016-12-21', '1.7.0.3': '2016-12-21', '1.7.0.4': '2017-01-10', '1.7.0.5': '2017-02-13', '1.7.0.6':
    '2017-03-06', '1.7.1.0': '2017-04-03', '1.7.1.1': '2017-04-20', '1.7.1.2': '2017-06-07', '1.7.2.0':
    '2017-07-20', '1.7.2.1': '2017-08-18', '1.7.2.2': '2017-08-31', '1.7.2.3': '2017-10-09', '1.7.2.4':
    '2017-10-24', '1.7.2.5': '2018-02-27', '1.7.3.0': '2018-02-28', '1.7.3.1': '2018-04-09', '1.7.3.2':
    '2018-05-03', '1.7.3.3': '2018-05-24', '1.7.3.4': '2018-06-27', '1.7.4.0': '2018-07-03', '1.7.4.1':
    '2018-07-16', '1.7.4.2': '2018-07-27', '1.7.4.3': '2018-10-03', '1.7.4.4': '2018-11-07', '1.7.5.0':
    '2018-12-17', '1.7.5.1': '2019-02-18', '1.7.5.2': '2019-05-02', '1.7.6.0': '2019-07-10', '1.7.6.1':
    '2019-08-26', '1.7.6.2': '2019-11-28', '1.7.6.3': '2020-01-21', '1.7.6.4': '2020-03-05', '1.7.6.5':
    '2020-04-20', '1.7.6.6': '2020-07-02', '1.7.6.7': '2020-07-06', '1.7.6.8': '2020-09-28', '1.7.6.9':
    '2020-11-16', '1.7.7.0': '2020-12-02', '1.7.7.1': '2021-01-11', '1.7.7.2': '2021-02-22', '1.7.7.3':
    '2021-03-30', '1.7.7.4': '2021-05-03', '1.7.7.5': '2021-06-14', '1.7.7.6': '2021-08-09', '1.7.7.7':
    '2021-08-19', '1.7.7.8': '2021-09-14', '1.7.8.0': '2021-10-05', '1.7.8.1': '2021-11-15', '1.7.8.2':
    '2021-12-07', '1.7.8.3': '2022-01-26', '1.7.8.4': '2022-03-03', '1.7.8.5': '2022-03-18', '1.7.8.6':
    '2022-05-16', '1.7.8.7': '2022-07-25', '1.7.8.8': '2022-12-08', '1.7.8.9': '2023-04-25', '1.7.8.10':
    '2023-08-07', '1.7.8.11': '2024-01-02', '8.0.0': '2022-10-26', '8.0.1': '2023-01-06', '8.0.2': '2023-03-13',
    '8.0.3': '2023-04-03', '8.0.4': '2023-04-25', '8.0.5': '2023-08-07', '8.1.0': '2023-06-26', '8.1.1':
    '2023-08-07', '8.1.2': '2023-09-28', '8.1.3': '2024-01-02', '8.1.4': '2024-02-19', '8.1.5': '2024-03-18',
    '8.1.6': '2024-05-14', '8.1.7': '2024-06-24', '8.2.0': '2024-09-26', '8.2.1': '2025-02-20', '8.2.2':
    '2025-07-28', '8.2.3': '2025-09-04', '8.2.4': '2026-02-03', '8.2.5': '2026-03-23', '8.2.6': '2026-04-27',
    '8.2.7': '2026-06-04', '8.2.8': '2026-08-18', '8.2.9': '2026-11-09', '9.0.0': '2025-06-10', '9.0.1':
    '2025-10-13', '9.0.2': '2025-12-10', '9.0.3': '2026-02-03', '9.1.0': '2026-03-23', '9.1.1': '2026-04-27',
    '9.1.2': '2026-05-19', '9.1.3': '2026-05-21', '9.1.4': '2026-06-04', '9.1.5': '2026-08-18', '9.2.0':
    '2026-09-30', '9.2.1': '2026-11-09',
}

FIX_IN_LINES = {
    '1.7.6.4': ('1.7.7.0', '1.7.8.0', '8.0.0', '8.1.0', '8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '1.7.6.5': ('1.7.7.0', '1.7.8.0', '8.0.0', '8.1.0', '8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '1.7.6.6': ('1.7.7.0', '1.7.8.0', '8.0.0', '8.1.0', '8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '1.7.6.8': ('1.7.7.0', '1.7.8.0', '8.0.0', '8.1.0', '8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '1.7.6.9': ('1.7.7.0', '1.7.8.0', '8.0.0', '8.1.0', '8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '1.7.7.2': ('1.7.8.0', '8.0.0', '8.1.0', '8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '1.7.7.3': ('1.7.8.0', '8.0.0', '8.1.0', '8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '1.7.8.2': ('8.0.0', '8.1.0', '8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '1.7.8.3': ('8.0.0', '8.1.0', '8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '1.7.8.7': ('8.0.0', '8.1.0', '8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '1.7.8.8': ('8.1.0', '8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '8.0.1': ('8.1.0', '8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '8.0.4': ('8.1.0', '8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '8.0.5': ('8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '8.1.1': ('8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '8.1.2': ('8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '8.1.3': ('8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '8.1.4': ('8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '8.1.6': ('8.2.0', '9.0.0', '9.1.0', '9.2.0',),
    '8.2.3': ('9.1.0', '9.2.0',),
    '9.1.0': ('9.1.0', '9.2.0',),
    '9.1.1': ('9.2.0',),
    '9.1.5': ('9.2.0',),
}


def parse_version(text: str | None) -> tuple[int, ...] | None:
    """'8.2.8' -> (8, 2, 8); anything else (a pre-release, a word) -> None."""
    return tuple(int(x) for x in text.split('.')) if text and _VERSION.fullmatch(text) else None


def _release_of(text: str | None) -> tuple[int, ...] | None:
    """An OSV bound may carry a pre-release ('9.0.0-alpha.1'): it counts as
    its release - a bound at X-pre includes or fixes release X."""
    m = re.fullmatch(r'(\d+(?:\.\d+)*)(?:-[0-9A-Za-z.]+)?', text or '')
    return parse_version(m.group(1)) if m else None


def _cmp(a: tuple, b: tuple) -> int:
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def _text(version: tuple) -> str:
    return '.'.join(map(str, version))


def line_of(version: tuple) -> tuple:
    """The release line: 1.7.8.11 -> (1, 7, 8); 8.2.8 -> (8, 2)."""
    return version[:3] if version and version[0] == 1 else version[:2]


def _line_start(version: tuple) -> str:
    """The first release of the version's line: 8.2.8 -> '8.2.0', 1.7.8.11 -> '1.7.8.0'."""
    return _text(line_of(version) + (0,))


def _terms(text: str) -> list[str]:
    return [t.strip() for t in re.split(r',|\band\b|&', text or '') if t.strip()]


# --- the range policy ---------------------------------------------------------------------

def _osv_status(record: dict, version: tuple) -> str | None:
    """'affected' | 'not' | 'ambiguous' by OSV's ranges; None when the record
    has no entry for the core package."""
    entries = [a for a in record.get('affected') or []
               if isinstance(a, dict) and (a.get('package') or {}).get('name') == PACKAGE]
    if not entries:
        return None
    ranges = [r for a in entries for r in a.get('ranges') or []
              if isinstance(r, dict) and r.get('type') == 'ECOSYSTEM']
    if not ranges:
        return 'ambiguous'
    for rng in ranges:
        events = rng.get('events')
        # an empty or broken range is a gap, never "not affected" (review pass 1 C5)
        if not isinstance(events, list) or not any(isinstance(e, dict) and 'introduced' in e for e in events):
            return 'ambiguous'
        inside = False
        for event in events:
            if not isinstance(event, dict) or len(event) != 1:
                return 'ambiguous'
            (kind, value), = event.items()
            bound = (0,) if value == '0' else _release_of(value)
            if bound is None or kind not in ('introduced', 'fixed', 'last_affected', 'limit'):
                return 'ambiguous'
            if kind == 'introduced' and _cmp(version, bound) >= 0:
                inside = True
            elif (kind == 'fixed' and _cmp(version, bound) >= 0) or (kind == 'last_affected'
                                                                    and _cmp(version, bound) > 0):
                inside = False
        if inside:
            return 'affected'
    return 'not'


def _entry_status(rng: str, patched: str, version: tuple) -> str:
    """One affected entry of a repository advisory, by its text (rules 3-6)."""
    parts, fixes = _terms(rng), [parse_version(p) for p in _terms(patched)]
    bounds = []
    for term in parts:
        m = re.fullmatch(r'(>=|<=|<|>|=)?\s*(\d+(?:\.\d+)*)', term)
        if not m:
            return 'ambiguous'
        bounds.append((m.group(1) or '=', parse_version(m.group(2))))
    if not bounds or None in fixes:
        return 'ambiguous'
    ops = {op for op, _ in bounds}
    if ops == {'='}:
        if len(bounds) == 1 and fixes and line_of(fixes[0])[:2] != line_of(bounds[0][1])[:2]:
            bare = bounds[0][1]
            if _cmp(version, bare) == 0:
                return 'affected'
            return 'ambiguous' if _cmp(version, bare) > 0 and _cmp(version, min(fixes)) < 0 else 'not'
        return 'affected' if any(_cmp(version, b) == 0 for _, b in bounds) else 'not'
    lows = [(op, b) for op, b in bounds if op in ('>=', '>')]
    ups = [(op, b) for op, b in bounds if op in ('<', '<=')]
    if '=' in ops or len(lows) > 1:
        return 'ambiguous'
    low_ok = all(_cmp(version, b) >= 0 if op == '>=' else _cmp(version, b) > 0 for op, b in lows)
    if len(ups) > 1:
        # one upper bound per major line; a major without its own: the lowest
        own = [(op, b) for op, b in ups if b[0] == version[0]]
        ups = own or [min(ups, key=lambda x: x[1])]
    if ups:
        op, b = ups[0]
        below = _cmp(version, b) < 0 if op == '<' else _cmp(version, b) <= 0
        return 'affected' if low_ok and below else 'not'
    if not low_ok:
        return 'not'
    if not fixes:
        return 'ambiguous'
    fix = min(fixes)
    if line_of(version) == line_of(fix):
        return 'not' if _cmp(version, fix) >= 0 else 'affected'
    if _cmp(version, fix) < 0:
        return 'affected'
    # a later line: closed only when git shows the fix inside its first release
    return 'not' if _line_start(version) in FIX_IN_LINES.get(_text(fix), ()) else 'ambiguous'


def _repo_status(advisory: dict, version: tuple) -> str | None:
    """None when the advisory is about another package only."""
    entries = advisory.get('vulnerabilities')
    if not isinstance(entries, list) or not entries:
        return 'ambiguous'
    core = []
    for e in entries:
        if not isinstance(e, dict):
            return 'ambiguous'
        name = (e.get('package') or {}).get('name') or ''
        if name in (PACKAGE, ''):
            core.append(e)
    if not core:
        return None
    states = {_entry_status(e.get('vulnerable_version_range') or '', e.get('patched_versions') or '', version)
              for e in core}
    return 'affected' if 'affected' in states else 'ambiguous' if 'ambiguous' in states else 'not'


def _fixes_of(advisory: dict | None, record: dict | None) -> list[str]:
    fixes = []
    if advisory:
        for e in advisory.get('vulnerabilities') or []:
            if isinstance(e, dict) and ((e.get('package') or {}).get('name') or '') in (PACKAGE, ''):
                fixes += [p for p in _terms(e.get('patched_versions') or '') if parse_version(p)]
    elif record:
        for a in record.get('affected') or []:
            for r in (a.get('ranges') or []) if isinstance(a, dict) else []:
                for event in r.get('events') or [] if isinstance(r, dict) else []:
                    if isinstance(event, dict) and parse_version(event.get('fixed')):
                        fixes.append(event['fixed'])
    return sorted(set(fixes), key=parse_version)


def _item(gid: str, advisory: dict | None, record: dict | None) -> dict:
    """What a finding shows: the repository's words and link when it has the
    record, else OSV's."""
    if advisory:
        severity = _SEVERITY.get(str(advisory.get('severity') or '').lower(), 'medium')
        cve = advisory.get('cve_id') or None
        summary = advisory.get('summary') or gid
        link = advisory.get('html_url') or f'https://github.com/PrestaShop/PrestaShop/security/advisories/{gid}'
        source = 'repository'
    else:
        severity = _SEVERITY.get(str(((record or {}).get('database_specific') or {}).get('severity') or '').lower(),
                                 'medium')
        cve = next((a for a in (record or {}).get('aliases') or [] if str(a).startswith('CVE-')), None)
        summary = (record or {}).get('summary') or gid
        link = OSV_LINK.format(id=gid)
        source = 'osv'
    if not str(link).startswith('https://'):
        link = None
    return {'id': gid, 'summary': str(summary)[:300], 'severity': severity, 'cve': cve,
            'fixed': _fixes_of(advisory, record), 'link': link, 'source': source}


def classify(advisories: list, osv_records: list | None, version: str) -> dict:
    """The core advisories that apply to `version` (research §2.1):
    {'affected': [item], 'ambiguous': [item], 'skipped': n}."""
    ver = parse_version(version)
    result = {'affected': [], 'ambiguous': [], 'skipped': 0}
    if ver is None:
        return result
    osv = {r['id']: r for r in osv_records or [] if isinstance(r, dict) and isinstance(r.get('id'), str)}
    seen = set()
    for adv in advisories or []:
        gid = adv.get('ghsa_id')
        if adv.get('withdrawn_at'):
            seen.add(gid)
            continue
        state = None
        if gid in osv:
            state = _osv_status(osv[gid], ver)
        if state is None:
            state = _repo_status(adv, ver)
        seen.add(gid)
        if state is None:
            result['skipped'] += 1
        elif state != 'not':
            result[state].append(_item(gid, adv, osv.get(gid)))
    for gid, record in osv.items():
        if gid in seen or record.get('withdrawn'):
            continue
        state = _osv_status(record, ver)
        if state in ('affected', 'ambiguous'):
            result[state].append(_item(gid, None, record))
    return result


# --- the cached copy ------------------------------------------------------------------------

def _get(url: str) -> tuple[int, dict, object]:
    """The one GET seam: (status, lower-case headers, parsed JSON or None)."""
    with httpx.Client(timeout=TIMEOUT, follow_redirects=False,
                      headers={'User-Agent': wordpress_org.USER_AGENT,
                               'Accept': 'application/vnd.github+json'}) as client:
        resp = client.get(url)
    try:
        body = resp.json()
    except ValueError:
        body = None
    return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, body


def _post(url: str, body: dict) -> tuple[int, dict, object]:
    """The one POST seam (OSV's query)."""
    with httpx.Client(timeout=TIMEOUT, follow_redirects=False,
                      headers={'User-Agent': wordpress_org.USER_AGENT}) as client:
        resp = client.post(url, json=body)
    try:
        data = resp.json()
    except ValueError:
        data = None
    return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, data


class _Refused(Exception):
    """A source gave no usable answer; the reason is fixed text, never a
    library's message."""


def cache_path() -> Path:
    return Path(storage.DB_PATH).parent / CACHE_NAME


def _next_link(headers: dict) -> str | None:
    for part in (headers.get('link') or '').split(','):
        m = re.match(r'\s*<([^>]+)>\s*;\s*rel="next"', part)
        if m:
            return m.group(1)
    return None


def _github_list(url: str, check) -> list:
    """Every page of a GitHub list; a page off api.github.com, a page of
    another shape or too many pages refuse the whole list."""
    items, page = [], url
    for _ in range(MAX_PAGES):
        try:
            status, headers, body = _get(page)
        except httpx.HTTPError as e:
            raise _Refused('GitHub did not answer') from e
        if status != 200 or not isinstance(body, list):
            raise _Refused(f'GitHub answered HTTP {status}' if status != 200 else 'GitHub answered another shape')
        for entry in body:
            if not check(entry):
                raise _Refused('GitHub answered a record of another shape')
        items += body
        page = _next_link(headers)
        if page is None:
            return items
        parsed = urlparse(page)
        if parsed.scheme != 'https' or parsed.hostname != 'api.github.com':
            raise _Refused('a next page off api.github.com: not followed')
    raise _Refused(f'more than {MAX_PAGES} pages')


def _advisory_ok(entry) -> bool:
    return (isinstance(entry, dict) and isinstance(entry.get('ghsa_id'), str) and _GHSA.fullmatch(entry['ghsa_id'])
            is not None and isinstance(entry.get('vulnerabilities'), list))


def _osv_records() -> list:
    records, token = [], None
    for _ in range(MAX_PAGES):
        body = {'package': {'ecosystem': 'Packagist', 'name': PACKAGE}}
        if token:
            body['page_token'] = token
        try:
            status, _, data = _post(OSV_QUERY_URL, body)
        except httpx.HTTPError as e:
            raise _Refused('OSV.dev did not answer') from e
        if status != 200 or not isinstance(data, dict):
            raise _Refused(f'OSV.dev answered HTTP {status}' if status != 200 else 'OSV.dev answered another shape')
        vulns = data.get('vulns', [])
        if not isinstance(vulns, list) or not all(isinstance(v, dict) and isinstance(v.get('id'), str)
                                                  for v in vulns):
            raise _Refused('OSV.dev answered another shape')
        records += vulns
        token = data.get('next_page_token')
        if not token:
            return records
    raise _Refused(f'more than {MAX_PAGES} pages from OSV.dev')


def _read() -> dict | None:
    try:
        data = json.loads(cache_path().read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get('advisories'), list) else None


def _write(data: dict) -> None:
    path = cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.prestashop_data.', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _refresh(previous: dict | None, now: float) -> dict:
    advisories = _github_list(ADVISORIES_URL, _advisory_ok)
    if not advisories:
        raise _Refused('GitHub listed no advisory')
    if previous and len(advisories) * 2 < len(previous.get('advisories') or []):
        raise _Refused('far fewer advisories than before: not used')
    try:
        osv, osv_error = _osv_records(), None
    except _Refused as e:
        osv, osv_error = None, str(e)
    keep = previous or {}
    try:
        releases = [{'tag': r['tag_name'], 'date': str(r.get('published_at') or '')[:10]}
                    for r in _github_list(RELEASES_URL, lambda r: isinstance(r, dict)
                                          and isinstance(r.get('tag_name'), str))
                    if not r.get('prerelease') and not r.get('draft')]
    except _Refused:
        releases = keep.get('releases') or []
    try:
        tags = [t['name'] for t in _github_list(TAGS_URL, lambda t: isinstance(t, dict)
                                                and isinstance(t.get('name'), str))]
    except _Refused:
        tags = keep.get('tags') or []
    return {'fetched_at': now, 'advisories': advisories, 'osv': osv, 'osv_error': osv_error,
            'releases': releases, 'tags': tags, 'failed_at': None, 'failure': None}


def load(now: float | None = None) -> dict:
    """The copy to use: {'status': 'ok' | 'stale' | 'error', 'error',
    'age_days', 'advisories', 'osv', 'osv_error', 'releases', 'tags',
    'fetched_at'}."""
    now = time.time() if now is None else now
    data = _read()
    age = now - data['fetched_at'] if data and isinstance(data.get('fetched_at'), (int, float)) else None
    if age is not None and 0 <= age < MAX_AGE:
        return _view(data, 'ok', None, age)
    failed_at = (data or {}).get('failed_at') or _failure_mark()
    if isinstance(failed_at, (int, float)) and 0 <= now - failed_at < RETRY_AFTER:
        reason = (data or {}).get('failure') or 'the last refresh failed'
        return _stale_or_error(data, age, reason)
    try:
        fresh = _refresh(data, now)
    except _Refused as e:
        _mark_failure(data, now, str(e))
        return _stale_or_error(data, age, str(e))
    try:
        _write(fresh)
    except OSError:
        pass
    return _view(fresh, 'ok', None, 0)


_FAILED = {}


def _failure_mark():
    return _FAILED.get(str(cache_path()))


def _mark_failure(data: dict | None, now: float, reason: str) -> None:
    _FAILED[str(cache_path())] = now
    if data:
        data = dict(data, failed_at=now, failure=reason)
        try:
            _write(data)
        except OSError:
            pass


def _stale_or_error(data: dict | None, age: float | None, reason: str) -> dict:
    if data and age is not None and 0 <= age <= STALE_MAX:
        return _view(data, 'stale', reason, age)
    why = f'no usable copy of the advisories: {reason}'
    return {'status': 'error', 'error': why, 'age_days': None, 'advisories': [], 'osv': None,
            'osv_error': None, 'releases': [], 'tags': [], 'fetched_at': None}


def _view(data: dict, status: str, error: str | None, age: float) -> dict:
    return {'status': status, 'error': error, 'age_days': int(age // 86400),
            'advisories': data.get('advisories') or [], 'osv': data.get('osv'),
            'osv_error': data.get('osv_error'), 'releases': data.get('releases') or [],
            'tags': data.get('tags') or [], 'fetched_at': data.get('fetched_at')}


def candidate_versions(now: float | None = None) -> list[str]:
    """Every version a cookie name is matched against: the snapshot and the
    tags of the copy. The copy is loaded first - refreshed when older than a
    day, under the same failure pause - so a release newer than the
    snapshot is known on a first run too (review pass 1 C2); without GitHub
    the snapshot and any older copy are used."""
    data = load(now)
    tags = data.get('tags') or []
    if data['status'] == 'error':
        tags = (_read() or {}).get('tags') or []
    versions = set(KNOWN_VERSIONS)
    versions |= {t for t in tags if isinstance(t, str) and _TAG.fullmatch(t)}
    return sorted(versions)


def _releases(data: dict) -> dict[str, str]:
    known = dict(RELEASES_SNAPSHOT)
    for r in data.get('releases') or []:
        if isinstance(r, dict) and parse_version(r.get('tag')):
            known[r['tag']] = r.get('date') or known.get(r['tag'], '')
    return known


def core(version: str, now: float | None = None) -> dict:
    """The core advisories for `version`, the newest patch of its line and
    what PrestaShop states about the line's support."""
    ver = parse_version(version)
    data = load(now)
    releases = _releases(data)
    line = line_of(ver) if ver else None
    same_line = sorted((parse_version(v) for v in releases if ver and line_of(parse_version(v)) == line),
                       key=lambda v: v)
    latest = same_line[-1] if same_line else None
    out = {'status': 'ok', 'error': None, 'affected': [], 'ambiguous': [], 'skipped': 0, 'osv_missing': False,
           'stale_days': None, 'newer_patch': _text(latest) if latest and ver and _cmp(latest, ver) > 0 else None,
           'line_latest': {'version': _text(latest), 'date': releases.get(_text(latest), '')} if latest else None,
           'support': SUPPORT_STATED.get('.'.join(map(str, line))) if line else None,
           'fetched': None}
    if ver is None:
        return dict(out, status='error', error=f'not a release number: {version}')
    if data['status'] == 'error':
        return dict(out, status='error', error=data['error'])
    found = classify(data['advisories'], data['osv'], version)
    fetched = data.get('fetched_at')
    out.update(found, osv_missing=data['osv'] is None,
               stale_days=data['age_days'] if data['status'] == 'stale' else None,
               fetched=datetime.fromtimestamp(fetched, tz=UTC).strftime('%Y-%m-%d')
               if isinstance(fetched, (int, float)) else None)
    if data['osv'] is None and data.get('osv_error'):
        out['osv_error'] = data['osv_error']
    return out
