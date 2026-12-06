"""
Modules and libraries of a PrestaShop shop, seen from outside
(docs/research/prestashop_audit.md §9, PR 2; design AGREED by GPT/Codex,
pass 3 / 3).

- Module names from the home page already read: asset paths
  /modules/<name>/ and module front controllers, at most 40 (§9.1).
- Composer files (installed.json, composer.lock) read into a whitelist of
  fields: name, version, type, install-path, extra.installer-name - never
  raw contents (§9.2, §9.7). A module is a package of type
  prestashop-module; its folder is confirmed only by an install-path
  ../../modules/<folder>, a lock name is a candidate (§9.2).
- config.xml of a module folder: its declared version, read by a bounded
  regex, never an XML parser (§9.2).
- Friends of Presta: the advisories of third-party modules, from the
  repository archive, read in memory with limits (2 MB compressed, 16 MB
  decompressed, 5000 headers, 20 s, posts of at most 64 KB, at most 2000),
  kept in a daily copy next to the database like the PrestaShop core
  copy. The records are CC BY-SA 4.0: their authors are kept with each
  one and shown wherever a record is (§9.6).

A failed or implausible copy is "not checked", never "none known".
"""

from __future__ import annotations

import gzip
import io
import json
import os
import re
import tarfile
import tempfile
import time
import zlib
from pathlib import Path
from xml.etree import (
    ElementTree,  # nosec B405 - bounded text without a DTD, see config_version
)

import httpx

from . import laravel_data, prestashop_data, storage, wordpress_org

FOP_ARCHIVE_URL = 'https://codeload.github.com/friends-of-presta/security-advisories/tar.gz/refs/heads/main'
FOP_BLOB = 'https://github.com/friends-of-presta/security-advisories/blob/main/_posts/{file}'
FOP_CACHE_NAME = 'prestashop_fop.json'
TIMEOUT = 20
MAX_COMPRESSED = 2 * 1024 * 1024
MAX_DECOMPRESSED = 16 * 1024 * 1024
MAX_HEADERS = 5000
MAX_POST = 64 * 1024
MAX_POSTS = 2000
MAX_SECONDS = 20
MAX_PAGE_MODULES = 40
MAX_EXTENSION_CHAIN = 8       # PAX / GNU headers in a row before a member (review pass 2 C4)
MAX_VERSION = 40              # characters of a declared version (pass 4, C3 B)
MAX_AGE = prestashop_data.MAX_AGE
STALE_MAX = prestashop_data.STALE_MAX
RETRY_AFTER = prestashop_data.RETRY_AFTER

FOP_NOTICE = {
    'name': 'Friends of Presta',
    'notice': 'Security advisories by Friends of Presta (friendsofpresta.org, '
              'github.com/friends-of-presta/security-advisories) and the authors named with each item; '
              'shortened to module, versions, CVE, severity, title and authors.',
    'license': 'CC BY-SA 4.0',
    'license_url': 'https://creativecommons.org/licenses/by-sa/4.0/',
}
FOP_MARK = 'Friends of Presta, CC BY-SA 4.0'

_FOLDER = re.compile(r'[a-z0-9_]{1,64}')
_ASSET = re.compile(r'/modules/([A-Za-z0-9_]{1,64})/')
_FRONT = re.compile(r'(?:/module/|[?&](?:amp;)?module=)([A-Za-z0-9_]{1,64})(?![A-Za-z0-9_])')
_INSTALL_PATH = re.compile(r'\.\./\.\./modules/([a-z0-9_]{1,64})/?')
_INSTALLER_NAME = re.compile(r'[A-Za-z0-9_.-]{1,64}')
_VERSION = re.compile(r'v?(\d+(?:\.\d+)*)(?:[-+][0-9A-Za-z.]{1,30})?')
_NUMERIC = re.compile(r'v?(\d+(?:\.\d+)*)')
_V = r'\d+(?:\.\d+)*'
_UPPER = re.compile(rf'(<=|<)\s*({_V})')
_BOTH = re.compile(rf'(>=|>)\s*({_V})\s*(?:,|and|&)\s*(<=|<)\s*({_V})')
_POST_FILE = re.compile(r'[A-Za-z0-9._-]{1,200}\.md')
_SEVERITIES = {'critical': 'critical', 'high': 'high', 'medium': 'medium', 'moderate': 'medium', 'low': 'low'}


class Refused(Exception):
    """The Friends of Presta archive gave no usable copy; the reason is
    fixed text."""


_clock = time.monotonic


# --- the page, Composer files, config.xml -----------------------------------------------------

def page_modules(html: str) -> tuple[list[str], bool]:
    """Module folders named by the page, in page order: (names, capped)."""
    found = sorted([(m.start(), m.group(1).lower()) for m in _ASSET.finditer(html or '')]
                   + [(m.start(), m.group(1).lower()) for m in _FRONT.finditer(html or '')])
    names: list[str] = []
    for _, name in found:
        if name not in names:
            names.append(name)
    return names[:MAX_PAGE_MODULES], len(names) > MAX_PAGE_MODULES


def composer_packages(text: str) -> dict | None:
    """{'packages': [{name, version, type, install_path, installer_name}],
    'unreadable', 'conflicting'} from an installed.json (Composer 1 or 2)
    or a composer.lock; None when the text is not one. Only these fields
    are kept; a name or version not in Composer's format is unreadable."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return None
    if isinstance(data, dict):
        keys = [key for key in ('packages', 'packages-dev') if key in data]
        if not keys:
            return None
        sections = [data[key] for key in keys]
    elif isinstance(data, list):
        sections = [data]
    else:
        return None
    if not all(isinstance(section, list) for section in sections):
        return None
    packages: dict[str, dict] = {}
    conflicting: set[str] = set()
    unreadable = 0
    for section in sections:
        for entry in section:
            if not isinstance(entry, dict) or not laravel_data._valid(entry.get('name'), entry.get('version')):
                unreadable += 1
                continue
            name, version = entry['name'], entry['version'].removeprefix('v')
            kind = entry.get('type') if isinstance(entry.get('type'), str) and len(entry['type']) <= 64 else None
            path = entry.get('install-path')
            path = path if isinstance(path, str) and len(path) <= 300 else None
            extra = entry.get('extra') if isinstance(entry.get('extra'), dict) else {}
            installer = extra.get('installer-name')
            installer = installer if isinstance(installer, str) and _INSTALLER_NAME.fullmatch(installer) else None
            if name in packages and packages[name]['version'] != version:
                conflicting.add(name)
            packages.setdefault(name, {'name': name, 'version': version, 'type': kind, 'install_path': path,
                                       'installer_name': installer})
    if isinstance(data, list) and not packages:
        return None
    return {'packages': [p for name, p in packages.items() if name not in conflicting],
            'unreadable': unreadable, 'conflicting': sorted(conflicting)}


def is_module(package: dict) -> bool:
    """A module is a package of type prestashop-module, whatever its vendor."""
    return package.get('type') == 'prestashop-module'


def module_folder(package: dict, *, installed: bool) -> tuple[str | None, bool]:
    """(folder, confirmed): installed.json's install-path ../../modules/<folder>
    confirms it; from a lock the folder is only a candidate (installer-name,
    else the name after the vendor - composer/installers)."""
    if installed:
        m = _INSTALL_PATH.fullmatch(package.get('install_path') or '')
        return (m.group(1), True) if m else (None, False)
    candidate = package.get('installer_name') or package['name'].split('/', 1)[-1]
    return (candidate, False) if _FOLDER.fullmatch(candidate) else (None, False)


def looks_like_module_xml(text: str) -> bool:
    return '<module>' in (text or '')[:MAX_POST]


def config_version(text: str, folder: str) -> str | None:
    """The version a module's config.xml declares: the whole file, at most
    MAX_POST, parsed as XML, whose root is <module> with exactly one direct
    <name> - this folder - and one direct <version> of plain text. A DOCTYPE
    or ENTITY is refused before parsing, and so is any NUL: a UTF-16 body
    decoded as text holds NULs between its characters, which hid the
    DOCTYPE from that guard while the parser read the bytes as UTF-16
    again (pass 4, C3 A) - so no entity is ever expanded or fetched. A
    prefix, another root, a broken document, a tag that is only text of
    another field or a version over MAX_VERSION characters gives nothing
    (review pass 1-2, pass 4 C3 B)."""
    if (not text or len(text) > MAX_POST or '\x00' in text
            or re.search(r'<!(?:DOCTYPE|ENTITY)', text, re.IGNORECASE)):
        return None
    try:
        root = ElementTree.fromstring(text)  # nosec B314 - at most 64 KB, no NUL, no DTD (refused above): no entity
    except ElementTree.ParseError:
        return None
    if root.tag != 'module':
        return None
    names, versions = root.findall('name'), root.findall('version')
    if len(names) != 1 or len(versions) != 1 or len(names[0]) or len(versions[0]):
        return None
    if (names[0].text or '').strip().lower() != folder:
        return None
    value = (versions[0].text or '').strip()
    if len(value) > MAX_VERSION:
        return None
    return value.removeprefix('v') if _VERSION.fullmatch(value) else None


# --- Friends of Presta posts ----------------------------------------------------------------

def parse_ranges(text: str):
    """[(low op, low, high op, high)] | 'all' | None (could not be read)."""
    value = re.sub(r'\s*\([^()]*\)\s*\.?\s*$', '', (text or '').strip())
    if re.match(r'(?i)all versions?\b', value):
        return 'all'
    m = _UPPER.fullmatch(value)
    if m:
        return [('', None, m.group(1), m.group(2))]
    m = _BOTH.fullmatch(value)
    if m:
        return [(m.group(1), m.group(2), m.group(3), m.group(4))]
    return None


def _tuple(version: str) -> tuple[int, ...] | None:
    m = _NUMERIC.fullmatch(version or '')
    return tuple(int(x) for x in m.group(1).split('.')) if m else None


def _cmp(a: tuple, b: tuple) -> int:
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def covers(ranges, version: str) -> bool | None:
    """Whether `version` is in the advisory's ranges; None when it cannot be
    compared (no ranges read, or a version that is not dotted numbers)."""
    if ranges is None:
        return None
    if ranges == 'all':
        return True
    ver = _tuple(version)
    if ver is None:
        return None
    for low_op, low, high_op, high in ranges:
        ok = True
        if low_op:
            c = _cmp(ver, _tuple(low))
            ok = c >= 0 if low_op == '>=' else c > 0
        if ok:
            c = _cmp(ver, _tuple(high))
            ok = c <= 0 if high_op == '<=' else c < 0
        if ok:
            return True
    return False


def describe_ranges(ranges) -> str:
    if ranges == 'all':
        return 'all versions'
    if not ranges:
        return 'versions not readable'
    return ' or '.join(' '.join(x for x in (f'{lo_op} {lo}' if lo_op else '', f'{hi_op} {hi}') if x)
                       for lo_op, lo, hi_op, hi in ranges)


def parse_post(filename: str, text: str) -> dict | None:
    """One advisory's facts, title and authors; None when it names no
    product or has no front matter."""
    if not _POST_FILE.fullmatch(filename or '') or not (text or '').startswith('---'):
        return None
    parts = text.split('\n---', 1)
    if len(parts) != 2:
        return None
    front, body = parts[0][3:], parts[1]
    product = re.search(r'^\* \*\*Product\*\*:\s*`?([A-Za-z0-9_]{1,64})', body, re.MULTILINE)
    if not product:
        return None
    title = re.search(r'^title:\s*"(.*)"\s*$', front, re.MULTILINE) or re.search(r'^title:\s*(.+)$', front, re.MULTILINE)
    category = re.search(r'^categories:\s*([A-Za-z_-]{1,40})', front, re.MULTILINE)
    severity = re.search(r'^severity:\s*"?([A-Za-z]+)', front, re.MULTILINE)
    authors_block = re.search(r'^author:\s*\n((?:\s*-\s*.+\n?)+)', front, re.MULTILINE)
    authors = [a.strip()[:100] for a in re.findall(r'^\s*-\s*(.+)$', authors_block.group(1), re.MULTILINE)] \
        if authors_block else []
    impacted = re.search(r'^\* \*\*Impacted release\*\*:\s*(.*)$', body, re.MULTILINE)
    cve = re.search(r'\b(CVE-\d{4}-\d{4,7})\b', text)
    return {'file': filename, 'category': category.group(1).lower() if category else None,
            'module': product.group(1).lower(),
            'ranges': parse_ranges(impacted.group(1)) if impacted else None,
            'cve': cve.group(1) if cve else None,
            'severity': _SEVERITIES.get(severity.group(1).lower()) if severity else None,
            'title': title.group(1).replace('\\"', '"').strip()[:300] if title else filename,
            'authors': authors[:10], 'link': FOP_BLOB.format(file=filename)}


def _count_headers(raw: bytes, start: float) -> None:
    """Every 512-byte tar header of the decompressed stream, extension
    headers (PAX, GNU long names) included, against MAX_HEADERS; tarfile
    reads those before the member they describe (review pass 1 C4)."""
    pos, count, chain = 0, 0, 0
    while pos + 512 <= len(raw):
        block = raw[pos:pos + 512]
        if block == bytes(512):
            return
        count += 1
        if count > MAX_HEADERS:
            raise Refused(f'more than {MAX_HEADERS} tar headers in the archive')
        # tarfile reads a run of extension headers recursively (review pass 2 C4)
        chain = chain + 1 if block[156:157] in (b'x', b'g', b'L', b'K', b'X') else 0
        if chain > MAX_EXTENSION_CHAIN:
            raise Refused(f'more than {MAX_EXTENSION_CHAIN} extension headers in a row in the archive')
        if _clock() - start > MAX_SECONDS:
            raise Refused(f'reading the archive took more than {MAX_SECONDS} s')
        field = block[124:136]
        if field[0] & 0x80:
            size = int.from_bytes(field[1:], 'big')
        else:
            digits = field.replace(b'\0', b' ').strip().decode('ascii', errors='replace')
            try:
                size = int(digits, 8) if digits else 0
            except ValueError as e:
                raise Refused('a tar header could not be read') from e
        pos += 512 + (size + 511) // 512 * 512


def parse_archive(data: bytes) -> list[dict]:
    """The posts of the Friends of Presta repository archive, read in memory
    within the limits; Refused when a limit is reached or nothing is read.
    The gzip stream is decompressed with its byte limit before tarfile
    reads anything, so extension records are charged too (review C4)."""
    if len(data) > MAX_COMPRESSED:
        raise Refused(f'the archive is larger than {MAX_COMPRESSED // (1024 * 1024)} MB')
    start = _clock()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            raw = stream.read(MAX_DECOMPRESSED + 1)
    except (OSError, EOFError, zlib.error) as e:
        raise Refused('the archive could not be read') from e
    if len(raw) > MAX_DECOMPRESSED:
        raise Refused(f'more than {MAX_DECOMPRESSED // (1024 * 1024)} MB in the archive')
    if _clock() - start > MAX_SECONDS:
        raise Refused(f'reading the archive took more than {MAX_SECONDS} s')
    _count_headers(raw, start)
    records, posts = [], 0
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as tar:
            while True:
                member = tar.next()
                if member is None:
                    break
                if _clock() - start > MAX_SECONDS:
                    raise Refused(f'reading the archive took more than {MAX_SECONDS} s')
                parts = member.name.split('/')
                if (not member.isfile() or member.name.startswith('/') or '..' in parts or len(parts) != 3
                        or parts[1] != '_posts' or not _POST_FILE.fullmatch(parts[2])
                        or member.size > MAX_POST):
                    continue
                posts += 1
                if posts > MAX_POSTS:
                    raise Refused(f'more than {MAX_POSTS} advisories in the archive')
                handle = tar.extractfile(member)
                if handle is None:
                    continue
                record = parse_post(parts[2], handle.read(MAX_POST + 1).decode('utf-8', errors='replace'))
                if record:
                    records.append(record)
    except (tarfile.TarError, OSError, EOFError, RecursionError) as e:
        raise Refused('the archive could not be read') from e
    if not records:
        raise Refused('no advisory in the archive')
    return records


# --- the daily copy ---------------------------------------------------------------------------

def _get_archive(url: str) -> tuple[int, bytes]:
    """The one request seam: (status, at most MAX_COMPRESSED + 1 bytes)."""
    with httpx.Client(timeout=TIMEOUT, follow_redirects=False,
                      headers={'User-Agent': wordpress_org.USER_AGENT}) as client, client.stream('GET', url) as resp:
        body = bytearray()
        for chunk in resp.iter_bytes():
            body += chunk
            if len(body) > MAX_COMPRESSED:
                break
        return resp.status_code, bytes(body)


def fop_cache_path() -> Path:
    return Path(storage.DB_PATH).parent / FOP_CACHE_NAME


_FAILED: dict = {}


def _read() -> dict | None:
    try:
        data = json.loads(fop_cache_path().read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get('records'), list) else None


def _write(data: dict) -> None:
    path = fop_cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.prestashop_fop.', dir=path.parent)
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
    try:
        status, body = _get_archive(FOP_ARCHIVE_URL)
    except httpx.HTTPError as e:
        raise Refused('GitHub did not answer') from e
    if status != 200:
        raise Refused(f'GitHub answered HTTP {status}')
    records = parse_archive(body)
    if previous and len(records) * 2 < len(previous.get('records') or []):
        raise Refused('far fewer advisories than before: not used')
    return {'fetched_at': now, 'records': records, 'failed_at': None, 'failure': None}


def _view(data: dict, status: str, error: str | None, age: float) -> dict:
    return {'status': status, 'error': error, 'age_days': int(age // 86400), 'records': data.get('records') or []}


def _stale_or_error(data: dict | None, age: float | None, reason: str) -> dict:
    if data and age is not None and 0 <= age <= STALE_MAX:
        return _view(data, 'stale', reason, age)
    return {'status': 'error', 'error': f'no usable copy of the Friends of Presta advisories: {reason}',
            'age_days': None, 'records': []}


def fop_load(now: float | None = None) -> dict:
    """The copy to use: {'status': 'ok' | 'stale' | 'error', 'error',
    'age_days', 'records'}."""
    now = time.time() if now is None else now
    data = _read()
    age = now - data['fetched_at'] if data and isinstance(data.get('fetched_at'), (int, float)) else None
    if age is not None and 0 <= age < MAX_AGE:
        return _view(data, 'ok', None, age)
    failed_at = (data or {}).get('failed_at') or _FAILED.get(str(fop_cache_path()))
    if isinstance(failed_at, (int, float)) and 0 <= now - failed_at < RETRY_AFTER:
        return _stale_or_error(data, age, (data or {}).get('failure') or 'the last refresh failed')
    try:
        fresh = _refresh(data, now)
    except Refused as e:
        _FAILED[str(fop_cache_path())] = now
        if data:
            try:
                _write(dict(data, failed_at=now, failure=str(e)))
            except OSError:
                pass
        return _stale_or_error(data, age, str(e))
    try:
        _write(fresh)
    except OSError:
        pass
    return _view(fresh, 'ok', None, 0)


def records_for(folder: str, data: dict) -> list[dict]:
    """The module advisories of a folder (a core or dependency advisory is
    not joined to a folder, even when it is about a module)."""
    return [r for r in data.get('records') or []
            if r.get('category') in ('module', 'modules') and r.get('module') == folder]
