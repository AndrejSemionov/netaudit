"""
prestashop_external: a PrestaShop shop checked from outside, GET requests
only (docs/research/prestashop_audit.md §3, §5; contract PS2, PS3).

No network: the shop is a dict of URL -> response behind the module's one
fetch seam (prestashop._fetch, which keeps every redirect's cookies like
webprobe.fetch); the core's vulnerability data is faked at
prestashop_data.core and prestashop_data.candidate_versions (tested in
test_prestashop_data.py).
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, date, datetime, timedelta
from urllib.parse import urljoin, urlparse

import httpx
import pytest

import netaudit_pkg.checks  # noqa: F401 - registers every check
from netaudit_pkg import laravel_data, prestashop_data, prestashop_modules, webprobe
from netaudit_pkg.checks import prestashop
from netaudit_pkg.findings import subject_id
from netaudit_pkg.registry import registry

HOST = 'shop.test'
BASE = f'https://{HOST}/'
HOME_HEADERS = {'Strict-Transport-Security': 'max-age=31536000', 'X-Content-Type-Options': 'nosniff',
                'X-Frame-Options': 'SAMEORIGIN'}
HOME = ('<html><head><title>Shop</title><script>var prestashop = {"currency":{"iso_code":"EUR"}};</script>'
        '</head><body><a href="/cart">cart</a></body></html>')
PLAIN_HOME = '<html><head><title>Shop</title></head><body>hello</body></html>'
TODAY = date(2026, 11, 30)
VERSIONS = ('1.6.1.24', '1.7.8.11', '8.1.7', '8.2.8', '8.2.9', '9.2.0', '9.2.1')
CANARY = 'CANARY-db-password-never-shown'
INSTALLER_CSS = '@CHARSET "UTF-8";\nhtml{color:#000;}\n#loaderSpace{display:none}\n#btNext{float:right}\n'
ADMIN_CSS = "*,*:after{box-sizing:border-box}body{padding-top:32px}#qLpercentage{font-size:40px}"
PARAMETERS = ("<?php return array (\n  'parameters' => \n  array (\n    'database_host' => '127.0.0.1',\n"
              f"    'database_password' => '{CANARY}',\n    'cookie_key' => 'k3y-{CANARY}',\n  ),\n);\n")
SETTINGS16 = f"<?php\ndefine('_DB_SERVER_', 'localhost');\ndefine('_DB_PASSWD_', '{CANARY}');\n" \
             f"define('_COOKIE_KEY_', 'k-{CANARY}');\n"
CHANGELOG = ('Copyright since 2007 PrestaShop SA and Contributors\n\nChangelog for PrestaShop 8\n\n'
             '####################################\n#   v8.2.8 - (2026-08-12)\n'
             '####################################\n\n- Back Office:\n')
LOG = '[2026-11-30T10:00:00.000000+00:00] app.ERROR: Uncaught PHP Exception in /var/www/html/classes/Db.php\n'
LOCK = json.dumps({'_readme': ['This file locks the dependencies'], 'content-hash': 'abc',
                   'packages': [{'name': 'prestashop/blockwishlist', 'version': 'v3.0.1'}]})
REALM = 'Basic realm="Welcome to PrestaShop Webservice, please enter the authentication key as the login. ' \
        'No password required."'
CHALLENGE = ('<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>'
             '<div id="challenge-running">Checking your browser</div><script src="/cdn-cgi/challenge-platform/h/b/'
             'orchestrate/chl_page/v1"></script></body></html>')


def ps_cookie(version, *, host=HOST, name='ps-s1', secure=True, value='def50200abc'):
    digest = hashlib.md5((version + name + host).encode(), usedforsecurity=False).hexdigest()
    flags = '; path=/; httponly; samesite=Lax' + ('; secure' if secure else '')
    return f'PrestaShop-{digest}={value}; expires=Sun, 20-Dec-2026 10:00:00 GMT; Max-Age=1728000{flags}'


NO_DATA = {'status': 'ok', 'error': None, 'affected': [], 'ambiguous': [], 'skipped': 0, 'osv_missing': False,
           'stale_days': None, 'newer_patch': None, 'line_latest': None, 'support': None, 'fetched': '2026-11-30'}


def _adv(gid, severity='high', fixed=('8.2.9',), summary='Installer can be re-run'):
    return {'id': gid, 'summary': summary, 'severity': severity, 'cve': None, 'fixed': list(fixed),
            'link': f'https://github.com/PrestaShop/PrestaShop/security/advisories/{gid}', 'source': 'repository'}


INSTALLER_ADVISORIES = [_adv('GHSA-8rxw-79mh-gmm5'),
                        _adv('GHSA-h2q4-7fp7-m5jp', summary='Unauthenticated PHP object injection')]


class _Calls(list):
    def __init__(self):
        super().__init__()
        self.core = []
        self.osv = []         # the packages each OSV batch asked about (PR 2)
        self.fop = 0


NO_FOP = {'status': 'ok', 'error': None, 'age_days': 0, 'records': []}


def _site(monkeypatch, pages, *, cookies=None, home=HOME, home_status=200, home_headers=None, cert_days=90,
          core=None, versions=VERSIONS, fop=None, osv=None):
    """pages: url -> (status, headers, text[, cookies]) | Exception. Unlisted
    URLs answer 404; http://shop.test/ redirects to https. Redirects are
    followed like webprobe.fetch: each redirect's cookies are kept in
    Page.hops. Returns the requested URLs; the core data calls are kept in
    requested.core."""
    requested = _Calls()
    cookies = [ps_cookie('8.2.8')] if cookies is None else cookies
    pages.setdefault(BASE, (home_status, HOME_HEADERS if home_headers is None else home_headers, home,
                            list(cookies)))
    pages.setdefault(f'http://{HOST}/', (301, {'Location': BASE}, ''))

    def fetch(url, follow=True, max_body=None):
        requested.append(url)
        limit = max_body or webprobe.MAX_BODY
        hops = []
        start = url
        for _ in range(6):
            hit = pages.get(url)
            if isinstance(hit, Exception):
                raise hit
            if hit is None:
                return webprobe.Page(404, url, {}, '<html>Not Found</html>', [], hops=hops)
            status, headers, text, *rest = hit
            headers = {k.lower(): v for k, v in headers.items()}
            got = list(rest[0]) if rest else []
            if follow and status in (301, 302, 303, 307, 308) and 'location' in headers:
                target = urljoin(url, headers['location'])
                if urlparse(target).scheme not in ('http', 'https') or not webprobe.same_site(target, start):
                    raise webprobe.OffSiteRedirect(f'redirected to another site: {urlparse(target).hostname}')
                hops.append({'url': url, 'status': status, 'cookies': got})
                url = target
                continue
            page = webprobe.Page(status, url, headers, text[:limit], got, hops=hops)
            page.truncated = len(text) > limit
            return page
        raise httpx.TooManyRedirects('loop')

    monkeypatch.setattr(prestashop, '_fetch', fetch)
    monkeypatch.setattr(prestashop, '_today', lambda: TODAY)

    def not_after(host, port):
        if isinstance(cert_days, Exception):
            raise cert_days
        return datetime.now(UTC) + timedelta(days=cert_days, hours=1)

    monkeypatch.setattr(prestashop, '_cert_not_after', not_after)
    data = dict(NO_DATA, **(core or {}))
    monkeypatch.setattr(prestashop_data, 'core', lambda version, now=None: requested.core.append(version) or data)
    monkeypatch.setattr(prestashop_data, 'candidate_versions', lambda now=None: list(versions))
    # PR 2: Friends of Presta and OSV are faked; osv maps 'name@version' -> advisories
    fop_data = fop or NO_FOP

    def fop_load(now=None):
        requested.fop += 1
        return fop_data

    def vulnerabilities(packages):
        requested.osv.append([(p['name'], p['version']) for p in packages])
        if osv == 'error':
            return {'status': 'error', 'matches': {}, 'unanswered': [p['name'] for p in packages], 'checked': 0,
                    'error': 'OSV.dev gave no answer to read'}
        table = dict(osv or {})
        unanswered = list(table.pop('__unanswered__', []))     # names OSV gave no answer for (review C1)
        matches = {p['name']: list(table.get(f"{p['name']}@{p['version']}", [])) for p in packages
                   if p['name'] not in unanswered}
        return {'status': 'ok', 'matches': matches, 'unanswered': [p['name'] for p in packages
                                                                    if p['name'] in unanswered],
                'error': None, 'checked': len(matches)}

    monkeypatch.setattr(prestashop_modules, 'fop_load', fop_load)
    monkeypatch.setattr(laravel_data, 'vulnerabilities', vulnerabilities)
    return requested


def _ids(result):
    return [f.get('id') for f in result.get('findings', [])]


def _by_id(result, fid):
    return next(f for f in result['findings'] if f.get('id') == fid)


def _checked(result):
    return {c['item']: c['status'] for c in result['checked']}


def _detail(result, item):
    return next(c['detail'] for c in result['checked'] if c['item'] == item)


def run(url=BASE):
    return prestashop.check_prestashop_external(url)


# --- registration ----------------------------------------------------------------------------

def test_registered_as_a_passive_check_in_its_own_category():
    spec = registry.get('prestashop_external')
    assert spec.category == 'prestashop'
    assert spec.risk_level == 'PASSIVE'
    assert spec.params == [{'name': 'url', 'type': 'text', 'label': 'Site URL', 'default': 'https://example.com',
                            'format': 'url'}]


# --- is it PrestaShop, which version ---------------------------------------------------------------

def test_the_cookie_names_the_exact_version(monkeypatch):
    requested = _site(monkeypatch, {})
    result = run()
    assert result['prestashop'] is True
    assert 'cookie' in result['detected_by']
    assert result['core']['version'] == '8.2.8'
    assert result['core']['source'] == 'cookie'
    assert _checked(result)['core_version'] == 'ok'
    assert 'declared by the shop' in _detail(result, 'core_version')
    assert requested.core == ['8.2.8']


def test_cookie_versions_follows_the_cookie_formula():
    names = ['PrestaShop-' + hashlib.md5(b'9.2.1ps-s1shop.test', usedforsecurity=False).hexdigest()]
    assert prestashop.cookie_versions(names, 'shop.test', VERSIONS) == {'9.2.1'}
    # another shop id, a shared-cart group, an IP address (no domain in the hash)
    names = ['PrestaShop-' + hashlib.md5(b'8.1.7ps-s3shop.test', usedforsecurity=False).hexdigest()]
    assert prestashop.cookie_versions(names, 'shop.test', VERSIONS) == {'8.1.7'}
    names = ['PrestaShop-' + hashlib.md5(b'8.1.7ps-sg1.shop.test', usedforsecurity=False).hexdigest()]
    assert prestashop.cookie_versions(names, 'www.shop.test', VERSIONS) == {'8.1.7'}
    names = ['PrestaShop-' + hashlib.md5(b'1.7.8.11ps-s1', usedforsecurity=False).hexdigest()]
    assert prestashop.cookie_versions(names, '203.0.113.9', VERSIONS) == {'1.7.8.11'}
    assert prestashop.cookie_versions(['PrestaShop-' + '0' * 32, 'other=1'], 'shop.test', VERSIONS) == set()


def test_a_cookie_set_on_a_redirect_still_names_the_version(monkeypatch):
    pages = {BASE: (302, {'Location': BASE + 'en/'}, '', [ps_cookie('9.2.0')]),
             BASE + 'en/': (200, HOME_HEADERS, HOME, [])}
    _site(monkeypatch, pages)
    result = run()
    assert result['core']['version'] == '9.2.0'


def test_cookie_values_never_reach_the_result(monkeypatch):
    _site(monkeypatch, {}, cookies=[ps_cookie('8.2.8', value='SESSION-VALUE-' + CANARY)])
    assert CANARY not in json.dumps(run())


def test_two_versions_in_the_cookies_are_not_judged(monkeypatch):
    _site(monkeypatch, {}, cookies=[ps_cookie('8.2.8'), ps_cookie('9.2.1', name='ps-s2')])
    result = run()
    assert result['core']['version'] is None
    assert _checked(result)['core_version'] == 'not_checked'
    assert 'several versions' in _detail(result, 'core_version')
    assert _checked(result)['vulns'] == 'not_checked'


def test_no_version_cookie_but_the_page_object(monkeypatch):
    requested = _site(monkeypatch, {}, cookies=[])
    result = run()
    assert result['prestashop'] is True
    assert result['core']['version'] is None
    assert _checked(result)['core_version'] == 'not_checked'
    assert _checked(result)['vulns'] == 'not_checked'
    assert result['verdict'] == 'incomplete'
    assert requested.core == []


def test_robots_txt_or_the_webservice_also_tell(monkeypatch):
    pages = {BASE + 'robots.txt': (200, {}, ('# robots.txt automatically generated by PrestaShop e-commerce '
                                             'open-source solution\nUser-agent: *\n'))}
    _site(monkeypatch, pages, cookies=[], home=PLAIN_HOME)
    assert run()['prestashop'] is True
    pages = {BASE + 'api/': (401, {'WWW-Authenticate': REALM}, '401 Unauthorized')}
    _site(monkeypatch, pages, cookies=[], home=PLAIN_HOME)
    result = run()
    assert result['prestashop'] is True
    assert 'webservice' in result['detected_by']
    # the endpoint answers without a key whether the webservice is on or off: no finding
    assert not any('webservice' in (f.get('title') or '').lower() for f in result['findings'])


def test_no_sign_is_not_prestashop(monkeypatch):
    _site(monkeypatch, {}, cookies=[], home=PLAIN_HOME)
    result = run()
    assert result['prestashop'] is False
    assert result['verdict'] == 'not_prestashop'
    assert 'score' not in result


def test_a_challenge_page_is_blocked_never_not_prestashop(monkeypatch):
    _site(monkeypatch, {}, cookies=[], home=CHALLENGE, home_status=403,
          home_headers={'cf-mitigated': 'challenge', 'Server': 'cloudflare'})
    result = run()
    assert result['verdict'] == 'blocked'
    assert result['prestashop'] is None
    _site(monkeypatch, {}, cookies=[], home=CHALLENGE, home_headers={'Server': 'cloudflare'})
    assert run()['verdict'] == 'blocked'


@pytest.mark.parametrize('home', [httpx.ConnectError('refused'), (500, {}, 'oops', [])])
def test_a_shop_that_does_not_answer(monkeypatch, home):
    _site(monkeypatch, {BASE: home})
    result = run()
    assert result['verdict'] == 'unreachable'
    assert result['error']


# --- the core's known vulnerabilities and its line --------------------------------------------------

def test_matched_advisories_are_findings_and_ambiguous_ones_a_gap_next_to_them(monkeypatch):
    core = {'affected': INSTALLER_ADVISORIES, 'ambiguous': [_adv('GHSA-0000-empt-y000')], 'skipped': 0}
    _site(monkeypatch, {}, core=core)
    result = run()
    fid = subject_id('PS-VULN-001', 'core', 'GHSA-8rxw-79mh-gmm5')
    assert fid in _ids(result)
    finding = _by_id(result, fid)
    assert finding['severity'] == 'high'
    assert finding['link'].startswith('https://github.com/PrestaShop/PrestaShop/security/advisories/')
    assert '8.2.9' in finding['recommendation']
    assert _checked(result)['vulns'] == 'problem'
    assert _checked(result)['vuln_gaps'] == 'not_checked'
    assert '1' in _detail(result, 'vuln_gaps')


def test_osv_missing_is_a_gap(monkeypatch):
    _site(monkeypatch, {}, core={'osv_missing': True})
    result = run()
    assert _checked(result)['vulns'] == 'not_checked'
    assert 'OSV' in _detail(result, 'vulns')


def test_no_data_is_not_checked_never_none_known(monkeypatch):
    _site(monkeypatch, {}, core={'status': 'error', 'error': 'no copy of the advisories: GitHub did not answer'})
    result = run()
    assert _checked(result)['vulns'] == 'not_checked'
    assert 'GitHub' in _detail(result, 'vulns')
    assert result['verdict'] != 'ok'


def test_none_known_is_said_with_its_sources(monkeypatch):
    _site(monkeypatch, {}, cookies=[ps_cookie('9.2.1')])
    result = run()
    assert _checked(result)['vulns'] == 'ok'
    assert 'none known' in _detail(result, 'vulns')
    assert result['vuln_data']['notices']


def test_a_stale_copy_says_its_age(monkeypatch):
    _site(monkeypatch, {}, cookies=[ps_cookie('9.2.1')], core={'stale_days': 3})
    assert '3 day' in _detail(run(), 'vulns')


def test_a_newer_patch_of_the_line(monkeypatch):
    _site(monkeypatch, {}, core={'newer_patch': '8.2.9', 'support': 'security and critical fixes only'})
    result = run()
    finding = _by_id(result, 'PS-CORE-002')
    assert finding['severity'] == 'low'
    assert '8.2.9' in finding['title'] + finding['detail']
    assert _checked(result)['core_patch'] == 'problem'
    assert 'security and critical fixes only' in _detail(result, 'core_version')


def test_the_latest_patch_is_fine(monkeypatch):
    _site(monkeypatch, {}, cookies=[ps_cookie('9.2.1')])
    assert _checked(run())['core_patch'] == 'ok'


# --- files and folders that should not answer ------------------------------------------------------

def test_a_left_installer_on_a_version_without_the_guard(monkeypatch):
    requested = _site(monkeypatch, {BASE + 'install/theme/view.css': (200, {}, INSTALLER_CSS)},
                      core={'affected': INSTALLER_ADVISORIES})
    result = run()
    finding = _by_id(result, 'PS-INST-001')
    assert finding['severity'] == 'high'
    assert 'GHSA-8rxw-79mh-gmm5' in finding['detail']
    assert _checked(result)['installer'] == 'problem'
    # the installer itself is never run: only its stylesheet is read
    assert BASE + 'install/' not in requested and BASE + 'install/index.php' not in requested


def test_a_left_installer_on_a_guarded_version_is_low(monkeypatch):
    _site(monkeypatch, {BASE + 'install/theme/view.css': (200, {}, INSTALLER_CSS)}, cookies=[ps_cookie('9.2.1')])
    assert _by_id(run(), 'PS-INST-001')['severity'] == 'low'


def test_a_left_installer_on_an_unknown_version_needs_a_manual_check(monkeypatch):
    _site(monkeypatch, {BASE + 'install-dev/theme/view.css': (200, {}, INSTALLER_CSS)}, cookies=[])
    finding = _by_id(run(), 'PS-INST-001')
    assert finding['severity'] == 'high'
    assert finding.get('requires_manual_verification') is True
    assert 'GHSA-h2q4-7fp7-m5jp' in finding['detail']


def test_the_default_admin_folder_is_seen_without_opening_the_login(monkeypatch):
    requested = _site(monkeypatch, {BASE + 'admin/filemanager/css/style.css': (200, {}, ADMIN_CSS)})
    result = run()
    assert _by_id(result, 'PS-ADM-001')['severity'] == 'medium'
    # opening the login page renames the folder on 1.7/8 (AdminLoginController): never requested
    assert BASE + 'admin/' not in requested and BASE + 'admin/index.php' not in requested


@pytest.mark.parametrize('path, text', [('app/config/parameters.php.bak', PARAMETERS),
                                        ('app/config/parameters.yml',
                                         f'parameters:\n    database_password: {CANARY}\n    cookie_key: x{CANARY}\n'),
                                        ('config/settings.inc.php~', SETTINGS16)])
def test_a_public_configuration_is_critical_and_its_content_is_never_kept(monkeypatch, path, text):
    _site(monkeypatch, {BASE + path: (200, {}, text)})
    result = run()
    finding = _by_id(result, 'PS-CFG-001')
    assert finding['severity'] == 'critical'
    assert path in finding['detail']
    assert CANARY not in json.dumps(result)


def test_soft_404_pages_are_closed(monkeypatch):
    pages = {BASE + path: (200, HOME_HEADERS, HOME) for path in
             (*prestashop.INSTALLER_FILES, *prestashop.ADMIN_FILES, *prestashop.CONFIG_FILES,
              *prestashop.PROJECT_FILES, prestashop.CHANGELOG, prestashop.GIT_CONFIG,
              *prestashop.log_files(TODAY))}
    _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')])
    result = run()
    checked = _checked(result)
    for item in ('installer', 'admin_folder', 'config_files', 'project_files', 'changelog', 'logs', 'git_config'):
        assert checked[item] == 'ok', item
    # PR 2 (research §9.1, §9.7): no module visible is a gap of its own, the only one here
    assert result['score']['not_checked'] == ['modules']
    assert result['verdict'] == 'incomplete'
    assert not [f for f in result['findings'] if f['severity'] not in ('ok', 'info')]


def test_a_cut_body_without_the_marker_is_not_checked(monkeypatch):
    big = 'x' * (webprobe.MAX_BODY + 10)
    _site(monkeypatch, {BASE + 'app/config/parameters.yml': (200, {}, big)}, cookies=[ps_cookie('9.2.1')])
    result = run()
    assert _checked(result)['config_files'] == 'not_checked'


def test_a_protection_page_on_a_probe_is_not_checked_never_closed(monkeypatch):
    _site(monkeypatch, {BASE + 'docs/CHANGELOG.txt': (403, {'cf-mitigated': 'challenge'}, CHALLENGE)},
          cookies=[ps_cookie('9.2.1')])
    result = run()
    assert _checked(result)['changelog'] == 'not_checked'
    assert 'Cloudflare' in _detail(result, 'changelog')


def test_a_plain_403_is_the_rule_holding(monkeypatch):
    _site(monkeypatch, {BASE + 'docs/CHANGELOG.txt': (403, {}, '<h1>Forbidden</h1>')}, cookies=[ps_cookie('9.2.1')])
    assert _checked(run())['changelog'] == 'ok'


def test_project_files_logs_and_git(monkeypatch):
    log = prestashop.log_files(TODAY)[0]
    _site(monkeypatch, {BASE + 'composer.lock': (200, {}, LOCK), BASE + log: (200, {}, LOG),
                        BASE + '.git/config': (200, {}, '[core]\n\trepositoryformatversion = 0\n')})
    result = run()
    assert _by_id(result, 'PS-FILE-001')['severity'] == 'medium'
    assert _by_id(result, 'PS-FILE-003')['severity'] == 'high'
    assert _by_id(result, 'PS-FILE-004')['severity'] == 'high'
    assert 'Uncaught' not in json.dumps(result)


def test_a_public_changelog_names_the_version(monkeypatch):
    _site(monkeypatch, {BASE + 'docs/CHANGELOG.txt': (200, {}, CHANGELOG)}, cookies=[])
    result = run()
    assert _by_id(result, 'PS-FILE-002')['severity'] == 'low'
    assert result['core']['version'] == '8.2.8'
    assert result['core']['source'] == 'docs/CHANGELOG.txt'


def test_the_cookie_and_the_changelog_disagree(monkeypatch):
    _site(monkeypatch, {BASE + 'docs/CHANGELOG.txt': (200, {}, CHANGELOG)}, cookies=[ps_cookie('9.2.1')])
    result = run()
    assert result['core']['version'] is None
    assert 'disagree' in _detail(result, 'core_version')


def test_php_errors_shown_to_visitors(monkeypatch):
    home = HOME + '<br />\n<b>Notice</b>:  Undefined index: id in <b>/var/www/html/classes/Tools.php</b> on line <b>12</b>'
    _site(monkeypatch, {}, home=home)
    result = run()
    assert _by_id(result, 'PS-DBG-001')['severity'] == 'medium'
    assert '/var/www/html' not in json.dumps(result)


def test_the_cookie_without_secure_on_https(monkeypatch):
    _site(monkeypatch, {}, cookies=[ps_cookie('9.2.1', secure=False)])
    result = run()
    assert _by_id(result, 'PS-CKE-001')['severity'] == 'medium'
    _site(monkeypatch, {}, cookies=[ps_cookie('9.2.1')])
    assert _checked(run())['cookie'] == 'ok'


# --- what is asked, and how much -------------------------------------------------------------------

def test_requests_stay_on_the_shop_and_are_bounded(monkeypatch):
    requested = _site(monkeypatch, {})
    run()
    assert len(requested) <= 40
    for url in requested:
        assert urlparse(url).hostname == HOST, url


def test_shared_transport_items_use_their_own_ids(monkeypatch):
    _site(monkeypatch, {}, home_headers={}, cookies=[ps_cookie('9.2.1')])
    ids = _ids(run())
    for fid in ('PS-HDR-001', 'PS-HDR-002', 'PS-HDR-003'):
        assert fid in ids


def test_every_recommendation_is_words_for_a_person(monkeypatch):
    _site(monkeypatch, {BASE + 'install/theme/view.css': (200, {}, INSTALLER_CSS),
                        BASE + 'app/config/parameters.yml': (200, {}, f'database_password: {CANARY}\ncookie_key: x\n')},
          core={'affected': INSTALLER_ADVISORIES, 'newer_patch': '8.2.9'})
    for finding in run()['findings']:
        text = finding.get('recommendation') or ''
        assert '$ ' not in text and 'rm -rf' not in text and 'sudo ' not in text, text


# --- review pass 1 (GPT/Codex, C1-C4) ------------------------------------------------------------

@pytest.mark.parametrize('static, dynamic', [('admin/filemanager/css/style.css', 'admin/'),
                                             ('admin-dev/filemanager/css/style.css', 'admin-dev/index.php'),
                                             ('install/theme/view.css', 'install/'),
                                             ('install-dev/theme/view.css', 'install-dev/index.php')])
def test_a_static_probe_never_follows_a_redirect_to_a_dynamic_page(monkeypatch, static, dynamic):
    # C1: the login page renames the admin folder, the installer starts a session
    pages = {BASE + static: (302, {'Location': '/' + dynamic}, ''),
             BASE + dynamic: (200, {}, INSTALLER_CSS + ADMIN_CSS)}
    requested = _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')])
    result = run()
    assert BASE + dynamic not in requested
    assert 'PS-ADM-001' not in _ids(result) and 'PS-INST-001' not in _ids(result)


def test_a_probe_redirected_to_another_path_is_not_followed(monkeypatch):
    pages = {BASE + 'app/config/parameters.yml': (301, {'Location': '/en/'}, ''),
             BASE + 'en/': (200, {}, f'database_password: {CANARY}\ncookie_key: x\n')}
    requested = _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')])
    result = run()
    assert BASE + 'en/' not in requested
    assert 'PS-CFG-001' not in _ids(result)


def test_a_probe_redirected_to_the_same_path_on_the_canonical_host_is_followed(monkeypatch):
    target = f'https://www.{HOST}/app/config/parameters.yml'
    pages = {BASE + 'app/config/parameters.yml': (301, {'Location': target}, ''),
             target: (200, {}, f'database_password: {CANARY}\ncookie_key: x\n')}
    requested = _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')])
    result = run()
    assert target in requested
    assert 'PS-CFG-001' in _ids(result)


def test_a_cut_home_without_a_sign_is_not_told_apart(monkeypatch):
    # C3: the sign may lie beyond the part that was read
    big = '<html>' + 'x' * (webprobe.MAX_BODY + 10) + 'var prestashop = {}'
    _site(monkeypatch, {}, cookies=[], home=big)
    result = run()
    assert result['prestashop'] is None
    assert result['verdict'] == 'incomplete'
    assert 'not_prestashop' != result['verdict']


@pytest.mark.parametrize('failed', [httpx.ConnectError('refused'), (503, {}, 'busy'),
                                    (403, {'cf-mitigated': 'challenge'}, CHALLENGE)])
def test_failed_recognition_probes_are_not_a_no(monkeypatch, failed):
    _site(monkeypatch, {BASE + 'robots.txt': failed}, cookies=[], home=PLAIN_HOME)
    result = run()
    assert result['prestashop'] is None
    assert result['verdict'] == 'incomplete'


def test_an_exposure_and_a_gap_in_one_group_are_both_kept(monkeypatch):
    # C4: a public copy must not hide a copy that could not be checked
    pages = {BASE + 'app/config/parameters.php.bak': (200, {}, PARAMETERS),
             BASE + 'app/config/parameters.php.old': httpx.ConnectError('timeout')}
    _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')])
    result = run()
    assert _by_id(result, 'PS-CFG-001')['severity'] == 'critical'
    config = [c for c in result['checked'] if c['item'] == 'config_files']
    assert {c['status'] for c in config} == {'problem', 'not_checked'}
    gap = next(c for c in config if c['status'] == 'not_checked')
    assert 'parameters.php.old' in gap['detail']
    assert result['score']['complete'] is False
    assert 'config_files' in result['score']['not_checked']


def test_every_probe_group_all_open_all_closed_all_failed(monkeypatch):
    lock_paths = prestashop.PROJECT_FILES
    _site(monkeypatch, {BASE + p: (200, {}, LOCK) for p in lock_paths}, cookies=[ps_cookie('9.2.1')])
    project = [c for c in run()['checked'] if c['item'] == 'project_files']
    assert [c['status'] for c in project] == ['problem']
    _site(monkeypatch, {BASE + p: httpx.ConnectError('x') for p in lock_paths}, cookies=[ps_cookie('9.2.1')])
    project = [c for c in run()['checked'] if c['item'] == 'project_files']
    assert [c['status'] for c in project] == ['not_checked']
    _site(monkeypatch, {}, cookies=[ps_cookie('9.2.1')])
    project = [c for c in run()['checked'] if c['item'] == 'project_files']
    assert [c['status'] for c in project] == ['ok']


# --- review pass 2 (GPT/Codex, C1 and C3 residuals) -----------------------------------------------

def _items(result, item):
    return [c for c in result['checked'] if c['item'] == item]


@pytest.mark.parametrize('static, dynamic, item', [('admin/filemanager/css/style.css', 'admin/', 'admin_folder'),
                                                   ('install/theme/view.css', 'install/', 'installer')])
def test_an_unfollowed_redirect_is_a_gap_not_a_closed_door(monkeypatch, static, dynamic, item):
    pages = {BASE + static: (302, {'Location': '/' + dynamic}, '')}
    requested = _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')])
    result = run()
    assert BASE + dynamic not in requested
    gaps = [c for c in _items(result, item) if c['status'] == 'not_checked']
    assert gaps and 'redirect' in gaps[0]['detail'] and dynamic in gaps[0]['detail']
    assert item in result['score']['not_checked']


def test_a_configuration_copy_redirected_elsewhere_is_a_gap(monkeypatch):
    pages = {BASE + 'app/config/parameters.php.bak': (302, {'Location': '/download/x'}, '')}
    requested = _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')])
    result = run()
    assert BASE + 'download/x' not in requested
    assert [c['status'] for c in _items(result, 'config_files')] == ['not_checked']


def test_a_redirect_to_the_home_page_is_judged_by_the_home_page_already_read(monkeypatch):
    # a catch-all redirect to the shop's front page: its content was read, nothing more is asked
    pages = {BASE + 'app/config/parameters.php.bak': (301, {'Location': '/'}, ''),
             BASE + 'docs/CHANGELOG.txt': (302, {'Location': BASE}, '')}
    requested = _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')])
    result = run()
    assert requested.count(BASE) == 1
    assert [c['status'] for c in _items(result, 'config_files')] == ['ok']
    assert [c['status'] for c in _items(result, 'changelog')] == ['ok']


def test_a_redirect_to_a_hop_of_the_home_page_counts_as_the_home_page(monkeypatch):
    pages = {BASE: (302, {'Location': BASE + 'en/'}, '', [ps_cookie('9.2.1')]),
             BASE + 'en/': (200, HOME_HEADERS, HOME, []),
             BASE + '.git/config': (302, {'Location': '/'}, '')}
    _site(monkeypatch, pages)
    assert [c['status'] for c in _items(run(), 'git_config')] == ['ok']


def test_a_cut_robots_txt_without_the_sign_is_not_a_no(monkeypatch):
    # C3 residual: the sign may lie after the part that was read
    robots = 'User-agent: *\n' + 'Disallow: /x\n' * 30000
    assert len(robots) > webprobe.MAX_BODY
    _site(monkeypatch, {BASE + 'robots.txt': (200, {}, robots)}, cookies=[], home=PLAIN_HOME)
    result = run()
    assert result['prestashop'] is None
    assert result['verdict'] == 'incomplete'
    assert 'robots.txt' in result['findings'][0]['detail']


def test_a_whole_robots_txt_without_the_sign_is_a_no(monkeypatch):
    _site(monkeypatch, {BASE + 'robots.txt': (200, {}, 'User-agent: *\nDisallow: /cart\n')}, cookies=[],
          home=PLAIN_HOME)
    result = run()
    assert result['prestashop'] is False
    assert result['verdict'] == 'not_prestashop'


# --- pass 4 (USER «Разрешить pass 4»): the home page is reused only for the exact address read ----

@pytest.mark.parametrize('location', [f'https://{HOST}/?download=config', f'https://{HOST}:8443/',
                                      f'http://{HOST}/', f'https://{HOST}/?id_lang=2'])
def test_a_redirect_to_another_address_than_the_one_read_is_a_gap(monkeypatch, location):
    pages = {BASE + 'app/config/parameters.php.bak': (302, {'Location': location}, '')}
    requested = _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')])
    result = run()
    # http://shop.test/ is asked once anyway, by the http -> https redirect item; never by the probe
    assert requested.count(location) == (1 if location == f'http://{HOST}/' else 0)
    assert [c['status'] for c in _items(result, 'config_files')] == ['not_checked']


@pytest.mark.parametrize('location', [f'https://{HOST}/', '/', f'https://{HOST}:443/', f'https://{HOST}/#top',
                                      f'https://{HOST.upper()}/'])
def test_the_exact_address_read_is_the_home_page(monkeypatch, location):
    pages = {BASE + 'app/config/parameters.php.bak': (302, {'Location': location}, '')}
    requested = _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')])
    result = run()
    assert requested.count(BASE) == 1
    assert [c['status'] for c in _items(result, 'config_files')] == ['ok']


def test_an_exact_hop_of_the_home_page_but_not_another_query_of_it(monkeypatch):
    pages = {BASE: (302, {'Location': BASE + 'en/'}, '', [ps_cookie('9.2.1')]),
             BASE + 'en/': (200, HOME_HEADERS, HOME, []),
             BASE + '.git/config': (302, {'Location': BASE}, ''),
             BASE + 'docs/CHANGELOG.txt': (302, {'Location': BASE + 'en/?x=1'}, '')}
    _site(monkeypatch, pages)
    result = run()
    assert [c['status'] for c in _items(result, 'git_config')] == ['ok']
    assert [c['status'] for c in _items(result, 'changelog')] == ['not_checked']


# --- after pass 4 (USER «Разрешить»): the path keeps its ;parameters, an explicit port is not the default ----

@pytest.mark.parametrize('location', [f'https://{HOST}/;download=config', '/;download=config', f'https://{HOST}:0/',
                                      f'https://{HOST}:99999/'])
def test_a_semicolon_or_an_odd_port_is_not_the_home_page(monkeypatch, location):
    pages = {BASE + 'app/config/parameters.php.bak': (302, {'Location': location}, '')}
    requested = _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')])
    result = run()
    assert requested.count(BASE) == 1
    assert not any(';download' in u or ':0/' in u or ':99999' in u for u in requested)
    assert [c['status'] for c in _items(result, 'config_files')] == ['not_checked']


def test_an_exact_semicolon_address_read_is_reused_and_a_different_one_is_not(monkeypatch):
    pages = {BASE: (302, {'Location': '/;lang=en'}, '', [ps_cookie('9.2.1')]),
             BASE + ';lang=en': (200, HOME_HEADERS, HOME, []),
             BASE + '.git/config': (302, {'Location': '/;lang=en'}, ''),
             BASE + 'composer.lock': (302, {'Location': '/'}, ''),
             BASE + 'docs/CHANGELOG.txt': (302, {'Location': '/;lang=fr'}, '')}
    requested = _site(monkeypatch, pages)
    result = run()
    assert [c['status'] for c in _items(result, 'git_config')] == ['ok']        # the final address read
    assert [c['status'] for c in _items(result, 'project_files')] == ['ok']     # a hop read on the way
    assert [c['status'] for c in _items(result, 'changelog')] == ['not_checked']
    assert BASE + ';lang=fr' not in requested


# --- PR 2: modules and libraries (research §9, design AGREED pass 3 / 3) -------------------------

from tests.test_prestashop_modules import CONFIG_XML, post

FBC = 'facebookconversiontrackingplus'
MODULE_HOME = HOME.replace('</body>', f'<script src="/modules/{FBC}/views/js/pixel.js"></script>'
                                      '<script src="/modules/nrtmegamenu/views/js/menu.js"></script></body>')
INSTALLED_JSON = json.dumps({'packages': [
    {'name': 'prestashop/blockwishlist', 'version': '2.1.0', 'type': 'prestashop-module',
     'install-path': '../../modules/blockwishlist'},
    {'name': 'prestashop/decimal', 'version': '1.5.0', 'type': 'library', 'install-path': '../prestashop/decimal'},
    {'name': 'prestashop/classic', 'version': '2.1.3', 'type': 'prestashop-theme',
     'install-path': '../../themes/classic'},
    {'name': 'twig/twig', 'version': '1.43.1', 'type': 'library', 'install-path': '../twig/twig',
     'extra': {'secret': CANARY}},
    {'name': 'vendor/example', 'version': '1.0.0', 'type': 'prestashop-module',
     'install-path': '../../custom-modules/example'},
]})


def _osv_adv(gid, severity='high', fixed=('9.9.9',), title='an OSV advisory'):
    return {'id': gid, 'title': title, 'severity': severity, 'cve': None, 'fixed': list(fixed),
            'link': f'https://osv.dev/vulnerability/{gid}', 'error': None}


def _fop(*posts):
    return {'status': 'ok', 'error': None, 'age_days': 0,
            'records': [prestashop_modules.parse_post(f'2023-10-31-p{i}.md', text) for i, text in enumerate(posts)]}


def _items(result, item):
    return [c for c in result['checked'] if c['item'] == item]


def _module(result, folder):
    return next(m for m in result['modules'] if m['folder'] == folder)


def test_a_module_with_its_config_xml_is_judged_by_friends_of_presta(monkeypatch):
    pages = {BASE + f'modules/{FBC}/config.xml': (200, {}, CONFIG_XML)}
    _site(monkeypatch, pages, home=MODULE_HOME, cookies=[ps_cookie('9.2.1')], fop=_fop(post()))
    result = run()
    fid = next(i for i in _ids(result) if i.startswith(f'PS-VULN-002:{FBC}:'))
    finding = _by_id(result, fid)
    assert finding['severity'] == 'high'
    assert '2.4.8' in finding['title'] + finding['detail'] and 'config.xml' in finding['detail']
    for author in ('TouchWeb.fr', '202 ecommerce.com', 'Friends-Of-Presta.org'):
        assert author in finding['detail']
    assert 'CC BY-SA 4.0' in finding['detail']
    assert finding['link'].startswith('https://github.com/friends-of-presta/security-advisories/blob/main/_posts/')
    assert _module(result, FBC)['version'] == '2.4.8' and _module(result, FBC)['source'] == 'config.xml'
    assert any(n['name'] == 'Friends of Presta' for n in result['vuln_data']['notices'])
    assert CANARY not in json.dumps(result)


def test_a_module_seen_without_a_version_is_possibly_affected_and_a_gap(monkeypatch):
    requested = _site(monkeypatch, {}, home=MODULE_HOME, cookies=[ps_cookie('9.2.1')], fop=_fop(post()))
    result = run()
    assert not any(i.startswith('PS-VULN-002') for i in _ids(result))
    possible = [c for c in _items(result, 'module_vulns') if c['status'] == 'not_checked']
    assert possible and FBC in possible[0]['detail'] and 'TouchWeb.fr' in possible[0]['detail']
    gaps = ' '.join(c['detail'] for c in _items(result, 'module_gaps'))
    assert 'version unknown' in gaps
    assert all(FBC not in [name for name, _ in batch] for batch in requested.osv)   # OSV is not asked without a version
    assert result['score']['complete'] is False
    assert any(n['name'] == 'Friends of Presta' for n in result['vuln_data']['notices'])


def test_public_installed_json_libraries_are_known_and_modules_are_snapshots(monkeypatch):
    pages = {BASE + 'vendor/composer/installed.json': (200, {}, INSTALLED_JSON)}
    osv = {'twig/twig@1.43.1': [_osv_adv('GHSA-twig-0001', 'critical', ('3.26.0',))],
           'prestashop/blockwishlist@2.1.0': [_osv_adv('GHSA-2jx3-5j9v-prpp', 'high', ('2.1.1',))]}
    requested = _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')], osv=osv)
    result = run()
    ids = _ids(result)
    assert 'PS-LIB-001:twig%2Ftwig:GHSA-twig-0001' in ids
    # the shipped snapshot is not the installed version: no finding, a possibly-affected item and a gap
    assert not any(i.startswith('PS-VULN-002') for i in ids)
    possible = ' '.join(c['detail'] for c in _items(result, 'module_vulns') if c['status'] == 'not_checked')
    assert 'blockwishlist' in possible and '2.1.0' in possible
    gaps = ' '.join(c['detail'] for c in _items(result, 'module_gaps'))
    assert 'current version unknown' in gaps and 'folder not known' in gaps      # vendor/example
    # the theme and the plain library are libraries; a package is one thing only
    asked = {name for batch in requested.osv for name, _ in batch}
    assert {'prestashop/decimal', 'prestashop/classic', 'twig/twig', 'prestashop/blockwishlist'} <= asked
    assert not any(i.startswith('PS-LIB-001:prestashop%2Fblockwishlist') for i in ids)
    assert CANARY not in json.dumps(result)
    assert _module(result, 'blockwishlist')['source'] == 'shipped (installed.json)'


def test_an_empty_osv_answer_for_a_snapshot_keeps_the_gap(monkeypatch):
    # review pass 2: shipped 1.0, real 2.1 with an advisory in [2.0, 2.2): OSV for 1.0 says nothing
    installed = json.dumps({'packages': [{'name': 'prestashop/ps_facetedsearch', 'version': '1.0.0',
                                          'type': 'prestashop-module',
                                          'install-path': '../../modules/ps_facetedsearch'}]})
    _site(monkeypatch, {BASE + 'vendor/composer/installed.json': (200, {}, installed)}, cookies=[ps_cookie('9.2.1')])
    result = run()
    gaps = ' '.join(c['detail'] for c in _items(result, 'module_gaps'))
    assert 'current version unknown' in gaps
    assert not any('none known' in c['detail'] and 'ps_facetedsearch' in c['detail'] for c in result['checked'])


def test_a_hidden_downgrade_never_reads_clean(monkeypatch):
    # review pass 2: shipped 2.4.9, real 2.4.8 unseen, advisory <= 2.4.8
    installed = json.dumps({'packages': [{'name': 'acme/' + FBC, 'version': '2.4.9', 'type': 'prestashop-module',
                                          'install-path': f'../../modules/{FBC}'}]})
    _site(monkeypatch, {BASE + 'vendor/composer/installed.json': (200, {}, installed)}, cookies=[ps_cookie('9.2.1')],
          fop=_fop(post()))
    result = run()
    assert not any(i.startswith('PS-VULN-002') for i in _ids(result))
    assert 'current version unknown' in ' '.join(c['detail'] for c in _items(result, 'module_gaps'))
    assert result['score']['complete'] is False


def test_a_declared_version_of_a_composer_module_asks_osv_with_it(monkeypatch):
    config = CONFIG_XML.replace(FBC, 'blockwishlist').replace('2.4.8', '2.1.0')
    pages = {BASE + 'vendor/composer/installed.json': (200, {}, INSTALLED_JSON),
             BASE + 'modules/blockwishlist/config.xml': (200, {}, config)}
    osv = {'prestashop/blockwishlist@2.1.0': [_osv_adv('GHSA-2jx3-5j9v-prpp', 'high', ('2.1.1',))]}
    requested = _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')], osv=osv)
    result = run()
    assert 'PS-VULN-002:blockwishlist:GHSA-2jx3-5j9v-prpp' in _ids(result)
    assert BASE + 'modules/blockwishlist/config.xml' in requested
    assert _module(result, 'blockwishlist')['source'] == 'config.xml'


def test_a_module_folder_not_known_is_not_probed_nor_joined(monkeypatch):
    requested = _site(monkeypatch, {BASE + 'vendor/composer/installed.json': (200, {}, INSTALLED_JSON)},
                      cookies=[ps_cookie('9.2.1')], fop=_fop(post(module='example')))
    result = run()
    assert not any('custom-modules' in u or u.endswith('modules/example/config.xml') for u in requested)
    assert not any('example' in c['detail'] and c['status'] == 'not_checked' and c['item'] == 'module_vulns'
                   for c in result['checked'])


def test_config_xml_has_a_budget_of_twenty_attempts(monkeypatch):
    home = HOME.replace('</body>', ''.join(f'<script src="/modules/mod{i}/a.js"></script>' for i in range(25))
                        + '</body>')
    pages = {BASE + 'modules/mod0/config.xml': httpx.ConnectError('timeout'),
             BASE + 'modules/mod1/config.xml': (503, {}, 'busy'),
             BASE + 'modules/mod2/config.xml': (302, {'Location': '/modules/mod2/config.xml'}, '')}
    requested = _site(monkeypatch, pages, home=home, cookies=[ps_cookie('9.2.1')])
    result = run()
    probes = [u for u in requested if u.endswith('/config.xml')]
    assert len(probes) == 20
    assert all(probes.count(u) == 1 for u in probes)          # no retry, no redirect followed
    gaps = ' '.join(c['detail'] for c in _items(result, 'module_gaps'))
    assert 'mod20' in gaps or '5 module' in gaps
    assert result['score']['complete'] is False


def test_a_failed_friends_of_presta_copy_is_never_none_known(monkeypatch):
    pages = {BASE + f'modules/{FBC}/config.xml': (200, {}, CONFIG_XML)}
    fop = {'status': 'error', 'error': 'no usable copy of the Friends of Presta advisories', 'age_days': None,
           'records': []}
    _site(monkeypatch, pages, home=MODULE_HOME, cookies=[ps_cookie('9.2.1')], fop=fop)
    result = run()
    gaps = ' '.join(c['detail'] for c in _items(result, 'module_gaps'))
    assert 'Friends of Presta' in gaps
    assert not any(c['status'] == 'ok' and 'none known' in c['detail'] and FBC in c['detail']
                   for c in result['checked'])


def test_osv_down_leaves_libraries_not_checked(monkeypatch):
    _site(monkeypatch, {BASE + 'vendor/composer/installed.json': (200, {}, INSTALLED_JSON)},
          cookies=[ps_cookie('9.2.1')], osv='error')
    result = run()
    assert [c['status'] for c in _items(result, 'libraries')] == ['not_checked']


def test_libraries_none_known_is_said_with_osv(monkeypatch):
    _site(monkeypatch, {BASE + 'vendor/composer/installed.json': (200, {}, INSTALLED_JSON)},
          cookies=[ps_cookie('9.2.1')])
    libs = _items(run(), 'libraries')
    assert [c['status'] for c in libs] == ['ok'] and 'OSV.dev' in libs[0]['detail']


def test_no_module_visible_and_no_composer_file_is_not_checked(monkeypatch):
    _site(monkeypatch, {}, cookies=[ps_cookie('9.2.1')])
    result = run()
    assert [c['status'] for c in _items(result, 'modules')] == ['not_checked']
    assert result['modules'] == []


def test_a_cut_home_page_is_a_module_gap(monkeypatch):
    big = MODULE_HOME.replace('</body>', 'x' * (webprobe.MAX_BODY + 10) + '</body>')
    _site(monkeypatch, {}, home=big, cookies=[ps_cookie('9.2.1')])
    gaps = ' '.join(c['detail'] for c in _items(run(), 'module_gaps'))
    assert 'home page' in gaps and 'read in part' in gaps


def test_composer_files_are_read_up_to_four_megabytes(monkeypatch):
    requested = _site(monkeypatch, {}, cookies=[ps_cookie('9.2.1')])
    limits = {}
    real = prestashop._fetch

    def spy(url, follow=True, max_body=None):
        limits[url] = max_body
        return real(url, follow, max_body)

    monkeypatch.setattr(prestashop, '_fetch', spy)
    run()
    assert limits[BASE + 'vendor/composer/installed.json'] == 4 * 1024 * 1024
    assert limits[BASE + 'composer.lock'] == 4 * 1024 * 1024
    assert requested is not None


# --- PR 2 code review pass 1 (GPT/Codex C1-C3) --------------------------------------------------

BW_HOME = HOME.replace('</body>', '<script src="/modules/blockwishlist/js/a.js"></script></body>')
BW_CONFIG = CONFIG_XML.replace(FBC, 'blockwishlist').replace('2.4.8', '2.1.0')


def test_a_declared_module_without_a_package_name_is_not_clean_for_osv(monkeypatch):
    # C1 (a): no Composer file, so its Packagist name is unknown: OSV is not asked, and the
    # negative statement is limited to the source actually compared
    _site(monkeypatch, {BASE + 'modules/blockwishlist/config.xml': (200, {}, BW_CONFIG)}, home=BW_HOME,
          cookies=[ps_cookie('9.2.1')])
    result = run()
    details = ' '.join(c['detail'] for c in result['checked'] if c['item'] in ('module_vulns', 'module_gaps'))
    assert 'OSV.dev not asked' in details
    assert not any(c['status'] == 'ok' and 'none known for the declared versions' in c['detail']
                   for c in result['checked'])


def test_a_module_osv_did_not_answer_for_is_a_gap_not_clean(monkeypatch):
    # C1: the batch answered, but not for this package (past 500, or a broken element)
    pages = {BASE + 'vendor/composer/installed.json': (200, {}, INSTALLED_JSON),
             BASE + 'modules/blockwishlist/config.xml': (200, {}, BW_CONFIG)}
    _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')], osv={'__unanswered__': ['prestashop/blockwishlist']})
    result = run()
    assert not any(c['status'] == 'ok' and 'blockwishlist' in c['detail'] for c in _items(result, 'module_vulns'))
    assert 'blockwishlist' in ' '.join(c['detail'] for c in _items(result, 'module_gaps'))


def test_an_unreadable_friends_of_presta_range_is_a_gap_not_clean(monkeypatch):
    # C1 (b): not compared and none known never together
    pages = {BASE + f'modules/{FBC}/config.xml': (200, {}, CONFIG_XML)}
    _site(monkeypatch, pages, home=MODULE_HOME, cookies=[ps_cookie('9.2.1')],
          fop=_fop(post(impacted='~< 9.9.9')))
    result = run()
    assert not any(c['status'] == 'ok' and FBC in c['detail'] for c in _items(result, 'module_vulns'))
    assert 'compared' in ' '.join(c['detail'] for c in _items(result, 'module_gaps'))


def test_libraries_none_known_counts_only_the_answered_ones(monkeypatch):
    _site(monkeypatch, {BASE + 'vendor/composer/installed.json': (200, {}, INSTALLED_JSON)},
          cookies=[ps_cookie('9.2.1')], osv={'__unanswered__': ['twig/twig']})
    result = run()
    libs = _items(result, 'libraries')
    assert libs[0]['status'] == 'ok' and 'twig' not in libs[0]['detail']
    assert '2 of 3' in libs[0]['detail']                     # decimal, classic answered; twig not
    assert 'twig/twig' in ' '.join(c['detail'] for c in _items(result, 'library_gaps'))


def test_a_findings_source_failing_keeps_the_others_findings(monkeypatch):
    fop = {'status': 'error', 'error': 'no usable copy', 'age_days': None, 'records': []}
    pages = {BASE + 'vendor/composer/installed.json': (200, {}, INSTALLED_JSON),
             BASE + 'modules/blockwishlist/config.xml': (200, {}, BW_CONFIG)}
    osv = {'prestashop/blockwishlist@2.1.0': [_osv_adv('GHSA-2jx3-5j9v-prpp', 'high', ('2.1.1',))]}
    _site(monkeypatch, pages, cookies=[ps_cookie('9.2.1')], osv=osv, fop=fop)
    result = run()
    assert 'PS-VULN-002:blockwishlist:GHSA-2jx3-5j9v-prpp' in _ids(result)


EX_INSTALLED = json.dumps({'packages': [{'name': 'acme/example', 'version': '1.0.0', 'type': 'prestashop-module',
                                         'install-path': '../../modules/example'}]})
EX_HOME = HOME.replace('</body>', '<script src="/modules/example/a.js"></script></body>')
EX_CONFIG = CONFIG_XML.replace(FBC, 'example').replace('2.4.8', '1.0.0')


def _shared(monkeypatch, fop_cve):
    adv = dict(_osv_adv('GHSA-zzzz-0000-0001', 'high', ('1.0.1',)), cve='CVE-2023-46352')
    pages = {BASE + 'vendor/composer/installed.json': (200, {}, EX_INSTALLED),
             BASE + 'modules/example/config.xml': (200, {}, EX_CONFIG)}
    _site(monkeypatch, pages, home=EX_HOME, cookies=[ps_cookie('9.2.1')],
          osv={'acme/example@1.0.0': [adv]}, fop=_fop(post(module='example', impacted='<= 1.0.0', cve=fop_cve)))
    return run()


def test_one_cve_from_osv_and_friends_of_presta_is_one_finding(monkeypatch):
    # C2: merged by the shared CVE, both sources and the authors kept
    result = _shared(monkeypatch, 'CVE-2023-46352')
    module = [f for f in result['findings'] if f['id'].startswith('PS-VULN-002:example:')]
    assert len(module) == 1
    assert 'OSV.dev' in module[0]['detail'] and 'TouchWeb.fr' in module[0]['detail']
    assert 'CC BY-SA 4.0' in module[0]['detail']


def test_two_cves_stay_two_findings(monkeypatch):
    result = _shared(monkeypatch, 'CVE-2024-11111')
    assert len([f for f in result['findings'] if f['id'].startswith('PS-VULN-002:example:')]) == 2


@pytest.mark.parametrize('body', [
    '<module><name>blockwishlist</name><version>2.1.0</version>' + 'x' * (webprobe.MAX_BODY + 10),
    BW_CONFIG.replace('</module>', '<description><![CDATA[' + 'y' * (70 * 1024) + ']]></description></module>'),
    '<module><name>blockwishlist</name><version>2.1.0</version>',
], ids=['cut', 'oversized', 'unclosed'])
def test_a_cut_oversized_or_unclosed_config_xml_gives_no_version(monkeypatch, body):
    # C3: a prefix is not a source; the version stays unknown and the file is a gap
    pages = {BASE + 'modules/blockwishlist/config.xml': (200, {}, body)}
    _site(monkeypatch, pages, home=BW_HOME, cookies=[ps_cookie('9.2.1')])
    result = run()
    assert _module(result, 'blockwishlist')['version'] is None
    assert 'config.xml' in ' '.join(c['detail'] for c in _items(result, 'module_gaps'))


def test_a_version_inside_a_description_is_no_version(monkeypatch):
    # PR 2 code review pass 2, C3: text that only looks like a tag is not a field of the module
    config = ('<module><name>example</name><description><![CDATA[<version>1.0.0</version>]]></description>'
              '</module>')
    pages = {BASE + 'modules/example/config.xml': (200, {}, config)}
    _site(monkeypatch, pages, home=EX_HOME, cookies=[ps_cookie('9.2.1')],
          fop=_fop(post(module='example', impacted='<= 1.0.0')))
    result = run()
    assert not any(i.startswith('PS-VULN-002') for i in _ids(result))
    assert _module(result, 'example')['version'] is None
    assert 'config.xml' in ' '.join(c['detail'] for c in _items(result, 'module_gaps'))


def test_an_overlong_config_version_is_a_gap_not_an_exception(monkeypatch):
    # PR 2 pass 4, C3 B: a Friends of Presta record makes the check compare the version
    config = '<module><name>example</name><version>' + '1' * 5000 + '</version></module>'
    _site(monkeypatch, {BASE + 'modules/example/config.xml': (200, {}, config)}, home=EX_HOME,
          cookies=[ps_cookie('9.2.1')], fop=_fop(post(module='example', impacted='<= 1.0.0')))
    result = run()
    assert _module(result, 'example')['version'] is None
    assert 'config.xml' in ' '.join(c['detail'] for c in _items(result, 'module_gaps'))
