"""
E2E: prestashop_external against real PrestaShop 8.2.8 shops from the
official image (tests/e2e_prestashop/setup.sh; docs/research/
prestashop_audit.md §6, PS6). The signals of §3 come from the PrestaShop
sources; here they meet a running shop. GitHub and OSV.dev answers are real.

Runs only on the CI stand: NETAUDIT_E2E_PS1 and NETAUDIT_E2E_PS2 are the two
shops' URLs; NETAUDIT_E2E_PS_SECRET is the stand's database password, which
must never appear in a result.
"""

from __future__ import annotations

import json
import os

import pytest

from netaudit_pkg.checks import prestashop

PS1 = os.environ.get('NETAUDIT_E2E_PS1')
PS2 = os.environ.get('NETAUDIT_E2E_PS2')
SECRET = os.environ.get('NETAUDIT_E2E_PS_SECRET', '')

pytestmark = pytest.mark.skipif(not (PS1 and PS2), reason='the PrestaShop E2E stand is not configured')


@pytest.fixture(scope='module')
def shop1():
    return prestashop.check_prestashop_external(PS1)


@pytest.fixture(scope='module')
def shop2():
    return prestashop.check_prestashop_external(PS2)


def _ids(result):
    return {f.get('id') for f in result['findings']}


def _by_id(result, fid):
    return next(f for f in result['findings'] if f.get('id') == fid)


def _checked(result):
    return {c['item']: c['status'] for c in result['checked']}


def _detail(result, item):
    return next(c['detail'] for c in result['checked'] if c['item'] == item)


# --- ps1: Apache with PrestaShop's rules -------------------------------------------

def test_the_cookie_names_the_running_version(shop1):
    assert shop1['prestashop'] is True, shop1
    assert shop1['core']['version'] == '8.2.8', shop1['core']
    assert shop1['core']['source'] == 'cookie'


def test_the_november_advisories_are_matched(shop1):
    assert _checked(shop1)['vulns'] == 'problem', _detail(shop1, 'vulns')
    ids = _ids(shop1)
    assert 'PS-VULN-001:core:GHSA-8rxw-79mh-gmm5' in ids
    assert 'PS-VULN-001:core:GHSA-h2q4-7fp7-m5jp' in ids
    assert _checked(shop1)['core_patch'] == 'problem'


def test_apache_rules_hold(shop1):
    checked = _checked(shop1)
    for item in ('installer', 'admin_folder', 'config_files', 'project_files', 'changelog', 'git_config'):
        assert checked[item] == 'ok', (item, _detail(shop1, item))


# --- ps2: no .htaccess rules -----------------------------------------------------

def test_without_the_rules_the_files_are_public(shop2):
    ids = _ids(shop2)
    assert _by_id(shop2, 'PS-INST-001')['severity'] == 'high'
    assert 'PS-ADM-001' in ids
    assert _by_id(shop2, 'PS-CFG-001')['severity'] == 'critical'
    assert 'PS-FILE-001' in ids        # composer.lock
    assert 'PS-FILE-002' in ids        # docs/CHANGELOG.txt
    assert 'PS-FILE-004' in ids        # .git/config


def test_the_changelog_agrees_with_the_cookie(shop2):
    assert shop2['core']['version'] == '8.2.8', _detail(shop2, 'core_version')


def test_secrets_never_reach_the_result(shop1, shop2):
    assert SECRET
    for result in (shop1, shop2):
        assert SECRET not in json.dumps(result)


# --- PR 2: modules and libraries (research §9.8, case 7) -----------------------------------------

def test_without_the_rules_libraries_and_shipped_modules_are_read(shop2):
    libraries = [c for c in shop2['checked'] if c['item'] == 'libraries']
    assert libraries and libraries[0]['status'] in ('problem', 'ok'), libraries
    shipped = [m for m in shop2['modules'] if m['source'].startswith('shipped')]
    assert shipped, shop2['modules']
    # a shipped snapshot is never judged as the installed version
    assert all(m['version'] is None or m['source'] == 'config.xml' for m in shop2['modules'])


def test_with_the_rules_composer_files_stay_closed(shop1):
    assert not any(c['item'] == 'libraries' and c['status'] == 'problem' for c in shop1['checked'])
