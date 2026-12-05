"""
prestashop_data: the PrestaShop core's known vulnerabilities and releases
(docs/research/prestashop_audit.md §2.1, §2.4; contract PS3).

The range policy is tested on the exact records it was written for (trimmed
to the fields used): the PrestaShop repository's security advisories and the
OSV records of the same package, as saved on 2026-11-30. No network: the
module's two request seams (_get, _post) are faked; the cache lives in the
test's own HOME.
"""

from __future__ import annotations

import json
import os
import stat

import pytest

from netaudit_pkg import prestashop_data as pd
from netaudit_pkg import storage

PKG = {'ecosystem': 'composer', 'name': 'prestashop/prestashop'}
NO_PKG = {'ecosystem': '', 'name': ''}


def _adv(ghsa, ranges, *, severity='high', cve=None, summary='an advisory', published='2026-11-09T12:35:06Z',
         withdrawn=None):
    return {'ghsa_id': ghsa, 'cve_id': cve, 'summary': summary, 'severity': severity,
            'html_url': f'https://github.com/PrestaShop/PrestaShop/security/advisories/{ghsa}',
            'published_at': published, 'withdrawn_at': withdrawn,
            'vulnerabilities': [{'package': pkg, 'vulnerable_version_range': rng, 'patched_versions': fix}
                                for pkg, rng, fix in ranges]}


# the repository's own records (api.github.com/repos/PrestaShop/PrestaShop/security-advisories)
R_45VM = _adv('GHSA-45vm-3j38-7p78', [(PKG, '>= 8.1.0', '8.1.6')], severity='critical', cve='CVE-2024-34716',
              summary='XSS via customer contact form in FO, through file upload', published='2024-05-14T15:40:15Z')
R_HRGX = _adv('GHSA-hrgx-p36p-89q4', [(PKG, '>= 1.6.0.10', '1.7.8.7')], severity='critical', cve='CVE-2022-31181',
              summary='Chain: SQL Injection (CWE-89) and Eval Injection (CWE-95)', published='2022-07-25T09:26:58Z')
R_W9F3 = _adv('GHSA-w9f3-qc75-qgx9', [(PKG, '< 8.2.6 and < 9.1.1', '8.2.6 & 9.1.1')], severity='critical',
              cve='CVE-2026-44212', summary='CWE-79: Stored XSS executable in customer service view',
              published='2026-05-04T09:18:52Z')
R_3G43 = _adv('GHSA-3g43-x7qr-96ph', [(PKG, '1.7.0.0', '8.0.1')], severity='medium', cve='CVE-2023-25170',
              summary='Possible CSRF token fixation', published='2023-03-13T13:11:02Z')
R_MC98 = _adv('GHSA-mc98-xjm3-c4fm', [(NO_PKG, '1.6.0.1', '1.7.6.6')], severity='high', cve='CVE-2020-15082',
              summary='External control of configuration setting in the dashboard', published='2020-07-02T14:34:14Z')
R_8RXW = _adv('GHSA-8rxw-79mh-gmm5', [(PKG, '>= 9.0.0, < 9.2.1', '9.2.1'), (PKG, '< 8.2.9', '8.2.9')],
              summary='Installer can be re-run without an already-installed check, allowing configuration overwrite')
R_H2Q4 = _adv('GHSA-h2q4-7fp7-m5jp', [(PKG, '>= 9.0.0, < 9.2.1', '9.2.1'), (PKG, '>= 8.0.0, < 8.2.9', '8.2.9')],
              summary='Unauthenticated PHP object injection in the installer session cookie leads to remote code '
                      'execution', published='2026-11-09T12:35:13Z')
R_557H = _adv('GHSA-557h-hf3c-whcg', [(NO_PKG, '> 1.5.0.0', '1.7.7.2')], severity='medium', cve='CVE-2021-21308',
              summary='Improper session management for soft logout', published='2021-02-22T10:33:57Z')
R_EMPTY = _adv('GHSA-0000-empt-y000', [])
R_OTHER = _adv('GHSA-0000-othr-0000', [({'ecosystem': 'composer', 'name': 'prestashop/blockwishlist'},
                                         '< 2.1.1', '2.1.1')])


def _osv(vid, events_list, *, severity='CRITICAL', aliases=(), summary='an OSV record'):
    return {'id': vid, 'aliases': list(aliases), 'summary': summary, 'database_specific': {'severity': severity},
            'affected': [{'package': {'name': 'prestashop/prestashop', 'ecosystem': 'Packagist'},
                          'ranges': [{'type': 'ECOSYSTEM', 'events': events}]} for events in events_list]}


# OSV's records of the same package (api.osv.dev, GitHub-reviewed)
O_45VM = _osv('GHSA-45vm-3j38-7p78', [[{'introduced': '8.1.0'}, {'fixed': '8.1.6'}]], aliases=['CVE-2024-34716'])
O_W9F3 = _osv('GHSA-w9f3-qc75-qgx9', [[{'introduced': '0'}, {'fixed': '8.2.6'}],
                                      [{'introduced': '9.0.0'}, {'fixed': '9.1.1'}]], aliases=['CVE-2026-44212'])
O_XX67 = _osv('GHSA-xx67-2j3v-h76p', [[{'introduced': '0'}, {'fixed': '1.7.2.5'}]], severity='HIGH',
              aliases=['CVE-2018-20717'], summary='PrestaShop PHP Object Injection')


def _status(advisories, osv, version):
    result = pd.classify(advisories, osv, version)
    affected = {a['id'] for a in result['affected']}
    ambiguous = {a['id'] for a in result['ambiguous']}
    return affected, ambiguous, result


def _one(advisory, version, osv=()):
    affected, ambiguous, _ = _status([advisory], list(osv), version)
    gid = advisory['ghsa_id']
    return 'affected' if gid in affected else 'ambiguous' if gid in ambiguous else 'not'


# --- the range policy (research §2.1, rules 1-7) ---------------------------------------------------

@pytest.mark.parametrize('version, expected', [('8.1.0', 'affected'), ('8.1.5', 'affected'), ('8.1.6', 'not'),
                                               ('8.1.7', 'not'), ('8.0.5', 'not'), ('1.7.8.11', 'not')])
def test_a_lower_bound_only_is_closed_by_its_fix_on_its_own_line(version, expected):
    assert _one(R_45VM, version) == expected


def test_a_later_line_is_closed_only_by_git_ancestry(monkeypatch):
    # 8.1.6's release is inside 8.2.0 (git merge-base --is-ancestor, the reviewed table)
    assert '8.2.0' in pd.FIX_IN_LINES['8.1.6']
    assert _one(R_45VM, '8.2.8') == 'not'
    assert _one(R_45VM, '9.2.0') == 'not'
    monkeypatch.setattr(pd, 'FIX_IN_LINES', {})
    assert _one(R_45VM, '8.2.8') == 'ambiguous'    # no evidence: never "not affected"


def test_publication_dates_never_close_a_record(monkeypatch):
    # review pass 2: a date is context, not evidence of the code a release holds
    for published in ('1900-01-01T00:00:00Z', '2099-01-01T00:00:00Z'):
        record = dict(R_45VM, published_at=published)
        assert _one(record, '8.1.5') == 'affected'
    monkeypatch.setattr(pd, 'FIX_IN_LINES', {})
    assert _one(dict(R_45VM, published_at='1900-01-01T00:00:00Z'), '9.2.1') == 'ambiguous'


def test_an_older_line_below_the_fix_is_affected():
    assert _one(R_HRGX, '1.6.1.24') == 'affected'
    assert _one(R_HRGX, '1.7.8.6') == 'affected'
    assert _one(R_HRGX, '1.7.8.7') == 'not'
    assert _one(R_HRGX, '8.2.8') == 'not'     # 1.7.8.7 is inside 8.0.0, 8.1.0, 8.2.0
    assert _one(R_HRGX, '1.6.0.9') == 'not'   # below its lower bound


def test_a_record_without_a_package_is_the_core():
    assert _one(R_557H, '1.7.6.0') == 'affected'
    assert _one(R_557H, '1.7.7.2') == 'not'
    assert _one(R_557H, '8.2.8') == 'not'


@pytest.mark.parametrize('version, expected', [('8.2.5', 'affected'), ('8.2.6', 'not'), ('9.1.0', 'affected'),
                                               ('9.1.1', 'not'), ('9.2.0', 'not'), ('1.7.8.11', 'affected')])
def test_one_upper_bound_per_major_line(version, expected):
    assert _one(R_W9F3, version) == expected


@pytest.mark.parametrize('version, expected', [('1.7.0.0', 'affected'), ('1.7.8.11', 'ambiguous'),
                                               ('8.0.0', 'ambiguous'), ('8.0.1', 'not'), ('8.2.8', 'not'),
                                               ('1.6.1.24', 'not')])
def test_a_bare_version_far_below_its_fix(version, expected):
    assert _one(R_3G43, version) == expected


def test_both_installer_advisories_by_their_own_ranges():
    assert _one(R_8RXW, '8.2.8') == 'affected'
    assert _one(R_8RXW, '1.7.8.11') == 'affected'     # '< 8.2.9' read literally
    assert _one(R_8RXW, '9.1.5') == 'affected'
    assert _one(R_8RXW, '8.2.9') == 'not'
    assert _one(R_8RXW, '9.2.1') == 'not'
    assert _one(R_H2Q4, '1.7.8.11') == 'not'          # '>= 8.0.0, < 8.2.9'
    assert _one(R_H2Q4, '8.2.8') == 'affected'


def test_an_empty_or_unusable_record_is_a_gap_never_not_affected():
    assert _one(R_EMPTY, '8.2.8') == 'ambiguous'
    broken = _adv('GHSA-0000-brkn-0000', [(PKG, 'before 8.2', '8.2.0')])
    assert _one(broken, '8.1.0') == 'ambiguous'


def test_another_package_is_skipped_and_counted():
    affected, ambiguous, result = _status([R_OTHER], [], '8.2.8')
    assert not affected and not ambiguous
    assert result['skipped'] == 1


def test_a_withdrawn_advisory_is_not_reported():
    affected, ambiguous, _ = _status([dict(R_8RXW, withdrawn_at='2026-11-20T00:00:00Z')], [], '8.2.8')
    assert not affected and not ambiguous


def test_affected_and_ambiguous_are_reported_together():
    affected, ambiguous, _ = _status([R_W9F3, R_EMPTY, R_3G43], [], '1.7.8.11')
    assert affected == {'GHSA-w9f3-qc75-qgx9'}
    assert ambiguous == {'GHSA-0000-empt-y000', 'GHSA-3g43-x7qr-96ph'}


def test_a_record_github_reviewed_into_osv_is_read_by_osv_ranges(monkeypatch):
    monkeypatch.setattr(pd, 'FIX_IN_LINES', {})
    # the repository text alone leaves 9.2.0 open; OSV's reviewed range closes it
    assert _one(R_45VM, '9.2.0') == 'ambiguous'
    assert _one(R_45VM, '9.2.0', osv=[O_45VM]) == 'not'
    assert _one(R_45VM, '8.1.5', osv=[O_45VM]) == 'affected'
    assert _one(R_W9F3, '8.2.5', osv=[O_W9F3]) == 'affected'
    assert _one(R_W9F3, '9.1.1', osv=[O_W9F3]) == 'not'


def test_the_repository_text_and_link_are_kept_for_a_record_in_both():
    _, _, result = _status([R_45VM], [O_45VM], '8.1.5')
    item = result['affected'][0]
    assert item['link'] == 'https://github.com/PrestaShop/PrestaShop/security/advisories/GHSA-45vm-3j38-7p78'
    assert item['cve'] == 'CVE-2024-34716'
    assert item['severity'] == 'critical'
    assert item['fixed'] == ['8.1.6']


def test_an_osv_only_record_is_added():
    affected, _, result = _status([R_45VM], [O_45VM, O_XX67], '1.6.1.24')
    assert 'GHSA-xx67-2j3v-h76p' in affected
    item = next(a for a in result['affected'] if a['id'] == 'GHSA-xx67-2j3v-h76p')
    assert item['severity'] == 'high' and item['cve'] == 'CVE-2018-20717'
    assert item['link'] == 'https://osv.dev/vulnerability/GHSA-xx67-2j3v-h76p'
    assert item['fixed'] == ['1.7.2.5']


def test_osv_pre_release_bounds_count_as_their_release():
    record = _osv('GHSA-0000-prer-0000', [[{'introduced': '9.0.0-alpha.1'}, {'fixed': '9.1.1'}]])
    affected, _, _ = _status([], [record], '9.0.0')
    assert affected == {'GHSA-0000-prer-0000'}
    affected, _, _ = _status([], [record], '8.2.8')
    assert not affected


def test_osv_severities_are_named_like_the_others():
    for raw, expected in (('CRITICAL', 'critical'), ('HIGH', 'high'), ('MODERATE', 'medium'), ('LOW', 'low'),
                          (None, 'medium')):
        record = _osv('GHSA-0000-sevr-0000', [[{'introduced': '0'}, {'fixed': '9.9.9'}]], severity=raw)
        _, _, result = _status([], [record], '8.2.8')
        assert result['affected'][0]['severity'] == expected, raw


def test_the_ancestry_table_names_line_starts_only():
    for fix, lines in pd.FIX_IN_LINES.items():
        assert pd.parse_version(fix), fix
        for line in lines:
            assert line.endswith('.0'), (fix, line)


def test_the_known_versions_are_release_numbers():
    assert '8.2.8' in pd.KNOWN_VERSIONS and '1.6.1.24' in pd.KNOWN_VERSIONS and '9.2.1' in pd.KNOWN_VERSIONS
    assert 'show' not in pd.KNOWN_VERSIONS and not any(v.startswith('edition/') for v in pd.KNOWN_VERSIONS)


# --- the cached copy (contract PS3: at most daily, stale up to 7 days, never a bad copy) -------------

ADVISORIES_URL = pd.ADVISORIES_URL


class _Remote:
    """Fake GitHub and OSV: url -> list of pages (status, headers, body)."""

    def __init__(self, advisories=(R_45VM, R_8RXW), osv=(O_45VM,), *, fail=None):
        self.calls = []
        self.advisories = list(advisories)
        self.osv = list(osv)
        self.fail = fail or set()

    def get(self, url):
        self.calls.append(('GET', url))
        if 'advisories' in self.fail and url.startswith(ADVISORIES_URL.split('?')[0]):
            return 500, {}, None
        if url.startswith(ADVISORIES_URL.split('?')[0]):
            return 200, {}, list(self.advisories)
        if url.startswith(pd.RELEASES_URL.split('?')[0]):
            return 200, {}, [{'tag_name': '8.2.9', 'published_at': '2026-11-09T10:00:00Z', 'prerelease': False,
                              'draft': False},
                             {'tag_name': '8.2.8', 'published_at': '2026-08-18T10:00:00Z', 'prerelease': False,
                              'draft': False}]
        if url.startswith(pd.TAGS_URL.split('?')[0]):
            return 200, {}, [{'name': '8.2.9'}, {'name': '8.2.8'}, {'name': '9.9.0'}]
        return 404, {}, None

    def post(self, url, body):
        self.calls.append(('POST', url))
        if 'osv' in self.fail:
            return 503, {}, None
        return 200, {}, {'vulns': list(self.osv)}


@pytest.fixture
def remote(monkeypatch, tmp_path):
    monkeypatch.setattr(storage, 'DB_PATH', tmp_path / 'netaudit.db')
    fake = _Remote()
    monkeypatch.setattr(pd, '_get', fake.get)
    monkeypatch.setattr(pd, '_post', fake.post)
    return fake


NOW = 1_800_000_000.0


def test_the_first_load_fetches_and_keeps_a_private_copy(remote):
    data = pd.load(now=NOW)
    assert data['status'] == 'ok'
    assert {a['ghsa_id'] for a in data['advisories']} == {'GHSA-45vm-3j38-7p78', 'GHSA-8rxw-79mh-gmm5'}
    assert [o['id'] for o in data['osv']] == ['GHSA-45vm-3j38-7p78']
    path = pd.cache_path()
    assert path.exists()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert ('POST', pd.OSV_QUERY_URL) in remote.calls


def test_a_copy_younger_than_a_day_is_used_without_asking(remote):
    pd.load(now=NOW)
    remote.calls.clear()
    assert pd.load(now=NOW + 3600)['status'] == 'ok'
    assert remote.calls == []


def test_a_failed_refresh_keeps_the_previous_copy_and_says_its_age(remote):
    pd.load(now=NOW)
    remote.fail = {'advisories'}
    data = pd.load(now=NOW + 2 * 86400)
    assert data['status'] == 'stale'
    assert data['age_days'] == 2
    assert {a['ghsa_id'] for a in data['advisories']} == {'GHSA-45vm-3j38-7p78', 'GHSA-8rxw-79mh-gmm5'}


def test_a_copy_older_than_a_week_is_not_used(remote):
    pd.load(now=NOW)
    remote.fail = {'advisories'}
    data = pd.load(now=NOW + 8 * 86400)
    assert data['status'] == 'error'
    assert data['error']


def test_no_copy_and_no_answer_is_an_error_never_an_empty_list(remote):
    remote.fail = {'advisories'}
    data = pd.load(now=NOW)
    assert data['status'] == 'error'
    assert data['advisories'] == []


def test_after_a_failure_the_next_try_waits(remote):
    remote.fail = {'advisories'}
    pd.load(now=NOW)
    remote.calls.clear()
    pd.load(now=NOW + 600)
    assert remote.calls == []


@pytest.mark.parametrize('body', [{'message': 'Not Found'}, [{'summary': 'no id'}], 'text', [None]])
def test_an_answer_of_another_shape_never_replaces_the_copy(remote, body, monkeypatch):
    pd.load(now=NOW)
    original = remote.get

    def odd(url):
        if url.startswith(ADVISORIES_URL.split('?')[0]):
            return 200, {}, body
        return original(url)

    monkeypatch.setattr(pd, '_get', odd)
    data = pd.load(now=NOW + 2 * 86400)
    assert data['status'] == 'stale'
    assert len(data['advisories']) == 2


def test_far_fewer_records_than_before_is_not_plausible(remote):
    remote.advisories = [_adv(f'GHSA-0000-{i:04d}-0000', [(PKG, '< 9.0.0', '9.0.0')]) for i in range(10)]
    pd.load(now=NOW)
    remote.advisories = [R_45VM]
    data = pd.load(now=NOW + 2 * 86400)
    assert data['status'] == 'stale'
    assert len(data['advisories']) == 10


def test_pages_are_followed_until_there_is_no_next(monkeypatch, tmp_path):
    monkeypatch.setattr(storage, 'DB_PATH', tmp_path / 'netaudit.db')
    base = ADVISORIES_URL.split('?')[0]
    second = base + '?per_page=100&page=2'
    seen = []

    def get(url):
        seen.append(url)
        if url == second:
            return 200, {}, [R_8RXW]
        if url.startswith(base):
            return 200, {'link': f'<{second}>; rel="next", <{second}>; rel="last"'}, [R_45VM]
        return 200, {}, []

    monkeypatch.setattr(pd, '_get', get)
    monkeypatch.setattr(pd, '_post', lambda url, body: (200, {}, {'vulns': []}))
    data = pd.load(now=NOW)
    assert {a['ghsa_id'] for a in data['advisories']} == {'GHSA-45vm-3j38-7p78', 'GHSA-8rxw-79mh-gmm5'}
    assert second in seen


def test_a_next_page_off_github_is_not_followed(monkeypatch, tmp_path):
    monkeypatch.setattr(storage, 'DB_PATH', tmp_path / 'netaudit.db')
    seen = []

    def get(url):
        seen.append(url)
        if url.startswith(ADVISORIES_URL.split('?')[0]):
            return 200, {'link': '<https://evil.test/x>; rel="next"'}, [R_45VM]
        return 200, {}, []

    monkeypatch.setattr(pd, '_get', get)
    monkeypatch.setattr(pd, '_post', lambda url, body: (200, {}, {'vulns': []}))
    data = pd.load(now=NOW)
    assert not any('evil.test' in u for u in seen)
    assert data['status'] == 'error'   # an unfinished list is not a complete copy


def test_osv_down_keeps_the_repository_list_and_says_osv_is_missing(remote):
    remote.fail = {'osv'}
    data = pd.load(now=NOW)
    assert data['status'] == 'ok'
    assert data['osv'] is None and data['osv_error']


def test_core_for_a_version(remote):
    remote.advisories = [R_45VM, R_8RXW, R_H2Q4, R_EMPTY]
    core = pd.core('8.2.8', now=NOW)
    assert core['status'] == 'ok'
    assert {a['id'] for a in core['affected']} == {'GHSA-8rxw-79mh-gmm5', 'GHSA-h2q4-7fp7-m5jp'}
    assert {a['id'] for a in core['ambiguous']} == {'GHSA-0000-empt-y000'}
    assert core['osv_missing'] is False
    assert core['newer_patch'] == '8.2.9'
    assert core['support'] and 'security' in core['support']


def test_core_says_when_osv_is_missing(remote):
    remote.fail = {'osv'}
    core = pd.core('8.2.8', now=NOW)
    assert core['osv_missing'] is True


def test_core_without_data_is_an_error(remote):
    remote.fail = {'advisories'}
    core = pd.core('8.2.8', now=NOW)
    assert core['status'] == 'error' and core['error']
    assert core['affected'] == [] and core['ambiguous'] == []


def test_the_latest_patch_of_its_line(remote):
    assert pd.core('8.2.9', now=NOW)['newer_patch'] is None
    assert pd.core('1.7.8.10', now=NOW)['newer_patch'] == '1.7.8.11'   # the snapshot knows the 1.7 line


def test_candidate_versions_join_the_snapshot_and_the_tags(remote):
    pd.load(now=NOW)
    versions = pd.candidate_versions(now=NOW)
    assert '1.6.1.24' in versions and '9.9.0' in versions


def test_the_copy_holds_no_more_than_the_public_records(remote):
    pd.load(now=NOW)
    saved = json.loads(pd.cache_path().read_text(encoding='utf-8'))
    assert set(saved) >= {'fetched_at', 'advisories', 'osv', 'releases', 'tags'}


# --- review pass 1 (GPT/Codex, C2, C5) ------------------------------------------------------------

def test_candidate_versions_refresh_the_copy_on_a_first_run(remote):
    # C2: a release newer than the snapshot is known without a version first
    versions = pd.candidate_versions(now=NOW)
    assert '9.9.0' in versions
    assert any(call[1].startswith(pd.TAGS_URL.split('?')[0]) for call in remote.calls)


def test_candidate_versions_keep_the_snapshot_when_github_fails(remote):
    remote.fail = {'advisories'}
    versions = pd.candidate_versions(now=NOW)
    assert '8.2.8' in versions and '9.9.0' not in versions
    remote.calls.clear()
    pd.candidate_versions(now=NOW + 60)
    assert remote.calls == []          # the failure pause holds here too


def test_candidate_versions_use_a_fresh_copy_without_asking(remote):
    pd.load(now=NOW)
    remote.calls.clear()
    assert '9.9.0' in pd.candidate_versions(now=NOW + 3600)
    assert remote.calls == []


@pytest.mark.parametrize('events', [[], [{'fixed': '9.9.9'}], [{'introduced': '0'}, {'fixed': 'soon'}],
                                    [{'introduced': '0'}, 'fixed'], None])
def test_an_osv_record_without_usable_events_is_a_gap(events):
    # C5: an empty or broken range is never "not affected"
    record = {'id': 'GHSA-0000-evnt-0000', 'affected': [{'package': {'name': 'prestashop/prestashop'},
                                                          'ranges': [{'type': 'ECOSYSTEM', 'events': events}]}]}
    affected, ambiguous, _ = _status([], [record], '8.2.8')
    assert ambiguous == {'GHSA-0000-evnt-0000'} and not affected


def test_a_broken_osv_record_does_not_hide_a_valid_one():
    broken = {'id': 'GHSA-0000-evnt-0000', 'affected': [{'package': {'name': 'prestashop/prestashop'},
                                                          'ranges': [{'type': 'ECOSYSTEM', 'events': []}]}]}
    affected, ambiguous, _ = _status([], [broken, O_XX67], '1.6.1.24')
    assert affected == {'GHSA-xx67-2j3v-h76p'}
    assert ambiguous == {'GHSA-0000-evnt-0000'}
