"""
prestashop_modules: modules and libraries of a PrestaShop shop
(docs/research/prestashop_audit.md §9, PR 2; design AGREED by GPT/Codex,
pass 3 / 3).

Units without network: module names from a page, Composer files read
into a whitelist of fields, package type versus folder, config.xml,
Friends of Presta posts (written here in their format with made-up
texts), the archive read safely, and the daily copy.
"""

from __future__ import annotations

import io
import json
import os
import stat
import tarfile
import time

import pytest

from netaudit_pkg import prestashop_modules as pm
from netaudit_pkg import storage

CANARY = 'CANARY-secret-never-shown'


# --- module names from the home page (§9.1) ---------------------------------------------------

def test_module_names_from_asset_paths_and_front_controllers():
    html = ('<link href="/modules/ps_shoppingcart/ps_shoppingcart.css"><script src="https://shop.test/modules/'
            'NrtMegaMenu/views/js/a.js"></script><a href="/module/ets_sociallogin/login">x</a>'
            '<a href="/index.php?fc=module&module=facebookconversiontrackingplus&controller=ajax">y</a>'
            '<img src="/modules/ps_shoppingcart/img.png"><a href="/modules/bad-name!/x">')
    names, capped = pm.page_modules(html)
    assert names == ['ps_shoppingcart', 'nrtmegamenu', 'ets_sociallogin', 'facebookconversiontrackingplus']
    assert capped is False


def test_module_names_are_capped_at_forty():
    html = ''.join(f'<script src="/modules/mod{i}/a.js"></script>' for i in range(45))
    names, capped = pm.page_modules(html)
    assert len(names) == pm.MAX_PAGE_MODULES == 40
    assert capped is True


def test_overlong_names_are_left_out():
    names, _ = pm.page_modules(f'<script src="/modules/{"a" * 65}/a.js"></script>')
    assert names == []


# --- Composer files: a whitelist of fields (§9.2, §9.7) ------------------------------------------

INSTALLED = json.dumps({'packages': [
    {'name': 'prestashop/blockwishlist', 'version': 'v2.1.0', 'type': 'prestashop-module',
     'install-path': '../../modules/blockwishlist', 'dist': {'url': f'https://x/{CANARY}'}},
    {'name': 'prestashop/decimal', 'version': '1.5.0', 'type': 'library', 'install-path': '../prestashop/decimal',
     'notification-url': CANARY},
    {'name': 'prestashop/classic', 'version': '2.1.3', 'type': 'prestashop-theme',
     'install-path': '../../themes/classic'},
    {'name': 'vendor/example', 'version': '1.0.0', 'type': 'prestashop-module',
     'install-path': '../../custom-modules/example'},
    {'name': 'twig/twig', 'version': 'v1.43.1', 'type': 'library', 'install-path': '../twig/twig',
     'extra': {'secret': CANARY}},
    {'name': 'NOT A NAME', 'version': '1.0'},
]})
LOCK = json.dumps({'_readme': ['x'], 'content-hash': 'abc', 'packages': [
    {'name': 'prestashop/blockwishlist', 'version': '2.1.0', 'type': 'prestashop-module'},
    {'name': 'prestashop/decimal', 'version': '1.5.0', 'type': 'library'},
    {'name': 'prestashop/classic', 'version': '2.1.3', 'type': 'prestashop-theme'},
    {'name': 'prestashop/translationtools-bundle', 'version': 'v5.0.1', 'type': 'bundle'},
    {'name': 'vendor/pkg', 'version': '3.0.0', 'type': 'prestashop-module', 'extra': {'installer-name': 'actual'}},
    {'name': 'acme/notype', 'version': '1.0.0'},
], 'packages-dev': []})


def test_composer_files_keep_only_listed_fields():
    data = pm.composer_packages(INSTALLED)
    assert data is not None
    assert data['unreadable'] == 1
    assert CANARY not in json.dumps(data)
    first = data['packages'][0]
    assert set(first) <= {'name', 'version', 'type', 'install_path', 'installer_name'}
    assert first == {'name': 'prestashop/blockwishlist', 'version': '2.1.0', 'type': 'prestashop-module',
                     'install_path': '../../modules/blockwishlist', 'installer_name': None}


def test_not_a_composer_file():
    assert pm.composer_packages('<html>Not Found</html>') is None
    assert pm.composer_packages(json.dumps({'name': 'x/y'})) is None


def _by_name(data, name):
    return next(p for p in data['packages'] if p['name'] == name)


def test_type_decides_what_is_a_module_not_the_vendor():
    # PrestaShop 8.2.8's composer.lock: 66 of its 72 prestashop/* packages are modules
    lock = pm.composer_packages(LOCK)
    assert pm.is_module(_by_name(lock, 'prestashop/blockwishlist'))
    for name in ('prestashop/decimal', 'prestashop/classic', 'prestashop/translationtools-bundle', 'acme/notype'):
        assert not pm.is_module(_by_name(lock, name)), name


def test_a_folder_is_confirmed_only_by_install_path():
    installed = pm.composer_packages(INSTALLED)
    assert pm.module_folder(_by_name(installed, 'prestashop/blockwishlist'), installed=True) == ('blockwishlist', True)
    assert pm.module_folder(_by_name(installed, 'vendor/example'), installed=True) == (None, False)
    lock = pm.composer_packages(LOCK)
    assert pm.module_folder(_by_name(lock, 'prestashop/blockwishlist'), installed=False) == ('blockwishlist', False)
    # composer/installers: installer-name comes before the name after the vendor
    assert pm.module_folder(_by_name(lock, 'vendor/pkg'), installed=False) == ('actual', False)


@pytest.mark.parametrize('path', ['../../modules/../etc', '../../modules/a/b', '/var/www/modules/x', '../modules/x',
                                  '../../modules/', '../../modules/X Y'])
def test_odd_install_paths_leave_the_folder_unknown(path):
    pkg = {'name': 'vendor/x', 'version': '1.0.0', 'type': 'prestashop-module', 'install_path': path,
           'installer_name': None}
    assert pm.module_folder(pkg, installed=True) == (None, False)


# --- config.xml (§9.2) -------------------------------------------------------------------------

CONFIG_XML = ('<?xml version="1.0" encoding="UTF-8" ?>\n<module>\n\t<name>facebookconversiontrackingplus</name>\n'
              '\t<displayName><![CDATA[Pixel Plus]]></displayName>\n\t<version><![CDATA[2.4.8]]></version>\n'
              f'\t<description><![CDATA[{CANARY}]]></description>\n\t<author><![CDATA[x]]></author>\n</module>\n')


def test_config_xml_version_for_its_own_module():
    assert pm.config_version(CONFIG_XML, 'facebookconversiontrackingplus') == '2.4.8'
    cdata_name = CONFIG_XML.replace('<name>facebookconversiontrackingplus</name>',
                                    '<name><![CDATA[facebookconversiontrackingplus]]></name>')
    assert pm.config_version(cdata_name, 'facebookconversiontrackingplus') == '2.4.8'


@pytest.mark.parametrize('text', [CONFIG_XML.replace('facebookconversiontrackingplus', 'another'),
                                  CONFIG_XML.replace('<version><![CDATA[2.4.8]]></version>', ''),
                                  CONFIG_XML.replace('2.4.8', 'two'), '<html>Not Found</html>',
                                  CONFIG_XML.replace('<module>', '<theme>')])
def test_config_xml_that_is_not_this_module_gives_nothing(text):
    assert pm.config_version(text, 'facebookconversiontrackingplus') is None


# --- Friends of Presta posts (§9.5) ---------------------------------------------------------------

def post(module='facebookconversiontrackingplus', impacted='<= 2.4.8 (2.4.9 fixed the vulnerability)',
         category='modules', authors=('TouchWeb.fr', '202 ecommerce.com', 'Friends-Of-Presta.org'),
         severity='high (7.5), GDPR violation', cve='CVE-2023-46352', title='Made-up title for a test'):
    lines = ['---', 'layout: post', f'title: "[{cve}] {title}"', f'categories: {category}', 'author:',
             *[f'- {a}' for a in authors], f'meta: "CVE,PrestaShop,{module}"', f'severity: "{severity}"', '---', '',
             'A made-up description.', '', '## Summary', '',
             f'* **CVE ID**: [{cve}](https://www.cve.org/CVERecord?id={cve})', '* **Published at**: 2023-10-31',
             '* **Platform**: PrestaShop', f'* **Product**: {module}', f'* **Impacted release**: {impacted}',
             '* **Product author**: someone', '']
    return '\n'.join(lines)


def test_a_post_is_read_into_its_facts():
    rec = pm.parse_post('2023-10-31-facebookconversiontrackingplus.md', post())
    assert rec['module'] == 'facebookconversiontrackingplus'
    assert rec['category'] == 'modules'
    assert rec['ranges'] == [('', None, '<=', '2.4.8')]
    assert rec['cve'] == 'CVE-2023-46352'
    assert rec['severity'] == 'high'
    assert rec['authors'] == ['TouchWeb.fr', '202 ecommerce.com', 'Friends-Of-Presta.org']
    assert rec['title'] == '[CVE-2023-46352] Made-up title for a test'
    assert rec['link'] == ('https://github.com/friends-of-presta/security-advisories/blob/main/_posts/'
                           '2023-10-31-facebookconversiontrackingplus.md')


def test_a_display_name_product_is_lowercased_not_guessed():
    assert pm.parse_post('x.md', post(module='SmartBlog'))['module'] == 'smartblog'
    assert pm.parse_post('x.md', post(module='NdkAdvancedCustomizationFields'))['module'] == \
        'ndkadvancedcustomizationfields'


def test_a_post_without_product_or_front_matter_is_not_a_record():
    assert pm.parse_post('x.md', post().replace('* **Product**: facebookconversiontrackingplus\n', '')) is None
    assert pm.parse_post('x.md', 'no front matter at all') is None


@pytest.mark.parametrize('text, expected', [
    ('< 4.0.2 ', [('', None, '<', '4.0.2')]),
    ('<4.0.6', [('', None, '<', '4.0.6')]),
    ('<= 5.0.8', [('', None, '<=', '5.0.8')]),
    ('>=1.1.0 and <1.2.0', [('>=', '1.1.0', '<', '1.2.0')]),
    ('>= 2.0.0 and <= 2.1.1', [('>=', '2.0.0', '<=', '2.1.1')]),
    ('> 3.1.3, <= 3.2.1 (3.2.2 fix the issue)', [('>', '3.1.3', '<=', '3.2.1')]),
    ('>= 5.2.1 & <= 6.0.0 (7.0.0 fixed the vulnerability)', [('>=', '5.2.1', '<=', '6.0.0')]),
    ('<= 4.1.6 (4.1.7 fixed the vulnerability)', [('', None, '<=', '4.1.6')]),
    ('All versions (at least 2.5.5)', 'all'),
    ('~< 1.7.6.0', None),
    ('>=1.6.0.10, 1.7.8.7', None),
    ('PS 1.5/1.6 : < 1.8.12 (fixed in version 1.8.12), PS 1.7 : < 2.0.3', None),
    ('3.6.0,3.6.1,3.6.2 (fixed in 3.8.2)', None),
    ('', None),
])
def test_impacted_release_grammar(text, expected):
    assert pm.parse_ranges(text) == expected


@pytest.mark.parametrize('ranges, version, expected', [
    ([('', None, '<=', '2.4.8')], '2.4.8', True), ([('', None, '<=', '2.4.8')], '2.4.9', False),
    ([('>=', '1.1.0', '<', '1.2.0')], '1.1.5', True), ([('>=', '1.1.0', '<', '1.2.0')], '1.0.9', False),
    ([('>', '3.1.3', '<=', '3.2.1')], '3.1.3', False), ('all', '9.9.9', True),
    ([('', None, '<=', '2.4.8')], 'dev-main', None), (None, '1.0.0', None),
])
def test_covers(ranges, version, expected):
    assert pm.covers(ranges, version) is expected


# --- the archive, read safely (§9.5) ---------------------------------------------------------------

def _tar(members, top='security-advisories-main'):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        info = tarfile.TarInfo(top)
        info.type = tarfile.DIRTYPE
        tar.addfile(info)
        for name, data, kind in members:
            info = tarfile.TarInfo(name if name.startswith(('/', '..')) else f'{top}/{name}')
            if kind == 'link':
                info.type = tarfile.SYMTYPE
                info.linkname = '/etc/passwd'
                tar.addfile(info)
                continue
            raw = data.encode()
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))
    return buf.getvalue()


def test_only_regular_posts_are_read():
    data = _tar([('_posts/2023-10-31-facebookconversiontrackingplus.md', post(), 'file'),
                 ('_posts/2021-08-24-smartblog.md', post(module='SmartBlog', impacted='< 4.0.6'), 'file'),
                 ('_posts/evil-link.md', '', 'link'),
                 ('../escape.md', post(module='escape'), 'file'),
                 ('/abs/_posts/abs.md', post(module='absolute'), 'file'),
                 ('_posts/huge.md', post(module='huge') + 'x' * (pm.MAX_POST + 1), 'file'),
                 ('README.md', post(module='readme'), 'file'),
                 ('_posts/LICENSE', 'Attribution-ShareAlike 4.0 International', 'file')])
    records = pm.parse_archive(data)
    assert sorted(r['module'] for r in records) == ['facebookconversiontrackingplus', 'smartblog']


def test_an_archive_over_its_limits_is_refused(monkeypatch):
    data = _tar([(f'_posts/p{i}.md', post(module=f'm{i}'), 'file') for i in range(5)])
    monkeypatch.setattr(pm, 'MAX_COMPRESSED', len(data) - 1)
    with pytest.raises(pm.Refused):
        pm.parse_archive(data)
    monkeypatch.setattr(pm, 'MAX_COMPRESSED', 2 * 1024 * 1024)
    monkeypatch.setattr(pm, 'MAX_DECOMPRESSED', 2000)
    with pytest.raises(pm.Refused):
        pm.parse_archive(data)
    monkeypatch.setattr(pm, 'MAX_DECOMPRESSED', 16 * 1024 * 1024)
    monkeypatch.setattr(pm, 'MAX_HEADERS', 3)
    with pytest.raises(pm.Refused):
        pm.parse_archive(data)


def test_a_broken_archive_is_refused():
    with pytest.raises(pm.Refused):
        pm.parse_archive(b'not a tar at all')


# --- the daily copy (§9.5: the PrestaShop copy's rules) ------------------------------------------

NOW = 1_800_000_000.0


class _Archive:
    def __init__(self, posts=None, *, fail=False):
        self.calls = 0
        self.fail = fail
        self.posts = posts if posts is not None else [
            ('_posts/2023-10-31-facebookconversiontrackingplus.md', post(), 'file'),
            ('_posts/2021-08-24-smartblog.md', post(module='SmartBlog', impacted='< 4.0.6'), 'file')]

    def get(self, url):
        self.calls += 1
        assert url == pm.FOP_ARCHIVE_URL
        if self.fail:
            return 503, b''
        return 200, _tar(self.posts)


@pytest.fixture
def archive(monkeypatch, tmp_path):
    monkeypatch.setattr(storage, 'DB_PATH', tmp_path / 'netaudit.db')
    fake = _Archive()
    monkeypatch.setattr(pm, '_get_archive', fake.get)
    return fake


def test_the_first_load_keeps_a_private_copy(archive):
    data = pm.fop_load(now=NOW)
    assert data['status'] == 'ok'
    assert {r['module'] for r in data['records']} == {'facebookconversiontrackingplus', 'smartblog'}
    assert stat.S_IMODE(os.stat(pm.fop_cache_path()).st_mode) == 0o600


def test_a_fresh_copy_is_used_without_asking(archive):
    pm.fop_load(now=NOW)
    pm.fop_load(now=NOW + 3600)
    assert archive.calls == 1


def test_a_failed_refresh_keeps_the_copy_up_to_a_week(archive):
    pm.fop_load(now=NOW)
    archive.fail = True
    stale = pm.fop_load(now=NOW + 2 * 86400)
    assert stale['status'] == 'stale' and stale['age_days'] == 2 and stale['records']
    assert pm.fop_load(now=NOW + 9 * 86400)['status'] == 'error'


def test_after_a_failure_the_next_try_waits(archive):
    archive.fail = True
    assert pm.fop_load(now=NOW)['status'] == 'error'
    pm.fop_load(now=NOW + 60)
    assert archive.calls == 1


def test_far_fewer_records_than_before_is_refused(archive):
    archive.posts = [(f'_posts/p{i}.md', post(module=f'm{i}'), 'file') for i in range(10)]
    pm.fop_load(now=NOW)
    archive.posts = archive.posts[:2]
    data = pm.fop_load(now=NOW + 2 * 86400)
    assert data['status'] == 'stale' and len(data['records']) == 10


def test_records_for_a_folder_only_from_module_advisories(archive):
    archive.posts = [('_posts/a.md', post(), 'file'),
                     ('_posts/b.md', post(module='PrestaShop', category='core'), 'file'),
                     ('_posts/c.md', post(module='ps_contactinfo', category='core'), 'file')]
    data = pm.fop_load(now=NOW)
    assert [r['module'] for r in pm.records_for('facebookconversiontrackingplus', data)] == \
        ['facebookconversiontrackingplus']
    assert pm.records_for('ps_contactinfo', data) == []        # a core advisory is not joined to a folder


def test_the_notice_names_the_licence_and_the_shortening():
    text = json.dumps(pm.FOP_NOTICE)
    assert 'CC BY-SA 4.0' in text and 'creativecommons.org/licenses/by-sa/4.0' in text
    assert 'shortened' in text and 'authors' in text


def test_slow_reading_is_refused(monkeypatch):
    data = _tar([('_posts/a.md', post(), 'file')])
    clock = iter([0.0, pm.MAX_SECONDS + 1, pm.MAX_SECONDS + 2, pm.MAX_SECONDS + 3])
    monkeypatch.setattr(pm, '_clock', lambda: next(clock, time.monotonic() + 999))
    with pytest.raises(pm.Refused):
        pm.parse_archive(data)


# --- PR 2 code review pass 1 (GPT/Codex C3, C4) -------------------------------------------------

def test_config_xml_must_be_one_whole_module_document():
    assert pm.config_version(CONFIG_XML.replace('</module>', ''), 'facebookconversiontrackingplus') is None
    big = CONFIG_XML.replace('</module>', '<x><![CDATA[' + 'y' * pm.MAX_POST + ']]></x></module>')
    assert pm.config_version(big, 'facebookconversiontrackingplus') is None


def test_commented_tags_are_not_read():
    commented = CONFIG_XML.replace('<version><![CDATA[2.4.8]]></version>',
                                   '<!-- <version>9.9.9</version> --><version><![CDATA[2.4.8]]></version>')
    assert pm.config_version(commented, 'facebookconversiontrackingplus') == '2.4.8'
    only_comment = CONFIG_XML.replace('<version><![CDATA[2.4.8]]></version>', '<!-- <version>9.9.9</version> -->')
    assert pm.config_version(only_comment, 'facebookconversiontrackingplus') is None


def _pax_tar(comment_size):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz', format=tarfile.PAX_FORMAT) as tar:
        raw = post().encode()
        info = tarfile.TarInfo('security-advisories-main/_posts/2023-10-31-facebookconversiontrackingplus.md')
        info.size = len(raw)
        info.pax_headers = {'comment': 'x' * comment_size}
        tar.addfile(info, io.BytesIO(raw))
    return buf.getvalue()


def test_extension_headers_count_in_the_decompressed_limit(monkeypatch):
    # C4: a PAX record is read by tarfile before the member it describes; it is charged all the same
    # tarfile pads an archive to 10 KB records: the limit sits above that, the big header beyond it
    monkeypatch.setattr(pm, 'MAX_DECOMPRESSED', 12 * 1024)
    assert len(pm.parse_archive(_pax_tar(100))) == 1                # control: a small extension header
    with pytest.raises(pm.Refused):
        pm.parse_archive(_pax_tar(16 * 1024))


def test_extension_headers_count_in_the_header_limit(monkeypatch):
    long_name = 'security-advisories-main/_posts/' + 'a' * 120 + '.md'
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz', format=tarfile.GNU_FORMAT) as tar:
        for i in range(2):
            raw = post(module=f'm{i}').encode()
            info = tarfile.TarInfo(long_name.replace('.md', f'{i}.md'))
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))
    data = buf.getvalue()
    monkeypatch.setattr(pm, 'MAX_HEADERS', 3)      # 2 members, but 2 GNU long-name headers too
    with pytest.raises(pm.Refused):
        pm.parse_archive(data)


# --- PR 2 code review pass 2 (GPT/Codex C3, C4 residuals) ----------------------------------------

@pytest.mark.parametrize('text', [
    '<module><name>example</name><description><![CDATA[<version>1.0.0</version>]]></description></module>',
    '<html><body><module><name>example</name><version>1.0.0</version></module></body></html>',
    '<!-- <module><name>example</name><version>1.0.0</version></module>',
    '<module><name>example</name><version>1.0.0</version><broken></module>',
    '<module><name>example</name><info><version>1.0.0</version></info></module>',
    ('<?xml version="1.0"?><!DOCTYPE module [<!ENTITY v "1.0.0">]><module><name>example</name>'
     '<version>&v;</version></module>'),
], ids=['version-in-cdata', 'html-wrapper', 'unclosed-comment', 'broken-tag', 'nested-version', 'doctype-entity'])
def test_only_a_real_module_root_with_direct_fields_gives_a_version(text):
    assert pm.config_version(text, 'example') is None


def test_a_real_module_root_still_gives_its_version():
    assert pm.config_version('<module><name>example</name><version><![CDATA[ 1.0.0 ]]></version></module>',
                             'example') == '1.0.0'
    assert pm.config_version('<?xml version="1.0" encoding="UTF-8" ?>\n<module>\n<name>example</name>\n'
                             '<description><![CDATA[a <b>bold</b> text]]></description>\n'
                             '<version>1.0.0</version>\n</module>\n', 'example') == '1.0.0'


def _pax_chain(count):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz', format=tarfile.PAX_FORMAT) as tar:
        for _ in range(count):
            buf_header = tarfile.TarInfo.create_pax_global_header({'comment': 'test'})
            tar.fileobj.write(buf_header)
        raw = post().encode()
        info = tarfile.TarInfo('security-advisories-main/_posts/a.md')
        info.size = len(raw)
        tar.addfile(info, io.BytesIO(raw))
    return buf.getvalue()


def test_a_long_chain_of_extension_headers_is_refused_not_an_exception():
    # C4: tarfile reads such a chain recursively; it is refused before that
    assert len(pm.parse_archive(_pax_chain(1))) == 1            # control: one global header, as GitHub sends
    with pytest.raises(pm.Refused):
        pm.parse_archive(_pax_chain(400))


def test_a_refused_chain_keeps_the_old_copy(archive, monkeypatch):
    pm.fop_load(now=NOW)
    monkeypatch.setattr(pm, '_get_archive', lambda url: (200, _pax_chain(400)))
    data = pm.fop_load(now=NOW + 2 * 86400)
    assert data['status'] == 'stale' and data['records']


# --- PR 2 pass 4 (USER «Разрешить pass 4»): C3 A and B --------------------------------------------

UTF16_DOC = ('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE module [<!ENTITY v "1.0.0">]>'
             '<module><name>example</name><version>&v;</version></module>')


@pytest.mark.parametrize('encoding', ['utf-16-le', 'utf-16-be'])
def test_a_utf16_body_with_a_dtd_gives_no_version(encoding):
    # C3 A: decoded by the real fetch, the text holds NULs that hid the DOCTYPE from the guard
    import httpx

    from netaudit_pkg import webprobe
    body = UTF16_DOC.encode(encoding)
    transport = httpx.MockTransport(lambda request: httpx.Response(
        200, headers={'Content-Type': 'application/xml'}, content=body))
    page = webprobe.fetch('https://shop.test/modules/example/config.xml', transport=transport)
    assert '\x00' in page.text
    assert pm.config_version(page.text, 'example') is None


@pytest.mark.parametrize('value', ['1' * 5000, '1.' + '2' * 39], ids=['5000-digits', '41-characters'])
def test_an_overlong_version_gives_nothing(value):
    # C3 B: the 40-character limit of a version, lost when ElementTree came in
    assert pm.config_version(f'<module><name>example</name><version>{value}</version></module>', 'example') is None


def test_a_version_of_forty_characters_is_still_read():
    value = '1.' + '2' * 38
    assert len(value) == 40
    assert pm.config_version(f'<module><name>example</name><version><![CDATA[{value}]]></version></module>',
                             'example') == value
