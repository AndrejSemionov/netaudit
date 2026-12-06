"""
The PrestaShop tab (docs/research/prestashop_audit.md §5, contract PS1): a
site address field and a check button, run through the existing
/api/stream/start, and a result view of its own, like the Laravel tab.
Static checks of web/static: the suite has no JS engine (as
test_web_laravel_tab.py).
"""

from __future__ import annotations

import re

from tests.test_web_frontend_escaping import HTML_WRITERS, _functions, _script
from tests.test_web_wordpress_tab import INDEX, _lang_block

# every checked item prestashop_external can report (tests/test_prestashop_external.py)
ITEMS = ('https', 'http_redirect', 'certificate', 'hsts', 'nosniff', 'framing', 'cookie', 'core_version',
         'vulns', 'vuln_gaps', 'core_patch', 'installer', 'admin_folder', 'config_files', 'project_files',
         'changelog', 'logs', 'git_config', 'php_errors')
VERDICTS = ('ok', 'warn', 'danger', 'incomplete', 'not_prestashop', 'unreachable', 'blocked')


def test_tab_button_and_page():
    assert re.search(r'<button class="tab-btn" data-tab="prestashop" onclick="switchTab\(\'prestashop\'\)" '
                     r'data-i18n="tab.prestashop">PrestaShop</button>', INDEX)
    nav = INDEX[INDEX.index('<nav class="tabs-nav">'):INDEX.index('</nav>')]
    assert nav.index('data-tab="laravel"') < nav.index('data-tab="prestashop"') < nav.index('data-tab="lan"')
    page = INDEX[INDEX.index('id="tab-prestashop"'):]
    assert re.search(r'<input[^>]+id="psUrl"', page)
    assert 'onclick="runPrestaShopCheck()"' in page
    assert 'id="psResult"' in page


def test_labels_in_both_languages():
    for lang in ('ru', 'en'):
        block = _lang_block(lang)
        assert "'tab.prestashop': 'PrestaShop'" in block, lang
        assert "'cat.prestashop': 'PrestaShop'" in block, lang
        keys = ['ps.title', 'ps.hint', 'ps.address', 'ps.check', 'ps.empty', 'ps.running', 'ps.version_hidden',
                'ps.version_source', 'ps.newer_patch', 'ps.vuln_source', 'ps.vuln_record', 'ps.detected_by']
        keys += [f'ps.verdict.{v}' for v in VERDICTS] + [f'ps.item.{i}' for i in ITEMS]
        for key in keys:
            assert f"'{key}':" in block, (lang, key)


def test_check_list_names_the_prestashop_category():
    assert "prestashop: t('cat.prestashop')" in _functions(_script())['renderCheckList']


def test_check_runs_through_the_existing_stream_api():
    body = _functions(_script())['runPrestaShopCheck']
    assert "fetch('/api/stream/start'" in body
    assert "id: 'prestashop_external'" in body
    assert "new EventSource('/api/stream/' + " in body
    assert "'https://' + " in body
    assert 'out.innerHTML = renderPrestaShop(result);' in body
    assert HTML_WRITERS.get('runPrestaShopCheck') == 'escapes'


def test_result_view_escapes_once_and_is_shared_with_the_audit_tab():
    functions = _functions(_script())
    assert re.search(r'^\s*r = escDeep\(r\);\s*return prestaShopHtml\(r\);',
                     functions['renderPrestaShop'].split('{', 1)[1], re.MULTILINE)
    view = functions['prestaShopHtml']
    for part in ('r.verdict', 'r.checked', 'r.findings', 'r.core', 'r.vuln_data', 'r.score'):
        assert part in view, part
    assert "if (id === 'prestashop_external') return { html: prestaShopHtml(r) };" in functions['renderResult']


def test_score_colour_follows_the_value_like_wordpress():
    view = _functions(_script())['prestaShopHtml']
    assert "const grade = value >= 80 ? 'good' : value >= 50 ? 'medium' : 'bad';" in view
    assert "const scoreClass = { good: 'ok', medium: 'warn', bad: 'bad' }[grade];" in view


def test_advisory_link_and_data_notices():
    view = _functions(_script())['prestaShopHtml']
    assert 'href="${f.link}"' in view and 'rel="noopener noreferrer"' in view
    for part in ('.notices', '.license_url', '.license'):
        assert part in view, part


def test_the_check_reads_in_russian():
    from tests.test_i18n_checks_ru import _entry
    entry = _entry('prestashop_external')
    assert entry and "label: { ru: 'Проверка PrestaShop (без доступа)' }" in entry


# --- PR 2: modules and libraries (research §9.7) ------------------------------------------------

PR2_ITEMS = ('modules', 'module_vulns', 'module_gaps', 'libraries', 'library_gaps')


def test_module_and_library_items_in_both_languages():
    for lang in ('ru', 'en'):
        block = _lang_block(lang)
        keys = [f'ps.item.{i}' for i in PR2_ITEMS]
        keys += ['ps.modules', 'ps.col.module', 'ps.col.version', 'ps.col.source', 'ps.col.advisories',
                 'ps.modules_note']
        for key in keys:
            assert f"'{key}':" in block, (lang, key)


def test_the_view_has_a_modules_table_from_the_escaped_copy():
    functions = _functions(_script())
    view = functions['prestaShopHtml']
    for part in ('r.modules', 'm.folder', 'm.version', 'm.source', 'm.advisories'):
        assert part in view, part
    # the table is built inside prestaShopHtml, which renderPrestaShop feeds with escDeep(r)
    assert re.search(r'^\s*r = escDeep\(r\);\s*return prestaShopHtml\(r\);',
                     functions['renderPrestaShop'].split('{', 1)[1], re.MULTILINE)
