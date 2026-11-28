"""
A finding's advice and manual guide as the Network audit tab renders them
(review PR B, B2): the page's own lanFindingHtml()/lanGuideHtml() and the
real texts of web/static/i18n.js, run on a finding the audit built for a
router it could not identify. Nothing on the page may give that router a
RouterOS line. Needs a JS engine - node, on the CI runners - and is skipped
without one.
"""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404 - runs node on a script built here, never on input
from pathlib import Path

import pytest

from netaudit_pkg import lan
from netaudit_pkg.findings import subject_id
from tests.test_lan_audit import VANTAGE, host, nmap_xml, port
from tests.test_lan_segments import BUH, BUH_GW, BUH_PC, OWN, build2

NODE = shutil.which('node')
pytestmark = pytest.mark.skipif(not NODE, reason='no JS engine here (node runs this on the CI runners)')

STATIC = Path(__file__).resolve().parents[1] / 'web' / 'static'


def _function(js: str, name: str) -> str:
    start = js.index(f'function {name}(')
    return js[start:js.index('\n}\n', start) + 2]


def _render(finding: dict, lang: str) -> str:
    i18n = (STATIC / 'i18n.js').read_text(encoding='utf-8')
    texts = i18n[i18n.index('const I18N = {'):i18n.index('\n};\n', i18n.index('const I18N = {')) + 3]
    page = (STATIC / 'index.html').read_text(encoding='utf-8')
    code = '\n'.join(_function(page, n) for n in ('esc', 'escDeep', 'lanControl', 'lanText', 'lanFindingHtml',
                                                    'lanGuideHtml'))
    script = (f"{texts}\nlet CURRENT_LANG = {json.dumps(lang)};\n{_function(i18n, 't')}\n"
              "const WP_SEVERITY_PILL = { critical: 'bad', high: 'bad', medium: 'warn', low: 'warn' };\n"
              f"{code}\nconsole.log(JSON.stringify(lanFindingHtml(escDeep({json.dumps(finding)}))));")
    proc = subprocess.run([NODE, '-e', script], capture_output=True, text=True, timeout=60, check=False)  # nosec B603
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize('lang', ['ru', 'en'])
def test_an_unidentified_router_gets_no_routeros_line_anywhere_on_the_page(lang):
    unknown_gw = host('192.168.88.1', port(80, 'http', product='lighttpd'))
    res = build2(run_at='2026-11-28T10:00:00+00:00', vantage={**VANTAGE, 'gateway_mac': '00:00:00:11:22:33'},
                 ports=lan.parse_nmap_xml(nmap_xml(unknown_gw, BUH_PC, BUH_GW)),
                 broadcast=lan.parse_nmap_xml(nmap_xml()),
                 neighbours={'192.168.88.1': {'mac': '00:00:00:11:22:33', 'state': 'REACHABLE'}})
    finding = next(f for f in res['findings'] if f.get('id') == subject_id('NET-SEG-001', OWN, BUH, 445))
    assert finding['guidance']['platform'] is None
    html = _render(finding, lang)
    assert 'lan-guide' in html                                   # the guide is there, as a checklist
    for word in ('/ip ', 'firewall filter', 'chain=', 'action=drop'):
        assert word not in html, (lang, word)
