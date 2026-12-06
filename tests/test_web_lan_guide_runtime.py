"""
A finding's advice and manual guide as the Network audit tab renders them
(review PR B, B2): the page's own lanFindingHtml()/lanGuideHtml() and the
real texts of web/static/i18n.js, run on a finding the audit built for a
router it could not identify. Nothing on the page may give that router a
RouterOS line. And (§5.1) the generic advice of the router, flat-network and
SMB findings gives no line of one platform for any device. Needs a JS
engine - node, on the CI runners - and is skipped without one.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess  # nosec B404 - runs node on a script built here, never on input
from pathlib import Path

import pytest

from netaudit_pkg import lan
from netaudit_pkg.findings import subject_id
from tests.test_lan_audit import (
    PRINTER,
    SELF,
    SIGNING_OPTIONAL,
    SMB_V1,
    VANTAGE,
    build,
    host,
    nmap_xml,
    port,
    script,
)
from tests.test_lan_segments import BUH, BUH_GW, BUH_PC, OWN, SEARCH, build2
from tests.test_web_lan_tab import DEVICE_LINES, GENERIC_FIXES, fix_text
from tests.test_web_wordpress_tab import _lang_block

NODE = shutil.which('node')
pytestmark = pytest.mark.skipif(not NODE, reason='no JS engine here (node runs this on the CI runners)')

STATIC = Path(__file__).resolve().parents[1] / 'web' / 'static'


def _function(js: str, name: str) -> str:
    start = js.index(f'function {name}(')
    return js[start:js.index('\n}\n', start) + 2]


def _render(finding: dict, lang: str) -> str:
    return _render_all([finding], lang)[0]


def _render_all(findings: list[dict], lang: str) -> list[str]:
    i18n = (STATIC / 'i18n.js').read_text(encoding='utf-8')
    texts = i18n[i18n.index('const I18N = {'):i18n.index('\n};\n', i18n.index('const I18N = {')) + 3]
    page = (STATIC / 'index.html').read_text(encoding='utf-8')
    code = '\n'.join(_function(page, n) for n in ('esc', 'escDeep', 'lanControl', 'lanText', 'lanFindingHtml',
                                                    'lanGuideHtml'))
    script = (f"{texts}\nlet CURRENT_LANG = {json.dumps(lang)};\n{_function(i18n, 't')}\n"
              "const WP_SEVERITY_PILL = { critical: 'bad', high: 'bad', medium: 'warn', low: 'warn' };\n"
              f"{code}\nconsole.log(JSON.stringify(escDeep({json.dumps(findings)}).map(lanFindingHtml)));")
    # the script on stdin: one argument holding it would pass the OS limit (review PR 2 C5)
    proc = subprocess.run([NODE, '-'], input=script, capture_output=True, text=True, timeout=60,
                          check=False)  # nosec B603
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


# §5.1: three SMB servers, a router that is not identified or not a MikroTik
SAMBA, WINDOWS_PC, UNKNOWN_SMB = '192.168.88.20', '192.168.88.21', '192.168.88.40'
UPNP = {'unknown': '\n  192.168.88.1\n      Linux/3.14 UPnP/1.0 miniupnpd/2.1\n'
                   '      Location: http://192.168.88.1:1900/rootDesc.xml\n',
        'not MikroTik': '\n  192.168.88.1\n      Linux/3.14 UPnP/1.0 miniupnpd/2.1\n'
                        '      Manufacturer: TP-Link\n      Model Name: Archer C6\n'}
VENDORS = {'unknown': {}, 'not MikroTik': {'4c:5e:0c': 'TP-LINK TECHNOLOGIES CO.,LTD.'}}


def _smb(ip: str, **over) -> str:
    return host(ip, port(445, 'microsoft-ds', **over), hostscripts=SMB_V1 + SIGNING_OPTIONAL)


def _audit(router: str) -> dict:
    gw = host('192.168.88.1', port(23, 'telnet', product='BusyBox telnetd') + port(80, 'http', product='lighttpd'))
    ports = nmap_xml(gw, SELF, _smb(SAMBA, product='Samba smbd'), _smb(WINDOWS_PC, product='Microsoft Windows SMB'),
                     PRINTER, _smb(UNKNOWN_SMB, method='table', conf=3))
    return build(run_at='2026-11-29T10:00:00+00:00', ports=lan.parse_nmap_xml(ports), vendors=VENDORS[router],
                 broadcast=lan.parse_nmap_xml(nmap_xml(prescripts=script('broadcast-upnp-info', UPNP[router]))),
                 subnet_search={**SEARCH, 'found': []}, remote_discovery=lan.parse_nmap_xml(nmap_xml()), labels={},
                 dcs=None)


def _no_device_line(html: str, where) -> None:
    for line in DEVICE_LINES:
        assert line not in html, (where, line)


@pytest.mark.parametrize('lang', ['ru', 'en'])
@pytest.mark.parametrize('router', ['unknown', 'not MikroTik'])
def test_the_generic_advice_gives_no_line_of_one_platform_on_the_page(router, lang):
    res = _audit(router)
    assert res['router']['os'] is None and (res['router']['vendor'] is None) == (router == 'unknown')
    shown = [f for f in res['findings'] if (f.get('id') or '').split(':')[0] in GENERIC_FIXES]
    assert {'NET-SEG-002', 'RTR-SVC-001:telnet', 'RTR-UPNP-001'} <= {f['id'] for f in shown}
    assert {f'{c}:{ip}' for c in ('NET-SMB-001', 'NET-SMB-002')
            for ip in (SAMBA, WINDOWS_PC, UNKNOWN_SMB)} <= {f['id'] for f in shown}
    for finding, html in zip(shown, _render_all(shown, lang), strict=True):
        assert fix_text(finding['id'].split(':')[0], lang) in html, (lang, finding['id'])   # the advice is shown
        _no_device_line(html, (router, lang, finding['id']))


@pytest.mark.parametrize('lang', ['ru', 'en'])
def test_an_old_saved_finding_without_a_guide_gets_no_line_of_one_platform(lang):
    flat = next(f for f in _audit('unknown')['findings'] if f.get('id') == 'NET-SEG-002')
    old = {k: v for k, v in flat.items() if k != 'guidance'}                # saved before PR B
    html = _render(old, lang)
    assert fix_text('NET-SEG-002', lang) in html and 'lan-guide' not in html
    _no_device_line(html, lang)


@pytest.mark.parametrize('lang', ['ru', 'en'])
def test_an_identified_mikrotik_still_gets_its_routeros_lines_and_the_manual_note(lang):
    finding = next(f for f in build2(run_at='2026-11-29T10:00:00+00:00')['findings']
                   if f.get('id') == subject_id('NET-SEG-001', OWN, BUH, 445))
    assert finding['guidance']['platform'] == 'routeros'
    html = _render(finding, lang)
    manual = re.search(r"'lan\.guide\.manual': '([^']*)'", _lang_block(lang)).group(1)
    assert '/ip firewall filter add chain=forward' in html and manual in html
