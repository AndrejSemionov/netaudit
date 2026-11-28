"""
Network audit on the CI stand (docs/research/network_audit.md §10, contract
N9): the ground truth for lan_audit. tests/e2e_lan/setup.sh builds one
segment with a fake MikroTik gateway, an old server, a host that answers ARP
only and a clean SSH host, and runs the audit there as an unprivileged user.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

DIR = os.environ.get('NETAUDIT_E2E_LAN_DIR')
pytestmark = pytest.mark.skipif(not DIR, reason='the network stand runs in CI (job e2e-lan)')

SCANNER, GW, LEGACY, QUIET, CLEAN = '172.30.10.10', '172.30.10.254', '172.30.10.20', '172.30.10.40', '172.30.10.50'
SEG_A, SEG_B, BUH = '172.30.10.0/24', '172.30.20.0/24', '172.30.20.20'


def _load(level: int) -> dict:
    return json.loads((Path(DIR) / f'level{level}.json').read_text())


@pytest.fixture(scope='module')
def one():
    return _load(1)


@pytest.fixture(scope='module')
def two():
    return _load(2)


@pytest.fixture(scope='module')
def ruled():
    """Level 1 again, with the access rules run_scan.py saves first
    (docs/research/network_access_policy.md §11)."""
    return _load('policy')


def ids(result) -> set[str]:
    return {f['id'] for f in result['findings'] if 'id' in f}


def device(result, ip):
    return next((d for d in result['devices'] if d['ip'] == ip), None)


def test_ran_unprivileged_on_the_stand_segment(one):
    assert one['_euid'] != 0
    assert one['scanned'] == '172.30.10.0/24'
    assert (one['vantage']['address'], one['vantage']['gateway']) == (SCANNER, GW)
    assert one['verdict'] == 'danger'


def test_router_is_identified_from_its_banners(one):
    r = one['router']
    assert (r['ip'], r['vendor'], r['os'], r['version'], r['version_source']) == \
        (GW, 'MikroTik', 'RouterOS', '6.49.7', 'ftp banner')
    assert {'RTR-SVC-001:telnet', 'RTR-SVC-001:ftp', 'RTR-SVC-001:winbox', 'RTR-SVC-001:btest'} <= ids(one)
    assert device(one, GW)['kind'] == 'router' and device(one, GW)['mac']


def test_old_server_findings(one):
    assert {f'NET-SMB-001:{LEGACY}', f'NET-SMB-002:{LEGACY}', f'NET-TEL-001:{LEGACY}',
            f'NET-FTP-001:{LEGACY}', f'NET-DB-001:{LEGACY}:6379'} <= ids(one)
    # level 2 was not run
    assert not {i for i in ids(one) if i.startswith(('NET-FTP-002', 'NET-DB-002', 'NET-SMB-003'))}


def test_a_host_that_drops_every_probe_is_found_by_arp(one):
    """Research §3.3: a connect() makes the kernel ARP first; the answer is in
    the neighbour table even when every TCP probe is dropped."""
    d = device(one, QUIET)
    assert d is not None, 'the firewalled host was not found'
    assert d['answered'] == 'neighbour' and d['mac'] and d['ports'] == []


def test_clean_host_has_no_findings(one):
    d = device(one, CLEAN)
    assert d is not None and [p['port'] for p in d['ports']] == [22]
    assert not [f for f in one['findings'] if f.get('device') == CLEAN]


def test_the_scanner_itself_is_not_judged(one):
    assert device(one, SCANNER)['kind'] == 'this_machine'
    assert not [f for f in one['findings'] if f.get('device') == SCANNER]


def test_level2_finds_anonymous_access_and_no_false_ms17_010(two):
    assert {f'NET-FTP-002:{LEGACY}', f'NET-DB-002:{LEGACY}:6379'} <= ids(two)
    assert f'NET-SMB-003:{LEGACY}' not in ids(two)          # Samba is not affected by MS17-010
    assert 'level2' not in two['limits']


def _q(cidr):
    from urllib.parse import quote
    return quote(cidr, safe='')


def test_segment_b_is_found_through_the_router(one):
    """PR 2 (research §13): the probe through the gateway finds segment B, its
    sweep finds the accounting server, and its SMB answering from segment A
    is an isolation finding."""
    segments = {s['cidr']: s for s in one['segments']}
    assert segments[SEG_A]['own'] is True and SEG_B in segments
    assert BUH in segments[SEG_B]['devices']
    assert device(one, BUH)['segment'] == SEG_B and device(one, BUH)['mac'] is None   # behind the router: no MAC
    assert f'NET-SEG-001:{_q(SEG_A)}:{_q(SEG_B)}:445' in ids(one)
    assert 'NET-SEG-002' not in ids(one)
    item = next(c for c in one['checked'] if c['item'] == 'subnets')
    assert item['status'] == 'ok'
    assert 'traceroute' in one['limits'] and 'other_subnets' not in one['limits']


def test_the_device_rules_apply_in_segment_b_too(one):
    assert {f'NET-SMB-001:{BUH}', f'NET-DB-001:{BUH}:6379'} <= ids(one)


def test_the_gateway_there_is_judged_as_a_device(one):
    """Review #66 R1: 172.30.20.254 answered the probe - the stand's router,
    seen from A, but the address alone cannot prove it: its FTP is reported."""
    gw_b = '172.30.20.254'
    assert device(one, gw_b)['kind'] != 'router' and device(one, gw_b)['segment'] == SEG_B
    assert f'NET-FTP-001:{gw_b}' in ids(one)


# ---------------------------------------------------------------------------
# access policy PR A (docs/research/network_access_policy.md §11)
# ---------------------------------------------------------------------------

def test_a_forbidden_path_is_a_violation_on_the_stand(ruled):
    assert f'NET-POL-001:{SCANNER}:{BUH}:445' in ids(ruled)
    assert f'NET-SEG-001:{_q(SEG_A)}:{_q(SEG_B)}:445' not in ids(ruled)       # judged by the rule instead
    assert next(c for c in ruled['checked'] if c['item'] == 'access_policy')['status'] == 'problem'


def test_an_allowed_path_is_not_reported_on_the_stand(ruled):
    path = next(p for p in ruled['policy']['paths'] if p['destination'] == BUH and p['port'] == 6379)
    assert path['decision'] == 'allow' and path['rules'] == ['r2']
    assert f'NET-SEG-001:{_q(SEG_A)}:{_q(SEG_B)}:6379' not in ids(ruled)
    assert f'NET-DB-001:{BUH}:6379' in ids(ruled)                            # the device finding stays


def test_a_rule_port_outside_the_list_is_probed_on_the_stand(ruled):
    probe = device(ruled, BUH)['probe']
    assert probe['complete'] is True and 9999 in probe['ports'] and 9999 in probe['closed']
    assert f'NET-POL-001:{SCANNER}:{BUH}:9999' not in ids(ruled)


def test_the_violation_on_the_stand_comes_with_routeros_lines(ruled):
    """PR B (docs/research/network_access_policy.md §5): the stand's gateway
    is identified as MikroTik by its banners, so the guide gives exact lines;
    the allowed admin path (tcp/6379) is a rule for this destination."""
    f = next(x for x in ruled['findings'] if x.get('id') == f'NET-POL-001:{SCANNER}:{BUH}:445')
    guide = f['guidance']
    assert guide['where'] == 'router' and guide['platform'] == 'routeros' and guide['router'] == GW
    assert guide['commands'][-1] == (f'/ip firewall filter add chain=forward src-address={SEG_A} dst-address={BUH} '
                                     f'protocol=tcp dst-port=445 action=drop comment="{guide["tag"]}"')
    assert guide['keep_unknown'] is False
    assert guide['undo'][-1] == f'/ip firewall filter remove [find where comment="{guide["tag"]}"]'


# ---------------------------------------------------------------------------
# access policy PR C: the retest after a change on the stand's gateway
# (docs/research/network_access_policy.md §6, §11)
# ---------------------------------------------------------------------------

def _report(name: str) -> dict:
    result = _load(name)
    return {'timestamp': result['_timestamp'], 'results': {'lan_audit': result}}


def _retest(*names: str) -> dict:
    from netaudit_pkg import lan_retest
    out = lan_retest.retest([_report(n) for n in names], 'CI stand')
    place = next(p for p in out['places'] if p['address'] == SCANNER)
    assert place['comparable'] is True, place['reason']
    return {i['id']: i for i in place['items']}


def test_smb_blocked_on_the_gateway_is_closed_on_the_stand():
    """setup.sh drops SMB to the accounting server on the gateway, then runs
    the audit with the rules again: 445 is silent while Redis answers in the
    same run, so the violation is closed (§6.3 a), and SMBv1 is only not
    reachable from here - the server itself is not fixed."""
    items = _retest('policy', 'retest1')
    path = items[f'NET-POL-001:{SCANNER}:{BUH}:445']
    assert path['state'] == 'closed'
    assert path['evidence'][0]['how'] == 'other_port_open'
    smb = items[f'NET-SMB-001:{BUH}']
    assert smb['state'] == 'not_reachable_from_here' and smb['software'] == 'unknown'
    assert items[f'NET-DB-001:{BUH}:6379']['state'] == 'still_present'


def test_a_server_blocked_entirely_is_not_verified_on_the_stand():
    """Then everything to the server is dropped: it does not answer at all,
    which an audit cannot tell from a server switched off (review R1)."""
    items = _retest('retest1', 'retest2')
    redis = items[f'NET-DB-001:{BUH}:6379']
    assert redis['state'] == 'not_verified' and redis['reason'] == 'no_answer'
    assert redis['context'] is None
