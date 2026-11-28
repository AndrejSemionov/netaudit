"""
Network access policy PR C (docs/research/network_access_policy.md §6,
contract P5): the retest after manual changes. The newest audit from each
place is compared with the previous comparable audit from the same place:
closed only with proof from the same new probe, audits from other places
only as context, the access rules' effective decision under both saved rule
sets, and the exposure kept apart from the software being fixed. Reads saved
reports only. No network: the audits are built from synthetic nmap XML.
"""

from __future__ import annotations

import copy
import inspect
import json
from argparse import Namespace

import pytest
from fastapi.testclient import TestClient

import netaudit
from netaudit_pkg import lan, lan_retest, storage
from netaudit_pkg.findings import subject_id
from tests.test_lan_audit import GATEWAY as GATEWAY_XML
from tests.test_lan_audit import (
    LEGACY,
    SIGNING_OPTIONAL,
    SMB_V2_ONLY,
    build,
    device,
    host,
    nmap_xml,
    port,
    script,
)
from tests.test_lan_policy import FORBID_GUESTS, ME, R, pol, policy
from tests.test_lan_segments import BUH, BUH_GW, OWN, SEARCH, SRV, _result_from, build2

CLIENT = 'Example Ltd'
T0, T1 = '2026-11-28 10:00:00', '2026-11-28 12:00:00'
PC = '192.168.30.5'

SMB = port(445, 'microsoft-ds', product='Microsoft Windows SMB')
RDP = port(3389, 'ms-wbt-server', product='Microsoft Terminal Services')
HTTP = port(80, 'http', product='Microsoft IIS')


def refused(number: int) -> str:
    return (f'<port protocol="tcp" portid="{number}"><state state="closed" reason="conn-refused" reason_ttl="0"/>'
            '</port>')


def pc(*ports: str, timedout: bool = False) -> str:
    return host(PC, ''.join(ports), names=('BUH-PC3.office.example',), timedout=timedout)


def guest(buh: str | None = None, *rules, ports_error: str | None = None, **over) -> dict:
    """The audit from the guest place (192.168.88.10): BUH-PC answering
    with `buh`, or not at all when it is None."""
    hosts = [GATEWAY_XML, BUH_GW, host('192.168.40.254')] + ([buh] if buh else [])
    ports = lan.parse_nmap_xml(nmap_xml(*hosts))
    if ports_error:
        ports['error'] = ports_error
    remote = [host('192.168.30.1'), host('192.168.40.254')] + ([host(PC)] if buh else [])
    kwargs = {'ports': ports, 'remote_discovery': lan.parse_nmap_xml(nmap_xml(*remote))}
    if rules:
        kwargs['policy'] = policy(*rules)
    kwargs.update(over)
    return build2(**kwargs)


BEFORE = pc(SMB, RDP, HTTP)


def rep(stamp: str, result: dict) -> dict:
    return {'timestamp': stamp, 'results': {'lan_audit': result}}


def compare(before: dict, now: dict, *others) -> dict:
    """The guest place's comparison; `others` are (timestamp, result) from elsewhere."""
    reports = [rep(T0, before), rep(T1, now)] + [rep(stamp, r) for stamp, r in others]
    return lan_retest.retest(reports, CLIENT)


def here(out: dict) -> dict:
    return next(p for p in out['places'] if p['subnet'] == OWN and p['address'] == ME)


def row(out: dict, fid: str) -> dict:
    return next(i for i in here(out)['items'] if i['id'] == fid)


def admin():
    """An audit from the accounting desk (192.168.30.9), where BUH-PC answers."""
    return _result_from(BUH, '192.168.30.9')


# ---------------------------------------------------------------------------
# §6.3: what proves that an exposure is closed
# ---------------------------------------------------------------------------

def test_a_port_that_went_silent_while_another_port_answered_is_closed():
    """§11 #17: the probe from here was complete, 445 did not answer and 3389
    completed a connection in the same run: BUH-PC was up and reachable."""
    out = compare(guest(BEFORE, FORBID_GUESTS), guest(pc(RDP, HTTP), FORBID_GUESTS))
    place = here(out)
    assert place['comparable'] is True and place['reason'] is None
    assert (place['before']['timestamp'], place['now']['timestamp']) == (T0, T1)
    item = row(out, pol(445))
    assert item['state'] == 'closed' and item['kind'] == 'path'
    assert item['before'] is True and item['now'] is False
    assert item['evidence'] == [{'device': PC, 'port': 445, 'proven': True, 'how': 'other_port_open',
                                 'other_port': 80, 'reason': None, 'context': None}]
    assert row(out, pol(3389))['state'] == 'still_present'


def test_a_port_that_now_refuses_the_connection_is_closed():
    """§11 #18: 445 itself answered with a reset (conn-refused)."""
    out = compare(guest(BEFORE, FORBID_GUESTS), guest(pc(refused(445)), FORBID_GUESTS))
    item = row(out, pol(445))
    assert item['state'] == 'closed'
    assert item['evidence'][0]['how'] == 'refused'


def test_a_reset_on_another_port_proves_nothing():
    """§11 #18a: a router may send resets on BUH-PC's behalf - a reset on
    3389 does not show that BUH-PC is up."""
    out = compare(guest(BEFORE, FORBID_GUESTS), guest(pc(refused(3389)), FORBID_GUESTS))
    assert row(out, pol(3389))['state'] == 'closed'
    item = row(out, pol(445))
    assert item['state'] == 'not_verified' and item['reason'] == 'no_open_port'


def test_a_device_that_did_not_answer_at_all_is_not_verified():
    """§11 #19: switched off or blocked entirely - the audit cannot tell."""
    out = compare(guest(BEFORE, FORBID_GUESTS), guest(None, FORBID_GUESTS))
    for number in (80, 445, 3389):
        item = row(out, pol(number))
        assert item['state'] == 'not_verified' and item['reason'] == 'no_answer' and item['context'] is None


# ---------------------------------------------------------------------------
# audits from other places: context, never proof (review R1)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('stamps', [
    ('2026-11-27 12:00:00',),                          # #20: the admin saw it yesterday, today it is off
    ('2026-11-28 12:10:00',),                          # #20a: switched on after the probe from here
    ('2026-11-28 11:45:00',),                          # #21: only before
    ('2026-11-28 11:20:00', '2026-11-28 12:10:00'),    # #21: before is outside 30 minutes
    ('2026-11-28 11:45:00', '2026-11-28 12:40:00'),    # #21: after is outside 30 minutes
])
def test_an_audit_from_another_place_is_never_proof(stamps):
    out = compare(guest(BEFORE, FORBID_GUESTS), guest(None, FORBID_GUESTS), *[(s, admin()) for s in stamps])
    item = row(out, pol(445))
    assert item['state'] == 'not_verified' and item['reason'] == 'no_answer' and item['context'] is None


def test_answers_from_another_place_right_before_and_after_say_probably_blocked():
    """§11 #20b: the admin desk saw BUH-PC answer within 30 minutes before and
    after the silent probe from here - "probably blocked", still not_verified."""
    now = guest(None, FORBID_GUESTS)
    kept = copy.deepcopy(now)
    out = compare(guest(BEFORE, FORBID_GUESTS), now, ('2026-11-28 11:45:00', admin()),
                  ('2026-11-28 12:10:00', admin()))
    item = row(out, pol(445))
    assert item['state'] == 'not_verified' and item['reason'] == 'no_answer'
    assert item['context']['before']['timestamp'] == '2026-11-28 11:45:00'
    assert item['context']['after']['timestamp'] == '2026-11-28 12:10:00'
    assert item['context']['before']['address'] == '192.168.30.9'
    assert now == kept                         # the audit itself, its verdict and score, are untouched


def test_a_place_where_the_device_did_not_answer_is_no_context():
    elsewhere = admin()
    elsewhere['devices'] = [d for d in elsewhere['devices'] if d['ip'] != PC]
    out = compare(guest(BEFORE, FORBID_GUESTS), guest(None, FORBID_GUESTS),
                  ('2026-11-28 11:45:00', elsewhere), ('2026-11-28 12:10:00', elsewhere))
    assert row(out, pol(445))['context'] is None


# ---------------------------------------------------------------------------
# an incomplete probe is never proof (§11 #22, #26)
# ---------------------------------------------------------------------------

def test_a_timed_out_probe_is_not_verified():
    out = compare(guest(BEFORE, FORBID_GUESTS), guest(pc(RDP, HTTP, timedout=True), FORBID_GUESTS))
    item = row(out, pol(445))
    assert item['state'] == 'not_verified' and item['reason'] == 'timeout'


def test_an_nmap_error_is_not_verified():
    out = compare(guest(BEFORE, FORBID_GUESTS),
                  guest(pc(RDP, HTTP), FORBID_GUESTS, ports_error='nmap exited with code 1'))
    item = row(out, pol(445))
    assert item['state'] == 'not_verified' and item['reason'] == 'nmap_error'


def test_a_port_not_probed_this_time_is_not_verified():
    rule = R('r1', OWN, PC, 'tcp/9999', 'forbid')
    before = guest(pc(RDP, port(9999, 'abyss')), rule, extra={'ports': [9999], 'cut': [], 'error': None})
    now = guest(pc(RDP), rule, extra={'ports': [], 'cut': [9999], 'error': None})
    out = compare(before, now)
    item = row(out, pol(9999))
    assert item['state'] == 'not_verified' and item['reason'] == 'port_not_probed'


def test_a_segment_not_scanned_this_time_is_not_verified():
    now = guest(None, FORBID_GUESTS, subnet_search={**SEARCH, 'cut': [BUH]},
                ports=lan.parse_nmap_xml(nmap_xml(GATEWAY_XML, host('192.168.40.254'))),
                remote_discovery=lan.parse_nmap_xml(nmap_xml(host('192.168.40.254'))))
    item = row(compare(guest(BEFORE, FORBID_GUESTS), now), pol(445))
    assert item['state'] == 'not_verified' and item['reason'] == 'segment_not_scanned'


def test_an_older_report_without_probe_detail_is_not_verified():
    now = guest(pc(RDP, HTTP), FORBID_GUESTS)
    for d in now['devices']:
        d.pop('probe')
    item = row(compare(guest(BEFORE, FORBID_GUESTS), now), pol(445))
    assert item['state'] == 'not_verified' and item['reason'] == 'old_report'


def test_the_probe_says_why_it_is_incomplete():
    assert device(guest(BEFORE), PC)['probe']['why'] is None
    assert device(guest(pc(SMB, timedout=True)), PC)['probe']['why'] == 'timeout'
    assert device(guest(BEFORE, ports_error='nmap exited with code 1'), PC)['probe']['why'] == 'nmap_error'
    assert device(guest(BEFORE), '192.168.88.20')['probe']['why'] == 'not_scanned'


# ---------------------------------------------------------------------------
# §6.1: comparable audits only
# ---------------------------------------------------------------------------

def _moved(result: dict, **vantage) -> dict:
    out = copy.deepcopy(result)
    out['vantage'].update(vantage)
    return out


def test_another_address_in_the_same_subnet_is_not_comparable():
    """§11 #23: a firewall may treat the new address differently."""
    out = compare(guest(BEFORE, FORBID_GUESTS), _moved(guest(pc(RDP), FORBID_GUESTS), address='192.168.88.11'))
    place = next(p for p in out['places'] if p['address'] == '192.168.88.11')
    assert place['comparable'] is False and place['reason'] == 'address' and place['items'] == []
    assert place['before']['timestamp'] == T0


@pytest.mark.parametrize('change, reason', [({'level': 2}, 'level'), ({'scanned': '192.168.88.0/25'}, 'range')])
def test_another_level_or_range_is_not_comparable(change, reason):
    now = {**guest(pc(RDP), FORBID_GUESTS), **change}
    place = here(compare(guest(BEFORE, FORBID_GUESTS), now))
    assert place['comparable'] is False and place['reason'] == reason


def test_the_first_audit_from_a_place_has_nothing_to_compare():
    out = lan_retest.retest([rep(T0, guest(BEFORE, FORBID_GUESTS))], CLIENT)
    place = here(out)
    assert place['comparable'] is False and place['reason'] == 'no_previous' and place['before'] is None


def test_the_previous_comparable_audit_is_found_past_another_level():
    level2 = {**guest(pc(RDP), FORBID_GUESTS), 'level': 2}
    out = lan_retest.retest([rep(T0, guest(BEFORE, FORBID_GUESTS)), rep('2026-11-28 11:00:00', level2),
                             rep(T1, guest(pc(RDP, HTTP), FORBID_GUESTS))], CLIENT)
    place = here(out)
    assert place['comparable'] is True and place['before']['timestamp'] == T0
    assert row(out, pol(445))['state'] == 'closed'


def test_every_place_is_compared_and_the_newest_comes_first():
    out = lan_retest.retest([rep(T0, guest(BEFORE)), rep('2026-11-28 10:30:00', admin()),
                             rep(T1, guest(pc(RDP, HTTP))), rep('2026-11-28 12:30:00', admin())], CLIENT)
    assert [(p['subnet'], p['comparable']) for p in out['places']] == [(BUH, True), (OWN, True)]


def test_a_failed_audit_and_another_client_are_never_compared():
    failed = {'client': CLIENT, 'verdict': 'not_started', 'error': 'no nmap'}
    other = {**guest(pc(RDP)), 'client': 'Someone else'}
    out = lan_retest.retest([rep(T0, guest(BEFORE)), rep('2026-11-28 11:00:00', other),
                             rep(T1, failed)], CLIENT)
    assert [p['reason'] for p in out['places']] == ['no_previous']
    assert here(out)['now']['timestamp'] == T0


def test_no_audit_at_all():
    assert lan_retest.retest([], CLIENT) == {'client': CLIENT, 'window_minutes': 30, 'places': []}


# ---------------------------------------------------------------------------
# §6.6: the effective decision under both saved rule sets (review R3)
# ---------------------------------------------------------------------------

def test_a_rule_turned_from_forbid_to_allow_is_policy_changed():
    """§11 #24: the item is judged anew, never "closed"."""
    allow = R('r1', OWN, BUH, 'any', 'allow')
    out = compare(guest(BEFORE, FORBID_GUESTS), guest(BEFORE, allow))
    item = row(out, pol(445))
    assert item['state'] == 'policy_changed'
    assert item['decision'] == {'before': 'forbid', 'now': 'allow', 'rules_before': ['r1'], 'rules_now': ['r1'],
                                'rule_changed': False}


def test_a_more_specific_allow_under_an_unchanged_forbid_is_policy_changed():
    """§11 #24a: R1 unchanged, an allow for this path added; 445 silent and
    another port answers - still policy_changed, not closed."""
    out = compare(guest(BEFORE, FORBID_GUESTS),
                  guest(pc(RDP, HTTP), FORBID_GUESTS, R('r2', ME, PC, 'SMB', 'allow', 'admin desk')))
    item = row(out, pol(445))
    assert item['state'] == 'policy_changed' and item['decision']['now'] == 'allow'


def test_a_removed_override_is_policy_changed():
    """§11 #24b: the allow override is gone, the broad forbid decides now."""
    out = compare(guest(BEFORE, FORBID_GUESTS, R('r2', ME, PC, 'SMB', 'allow', 'admin desk')),
                  guest(BEFORE, FORBID_GUESTS))
    item = row(out, pol(445))
    assert item['before'] is False and item['now'] is True
    assert item['state'] == 'policy_changed' and (item['decision']['before'], item['decision']['now']) == (
        'allow', 'forbid')


def test_a_new_equal_rule_that_makes_a_conflict_is_policy_changed():
    """§11 #24c: either side a conflict - policy_changed, for the old
    violation and for the new conflict finding."""
    out = compare(guest(BEFORE, FORBID_GUESTS),
                  guest(BEFORE, FORBID_GUESTS, R('r2', OWN, BUH, 'any', 'allow', 'guests may')))
    assert row(out, pol(445))['state'] == 'policy_changed'
    conflict = row(out, subject_id('NET-POL-002', ME, PC, 445))
    assert conflict['state'] == 'policy_changed' and conflict['decision']['now'] == 'conflict'


def test_an_unrelated_rule_changes_nothing():
    """§11 #24d: a rule for another destination does not stop the comparison."""
    out = compare(guest(BEFORE, FORBID_GUESTS),
                  guest(pc(RDP, HTTP), FORBID_GUESTS, R('r2', OWN, SRV, 'any', 'forbid')))
    assert row(out, pol(445))['state'] == 'closed'


def test_another_rule_deciding_the_same_way_is_named():
    """§11 #24e: the same decision from a narrower rule - compared as usual,
    and the row names both rules."""
    out = compare(guest(BEFORE, FORBID_GUESTS), guest(BEFORE, FORBID_GUESTS, R('r2', OWN, PC, 'SMB', 'forbid')))
    item = row(out, pol(445))
    assert item['state'] == 'still_present'
    assert item['decision'] == {'before': 'forbid', 'now': 'forbid', 'rules_before': ['r1'], 'rules_now': ['r2'],
                                'rule_changed': True}


def test_rules_that_could_not_be_read_are_not_verified():
    unreadable = {'revision': None, 'rules': [], 'error': 'the access rules could not be read (OSError)'}
    out = compare(guest(BEFORE, FORBID_GUESTS), guest(pc(RDP, HTTP), policy=unreadable))
    item = row(out, pol(445))
    assert item['state'] == 'not_verified' and item['reason'] == 'rules_unreadable'


def test_an_audit_before_any_rules_is_judged_unknown():
    """An old report has no rules: unknown -> forbid is a change of policy."""
    before = guest(BEFORE)
    before.pop('policy')
    item = row(compare(before, guest(BEFORE, FORBID_GUESTS)), pol(445))
    assert item['state'] == 'policy_changed' and item['decision']['before'] == 'unknown'


# ---------------------------------------------------------------------------
# isolation without rules: every device of the finding must be proven
# ---------------------------------------------------------------------------

def test_an_isolation_finding_is_closed_when_its_device_is_proven():
    out = compare(guest(BEFORE), guest(pc(RDP, HTTP)))
    item = row(out, subject_id('NET-SEG-001', OWN, BUH, 445))
    assert item['state'] == 'closed' and item['kind'] == 'path'
    assert [(e['device'], e['port'], e['how']) for e in item['evidence']] == [(PC, 445, 'other_port_open')]
    assert item['decision']['before'] == item['decision']['now'] == 'unknown'
    assert row(out, subject_id('NET-SEG-001', OWN, BUH, 3389))['state'] == 'still_present'


def test_an_isolation_finding_a_new_rule_decides_is_policy_changed():
    out = compare(guest(BEFORE), guest(BEFORE, FORBID_GUESTS))
    assert row(out, subject_id('NET-SEG-001', OWN, BUH, 445))['state'] == 'policy_changed'


# ---------------------------------------------------------------------------
# §6.4: the exposure versus the software itself
# ---------------------------------------------------------------------------

SMB_ERROR = script('smb-protocols', 'ERROR: Script execution failed (use -d to debug)')
OWN_PC = '192.168.88.20'


def local(legacy: str, **over) -> dict:
    """The guest place's audit with the old server in this segment."""
    hosts = [GATEWAY_XML, legacy]
    return build(ports=lan.parse_nmap_xml(nmap_xml(*hosts)), **over)


def legacy(*ports: str, hostscripts: str = '', mac: str | None = None) -> str:
    return host(OWN_PC, ''.join(ports), hostscripts=hostscripts, mac=mac)


FTP = port(21, 'ftp', product='vsftpd', version='3.0.3')
TELNET = port(23, 'telnet', product='Linux telnetd')
SAMBA = port(445, 'microsoft-ds', product='Samba smbd')
REDIS = port(6379, 'redis', product='Redis key-value store', version='7.2.4')


def test_smbv1_gone_because_445_is_blocked_is_not_reachable_from_here():
    """§11 #25: the exposure is gone from here; the software is not known
    to be fixed."""
    out = compare(local(LEGACY), local(legacy(FTP, TELNET, REDIS)))
    item = row(out, subject_id('NET-SMB-001', OWN_PC))
    assert item['kind'] == 'device' and item['ports'] == [445]
    assert item['state'] == 'not_reachable_from_here'
    assert (item['reachable'], item['software']) == (False, 'unknown')
    assert row(out, subject_id('NET-TEL-001', OWN_PC))['software'] == 'not_fixed'


def test_the_software_is_fixed_only_when_seen_again_without_the_condition():
    out = compare(local(LEGACY), local(legacy(FTP, TELNET, SAMBA, REDIS,
                                              hostscripts=SMB_V2_ONLY + SIGNING_OPTIONAL)))
    item = row(out, subject_id('NET-SMB-001', OWN_PC))
    assert item['state'] == 'closed' and (item['reachable'], item['software']) == (True, 'fixed')
    assert item['software_seen']['timestamp'] == T1
    assert row(out, subject_id('NET-SMB-002', OWN_PC))['state'] == 'still_present'


def test_an_incomplete_collection_never_reads_as_fixed():
    out = compare(local(LEGACY), local(legacy(FTP, TELNET, SAMBA, REDIS, hostscripts=SMB_ERROR + SIGNING_OPTIONAL)))
    item = row(out, subject_id('NET-SMB-001', OWN_PC))
    assert item['state'] == 'not_verified' and item['reason'] == 'incomplete_collection'
    assert item['software'] == 'unknown'


def test_the_software_seen_fixed_from_another_place():
    """Not reachable from here any more; a later audit from elsewhere sees
    445 again with SMBv1 gone - fixed on the device too."""
    elsewhere = _moved(local(legacy(FTP, TELNET, SAMBA, REDIS, hostscripts=SMB_V2_ONLY + SIGNING_OPTIONAL)),
                       address='192.168.88.11')
    out = compare(local(LEGACY), local(legacy(FTP, TELNET, REDIS)), ('2026-11-28 11:00:00', elsewhere))
    item = row(out, subject_id('NET-SMB-001', OWN_PC))
    assert item['state'] == 'not_reachable_from_here' and item['software'] == 'fixed'
    assert item['software_seen'] == {'subnet': OWN, 'address': '192.168.88.11', 'timestamp': '2026-11-28 11:00:00',
                                     'scanned': OWN, 'level': 1, 'revision': None}


LEGACY_SCRIPTS = script('smb-protocols', '\n  dialects: \n    NT LM 0.12 (SMBv1) [dangerous, but default]\n',
                        '<table key="dialects"><elem>NT LM 0.12 (SMBv1) [dangerous, but default]</elem></table>')


def test_another_device_behind_the_same_address_here_is_not_comparable():
    """§11 #27: in this segment a device is also known by its MAC."""
    out = compare(local(legacy(FTP, TELNET, SAMBA, REDIS, hostscripts=LEGACY_SCRIPTS, mac='00:11:22:33:44:55')),
                  local(legacy(FTP, TELNET, SAMBA, REDIS, hostscripts=LEGACY_SCRIPTS, mac='00:11:22:33:44:66')))
    item = row(out, subject_id('NET-SMB-001', OWN_PC))
    assert item['state'] == 'not_comparable' and item['reason'] == 'mac'


def test_still_present_and_new():
    out = compare(local(legacy(FTP, TELNET)), local(legacy(FTP, TELNET, REDIS)))
    assert row(out, subject_id('NET-TEL-001', OWN_PC))['state'] == 'still_present'
    new = row(out, subject_id('NET-DB-001', OWN_PC, 6379))
    assert new['state'] == 'new' and new['before'] is False and new['reachable'] is True
    assert here(out)['counts']['new'] == 1


def test_a_finding_without_a_way_to_prove_it_gone_is_not_verified():
    """The router's UPnP and the like have no proof of closure in a retest."""
    before = local(LEGACY)
    assert any(f['id'] == 'RTR-UPNP-001' for f in before['findings'])
    out = compare(before, local(LEGACY, broadcast=lan.parse_nmap_xml(nmap_xml())))
    item = row(out, 'RTR-UPNP-001')
    assert item['kind'] == 'other' and item['state'] == 'not_verified' and item['reason'] == 'no_proof'


def test_the_retest_changes_no_report_and_runs_nothing():
    reports = [rep(T0, guest(BEFORE, FORBID_GUESTS)), rep(T1, guest(pc(RDP), FORBID_GUESTS))]
    kept = copy.deepcopy(reports)
    out = lan_retest.retest(reports, CLIENT)
    assert reports == kept
    assert 'verdict' not in json.dumps(out) and 'score' not in out
    source = inspect.getsource(lan_retest)
    for word in ('subprocess', 'run_cmd', 'socket', 'httpx', 'storage', 'os.system'):
        assert word not in source, word


# ---------------------------------------------------------------------------
# API and CLI
# ---------------------------------------------------------------------------

def _save(stamp, result):
    storage.save_report({'timestamp': stamp, 'checks': ['lan_audit'], 'results': {'lan_audit': result}})


def test_retest_api(isolated_db):
    _save(T0, guest(BEFORE, FORBID_GUESTS))
    _save(T1, guest(pc(RDP, HTTP), FORBID_GUESTS))
    _save('2026-11-28 12:30:00', {**guest(BEFORE, FORBID_GUESTS), 'client': 'Someone else'})
    client = TestClient(__import__('web.app', fromlist=['app']).app)
    body = client.get('/api/lan/retest', params={'client': CLIENT}).json()
    assert body['client'] == CLIENT and len(body['places']) == 1
    assert row(body, pol(445))['state'] == 'closed'
    empty = client.get('/api/lan/retest', params={'client': 'Nobody'}).json()
    assert empty['places'] == []


def _cli(client=CLIENT, as_json=False):
    return Namespace(client=client, json=as_json)


def test_retest_cli(isolated_db, capsys):
    _save(T0, guest(BEFORE, FORBID_GUESTS))
    _save(T1, guest(pc(RDP, HTTP), FORBID_GUESTS))
    netaudit.cmd_lan_retest(_cli())
    out = capsys.readouterr().out
    assert f'{ME} ({OWN})' in out and T0 in out and T1 in out
    line = next(x for x in out.splitlines() if pol(445) in x)
    assert 'closed' in line and '80' in line
    assert 'still_present' in next(x for x in out.splitlines() if pol(3389) in x)
    netaudit.cmd_lan_retest(_cli(as_json=True))
    assert row(json.loads(capsys.readouterr().out), pol(445))['state'] == 'closed'


def test_retest_cli_without_audits(isolated_db, capsys):
    netaudit.cmd_lan_retest(_cli(client='Nobody'))
    assert 'no network audit' in capsys.readouterr().out.lower()


def test_retest_cli_parser():
    args = netaudit.build_parser().parse_args(['lan-retest', '--client', CLIENT, '--json'])
    assert (args.client, args.json) == (CLIENT, True) and args.func is netaudit.cmd_lan_retest


# ---------------------------------------------------------------------------
# review PR C, pass 1
# ---------------------------------------------------------------------------

FIXED_SMB = (FTP, TELNET, SAMBA, REDIS)


def _without_probe(result: dict) -> dict:
    out = copy.deepcopy(result)
    for d in out['devices']:
        d.pop('probe', None)
    return out


def test_a_report_without_probe_detail_never_reads_as_fixed_here():
    """C1: the service answers again from here, SMBv1 gone - but the report
    has no probe detail (an older report): not verified, never fixed."""
    now = _without_probe(local(legacy(*FIXED_SMB, hostscripts=SMB_V2_ONLY + SIGNING_OPTIONAL)))
    item = row(compare(local(LEGACY), now), subject_id('NET-SMB-001', OWN_PC))
    assert item['state'] == 'not_verified' and item['reason'] == 'old_report'
    assert item['software'] == 'unknown'


def test_a_report_without_probe_detail_from_elsewhere_never_reads_as_fixed():
    """C1 through the other entry: a later audit from another place without
    probe detail proves nothing about the software."""
    elsewhere = _without_probe(_moved(local(legacy(*FIXED_SMB, hostscripts=SMB_V2_ONLY + SIGNING_OPTIONAL)),
                                      address='192.168.88.11'))
    out = compare(local(LEGACY), local(legacy(FTP, TELNET, REDIS)), ('2026-11-28 11:00:00', elsewhere))
    item = row(out, subject_id('NET-SMB-001', OWN_PC))
    assert item['state'] == 'not_reachable_from_here' and item['software'] == 'unknown'
    assert item['software_seen'] is None


MAC_A, MAC_B = '00:11:22:33:44:55', '00:11:22:33:44:66'
SMB_V1_ONLY = script('smb-protocols', '\n  dialects: \n    NT LM 0.12 (SMBv1) [dangerous, but default]\n',
                     '<table key="dialects"><elem>NT LM 0.12 (SMBv1) [dangerous, but default]</elem></table>') \
    + SIGNING_OPTIONAL


@pytest.mark.parametrize('seen_mac, software', [(MAC_A, 'fixed'), (MAC_B, 'unknown')])
def test_the_software_is_fixed_only_on_the_same_device(seen_mac, software):
    """C2: the place elsewhere sees .20 again with SMBv1 gone. With the
    original device's MAC that is the repair; with another MAC it is
    another device and proves nothing about the original."""
    before = local(legacy(*FIXED_SMB, hostscripts=SMB_V1_ONLY, mac=MAC_A))
    now = local(legacy(FTP, TELNET, REDIS, mac=MAC_A))
    elsewhere = _moved(local(legacy(*FIXED_SMB, hostscripts=SMB_V2_ONLY + SIGNING_OPTIONAL, mac=seen_mac)),
                       address='192.168.88.11')
    out = compare(before, now, ('2026-11-28 11:00:00', elsewhere))
    item = row(out, subject_id('NET-SMB-001', OWN_PC))
    assert item['state'] == 'not_reachable_from_here' and item['software'] == software
    assert (item['software_seen'] is not None) is (software == 'fixed')

