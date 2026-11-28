"""
Network access policy PR B (docs/research/network_access_policy.md §5,
contract P4): manual guidance built from the observation - where the change
belongs, the exact lines for a positively identified platform only, which
access to keep (allow lines before the drop), backup, how to verify, and how
to undo exactly this fix by its own instance tag. Text only: nothing here
runs anything or touches a device.
"""

from __future__ import annotations

import inspect
import ipaddress
import re

from netaudit_pkg import lan, lan_guidance
from netaudit_pkg.findings import subject_id
from tests.test_lan_audit import GATEWAY as GATEWAY_XML
from tests.test_lan_audit import VANTAGE, host, nmap_xml, port
from tests.test_lan_policy import (
    ALLOW_ADMIN,
    FORBID_GUESTS,
    ME,
    R,
    finding,
    pol,
    policy,
)
from tests.test_lan_segments import BUH, BUH_GW, BUH_PC, OWN, build2

RUN_AT = '2026-11-28T10:00:00+00:00'
TAG = re.compile(r'netaudit-fix-[0-9a-f]{10}')
ADMIN_50_RDP = R('r2', '192.168.88.50', BUH, 'RDP', 'allow', 'admin desk')


def g(res, fid):
    return finding(res, fid)['guidance']


# ---------------------------------------------------------------------------
# a forbidden path through an identified MikroTik
# ---------------------------------------------------------------------------

def test_a_violation_through_a_mikrotik_gets_exact_routeros_lines():
    res = build2(policy=policy(FORBID_GUESTS), run_at=RUN_AT)
    guide = g(res, pol(3389))
    assert guide['where'] == 'router' and guide['router'] == VANTAGE['gateway']
    assert guide['platform'] == 'routeros' and TAG.fullmatch(guide['tag'])
    assert guide['source'] == OWN and guide['destination'] == '192.168.30.5' and guide['ports'] == [3389]
    assert guide['rule'] == 'r1'
    drop = guide['commands'][-1]
    assert drop == ('/ip firewall filter add chain=forward src-address=192.168.88.0/24 dst-address=192.168.30.5 '
                    f'protocol=tcp dst-port=3389 action=drop comment="{guide["tag"]}"')
    assert all(f'comment="{guide["tag"]}"' in c for c in guide['commands'])
    assert not [c for c in guide['commands'] if 'place-before' in c]     # appended, order checked by hand


def test_the_access_to_keep_goes_before_the_drop():
    """§5.6: the allow rules the drop would hit are accept lines above it,
    tagged with the same instance tag."""
    res = build2(policy=policy(FORBID_GUESTS, ADMIN_50_RDP), run_at=RUN_AT)
    guide = g(res, pol(3389))
    assert [k['rule'] for k in guide['keep']] == ['r2'] and guide['keep_unknown'] is False
    accept = ('/ip firewall filter add chain=forward src-address=192.168.88.50 dst-address=192.168.30.5 '
              f'protocol=tcp dst-port=3389 action=accept comment="{guide["tag"]}"')
    assert guide['commands'].index(accept) < len(guide['commands']) - 1
    assert guide['commands'][-1].endswith(f'action=drop comment="{guide["tag"]}"')


def test_without_any_allow_rule_the_guide_asks_who_still_needs_it():
    guide = g(build2(policy=policy(FORBID_GUESTS), run_at=RUN_AT), pol(3389))
    assert guide['keep'] == [] and guide['keep_unknown'] is True


def test_verify_backup_and_undo_name_exactly_this_fix():
    """Review R2: undo matches the instance tag exactly - never a prefix or
    a pattern that would also remove another fix."""
    guide = g(build2(policy=policy(FORBID_GUESTS), run_at=RUN_AT), pol(3389))
    tag = guide['tag']
    assert guide['backup'] == ['/export file=before-netaudit']
    assert f'/ip firewall filter print where comment="{tag}"' in guide['verify']
    assert guide['undo'] == [f'/ip firewall filter print where comment="{tag}"',
                             f'/ip firewall filter remove [find where comment="{tag}"]']
    assert not [c for c in guide['undo'] + guide['verify'] if '~' in c or 'netaudit-fix-"' in c]


def test_every_fix_has_its_own_tag():
    res = build2(policy=policy(FORBID_GUESTS), run_at=RUN_AT)
    tags = {g(res, pol(n))['tag'] for n in (80, 3389)}
    assert len(tags) == 2
    again = build2(policy=policy(FORBID_GUESTS), run_at=RUN_AT)
    later = build2(policy=policy(FORBID_GUESTS), run_at='2026-11-28T11:00:00+00:00')
    assert g(again, pol(3389))['tag'] == g(res, pol(3389))['tag']          # the same run, the same fix
    assert g(later, pol(3389))['tag'] != g(res, pol(3389))['tag']          # another run, another tag


def test_a_guide_never_carries_the_client_name_into_a_command():
    res = build2(client='Office "x"; /system reset', policy=policy(FORBID_GUESTS), run_at=RUN_AT)
    guide = g(res, pol(3389))
    assert not [c for c in guide['commands'] + guide['undo'] + guide['verify'] if 'Office' in c or 'reset' in c]


# ---------------------------------------------------------------------------
# no identified platform: a checklist, never a made-up command
# ---------------------------------------------------------------------------

def test_an_unknown_router_gets_a_checklist_not_commands():
    unknown_gw = host('192.168.88.1', port(80, 'http', product='lighttpd'))
    res = build2(policy=policy(FORBID_GUESTS), run_at=RUN_AT,
                 vantage={**VANTAGE, 'gateway_mac': '00:00:00:11:22:33'},
                 ports=lan.parse_nmap_xml(nmap_xml(unknown_gw, BUH_PC, BUH_GW)),
                 broadcast=lan.parse_nmap_xml(nmap_xml()),
                 neighbours={'192.168.88.1': {'mac': '00:00:00:11:22:33', 'state': 'REACHABLE'}})
    assert res['router']['vendor'] is None
    guide = g(res, pol(80))
    assert guide['where'] == 'router' and guide['platform'] is None
    assert guide['commands'] == [] and guide['undo'] == [] and guide['backup'] == []
    assert any('192.168.88.0/24' in line and '192.168.30.5' in line for line in guide['text'])


# ---------------------------------------------------------------------------
# this segment: the device's own firewall
# ---------------------------------------------------------------------------

WIN_LOCAL = subject_id('NET-POL-001', ME, '192.168.88.21', 3389)


def _with_windows(*rules):
    win = host('192.168.88.21', port(135, 'msrpc', product='Microsoft Windows RPC')
               + port(3389, 'ms-wbt-server', product='Microsoft Terminal Services'))
    return build2(policy=policy(*rules), run_at=RUN_AT,
                  ports=lan.parse_nmap_xml(nmap_xml(GATEWAY_XML, BUH_PC, BUH_GW, win)))


def test_a_windows_device_in_this_segment_gets_its_own_firewall_rule():
    res = _with_windows(R('r1', OWN, '192.168.88.21', 'RDP', 'forbid'))
    guide = g(res, WIN_LOCAL)
    assert guide['where'] == 'host' and guide['platform'] == 'windows'
    tag = guide['tag']
    assert guide['commands'] == [(f'New-NetFirewallRule -DisplayName "{tag}" -Direction Inbound -Protocol TCP '
                                  '-LocalPort 3389 -RemoteAddress 192.168.88.0/24 -Action Block')]
    assert guide['undo'] == [f'Get-NetFirewallRule -DisplayName "{tag}"', f'Remove-NetFirewallRule -DisplayName "{tag}"']
    assert guide['backup'] == ['netsh advfirewall export "C:\\before-netaudit.wfw"']


def test_on_windows_an_exception_is_cut_out_of_the_blocked_addresses():
    """Windows lets a block rule win over an allow rule: the allowed admin
    address is left out of the block's addresses instead."""
    res = _with_windows(R('r1', OWN, '192.168.88.21', 'RDP', 'forbid'),
                        R('r2', '192.168.88.50', '192.168.88.21', 'RDP', 'allow', 'admin desk'))
    command = g(res, WIN_LOCAL)['commands'][0]
    blocked = command.split('-RemoteAddress ')[1].split(' -Action')[0].split(',')
    nets = [ipaddress.ip_network(n) for n in blocked]
    assert not any(ipaddress.ip_address('192.168.88.50') in n for n in nets)
    assert any(ipaddress.ip_address('192.168.88.10') in n for n in nets)
    assert sum(n.num_addresses for n in nets) == 255


def test_a_device_not_identified_as_windows_gets_no_windows_command():
    other = host('192.168.88.22', port(3389, 'ms-wbt-server', product='xrdp'))
    res = build2(policy=policy(R('r1', OWN, '192.168.88.22', 'RDP', 'forbid')), run_at=RUN_AT,
                 ports=lan.parse_nmap_xml(nmap_xml(GATEWAY_XML, BUH_PC, BUH_GW, other)))
    guide = g(res, subject_id('NET-POL-001', ME, '192.168.88.22', 3389))
    assert guide['where'] == 'host' and guide['platform'] is None and guide['commands'] == []


# ---------------------------------------------------------------------------
# isolation without rules, and one flat network
# ---------------------------------------------------------------------------

def test_an_isolation_finding_gets_a_guide_that_asks_who_needs_it():
    res = build2(run_at=RUN_AT)
    guide = g(res, subject_id('NET-SEG-001', OWN, BUH, 445))
    assert guide['where'] == 'router' and guide['platform'] == 'routeros' and guide['rule'] is None
    assert guide['source'] == OWN and guide['destination'] == BUH and guide['ports'] == [445]
    assert guide['keep_unknown'] is True
    assert guide['commands'][-1] == ('/ip firewall filter add chain=forward src-address=192.168.88.0/24 '
                                     f'dst-address={BUH} protocol=tcp dst-port=445 action=drop '
                                     f'comment="{guide["tag"]}"')


def test_one_flat_network_gets_a_plan_not_commands():
    flat = build2(subnet_search={'ran': True, 'candidates': 510, 'error': None, 'cut': [], 'found': []},
                  remote_discovery=lan.parse_nmap_xml(nmap_xml()), run_at=RUN_AT)
    guide = g(flat, 'NET-SEG-002')
    assert guide['where'] == 'design' and guide['commands'] == [] and guide['text']


def test_the_guide_says_what_it_does_not_fix_and_that_nothing_runs():
    guide = g(build2(policy=policy(FORBID_GUESTS), run_at=RUN_AT), pol(3389))
    text = ' '.join(guide['text']).lower()
    assert 'safe mode' in text and 'not a login' in text and 'does not fix' in text
    assert 'netaudit applies nothing' in text


def test_the_guidance_module_runs_nothing():
    source = inspect.getsource(lan_guidance)
    for word in ('subprocess', 'run_cmd', 'paramiko', 'socket', 'httpx', 'os.system'):
        assert word not in source, word


def test_an_allowed_or_unknown_path_has_no_guide():
    res = build2(policy=policy(FORBID_GUESTS, ALLOW_ADMIN), run_at=RUN_AT)
    assert not [f for f in res['findings'] if f.get('guidance') and f['id'].startswith('NET-POL-001')
                and f['id'].endswith(':445')]


# ---------------------------------------------------------------------------
# review PR B, pass 1
# ---------------------------------------------------------------------------

def test_an_allow_a_narrower_forbid_overrides_is_not_kept():
    """B1: r1 lets this segment into accounting, r2 forbids RDP to one PC.
    r2 decides the path - an accept line from r1 would keep exactly the
    access r2 forbids."""
    res = build2(policy=policy(R('r1', OWN, BUH, 'any', 'allow'), R('r2', OWN, '192.168.30.5', 'RDP', 'forbid')),
                 run_at=RUN_AT)
    guide = g(res, pol(3389))
    assert guide['platform'] == 'routeros' and guide['keep'] == [] and guide['reason'] is None
    assert len(guide['commands']) == 1 and 'action=drop' in guide['commands'][0]
    assert not [c for c in guide['commands'] if 'action=accept' in c]


def test_on_windows_an_overridden_allow_leaves_the_block_whole():
    """B1 on Windows: the overridden allow must not cut its source out of
    the block (that left -RemoteAddress empty)."""
    res = _with_windows(R('r1', OWN, OWN, 'any', 'allow'), R('r2', OWN, '192.168.88.21', 'RDP', 'forbid'))
    guide = g(res, WIN_LOCAL)
    assert guide['keep'] == [] and guide['platform'] == 'windows'
    assert guide['commands'] == [(f'New-NetFirewallRule -DisplayName "{guide["tag"]}" -Direction Inbound -Protocol TCP '
                                  '-LocalPort 3389 -RemoteAddress 192.168.88.0/24 -Action Block')]


SPLIT = (FORBID_GUESTS, R('r2', '192.168.88.128/25', BUH, 'RDP', 'allow', 'upper half'))


def test_rules_that_split_the_kept_access_give_no_exact_lines():
    """B1: the allow keeps 192.168.88.128/25, but r3 forbids one address of
    it - accept and drop lines would get that wrong, so a checklist."""
    res = build2(policy=policy(*SPLIT, R('r3', '192.168.88.200', '192.168.30.5', 'RDP', 'forbid')), run_at=RUN_AT)
    guide = g(res, pol(3389))
    assert guide['platform'] == 'routeros' and guide['reason'] == 'rules_split'
    assert guide['commands'] == [] and guide['backup'] == [] and guide['verify'] == [] and guide['undo'] == []
    assert any('No exact lines' in line for line in guide['text'])


def test_rules_that_disagree_inside_the_path_give_no_exact_lines():
    res = build2(policy=policy(*SPLIT, R('r3', '192.168.88.128/25', BUH, 'RDP', 'forbid')), run_at=RUN_AT)
    guide = g(res, pol(3389))
    assert guide['reason'] == 'conflict' and guide['commands'] == []


def test_an_exception_that_holds_on_its_whole_range_is_kept():
    """The control: nothing overrides r2 inside its range - kept as an
    accept line before the drop."""
    guide = g(build2(policy=policy(*SPLIT), run_at=RUN_AT), pol(3389))
    assert [k['rule'] for k in guide['keep']] == ['r2'] and guide['reason'] is None
    assert guide['commands'][0] == ('/ip firewall filter add chain=forward src-address=192.168.88.128/25 '
                                    f'dst-address=192.168.30.5 protocol=tcp dst-port=3389 action=accept '
                                    f'comment="{guide["tag"]}"')


def test_a_windows_block_with_no_address_left_is_never_given():
    """Never `-RemoteAddress  -Action Block`: when the kept access covers
    the whole source, no command."""
    keep = [{'rule': 'r2', 'source': OWN, 'destination': '192.168.88.21', 'service': 'RDP', 'note': ''}]
    assert lan_guidance._commands('windows', OWN, '192.168.88.21', 3389, keep, 'netaudit-fix-0123456789') is None


def test_an_unidentified_platform_says_why_there_are_no_lines():
    unknown_gw = host('192.168.88.1', port(80, 'http', product='lighttpd'))
    res = build2(policy=policy(FORBID_GUESTS), run_at=RUN_AT,
                 vantage={**VANTAGE, 'gateway_mac': '00:00:00:11:22:33'},
                 ports=lan.parse_nmap_xml(nmap_xml(unknown_gw, BUH_PC, BUH_GW)),
                 broadcast=lan.parse_nmap_xml(nmap_xml()),
                 neighbours={'192.168.88.1': {'mac': '00:00:00:11:22:33', 'state': 'REACHABLE'}})
    assert g(res, pol(80))['reason'] == 'unidentified'
