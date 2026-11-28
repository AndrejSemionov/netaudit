"""
Retest after manual changes (docs/research/network_access_policy.md §6,
contract P5): the newest network audit from each place compared with the
previous comparable audit from that place.

- Comparable (§6.1): the same client, vantage subnet and address, scanned
  range and level, and both audits ran. Otherwise the place is not
  comparable, with the reason.
- Per finding (§6.2, §6.4): still_present, closed, new, not_verified,
  policy_changed, not_comparable, not_reachable_from_here.
- closed only on evidence from the same new probe from this place (§6.3):
  the port refused the connection, or it was silent while another port of
  the device completed a connection in that run. Audits from other places
  are context only: the device answering there both before and after,
  within 30 minutes, reads "probably blocked", never closed (review R1).
- The access rules' effective decision for the path under both saved rule
  sets (§6.6, review R3): a different decision, or a conflict on either
  side, is policy_changed.
- A device finding: the exposure apart from the software. Gone from here
  because its port no longer answers is not_reachable_from_here; the
  software is fixed only when a scan sees the service again without the
  condition, with a complete collection.

Computed on demand from the saved reports it is given. Reads only.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta
from urllib.parse import unquote

from . import lan_policy
from .checks.lan_audit import ROUTER_SERVICES

WINDOW = timedelta(minutes=30)
PATH_CONTROLS = ('NET-POL-001', 'NET-POL-002', 'NET-SEG-001')
# device findings whose id names the port
_PORT_IN_ID = ('NET-VNC-001', 'NET-DB-001', 'NET-DB-002', 'NET-WEB-001', 'NET-TLS-001', 'NET-SSH-001',
               'NET-VULN-001', 'NET-VULN-002', 'NET-VULN-003')
# device findings whose id names only the address: the service's ports
_SERVICE_PORTS = {'NET-SMB-': (139, 445), 'NET-TEL-': (23,), 'NET-FTP-': (21,), 'NET-RDP-': (3389,)}
_ORDER = ('new', 'still_present', 'policy_changed', 'not_verified', 'not_comparable', 'not_reachable_from_here',
          'closed')


def _when(value) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value)).replace(tzinfo=None)
    except ValueError:
        return None


def _place(result: dict) -> tuple[str, str]:
    v = result.get('vantage') or {}
    return v.get('subnet') or result.get('scanned') or '', v.get('address') or ''


def _audits(reports: list[dict], client: str) -> list[dict]:
    """The client's network audits that ran, oldest first."""
    out = []
    for report in reports:
        result = (report.get('results') or {}).get('lan_audit')
        if (not isinstance(result, dict) or result.get('client', '') != client
                or result.get('verdict') == 'not_started' or not isinstance(result.get('devices'), list)):
            continue
        when = _when(report.get('timestamp'))
        if when is not None:
            out.append({'timestamp': str(report['timestamp']), 'when': when, 'result': result})
    return sorted(out, key=lambda a: a['when'])


def _summary(audit: dict) -> dict:
    r = audit['result']
    subnet, address = _place(r)
    return {'subnet': subnet, 'address': address, 'timestamp': audit['timestamp'], 'scanned': r.get('scanned'),
            'level': r.get('level'), 'revision': (r.get('policy') or {}).get('revision')}


def _not_comparable(old: dict, new: dict) -> str | None:
    (old_subnet, old_address), (new_subnet, new_address) = _place(old), _place(new)
    if old_subnet != new_subnet:
        return 'vantage'
    if old_address != new_address:
        return 'address'
    if old.get('scanned') != new.get('scanned'):
        return 'range'
    if old.get('level') != new.get('level'):
        return 'level'
    return None


def retest(reports: list[dict], client: str) -> dict:
    """The retest of `client` from the saved reports (any order): one
    comparison per vantage subnet, the place of the newest audit first."""
    audits = _audits(reports, client)
    subnets: list[str] = []
    for a in reversed(audits):
        subnet = _place(a['result'])[0]
        if subnet not in subnets:
            subnets.append(subnet)
    return {'client': client, 'window_minutes': int(WINDOW.total_seconds() // 60),
            'places': [_compare_place(audits, s) for s in subnets]}


def _compare_place(audits: list[dict], subnet: str) -> dict:
    here = [a for a in audits if _place(a['result'])[0] == subnet]
    new, earlier = here[-1], here[:-1]
    old = next((a for a in reversed(earlier) if _not_comparable(a['result'], new['result']) is None), None)
    place = {'subnet': subnet, 'address': _place(new['result'])[1], 'now': _summary(new), 'before': None,
             'comparable': old is not None, 'reason': None, 'items': [], 'counts': {}}
    if old is None:
        place['reason'] = _not_comparable(earlier[-1]['result'], new['result']) if earlier else 'no_previous'
        place['before'] = _summary(earlier[-1]) if earlier else None
        return place
    # another place is another vantage address: context, never proof
    others = [a for a in audits if _place(a['result'])[1] != place['address']]
    before = {f['id']: f for f in old['result'].get('findings', []) if f.get('id')}
    now = {f['id']: f for f in new['result'].get('findings', []) if f.get('id')}
    items = [_item(fid, before.get(fid), now.get(fid), old, new, others) for fid in set(before) | set(now)]
    items.sort(key=lambda i: (_ORDER.index(i['state']), i['id']))
    counts: dict = {}
    for i in items:
        counts[i['state']] = counts.get(i['state'], 0) + 1
    place.update(before=_summary(old), items=items, counts=counts)
    return place


# ---- one finding ------------------------------------------------------------------

def _device(result: dict, ip: str | None) -> dict | None:
    return next((d for d in result.get('devices', []) if d.get('ip') == ip), None) if ip else None


def _open(dev: dict | None) -> list[int]:
    return sorted(p['port'] for p in (dev or {}).get('ports', []))


def _parts(fid: str) -> list[str]:
    return [unquote(x) for x in fid.split(':')[1:]]


def _kind(control: str) -> str:
    if control in PATH_CONTROLS:
        return 'path'
    if control in _PORT_IN_ID or control == 'RTR-SVC-001' or control.startswith(tuple(_SERVICE_PORTS)):
        return 'device'
    return 'other'


def _item(fid: str, before: dict | None, now: dict | None, old: dict, new: dict, others: list[dict]) -> dict:
    f = now or before
    control = fid.split(':')[0]
    item = {'id': fid, 'control': control, 'kind': _kind(control), 'title': f.get('title'),
            'severity': f.get('severity'), 'device': f.get('device'), 'segment': f.get('segment'), 'ports': [],
            'before': before is not None, 'now': now is not None, 'state': None, 'reason': None,
            'decision': None, 'evidence': [], 'context': None, 'reachable': None, 'software': None,
            'software_seen': None}
    if item['kind'] == 'path':
        _path_item(item, old, new, others)
    elif item['kind'] == 'device':
        _device_item(item, old, new, others)
    else:
        item['state'] = 'still_present' if before and now else 'new' if now else 'not_verified'
        item['reason'] = None if now else 'no_proof'
    return item


def _another_device(item: dict, devices: list[str], old: dict, new: dict) -> bool:
    """§6.5: in this place's own segment a device is also known by its MAC."""
    own = ipaddress.ip_network(_place(old['result'])[0] or '0.0.0.0/32', strict=False)
    for ip in devices:
        a, b = _device(old['result'], ip), _device(new['result'], ip)
        if (a and b and a.get('mac') and b.get('mac') and a['mac'].lower() != b['mac'].lower()
                and ipaddress.ip_address(ip) in own):
            item.update(state='not_comparable', reason='mac')
            return True
    return False


# ---- a path judged by the rules (NET-POL-001/002, NET-SEG-001) ---------------------

def _decision(result: dict, ip: str, number: int) -> dict:
    """The effective decision of the rules this audit was judged by, for
    this place's address -> ip, port (§6.6)."""
    policy = result.get('policy')
    if not isinstance(policy, dict):
        return {'decision': 'unknown', 'rules': []}         # an audit from before any rules
    if policy.get('revision') is None:
        return {'decision': 'unreadable', 'rules': []}
    return lan_policy.evaluate(policy.get('rules') or [], _place(result)[1], ip, number)


def _pairs(item: dict, old: dict, new: dict) -> list[tuple[str, int]]:
    parts = _parts(item['id'])
    if item['control'] != 'NET-SEG-001':
        item['device'] = parts[1]
        return [(parts[1], int(parts[2]))]
    # the devices the isolation finding named: those of the destination segment answering on the port,
    # in the audit (or audits) where the finding is
    destination, number = parts[1], int(parts[2])
    results = ([old['result']] if item['before'] else []) + ([new['result']] if item['now'] else [])
    ips = sorted({d['ip'] for r in results for d in r.get('devices', [])
                  if d.get('segment') == destination and d.get('kind') not in ('router', 'this_machine')
                  and number in _open(d)}, key=ipaddress.ip_address)
    return [(ip, number) for ip in ips]


def _path_item(item: dict, old: dict, new: dict, others: list[dict]) -> None:
    pairs = _pairs(item, old, new)
    item['ports'] = sorted({n for _, n in pairs})
    if _another_device(item, [ip for ip, _ in pairs], old, new):
        return
    sides = [(_decision(old['result'], ip, n), _decision(new['result'], ip, n)) for ip, n in pairs]
    if any('unreadable' in (b['decision'], a['decision']) for b, a in sides):
        item.update(state='not_verified', reason='rules_unreadable')
        return
    changed = [(b, a) for b, a in sides if b['decision'] != a['decision'] or 'conflict' in (b['decision'], a['decision'])]
    if sides:
        b, a = (changed or sides)[0]
        item['decision'] = {'before': b['decision'], 'now': a['decision'], 'rules_before': b['rules'],
                            'rules_now': a['rules'], 'rule_changed': b['rules'] != a['rules']}
    if changed:
        item['state'] = 'policy_changed'
    elif item['before'] and item['now']:
        item['state'] = 'still_present'
    elif item['now']:
        item['state'] = 'new'
    else:
        _gone(item, [_proof(new, ip, n, others) for ip, n in pairs], 'closed')


def _gone(item: dict, evidence: list[dict], proven_state: str) -> None:
    item['evidence'] = evidence
    unproven = next((e for e in evidence if not e['proven']), None)
    if evidence and unproven is None:
        item['state'] = proven_state
    else:
        item.update(state='not_verified', reason=unproven['reason'] if unproven else 'no_proof',
                    context=unproven['context'] if unproven else None)


# ---- §6.3: the proof, from the same new probe only --------------------------------

def _segment_scanned(result: dict, ip: str) -> bool:
    address = ipaddress.ip_address(ip)
    for s in result.get('segments') or [{'cidr': result.get('scanned') or '0.0.0.0/32', 'scanned': True}]:
        if address in ipaddress.ip_network(s['cidr'], strict=False):
            return s.get('scanned', True) is not False
    return False


def _proof(new: dict, ip: str, number: int, others: list[dict]) -> dict:
    out = {'device': ip, 'port': number, 'proven': False, 'how': None, 'other_port': None, 'reason': None,
           'context': None}
    result = new['result']
    dev = _device(result, ip)
    if dev is None:
        if not _segment_scanned(result, ip):
            out['reason'] = 'segment_not_scanned'
        else:
            out.update(reason='no_answer', context=_bracket(new, ip, others))
        return out
    probe = dev.get('probe')
    if not isinstance(probe, dict):
        out['reason'] = 'old_report'
    elif not probe.get('complete'):
        out['reason'] = probe.get('why') or 'incomplete'
    elif number not in probe.get('ports', []):
        out['reason'] = 'port_not_probed'
    elif number in probe.get('open', []):
        out['reason'] = 'still_answers'
    elif number in probe.get('closed', []):
        out.update(proven=True, how='refused')          # (b) the port itself sent a reset
    elif [n for n in probe.get('open', []) if n != number]:
        # (a) another port completed a connection in this run: up and reachable from here
        out.update(proven=True, how='other_port_open',
                   other_port=next(n for n in probe['open'] if n != number))
    else:
        # silent, and a reset on another port proves nothing (a router may send it)
        out.update(reason='no_open_port', context=_bracket(new, ip, others))
    return out


def _bracket(new: dict, ip: str, others: list[dict]) -> dict | None:
    """Another place saw the device answer right before and right after the
    silent probe from here: "probably blocked" - context, never proof."""
    seen = [a for a in others if _open(_device(a['result'], ip))]
    t = new['when']
    before = max((a for a in seen if t - WINDOW <= a['when'] < t), key=lambda a: a['when'], default=None)
    after = min((a for a in seen if t < a['when'] <= t + WINDOW), key=lambda a: a['when'], default=None)
    if before is None or after is None:
        return None
    return {'before': _summary(before), 'after': _summary(after)}


# ---- §6.4: a device finding - reachable from here, fixed on the device -------------

def _device_ports(item: dict, dev: dict | None) -> list[int]:
    control, parts = item['control'], _parts(item['id'])
    if control in _PORT_IN_ID:
        return [int(parts[1])]
    if control == 'RTR-SVC-001':
        named = [n for n, v in ROUTER_SERVICES.items() if v[0] == parts[0]]
        return named or [p['port'] for p in (dev or {}).get('ports', []) if str(p.get('service', '')).startswith('http')]
    ports = next(v for k, v in _SERVICE_PORTS.items() if control.startswith(k))
    return [n for n in ports if n in _open(dev)] or list(ports)


def _collected(result: dict, dev: dict, control: str) -> bool:
    """The audit saw everything the finding needs: a complete probe (a
    report without probe detail is no evidence, review PR C C1), no gap on
    the device, and a vulnerability lookup that ran in full."""
    probe = dev.get('probe')
    if not isinstance(probe, dict) or not probe.get('complete') or dev.get('gaps'):
        return False
    if control.startswith(('NET-VULN-', 'RTR-VULN-')):
        return any(c.get('item') == 'known_vulns' and c.get('status') == 'ok' for c in result.get('checked', []))
    return True


def _same_device(original: dict | None, seen: dict) -> bool:
    """Not known to be another device: where both MACs are known they match
    (§6.5; review PR C, C2). Beyond a router only the address is known."""
    a, b = (original or {}).get('mac'), seen.get('mac')
    return not (a and b and a.lower() != b.lower())


def _software(item: dict, ports: list[int], audits: list[dict], original: dict | None) -> tuple[str, dict | None]:
    """'fixed' / 'not_fixed' / 'unknown' from the newest audit (of `audits`)
    that saw the service answer on the original device - another device at
    the address proves nothing about it."""
    for a in sorted(audits, key=lambda x: x['when'], reverse=True):
        dev = _device(a['result'], item['device'])
        if not dev or not set(ports) & set(_open(dev)) or not _same_device(original, dev):
            continue
        if any(f.get('id') == item['id'] for f in a['result'].get('findings', [])):
            return 'not_fixed', _summary(a)
        if _collected(a['result'], dev, item['control']):
            return 'fixed', _summary(a)
        return 'unknown', None
    return 'unknown', None


def _device_item(item: dict, old: dict, new: dict, others: list[dict]) -> None:
    ip = item['device']
    ports = _device_ports(item, _device(old['result'], ip) or _device(new['result'], ip))
    item['ports'] = ports
    if _another_device(item, [ip], old, new):
        return
    if item['now']:
        item.update(state='still_present' if item['before'] else 'new', reachable=True, software='not_fixed',
                    software_seen=_summary(new))
        return
    dev = _device(new['result'], ip)
    if dev and set(ports) & set(_open(dev)):
        # the service answers again from here, without the condition
        item['reachable'] = True
        if _collected(new['result'], dev, item['control']):
            item.update(state='closed', software='fixed', software_seen=_summary(new))
        else:
            item.update(state='not_verified', software='unknown',
                        reason='old_report' if not isinstance(dev.get('probe'), dict) else 'incomplete_collection')
        return
    later = [a for a in others if a['when'] > old['when'] and a['result'].get('level') == old['result'].get('level')]
    item['software'], item['software_seen'] = _software(item, ports, later, _device(old['result'], ip))
    _gone(item, [_proof(new, ip, n, others) for n in ports], 'not_reachable_from_here')
    if item['state'] == 'not_reachable_from_here':
        item['reachable'] = False
