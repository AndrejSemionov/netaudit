"""
Manual remediation guidance for network audit findings
(docs/research/network_access_policy.md §5, contract P4).

Built from the observation itself:
- where the change belongs;
- which access must keep working (the policy's allow rules, as lines
  before the drop);
- a backup, how to verify, how to undo exactly this fix;
- what the change does not fix.

Device lines are given only for a positively identified platform: RouterOS
on a router identified as MikroTik, Windows Firewall on a device whose own
answers say Windows. Anything else gets a checklist, never a made-up
command.

Every line of one fix carries one instance tag, netaudit-fix-<10 hex>, and
undo matches that tag exactly (review R2), so undoing one fix never touches
another fix or the operator's own rules.

Text only. NetAudit applies nothing: the operator copies the lines and
runs them, or not.
"""

from __future__ import annotations

import hashlib
import ipaddress
from urllib.parse import unquote

from . import lan_policy

ROUTEROS_BACKUP = '/export file=before-netaudit'
WINDOWS_BACKUP = 'netsh advfirewall export "C:\\before-netaudit.wfw"'
_WINDOWS_WORDS = ('microsoft windows', 'microsoft terminal services')
# the isolation services by port, for the text (checks/lan_audit.SENSITIVE_SERVICES)
_SERVICE_OF = {port: name for name, ports in lan_policy.SERVICES.items() for port in ports}


def instance_tag(client: str, finding_id: str, vantage_address: str, run_at: str) -> str:
    """netaudit-fix-<10 hex>: one per finding and per run."""
    digest = hashlib.sha256(f'{client}\x1f{finding_id}\x1f{vantage_address}\x1f{run_at}'.encode()).hexdigest()
    return f'netaudit-fix-{digest[:10]}'


def is_windows(device: dict) -> bool:
    """Windows by the device's own answers (nmap's product names), never
    by an open port number alone."""
    return any(any(w in f"{p.get('product', '')} {p.get('service', '')}".lower() for w in _WINDOWS_WORDS)
               for p in device.get('ports', []))


def _net(value: str):
    return None if value == 'any' else ipaddress.ip_network(value)


def _overlaps(a: str, b: str) -> bool:
    return a == 'any' or b == 'any' or _net(a).overlaps(_net(b))


def _within(inner: str, outer: str) -> bool:
    return outer == 'any' or (inner != 'any' and _net(inner).subnet_of(_net(outer)))


def _keep(rules: list[dict], source: str, destination: str, number: int) -> tuple[list[dict], str | None]:
    """(the access the rules allow inside a drop of `source` -> `destination`
    port `number`, which must keep working; why no exact lines can be given,
    or None).

    Only what the rules' precedence really allows (review PR B, B1): an
    allow is kept for the part of the drop it covers only when it decides
    all of that part. Overridden there by a more specific forbid, it is not
    kept; overridden in only part of it, or the rules disagree there, the
    lines would get it wrong - no exact lines ('rules_split', 'conflict')."""
    out: list[dict] = []
    for r in rules:
        ports = lan_policy.rule_ports(r)
        if not (r['decision'] == 'allow' and _overlaps(r['source'], source)
                and _overlaps(r['destination'], destination) and (ports is None or number in ports)):
            continue
        src = r['source'] if _within(r['source'], source) else source
        dst = r['destination'] if _within(r['destination'], destination) else destination
        decision = lan_policy.evaluate_region(rules, src, dst, number)
        if decision is None:
            return [], 'rules_split'
        if decision == 'conflict':
            return [], 'conflict'
        if decision == 'allow' and not [k for k in out if (k['source'], k['destination']) == (src, dst)]:
            out.append({'rule': r.get('id'), 'source': src, 'destination': dst, 'service': r['service'],
                        'note': r.get('note', '')})
    return out, None


def _routeros_line(source: str, destination: str, number: int, action: str, tag: str) -> str:
    parts = ['/ip firewall filter add chain=forward']
    if source != 'any':
        parts.append(f'src-address={source}')
    if destination != 'any':
        parts.append(f'dst-address={destination}')
    parts += ['protocol=tcp', f'dst-port={number}', f'action={action}', f'comment="{tag}"']
    return ' '.join(parts)


def _without(base: str, holes: list[str]) -> list[str]:
    """`base` minus the `holes`, as subnets: Windows lets a block rule win
    over an allow rule, so an allowed address is left out of the block."""
    nets = [ipaddress.ip_network('0.0.0.0/0' if base == 'any' else base)]
    for hole in (ipaddress.ip_network(h) for h in holes if h != 'any'):
        out = []
        for n in nets:
            if hole.subnet_of(n):
                out += list(n.address_exclude(hole)) if hole != n else []
            elif not n.subnet_of(hole):
                out.append(n)
        nets = out
    return [str(n) for n in sorted(nets)]


def _commands(platform: str | None, source: str, destination: str, number: int, keep: list[dict],
              tag: str) -> dict | None:
    """The exact lines for an identified platform; None when no safe line
    can be given (a Windows block with no address left)."""
    if platform == 'routeros':
        lines = [_routeros_line(k['source'], k['destination'], number, 'accept', tag) for k in keep]
        lines.append(_routeros_line(source, destination, number, 'drop', tag))
        shown = f'/ip firewall filter print where comment="{tag}"'
        return {'commands': lines, 'backup': [ROUTEROS_BACKUP],
                'verify': [shown, '/ip firewall filter print where chain=forward'],
                'undo': [shown, f'/ip firewall filter remove [find where comment="{tag}"]']}
    if platform == 'windows':
        blocked = _without(source, [k['source'] for k in keep])
        if not blocked:
            return None                                 # never `-RemoteAddress  -Action Block`
        remote = 'Any' if source == 'any' and not keep else ','.join(blocked)
        shown = f'Get-NetFirewallRule -DisplayName "{tag}"'
        return {'commands': [(f'New-NetFirewallRule -DisplayName "{tag}" -Direction Inbound -Protocol TCP '
                              f'-LocalPort {number} -RemoteAddress {remote} -Action Block')],
                'backup': [WINDOWS_BACKUP], 'verify': [shown],
                'undo': [shown, f'Remove-NetFirewallRule -DisplayName "{tag}"']}
    return None


_NO_LINES = {
    'unidentified': 'No exact lines: the device was not identified.',
    'rules_split': ('No exact lines: other access rules split this path - part of the access to keep is forbidden '
                    'again, or the reverse - and lines for that are easy to get wrong.'),
    'conflict': 'No exact lines: the access rules disagree for part of this path - settle them first.',
}


def _path_text(guide: dict, service: str, wireless: bool) -> list[str]:
    src, dst, number = guide['source'], guide['destination'], guide['ports'][0]
    from_where = 'anywhere' if src == 'any' else src
    text = [f'What: {service} (TCP {number}) on {dst} answers from {from_where}'
            + (f", which access rule {guide['rule']} forbids." if guide['rule'] else '.'),
            'This shows access to the service, not a login: the audit broke into nothing.']
    if guide['where'] == 'router':
        text.append(f"Where: on the device that routes between {from_where} and {dst} - the gateway of this place "
                    f"is {guide['router'] or 'unknown'}"
                    + (' (MikroTik)' if guide['platform'] == 'routeros' else '')
                    + f'. If {dst} sits behind another router, the change belongs there.')
    else:
        text.append(f'Where: {dst} is in this segment, so the router does not see this traffic - change it on '
                    f'{dst} itself' + (', or turn on client isolation on this Wi-Fi.' if wireless else '.'))
    if guide['keep']:
        text.append('Keep: ' + '; '.join(f"{k['source']} -> {k['destination']} {k['service']} (rule {k['rule']}"
                                         + (f": {k['note']}" if k['note'] else '') + ')' for k in guide['keep'])
                    + ' - these lines go before the block.')
    if guide['keep_unknown']:
        text.append(f'Who still needs {dst}? No access rule allows anyone there: add those who need it as '
                    'allowed rules first, or they lose access too.')
    if guide['platform'] == 'routeros' and guide['commands']:
        text += [('Before: save a copy (/export file=before-netaudit) and work in Safe Mode (Ctrl+X in the '
                  'terminal): if the session drops, the change is undone.'),
                 ('Run the lines in this order. They are added at the end of the forward chain, the allow lines '
                  'before the block; if a rule above them already accepts this traffic, move them above it '
                  '(the second check line shows the order).')]
    elif guide['platform'] == 'windows' and guide['commands']:
        text += ['Before: save a copy of the firewall (netsh advfirewall export, line below).',
                 ('Run the line in PowerShell as administrator on that device. The addresses still allowed are '
                  'left out of the block, because on Windows a block rule wins over an allow rule.')]
    else:
        text.append(f'Steps: on that device, block TCP {number} from {from_where} to {dst}, keep working what the '
                    'access rules allow there, and save a copy of its settings first - its own manual says how. '
                    + _NO_LINES[guide['reason']])
    text.append('Verify: run the audit again from this same place. For a block of the whole device, also run it '
                'from an allowed place right before and right after: that shows "probably blocked", not proof.')
    text.append(f"Undo: remove exactly the lines tagged {guide['tag']} (the undo lines)." if guide['undo'] else
                'Undo: remove the rule you added for this finding.')
    text += ['This does not fix the software: a vulnerable service stays vulnerable, only fewer computers reach it.',
             'NetAudit applies nothing: you copy and run the lines yourself, or not.']
    return text


def _path(finding: dict, kind: str, *, source: str, destination: str, number: int, rule: str | None,
          device: dict | None, own: str, router: dict | None, rules: list[dict], tag: str,
          wireless: bool) -> dict:
    where = 'host' if device is not None and device.get('segment') == own else 'router'
    if where == 'router':
        platform = 'routeros' if router and router.get('vendor') == 'MikroTik' else None
    else:
        platform = 'windows' if device is not None and device.get('kind') != 'router' and is_windows(device) else None
    keep, reason = _keep(rules, source, destination, number)
    lines = None
    if reason is None and platform is not None:
        lines = _commands(platform, source, destination, number, keep, tag)
        reason = None if lines is not None else 'rules_split'
    guide = {'tag': tag, 'kind': kind, 'where': where, 'platform': platform,
             'router': (router or {}).get('ip'), 'source': source, 'destination': destination,
             'ports': [number], 'rule': rule, 'keep': keep,
             'keep_unknown': not any(r['decision'] == 'allow' and _overlaps(r['destination'], destination)
                                     for r in rules),
             'reason': reason or (None if lines else 'unidentified')}
    guide.update(lines or {'commands': [], 'backup': [], 'verify': [], 'undo': []})
    guide['text'] = _path_text(guide, _SERVICE_OF.get(number, f'TCP {number}'), wireless)
    return guide


def _plan(own: str, router: dict | None, tag: str) -> dict:
    return {'tag': tag, 'kind': 'plan', 'where': 'design', 'platform': None, 'router': (router or {}).get('ip'),
            'source': own, 'destination': None, 'ports': [], 'rule': None, 'keep': [], 'keep_unknown': False,
            'reason': None,
            'commands': [], 'backup': [], 'verify': [], 'undo': [],
            'text': [f'What: {own} is one flat network - workstations or servers share it with phones and printers.',
                     'Plan: split it into segments (VLANs or subnets): staff, accounting, servers, printers, guests.',
                     ('Write the access rules between them first (the "Access rules" part of the Network audit '
                      'tab): who must reach accounting and the servers, and for what.'),
                     ('Then create the segments on the router and the switches, move the devices, make the guest '
                      "Wi-Fi its own network with client isolation, and save a copy of each device's settings "
                      'before you change it.'),
                     'Verify: run the audit from each segment afterwards.',
                     'NetAudit applies nothing: this is a plan for you to carry out.']}


def attach(findings: list[dict], *, client: str, vantage: dict, router: dict | None, devices: list[dict],
           segments: list[dict], rules: list[dict], run_at: str) -> None:
    """Put a 'guidance' on every NET-POL-001, NET-SEG-001 and NET-SEG-002
    finding of one audit."""
    own = next((s['cidr'] for s in segments if s.get('own')), vantage.get('subnet', ''))
    by_ip = {d['ip']: d for d in devices}
    by_id = {r.get('id'): r for r in rules}
    address = vantage.get('address', '')
    wireless = bool(vantage.get('wireless'))
    for f in findings:
        fid = f.get('id') or ''
        control = fid.split(':')[0]
        if control not in ('NET-POL-001', 'NET-SEG-001', 'NET-SEG-002'):
            continue
        tag = instance_tag(client, fid, address, run_at)
        if control == 'NET-SEG-002':
            f['guidance'] = _plan(own, router, tag)
            continue
        parts = [unquote(x) for x in fid.split(':')[1:]]
        number = int(parts[-1])
        if control == 'NET-POL-001':
            rule = by_id.get(f.get('rule'))
            if rule is None:
                continue
            f['guidance'] = _path(f, 'violation', source=rule['source'], destination=parts[1], number=number,
                                  rule=rule.get('id'), device=by_ip.get(parts[1]), own=own, router=router,
                                  rules=rules, tag=tag, wireless=wireless)
        else:
            f['guidance'] = _path(f, 'isolation', source=parts[0], destination=parts[1], number=number, rule=None,
                                  device=None, own=own, router=router, rules=rules, tag=tag, wireless=wireless)
