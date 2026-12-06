# Changelog

## Unreleased

- PrestaShop, modules and libraries: the check now names the modules a shop
  shows on its home page, reads a module's version from its config.xml when
  that file is public, and matches it against OSV.dev (official modules)
  and the Friends of Presta advisories (third-party modules, CC BY-SA 4.0,
  their authors named with each item). A public installed.json or
  composer.lock is read up to 4 MB: libraries (Symfony, Twig, Smarty,
  Guzzle, PhpSpreadsheet...) are matched against OSV.dev, and a module's
  version there is only what shipped with the core - it is never judged
  as the installed one, so such a module is "possibly affected - check on
  the server" and its current version stays "not checked". At most 20
  config.xml requests per check, no retry, no redirect followed. The tab
  shows a modules table.
- PrestaShop: a new "PrestaShop" tab and the `prestashop_external` check
  (`netaudit run prestashop_external --url https://shop.example`). It sees
  a shop the way any visitor does, GET requests only: the exact core
  version from the shop's cookie name (or a public docs/CHANGELOG.txt),
  the core's known vulnerabilities from PrestaShop's own advisories on
  GitHub merged with OSV.dev (OSV alone missed the eighteen advisories of
  November 2026), whether a newer release of the line is out, a left
  installer, the back office at /admin/, public copies of the
  configuration, composer.lock, docs/, logs and .git, PHP errors, the
  cookie's Secure flag, HTTPS and headers. Advisories that cannot be
  compared with the version are listed as not checked, never as none. A
  protection page (Cloudflare and the like) is "blocked", not "not
  PrestaShop". Nothing is run on the shop: the installer and the admin
  folder are seen through static files only, since opening the admin login
  of a 1.7/8 shop renames its folder. The advisory copy is refreshed at
  most daily and kept next to the database.
- Network audit: the general advice for one flat network, the router's
  management services, UPnP on the router, SMBv1 and unsigned SMB no longer
  shows RouterOS, PowerShell or Samba lines. It was shown whatever the
  router or SMB server really was, and a "MikroTik:" or "Windows:" label
  does not make a line fit this device. The advice now says what to change
  and how to do it safely, and points to the device's documentation; exact
  lines stay only in the guides, for an identified platform. Old saved
  reports show the new text too.
- Network audit, the retest after you change the network by hand: "Retest"
  in the tab or `netaudit lan-retest --client X [--json]` compares the
  newest audit from each place with the previous comparable one (same
  computer, address, range and level). Each finding is still there,
  closed, new, not verified, rules changed, or not comparable. "Closed"
  needs proof from that same new probe: the port refused the connection,
  or it was silent while another port of the device answered. A device
  that did not answer at all, a timeout or a scan error is "not verified".
  Audits from other places are only context ("probably blocked" when the
  device answered there within 30 minutes before and after), never proof.
  When the access rules' decision for a path changed, the row says "rules
  changed" instead of comparing. For a device's own problem (SMBv1, a
  known vulnerability…) the retest keeps "reachable from here" apart from
  "fixed on the device": blocking the port does not fix the software.
  Read-only: it compares saved reports.
- Network audit, how to fix it by hand: a forbidden service that answers
  (`NET-POL-001`), a sensitive service of another segment (`NET-SEG-001`)
  and one flat network (`NET-SEG-002`) now come with a guide built from
  what was seen. It says where the change belongs (the router between the
  two networks, or the device itself in this segment), which access must
  keep working (the access rules' allow lines go before the block - only
  what the rules really allow there, after their precedence - and a
  warning when no rule allows anyone there), and how to check and undo it.
  Exact lines only for an identified platform: RouterOS on a router
  identified as MikroTik (added at the end of the forward chain, a backup
  and Safe Mode first), a Windows Firewall rule on a device whose answers
  say Windows (allowed addresses left out of the block); otherwise a
  checklist that says why (also when the rules split the path too finely
  for safe lines). Every line of one fix carries its own tag
  (`netaudit-fix-…`), and undo removes exactly those lines. In the tab the
  lines can be copied; NetAudit never runs them.
- Network audit, access rules: per client, the owner says from where (a
  subnet or an address) to where which service is allowed or forbidden -
  in the tab ("Access rules") or `netaudit lan-policy show|set --client X
  [--file rules.json]`; every save is a revision. The audit judges every
  open port by the rules that apply from the machine it runs on: a forbidden
  service that answers is `NET-POL-001` (access to the service, not a
  login), two equally specific rules that disagree are `NET-POL-002`, a
  path no rule covers stays "unknown" and keeps its isolation finding; a
  sensitive mark alone is not a rule. Ports a forbid rule names are probed
  on its destinations (at most 20 more a run); what the rules could not
  check is named as not checked. Each device now records which ports were
  probed and how they answered (open, closed, filtered). The report says
  where the scan ran from and that the internet is not tested. Nothing is
  ever changed on a device.

## 1.4.0 — 2026-11-27

- Network audit: a new **Network audit** tab and the check `lan_audit` for
  an auditor plugged into a client's network (cable or Wi-Fi). After the
  auditor confirms the owner's written permission it finds, with no password
  and no root: where this machine is (interface, subnet, gateway, DNS), the
  devices of this segment - by TCP probes and by ARP, so a PC whose firewall
  drops every probe is still found - the router and its model and firmware
  (MAC vendor, service banners, UPnP, MikroTik's MNDP) and whether that
  firmware line still gets fixes (endoflife.date), every device's common TCP
  ports and services, and misconfigurations: SMBv1, SMB signing not required,
  Telnet, FTP, RDP and RDP without NLA, VNC without a password, databases
  open to the segment, plain-HTTP admin pages of printers and network
  devices, expired or self-signed certificates, weak SSH algorithms, router
  management open to the segment, UPnP; LLMNR name queries heard on the
  network. Level 2, with its own confirmation, also tries anonymous FTP,
  Redis without a password and MS17-010. nmap runs as a normal user (TCP
  connect only), scripts are named one by one, no login is ever tried at
  level 1, only private (RFC 1918) networks are scanned and a subnet bigger
  than /22 is cut to the /24 around this machine. The result: a map of the
  segment (router, devices coloured by their worst problem), device cards,
  findings with advice in Russian and English (Windows, MikroTik and Linux
  commands), what was not checked, and next steps. The network report is not
  sent to AI analysis unless the run allows it. Needs `nmap` (`sudo apt
  install nmap`). Ids `NET-*`, `RTR-*` in `docs/checks/finding_ids.md`.
- Network audit, segments: the audit also finds the other subnets behind
  the router (`.1`/`.254` of the nearby private ranges and of DNS servers'
  and domain controllers' ranges, probed without root; at most 8 swept, the
  rest named), the domain's controllers from its DNS, and scans what it
  finds there with the same rules. Each subnet is a segment on the map; the
  auditor names them ("Accounting") and marks sensitive ones in the tab
  (kept per client). A sensitive service of another segment that answers
  from the auditor's (SMB, RDP, WinRM, VNC, SSH, databases...) is
  `NET-SEG-001`, high into a sensitive segment, drawn as a red arrow; one
  flat network is `NET-SEG-002`. Audits of one client from several places
  (staff desk, guest Wi-Fi) merge into one map.
- Network audit, known vulnerabilities: the versions the audit reads are
  looked up - a Debian package revision in a banner (OpenSSH 9.2p1 Debian
  2+deb12u3) in OSV for that Debian release (`NET-VULN-002`: CVEs fixed in
  newer revisions, "update the package"; `NET-VULN-003`: CVEs no revision
  fixes yet, to check and mitigate), any other version by its CPE in
  NVD (`NET-VULN-001`, possible matches to verify, at most 10 per service),
  the router's RouterOS version in NVD (`RTR-VULN-001`); a CVE the CISA KEV
  catalog lists as exploited in the wild is at least high. Ubuntu banners
  and services without a version are named as not checked, not guessed. Only product names
  and versions leave the network; a box in the tab turns the lookups off.
  NVD without a key is paced (5 requests in 30 s) and capped per run.

## 1.3.0 — 2026-11-25

- Laravel: a new **Laravel** tab next to WordPress and the check
  `laravel_external`, by site address, GET requests only. It tells Laravel
  by its cookies (or an open Laravel file) and looks for what a visitor can
  reach by mistake: a public `.env` or a copy of it (only the names of the
  keys are reported, never their values), Ignition's debug page, the
  Debugbar, Telescope and Horizon, `storage/logs/laravel.log`, composer
  files, `.git`; the session cookie's Secure, HttpOnly and SameSite; HTTPS,
  the http redirect, the certificate and three headers, as for WordPress.
  A Laravel site does not show its version: when `composer.lock` or
  `vendor/composer/installed.json` is public, its versions are checked —
  whether the Laravel release still gets security fixes (endoflife.date) and
  the known vulnerabilities of every package (OSV.dev, GitHub Advisory
  Database), each a finding with its CVE, the fixed version and a link.
  Otherwise the version and the vulnerabilities are "not checked", never
  "none". The same score and verdicts as the WordPress tab; ids `LV-*` in
  `docs/checks/finding_ids.md`. The WordPress check's request and transport
  code is now shared (`netaudit_pkg/webprobe.py`); its results are as before.
- Laravel on the server: the SSH check `laravel_server` (Audit tab, Laravel
  section) finds every Laravel project under `/var/www`, `/home` and `/srv`
  - of a zero-downtime deploy only the live release - and checks each by
  reading files: who can read its `.env` files; `APP_DEBUG` and `APP_ENV`,
  from the cached config when there is one (Laravel ignores `.env` then);
  `storage` and `bootstrap/cache` writable by everyone; whether its Laravel
  release still gets security fixes and the known vulnerabilities of its
  installed packages. File contents are read with no more rights than the
  project's owner, never through a folder another account can change; of
  `.env` and the cached config only normalized values of those two keys
  leave the server - never `APP_KEY` or a password - and nothing is run in
  a project. It says what it could not or may not read.

- WordPress: known vulnerabilities of the core and of every plugin whose
  version is known, from Wordfence Intelligence. Each one is a finding with
  its CVE, CVSS score, the fixed version, the record's link and what to do;
  the plugins table counts them. It needs a free Wordfence API key (an
  account on wordfence.com, Integrations), set in Settings and never shown
  again. The feed is downloaded at most once a day and read as a stream into
  a private index next to the database (`~/.netaudit/wordfence.db`), one
  download at a time; an empty or suspiciously small feed never replaces
  the previous data, a failed download keeps it for up to 7 days and says
  so, and the next try waits an hour (six after a rate limit).
  Without a key or the data, vulnerabilities are "not checked", never
  "none"; with them, a site where everything was checked can be "fine".

## 1.2.0 — 2026-11-23

- WordPress: a new tab in the Web and a `wordpress` category with the check
  `wordpress_external` (also `netaudit run wordpress_external --url …`). It
  checks a site the way any visitor sees it, with GET requests only, and
  reports seventeen parts one by one with a score out of 100: HTTPS, the
  http -> https redirect, the certificate's end date, HSTS,
  `X-Content-Type-Options`, framing protection, the WordPress version
  against wordpress.org (insecure, outdated or latest), plugins seen on the
  home page with their version (from the plugin's generator tag, its
  `readme.txt` or the `?ver=` of its files) and whether they are older than
  on wordpress.org, author usernames shown by the REST API, the author
  redirect or the users sitemap, `xmlrpc.php`, a public `debug.log`, public
  copies of `wp-config.php`, directory listing in uploads, `readme.html`
  and `license.txt`. A hidden version, a failed request, a server error or
  a rate limit, and a plugin whose version or latest release is unknown are
  "not checked", never "fine"; the verdict says "not everything was
  checked" and the score names what it could not count. When the server
  gives no answer to tell whether a site runs WordPress, the check says so
  instead of "not WordPress". Known plugin vulnerabilities are not checked
  yet and say so. Redirects are followed only within the site (http to
  https, with or without www), and http counts as redirected only when it
  ends on this site's https.
- `cve_audit` no longer says "no known CVEs found" for WordPress: the
  vulnerability database it uses (OSV) has no WordPress data, so every
  version, however old, looked clean. The WordPress status now comes from
  wordpress.org; without an answer it is reported as not checked.

## 1.1.0 — 2026-10-23

- Trends and the AI history ignore a run without a target (an empty host,
  URL or domain): `netaudit trend` listed `systemd_hardening host=` for a
  Web run with an empty host field, and two such runs were each other's
  history for the AI. The run's error is still shown and notified.
- Security: `dig --hostname -f<file>` (CLI, or the same value in a Web API
  request) made dig read a local file in batch mode, and its lines came back
  in the check's error, in the report and in the AI request. A check's
  target is now checked before anything runs: a host name or an IP address
  that never starts with `-` (`ping`, `mtr`, `tcptraceroute`, `arping`,
  `dig`, `dns_audit`, `cert_transparency`, `iperf`, MikroTik router), an
  `http://` or `https://` URL (`file://` was fetched by `curl`), email
  addresses, a network interface name. `dig` record type is now a list.
  Numbers have ranges: port 1-65535, count 1-1000, durations 1-3600 s,
  lines 1-100000, hops 1-64, window up to 720 h. A wrong value is refused
  (`Wrong value: …`, Web API: 400); the message never shows the value. The
  Web form's values all pass.
- Telegram notifications of a timer job (`run --notify --job`, written by
  `setup-timer`) compare with the job's own previous run. Before, a manual
  or Web audit in between became "the previous run": a new problem it found
  was then "persisting" for the job and its alert was never sent. The saved
  report of a job run has a `job` key; a host the job has never audited
  falls back to any earlier run, as before.
- Stable finding ids for the remaining state checks: `aide_check`,
  `cert_transparency`, `cve_audit` (one id per package and vulnerability,
  e.g. `CVE-VULN-001:nginx:CVE-2023-44487`), `log_discovery`, `lynis_audit`
  (by Lynis test id), `rootkit_check` and `sql_injection`. Trends, the AI
  context and Telegram notifications now say which of their problems was
  fixed, appeared or persists, not only that the count changed; titles with
  changing numbers (`files changed: 12`) no longer matter. Only an `id` key
  is added; titles, severities and order are unchanged. The catalogue is
  `docs/checks/finding_ids.md`.
- Firewall audit (`server_audit`): "iptables INPUT is effectively open"
  (FW-IPT-001, high) is no longer reported when the input is filtered by
  nftables. With the nf_tables backend, the Debian and Ubuntu default,
  `iptables -S` shows only the iptables-nft tables, so a host with a native
  nftables or firewalld firewall got a false HIGH. Now it is "ok" and names
  the nftables chain that surely drops a new TCP connection from a public
  address to a port no rule names. A drop for some packets
  (`ct state invalid drop`) or for IPv6 only does not count, and a rule that
  may accept everything (`ip saddr 0.0.0.0/0 accept`, `ct state new accept`,
  a named set) keeps the HIGH. When `iptables -S` warns about unread iptables-legacy tables,
  the result is "could not determine" (FW-IPT-002). The detail names the
  backend (`iptables -V`). If the nftables ruleset cannot be read, the HIGH
  stays and the detail says so.
- Web: every check reads in Russian in the Russian interface. 15 checks
  (`aide_check`, `backup_check`, `breach_check`, `cert_transparency`,
  `docker_audit`, the log audits, `kernel_hardening`, `nginx_hardening`,
  `rootkit_check`, `speedtest`, `ssh_hardening` and others) had their name,
  description and options in English, and the `sql_injection` choices were
  shown in English because their translations were keyed by old values. A
  test now keeps every check, parameter and choice translated. The English
  interface is unchanged.
- Web: the Telegram hint in Settings says what uses the token and chat ID
  (scheduled audits: `run --notify`, `setup-timer`) instead of "for future
  background monitoring".
- Security: a number option could carry a shell command to the audited
  server. `ssh_auth_audit --lines '5; id'` (CLI, or `"lines": "5; id"` in a Web
  API request) ran `journalctl -n 5; id` there, when the check fell back to
  the journal. Number values are now checked (below), and the journal command
  quotes the value, as the file command already did.
- CLI `run` and the Web API check option values against their type before
  anything runs. A yes/no option takes `true`/`false` (also `yes`/`no`,
  `1`/`0`, `on`/`off`); before, the CLI passed the text on, so
  `--auto_install false` or `--use_rkhunter false` worked as "yes". A number
  takes a number, and a choice takes one of its values (`netaudit list` now
  shows them; `aide_check --mode check`/`init` keep working). A wrong value
  is refused before any password prompt (`Wrong value: …`; Web API: 400),
  and the message names the flag and what it takes, never the value. The Web
  form sends the right types and is unchanged. Old CLI reports saved a yes/no
  option as text: trends read them as the check did, so the first run with a
  real "no" shows the setting as changed.
- Trends no longer call a finding "resolved" when the check settings changed
  between the two compared runs: for example a subdomain dropped from the
  `dns_audit` list, a directory dropped from `backup_check`, a relaxed
  threshold, or another `systemd_hardening` unit. Such a run looked at
  something else, so every finding that disappeared is "not evaluated", and
  the change lists the settings (`params_changed`, names only). This applies
  to CLI and Web trends, the AI context and the Telegram notification.
  A missing setting counts at its default, so CLI and Web runs with the same
  values compare equal; how NetAudit connects (`user`, `port`, `key_path`)
  and `auto_install` are not settings. Reports are not changed.
- CLI `run` refuses a site check whose target was not given, when its default
  target is the placeholder `example.com`: `ssl`, `http`, `security_headers`,
  `web_security_external` (`--url`), `dns_audit`, `cert_transparency`
  (`--domain`). Before, `run dns_audit` alone audited `example.com` and the
  report looked like one about your site. The message names each check and
  its flag; nothing runs and no password is asked for. `netaudit list` shows
  these parameters as `required`. `--quick --url` is unchanged. Network
  diagnostics keep their defaults (`ping` → `8.8.8.8`), and the Web form is
  unchanged: it shows the address in the field.
- CLI `run` refuses a flag that none of the selected checks takes, before
  anything runs or asks for a password. Before, it was dropped silently, so
  `run ports firewall --host X` checked this computer, `run dns_audit --url U`
  checked `example.com`, and a typo vanished. The message names the flags (not
  their values) and hints at the right target flag. This also refuses
  `--quick` with both `--url` and `--host` (the site bundle takes no `--host`).
- Docs: a step-by-step guide in English and Russian (`docs/guide.md`,
  `docs/guide.ru.md`), linked from the top of both READMEs: installation,
  opening the Web interface locally, through an SSH tunnel, behind nginx or
  directly with the one-time generated password, SSH access to audited
  servers, several servers, AI and Telegram settings, scheduled audits,
  updating, backups and common errors.
- `/api/settings` no longer returns the MikroTik password or the Web login
  hash and salt; it returns only the settings page's values, with each key
  and token as a set/not-set flag. Saving through it accepts only those keys:
  any other key (the Web login, MikroTik capture, unknown names) is refused
  with 400 before anything is written. The Web login and MikroTik capture
  keep their own endpoints. A script that read or wrote other keys here
  must use those endpoints.
- Scheduled audits with Telegram notifications. `netaudit setup-timer` writes a
  systemd service and timer that run `run … --hosts-file … --notify` (it never
  installs them). `run --notify` sends one plain-text message when a check
  failed or collected only part of its data, or when new problems at or above
  `--notify-min-severity` (default `medium`) appeared since the previous run.
  The message is built from all hosts and findings of the run, the report is
  saved before sending, a failed delivery makes the run exit non-zero, and
  the bot token is kept out of logs and error texts. No message does not mean
  "all fine": see README, "Scheduled audits and Telegram notifications".
- `~/.netaudit` is now `0700` and its database `0600`, also on existing
  installs; the database holds the AI key, the Telegram token and the
  MikroTik password. When the mode cannot be fixed (another owner),
  NetAudit stops with an error naming the file.

- CLI `--quick` now audits only the target you name. The server bundle
  (`--quick --host`) ran `ports` and `firewall` on the machine NetAudit runs
  on, so a report for another server showed NetAudit's own ports and firewall,
  even when SSH failed. They are replaced with `ssh_audit`, which reads the
  target's ports, firewall and fail2ban over SSH. The site bundle
  (`--quick --url`) ran `dns_audit` on `example.com`; it now runs it only with
  `--domain` and otherwise skips it with a hint.

- Saved multi-host reports now have a read-only host summary and same-check
  comparison in the CLI (`summary <report_id> [--check ID]`) and Web report
  view. Collection errors, incomplete log coverage, warnings, unknown result
  formats, and duplicate host instances remain distinct from zero observed findings.
- Web: saved SSH hosts (Settings → "SSH hosts": host, user, port, key path; never passwords)
  and a picker on the audit tab that fills one host block per chosen host in the selected SSH
  checks. `/api/hosts` refuses a password in the payload with 400 and never echoes it back;
  the database has no column that could hold one.
- Multi-host runs use bounded workers (4 by default, configurable 1–16) and
  share at most 8 active instances across one Web process. Web estimates
  account for bounded batches, and oversized requests are rejected before
  running checks (64 instances per check, 256 per request). Stopping a streamed
  run leaves queued hosts unstarted and marks each one explicitly in the report.

- CLI: `netaudit run <checks> --hosts-file hosts.json` audits several servers in one run. The
  file is a JSON array of `{"host", "user", "port", "key_path"}` records without passwords;
  passwords are only asked for (`--password -`). A duplicate host, a secret in the file, a
  check without a `host` parameter or an unreadable key file is refused before anything runs.
  `--max-parallel N` (1–16, default 4) sets how many hosts run at once. A repeated `--host` is
  now an error (use `--hosts-file`); other repeated parameters keep the last value as before,
  except in a group run, where any repeat is an error.

- SSH host keys are no longer lost when NetAudit connects to several new hosts
  at once (Web runs the hosts of a check in parallel). Before, on a fresh
  install only the last host's key was kept, so the others were trusted again
  as "new" on the next run; and a different key for the same host could replace
  the one just saved. `~/.netaudit/known_hosts` is now updated under a lock and
  replaced atomically, and a conflicting key is refused like any host key
  mismatch.

- `docker_audit` now confirms whether its Docker TCP socket configuration
  probe completed. Missing optional config files are allowed; read failures,
  SSH interruptions and inconsistent probe results are reported as collection
  gaps instead of silently appearing clean. Container findings remain visible.

- `dns_audit` appears in trends (`netaudit trend dns_audit <domain>`, Web
  trends, AI trend context). A DNS query that did not resolve marks its
  section as not evaluated: findings from the previous run there are listed
  as `not evaluated`, not `resolved`. The same now holds for other checks
  that report a collection gap as an `info` finding requiring manual
  verification (for example `web_security_external` when it could not test
  old TLS versions).

- Rootkit, Lynis and AIDE audits now require a confirmed sudo command result
  before reporting a clean scan. Failed or partial runs are marked incomplete;
  AIDE change bitmasks and rootkit warnings remain visible.

- `deploy.sh` (layout B) backs up the files it changes and the database before
  copying, rolls back by itself when tests, the restart, the smoke test or
  writing the deployment manifest fail, and has `./deploy.sh --rollback`. It
  deploys everything since the last deployed commit (not only the last pull),
  removes files deleted in git, and treats HTTP 401 from the smoke test (Basic
  Auth on) as a warning. Failing to remove an old backup after a finished
  deploy is a warning too.
- In the Russian interface, the SSH fields shared by many checks (host, user,
  port, key, SSH and sudo passwords, log lines) are translated even where the
  check itself has no translation yet.
- `lynis_audit`, `rootkit_check`, `aide_check` and `docker_audit` find tools in
  `/usr/sbin` for a non-root SSH user (lynis and chkrootkit live there on
  Debian); when the presence check itself fails they say so instead of
  "not installed", and `auto_install` never installs over such a result.
- SSH checks that use sudo have a separate **Sudo password** field
  (`sudo_password`). It goes to `sudo -S` on stdin and is never stored; when it
  is empty the SSH password is used, as before. The `password` field is now the
  SSH login password only. CLI: `--sudo_password -` asks for it without echo.
- `sql_injection` no longer reports "no input points found" for a page it
  could not fetch, and `breach_check` reports an address as partially checked
  (summary key `partial`) when one of the selected sources failed.
- A refused sudo is explained (no password, password not accepted, not allowed
  by sudoers) instead of "requires root" for `nginx -T`, `sshd -T` and
  `sysctl -a`; a failing `nginx -T` reports nginx's own error.
  `kernel_hardening` reads `sysctl -a` without sudo when sudo refuses and runs
  in full when every audited key is readable.
- sudo now runs the real command instead of `sh -c '<command>'` for the
  Fail2Ban and firewall parts of `server_audit`, `systemd_hardening`, Logs
  Audit reads of root-only files, and `aide_check`. Narrow `sudoers` rules for
  one binary (including the Fail2Ban `status-wrapper` mode) now work without a
  password. README "SSH and sudo" lists the exact commands.
- Docker, backup and log discovery checks distinguish failed collection from
  confirmed absence. Incomplete container inspection, backup listing or
  integrity checks, and unknown log metadata now surface for manual review.
- When sudo refuses a command, the report shows sudo's own message. A host
  where sudo refuses `fail2ban-client status` now reports `F2B-STAT-003`
  ("status could not be confirmed even with sudo") instead of `F2B-STAT-001`
  ("could not determine fail2ban status"); both are low. Trends show this
  once, as one finding resolved and one new.
- The systemd sandboxing audit now confirms a unit's `LoadState` and requires
  a nonempty directive model before reporting it as hardened.
- `aide_check` no longer reports "AIDE database initialized" when sudo refused
  `aide --init` or the new database was not moved into place, and a refused
  sudo is no longer reported as a missing database.
- UFW, Fail2Ban and MySQL/MariaDB presence checks include system binary
  directories in the SSH PATH lookup. Bash exit 1 and dash exit 127 with
  empty output mean confirmed absence; malformed output remains unknown.
- An encrypted SSH key that ssh-agent does not provide fails with an explicit
  error. The SSH `password` field is labelled as the sudo password too.
- `ssl` reports a failed certificate verification (expired, self-signed,
  wrong host) instead of `ok` when openssl is installed.
  `web_security_external` detects servers that still accept TLS 1.0/1.1 on
  hosts with OpenSSL 3 (it could not before) and says when it could not
  test them; an unreachable site is an error, not a list of missing
  headers; a sensitive path that could not be requested is reported as not
  checked. Security headers are read from the final response of a redirect
  chain.
- Removed the unused `SSHExecutor.needs_sudo_password()`.
- Raw outputs no longer hide failures: `ssh_audit` keeps journalctl's
  permission hint and exit status and no longer prints "no access" for an
  sshd_config without the grepped lines; `dig` reports the DNS status
  (NXDOMAIN, SERVFAIL as an error); the local `firewall` check shows why
  `ufw`/`nft` failed; `ping`/`arping` report unparsable output as an error.
- Web presets no longer store or return SSH passwords; enter the password
  again after applying a preset. Presets saved earlier are stripped when read,
  and `scrub_legacy_secrets` now also removes passwords from the `presets`
  table (dry-run prints `presets=`, `presets_affected=`, `presets_malformed=`).
- Command injection fixes: `cve_audit` quotes paths found on the target
  (WordPress and composer.lock locations, which any user who can write under
  `/var/www` or `/home` controls); `systemd_hardening` accepts only valid unit
  names; `backup_check` accepts only absolute directories and quotes them;
  the MikroTik `target_ip` must be an IP address.
- `cve_audit`: when the OSV vulnerability database cannot be reached (or
  answers with an error or non-JSON), packages are reported as "CVE matching
  could not be completed" instead of "no known CVEs found". A host where
  not even the running kernel was detected is reported as an error.
- `requirements.txt` and package metadata require pydantic 2 explicitly
  (`pydantic>=2.0`); the Web
  settings endpoint for history capture no longer uses the pydantic v1 API.
  Tests use `httpx2` via both dev requirement paths, as starlette's TestClient now expects
  (`requirements-dev.txt`). pytest runs without deprecation warnings.

## 1.0.0 — 2026-10-08

- Add deterministic history for state findings, server audit sections, and
  hardening scores in the CLI and web interface. A missing finding is marked
  **not evaluated** when its area could not be checked.
- Show SSH authentication, Nginx, kernel, and Fail2Ban log results as bounded
  observations without state-style resolved/new claims.
- Add stable IDs to supported findings. Findings without an ID still count
  toward observed severity totals but are not matched across runs.
- Add strictly prior report history and deterministic changes to AI context.
- Save execution context for web runs and redact SSH password parameters on
  report write, read, and AI egress. Add an opt-in legacy SQLite scrub tool;
  no existing database is rewritten automatically.
- Escape saved report, AI, and history data in the web interface to prevent
  stored script execution. Correct SSH log source failure handling and replace
  deprecated FastAPI lifecycle hooks.
- AI analysis of a saved report no longer receives that same report as its own
  "previous" run, and analysing an older report never uses later runs.
- Report one version everywhere: the web API said 2.0 while the CLI said 0.2.0.
- CI lints with the full Ruff rule set of a pinned Ruff version; remaining
  exceptions are point-in-place `noqa` with a reason.

Upgrading an existing server: see [docs/upgrade_to_1_0.md](docs/upgrade_to_1_0.md)
(database backup, checks, optional removal of old SSH passwords, rollback).
