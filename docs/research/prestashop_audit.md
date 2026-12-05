# PrestaShop section: research and draft contract

Status: contract approved, MODE: MANUAL (USER 2026-11-30: «Утверждаю» on
"the contract and PR 1: the tab, the check from outside, core
vulnerabilities, tests and the stand" - §8 with the recommended answers:
PR 1 = PS1 + PS2 + PS3 + their PS6 tests and stand, PR 2 = PS4, PR 3 =
PS5, the live check on the CI stand only). Researcher and executor:
Claude. Reviewer: GPT/Codex (research AGREED pass 3 / 3 on rev. 3). Base: `main` @ `65429b2` (1.4.0 + Unreleased). Dates, versions
and counts are as of 2026-11-30.

Marks: **[FACT]** read in the source named, or seen in a live request to a
public data API on 2026-11-30; **[HYPOTHESIS]** follows from the source but
has not been seen on a running shop; **[UNKNOWN]** not established. No
PrestaShop shop was contacted: the sources are the PrestaShop code on
GitHub (tags `1.6.1.24`, `1.7.8.0`, `1.7.8.11`, `8.0.0`, `8.2.9`, `9.2.1`)
and public vulnerability APIs.

PrestaShop sits between the two earlier sections. Like WordPress, it gives
its **exact version** to any visitor, though not in a meta tag: the name of
its cookie is an md5 of the version (§3.2). Like Laravel, its project files
are protected by the web server's rules, and on nginx those rules are often
missing (§3.4). Unlike both, the main source of vulnerability data (OSV)
is three weeks behind for the core (§2.1): a check built on OSV alone would
call a vulnerable shop clean.

Revision 3 (2026-11-30) after GPT/Codex review pass 2: the core range
policy without any inference from dates (OSV's reviewed ranges, git
ancestry, affected and ambiguous side by side) and recounted (§2.1); the
cookie's attributes per hop (§3.2). Revision 2 after review pass 1
(R1–R4): an explicit range policy for the core advisories (§2.1), the
webservice is not a version source (§3.2), cookies of redirects and
challenge pages (§3.2, §3.5), the installer's exposure kept apart from its
advisories (§3.4), support only as PrestaShop states it (§2.4), one id
scheme (§5), tests in each PR (§8).

**What NetAudit gets** (USER: «надо это сделать в программе, как сделали
для wordpress и laravel»), in three PRs:
- PR 1: a **PrestaShop tab** in the Web (site address → Check) and the
  `prestashop` category in Web/CLI; the check `prestashop_external` (§3):
  is it PrestaShop, the exact core version, known core vulnerabilities and
  whether the version is outdated, a left installer, the default admin
  folder, public configuration/project files/logs, HTTPS and headers; the
  WordPress/Laravel result view, score and history; RED/GREEN tests and an
  E2E stand in CI in the same PR (as in each PR below).
- PR 2: modules in the same check (§3.3): visible modules, their versions
  when public, official modules via OSV, third-party via Friends of Presta
  (its terms for a local index settled first).
- PR 3: `prestashop_server` over SSH (§4) in the Audit tab: every install,
  core file integrity, files with secrets, debug mode, modules on disk.

## 1. What NetAudit has today (`65429b2`)

- Nothing PrestaShop-specific: `grep -ri prestashop` over the package, Web
  and tests finds nothing [FACT].
- `cve_audit` (SSH) reads the first `composer.lock` under `/var/www` and
  `/home` (`netaudit_pkg/checks/cve_audit.py:260`, `:403–447`). On a
  PrestaShop server that can be the shop's root `composer.lock`: it lists
  Symfony and the bundled modules, never `prestashop/prestashop` itself
  (the root package is not in its own lock) [HYPOTHESIS], so the core is
  silently not checked there.
- `web_security_external` counts a sensitive path as open on HTTP 200
  alone (`server_security.py:1683`, FINDINGS 2026-11-23). Every PrestaShop
  probe below is content-checked instead.
- Reusable as is:
  - `webprobe` (`netaudit_pkg/webprobe.py`): the safe GET with per-hop
    redirect checks and a body cap, `answered()`, HTTPS / redirect /
    certificate / headers, `score()`, `verdict()`.
  - `laravel_data` (`netaudit_pkg/laravel_data.py`): reading a
    `composer.lock` / `installed.json` (`lock_packages`, `:99`), OSV's
    batch read strictly (`vulnerabilities`, `:245`), fixed versions per
    range. It works for any Packagist package, including PrestaShop's
    official modules (§2.2).
  - `wordfence` (`netaudit_pkg/wordfence.py`): the pattern for a feed
    refreshed at most daily, written to a temporary file and swapped in
    only when complete and plausible, with failure back-off and a stale
    window (`refresh`, `:305`; `_ensure_fresh`, `:445`). The Friends of
    Presta index (§2.3) follows it.
  - `laravel_server` (`netaudit_pkg/checks/laravel_server.py`): the
    project search under `ROOTS` (`:51`), reading files with the least
    rights and refusing paths others can change (`_untrusted`, `:377`;
    `_read`, `:440`), tokens instead of file contents.
  - The tab and category pattern of WordPress/Laravel
    (`web/static/index.html:198, 277, 1443, 1966`).

## 2. Vulnerability and version data (requests made 2026-11-30)

| Source | Covers | Access | Terms | Verdict |
|---|---|---|---|---|
| GitHub repository security advisories, `api.github.com/repos/PrestaShop/PrestaShop/security-advisories` | the core: 79 advisories (one page of `per_page=100`, no `Link` header), ranges, patched versions, severity, CVE when assigned; 70 name `prestashop/prestashop`, 29 (2020, patched by 1.7.7.3 at the latest) name no package | free, no key; GitHub's limit for anonymous calls (60 an hour per address) | GitHub API terms; the texts are PrestaShop's, no separate licence stated [UNKNOWN] | **use for the core, first** |
| OSV `querybatch`, ecosystem `Packagist` | `prestashop/prestashop` and the official modules (`prestashop/<module>`) from the GitHub Advisory Database | free, no key, already used by `laravel_data` | GHSA data CC BY 4.0 | **use for official modules; second source for the core** |
| Friends of Presta, `github.com/friends-of-presta/security-advisories` (site `security.friendsofpresta.org`) | third-party modules and themes: 231 advisories | free, no key; the repository as one archive, or 231 Markdown files | each advisory CC BY-SA 4.0 (`_posts/LICENSE`, and a `license` field per advisory in `search.json`) | **use for third-party modules** |
| GitHub releases / tags of `PrestaShop/PrestaShop` | every released version and its date | free, no key | GitHub API terms | **use for "latest of its line" and for the cookie version list** |
| `api.prestashop.com/xml/md5/<version>.xml` | md5 of every file of a release | free, no key | not stated [UNKNOWN]; the same API the official update module reads [HYPOTHESIS] | **use on the server (integrity)** |
| `api.prestashop.com/xml/channel.xml` | "latest per branch" | free | — | **not usable**: stale, says 8.2.1, has no 9.x |
| endoflife.date `api/prestashop.json` | — | — | — | **not usable**: 404, no PrestaShop entry |

### 2.1 The core: OSV is behind [FACT]

Eighteen core advisories were published on 2026-11-09 with 8.2.9 and 9.2.1
(the build blog: 9.2.1 "Eighteen security fixes", 8.2.9 "fixing fifteen
vulnerabilities"). Among them:
`GHSA-8rxw-79mh-gmm5` "Installer can be re-run without an already-installed
check, allowing configuration overwrite" (`>= 9.0.0, < 9.2.1` and
`< 8.2.9`), and `GHSA-h2q4-7fp7-m5jp` "Unauthenticated PHP object injection
in the installer session cookie leads to remote code execution" (high).
Neither is in OSV nor in GitHub's global advisory database (`/v1/vulns/…`
and `/advisories/…` → 404). Only 2 of the 18 have a CVE so far.

**The repository's ranges are not all Composer constraints** [FACT, the
79 records saved 2026-11-30] (review pass 1, R1). Forms found:
`>= 9.0.0, < 9.2.1` (plain); `< 8.2.6 and < 9.1.1` with patched
`8.2.6 & 9.1.1` (one bound per major line, 5 records); a lower bound only,
closed by the patched version (`>= 8.1.0` patched `8.1.6`, `>= 1.6.0.10`
patched `1.7.8.7`; 29 records, most of them 2020); exact lists
(`8.1.0, 8.1.1, 8.1.2, 8.1.3`); a bare version far below its fix (`1.7.0.0`
patched `8.0.1`). Read literally, the lower-bound-only records make 9.2.1
"affected" by four advisories fixed years ago. The comparison therefore
follows a written policy (rev. 3, after review pass 2: no inference from
dates), each rule tested on these exact records:

1. **Two sources, one list.** The repository feed and OSV's records for
   `prestashop/prestashop` are merged by GHSA id. OSV has 27 of the 79
   repository records, and one record the repository does not
   (`GHSA-xx67-2j3v-h76p`, CVE-2018-20717, fixed in 1.7.2.5) [FACT]: each
   source misses something.
2. **A record GitHub has reviewed into OSV** is compared by OSV's
   structured `ECOSYSTEM` ranges (`introduced` / `fixed` /
   `last_affected`; a bound with a pre-release suffix counts as its
   release). Not by OSV's enumerated `versions`: they list only versions
   published on Packagist (no 1.6.x). Check: on these records the policy
   gives exactly OSV's own answer for 1.7.8.6, 1.7.8.11, 8.1.0, 8.1.7,
   8.2.0 and 9.0.0; for 1.6.1.24 it differs only by the OSV-only record of
   rule 1.
3. **Any other record** by the repository's text: package
   `prestashop/prestashop` or none (a core-repository record without a
   package is the core), other packages skipped and counted; terms split on
   `,`, `and`, `&`; a term that is not `op version` or a bare version →
   ambiguous; patched versions split the same way.
4. Several upper bounds (`< 8.2.6 and < 9.1.1`): the bound of the version's
   own major line; a version on a major without its own bound is read
   literally against the lowest bound (1.7 under `< 8.2.6` is affected - as
   OSV also says for these records).
5. **A lower bound only** (`>= 8.1.0`, patched `8.1.6`): on the fix's own
   line the fix closes it; on an older line below the fix it is affected;
   on a later line it is closed **only when git shows the fix release
   inside that line's first release** (`git merge-base --is-ancestor <fix
   tag> <line .0 tag>`, a table built once from the repository, reviewed
   and shipped with its fixtures; residual risk: a later revert). No table
   entry → ambiguous. Release dates are context, never evidence.
6. A single bare version with a fix on another line (`1.7.0.0`, patched
   `8.0.1`): exactly that version is affected, versions between it and the
   fix are ambiguous. A record with no usable entry (an empty
   `vulnerabilities`, no core package) is ambiguous - a coverage gap,
   never "not affected".
7. **Per version, both at once:** every affected record is a finding, and
   every ambiguous record is listed in a "not compared: N advisories" item
   next to them; an ambiguous record never hides a finding, a finding never
   hides the gap. A partly parsed feed is never clean.

Advisories that match a version (policy rev. 3; sketch `core_ranges2.py`
and the ancestry table `ancestry.json`, Claude's scratchpad, recorded in
REVIEW; repository feed + OSV-only records):

| Version | OSV `prestashop/prestashop` | Merged, affected | Merged, ambiguous |
|---|---|---|---|
| 8.2.8 | **0** | **15** | 0 |
| 9.2.0 | **0** | **18** | 0 |
| 9.1.5 | **0** | 18 | 0 |
| 8.1.7 | 5 | 25 | 0 |
| 1.7.8.11 | 14 | 15 | 0 |
| 1.6.1.24 | 23 | 38 | 1 (`GHSA-mc98-xjm3-c4fm`) |
| 8.2.9, 9.2.1 | 0 | 0 | 0 |

The 8.2.8 and 9.2.0 counts agree with the November posts ("fixing fifteen
vulnerabilities", "Eighteen security fixes"); that agreement is context,
not the proof of the policy - the proof is rules 2 and 5 and the fixtures.
(History: rev. 1 counted 19 / 22 / 22 by literal ranges and wrote 0 for
8.2.9 / 9.2.1 without counting; rev. 2 closed lower-bound-only records by
release date - both withdrawn.)

So the core is checked against the repository advisories first, with
pagination followed until no `Link: rel="next"`. If that source fails, the
core is "not checked"; OSV alone never says "none known" for the core. If
OSV fails, its 27 records are read by the repository's text (rules 3–6)
and its own records are missing: the item says so ("not checked: records
only in OSV"), it is not complete. This is the same trap
as W0 for WordPress (`wordpress_audit.md` §2). The cache is refreshed at
most daily, like Wordfence: a failure keeps the previous copy up to a
stated age (7 days), an invalid or partial answer never replaces it, no
copy at all → "not checked".

### 2.2 Official modules [FACT]

PrestaShop 8.2.9 requires 72 `prestashop/*` Composer packages, 9.2.1
requires 75 (`composer.json`): the bundled modules (`blockwishlist`,
`contactform`, `ps_facetedsearch`, …). OSV knows them: `blockwishlist 2.1.0`
→ `CVE-2022-31101`, `productcomments 5.0.1` → `CVE-2022-35933`,
`ps_facetedsearch 3.4.0` → 2, `ps_emailsubscription 2.6.0` →
`CVE-2021-21418`, `ps_linklist 3.0.0` → `CVE-2020-5273`, `autoupgrade
4.10.0` → 1. `laravel_data.vulnerabilities` can ask for them unchanged.

### 2.3 Third-party modules: Friends of Presta [FACT]

- 231 Markdown advisories in `_posts/` (2020: 2, 2021: 3, 2022: 6, 2023:
  141, 2024: 71, 2025: 5, 2026: 3); categories: modules 213, core 13,
  other 5; 228 name a CVE; the latest is 2026-11-14
  (`revsliderprestashop`, critical 9.8, unauthenticated RCE, exploited).
- `search.json` (127 KB) has title, URL, severity, tags, licence, but **no
  affected versions**: the ranges are only in the Markdown body, as free
  text after `* **Impacted release**:`, the module's folder name after
  `* **Product**:` (224 of 231 have it).
- The range text varies. A strict parser (one `<` / `<=` bound, or `>=`/`>`
  with an upper bound, an optional note in brackets) reads **185 of 231**
  (172 upper bound only, 13 both bounds). 10 say "all versions", 9 have no
  range, 27 are other forms ("PS 1.5/1.6: < 1.8.12, PS 1.7: < 2.0.3",
  version lists, "considered truly fixed on …"). Those cannot be compared
  safely: "not compared, check by hand", never "not affected".
- Licence: CC BY-SA 4.0 per advisory. Showing an advisory's facts with its
  title, a link and the licence notice is attribution [HYPOTHESIS: enough
  for a local report; not a legal verdict]. The repository's top
  `LICENSE.txt` is the Jekyll theme's MIT notice and says sub-folders with
  their own licence win, which `_posts/` has. Before PR 2 the terms for
  keeping a local index (an adaptation?) and the notices shown are settled
  and written down; PR 1 does not use this source.
- Coverage is what FOP was told about: many modules sold on the Addons
  marketplace are not in it. "None known" for a third-party module means
  "none in this list", and the report says so.

### 2.4 Support [FACT, from the project's pages]

- The release cycle (`prestashop-project.org/project-organization/release-cycle/`):
  a minor version gets "bug fixes until the next major release. Critical
  bug fixes until the major release following it"; the page calls its
  timelines "guidelines rather than strict rules" and gives no dates.
- The 8.2.9 post (`build.prestashop-project.org/news/2026/prestashop-8-2-9-security-release/`):
  8.2 "is in its extended support phase" and "now receives only security
  and critical fixes"; no end date.
- 9.0, 9.1, 1.7.8 and 1.6: no phase or end date stated on these pages.
  Latest releases (GitHub, 2026-11-09): **9.2.1** and **8.2.9**; the last
  1.7 release is **1.7.8.11** (2024-01-02), the last 1.6 **1.6.1.24**
  (2019-05-02) [FACT].
- So, without deriving a lifecycle from release age (review pass 1): a
  version below the latest patch release of its own minor line is
  "outdated, a newer patch of this line exists" (`PS-CORE-002`, low); a
  support phase is named only where the project names it (8.2:
  security-only, per the 8.2.9 post); for other lines the item says
  "support not stated by PrestaShop; last release X on date" and is not a
  finding. The real risk of an old line is carried by its matched
  advisories (§2.1).

## 3. From outside (URL): what can be checked

GET only, a bounded number of requests (about 30–40; module discovery is
capped), only under the shop's own base URL; no login, no POST, no form
submitted, no guessing of the admin folder or webservice keys.

### 3.1 Is it PrestaShop

| Signal | Source | Mark |
|---|---|---|
| a cookie `PrestaShop-<32 hex>` on any answer of the home page's redirect chain | `classes/Cookie.php` (8.2.9 `:111`, 9.2.1 `:103`, 1.7.8.11 `:96`, 1.6.1.24 `:76`), created in `config/config.inc.php` | name: FACT; set on a visitor's first GET: HYPOTHESIS |
| `var prestashop = {` in the page | `FrontController.php:593–594` (`Media::addJsDef(['prestashop' => …])`, 1.7+) | source FACT; rendered text HYPOTHESIS |
| `robots.txt` beginning "# robots.txt automatically generated by PrestaShop" | `Tools::generateRobotsFile` | FACT; only when the owner generated it |
| `/api/` or `/webservice/dispatcher.php` → 401 with the realm "Welcome to PrestaShop Webservice" | `webservice/dispatcher.php` 1.7.8.11 `:53–60`, 8.2.9 `:57–64` | FACT; proves the endpoint, **not** that the webservice is enabled (below) |
| asset paths `/modules/<name>/`, `/themes/<theme>/assets/` | — | HYPOTHESIS; "combine CSS/JS" settings can hide them |

No sign → `not_prestashop`, nothing judged (like `not_wp`); the home page
not answering → `unreachable`; a challenge or block page (§3.5) →
`blocked`, never `not_prestashop`.

### 3.2 The core version

1. **The cookie name** [FACT, source]. `'PrestaShop-' . md5(_PS_VERSION_ .
   $name . $domain)` in every version read (1.6.1.24 to 9.2.1), with
   `$name` = `ps-s<shop id>` (or `ps-sg<group id>` when carts are shared
   between shops) and `$domain` from `Cookie::getDomain` (the host asked
   for without port; an IP address or a host without a dot gives an empty
   domain; with shared carts a `.registrable-domain` form). The check
   computes the md5 for every tag (189 in the repository, 154 release
   numbers), shop and group ids 1–10 and those domain forms, and looks for
   the cookie's name.
   - Exactly one version matches → that version, said as "declared by the
     shop's cookie" (a hash of the version string, not proof of the files
     on disk: a shop that patched files without changing the version is
     reported by version).
   - Several cookies or several versions match, or names disagree → "not
     judged". No match → "version not visible", never "latest".
   - Limits [HYPOTHESIS until the stand]: a proxy that changes the host
     (`X-Forwarded-Host`), multistore in a subfolder, shared carts with
     another domain, ids above 10, a renamed fork, a full-page cache that
     drops `Set-Cookie`.
   - The cookie may come on a redirect (language or canonical URL) and not
     on the final page: `webprobe.fetch` today keeps only the final
     answer's `Set-Cookie` (`webprobe.py:85–99`, review pass 1 R3). The
     check keeps, per hop, the URL the answer came from, each cookie's
     **name** and its attributes (`Secure`, `HttpOnly`, `SameSite`, `Path`,
     `Domain`) - enough for the version match and the `Secure` check
     (§3.4); values are never kept or shown (review pass 2).
2. **`PSWS-Version` is not a source** (review pass 1, R2) [FACT]. Without
   a key `dispatcher.php` answers 401 with the realm and stops (1.7.8.11
   `:53–60`, 8.2.9 `:57–64`) before `WebserviceRequest::fetch` - so neither
   the enabled check (503 "disabled") nor `returnOutput`, where 1.7 sets
   `PSWS-Version`, is reached. The header would need a key; no key is ever
   sent. If an answer happens to carry it, it is kept as evidence only.
3. **`/docs/CHANGELOG.txt`**: in the repository, and the release builder
   keeps `docs/` (`tools/build/Library/ReleaseCreator.php`: removes `.md`,
   not `.txt`) [FACT]; `docs/.htaccess` denies it on Apache [FACT]; open on
   nginx without the rules [HYPOTHESIS]. Its first version line names the
   version: format HYPOTHESIS (stand).
4. **A left installer** (§3.4) shows the version on its page [HYPOTHESIS].

Two sources that disagree → "not judged", as for Laravel's lock vs
installed.

### 3.3 Modules (PR 2)

- Names: folder names in asset paths of the home page [HYPOTHESIS]; only
  modules that load assets there (checkout or payment modules usually do
  not); only paths under the shop's base URL, a bounded number. The report
  says "modules visible on the home page".
- Versions, only when a file is public by mistake:
  - `/modules/<name>/config.xml` (`<version>`): `modules/.htaccess` denies
    `config.xml`, `config_<lang>.xml`, `.tpl`, `.twig` on Apache [FACT];
    open on nginx without those rules [HYPOTHESIS]; it may be older than
    the module's code (written when the back office listed modules)
    [HYPOTHESIS].
  - The root `composer.lock` (the root `.htaccess` PrestaShop writes
    denies it, `Tools::generateHtaccess` [FACT]; the release keeps it,
    removing only `composer.json` [FACT]) or `vendor/composer/installed.json`
    (`vendor/.htaccess` denies all [FACT]): versions of the bundled modules
    **as shipped with the core**; a module updated later from the back
    office is not reflected [HYPOTHESIS].
  - Each version keeps its source and confidence ("shipped with the core",
    "config.xml, may be stale"); neither is called the installed version.
- Matching: official modules through OSV (§2.2); third-party through the
  Friends of Presta index (§2.3), by the folder name.
- A module seen, its version not visible, with an advisory listed for it:
  **never a finding with the advisory's severity**. It is a checked item
  "possibly affected, version not visible from outside — check on the
  server", and the score does not drop (same reasoning as P4 of the field
  audit, TASK 2026-11-29). An "all versions" advisory still needs the
  module identified reliably (question 3 in §8).

### 3.4 Files and folders that should not answer

Every probe is content-checked; a 200 with the shop's own page (soft 404)
counts as closed, a challenge or block page as "not checked" (§3.5), a cut
body without the marker as "not checked". Content is read only for the
verdict: no secret, line or value is kept in the result, history, export
or AI prompt (tests use synthetic secret canaries).

| Probe | What proves it | Severity (proposed) | Mark |
|---|---|---|---|
| `/install/`, `/install-dev/` | the installer's stylesheet `theme/view.css` (`#loaderSpace`, `#btNext` in 1.7.8.11, 8.2.9, 9.2.1) - the installer itself is never run | see the installer paragraph below | FACT (source); refined at implementation, below |
| `/admin/`, `/admin-dev/` | the file manager stylesheet `filemanager/css/style.css` (identical in 1.7.8.11, 8.2.9, 9.2.1, `#qLpercentage`) - never the login page | medium: the back office at the default address | FACT (source); refined at implementation, below |
| `/app/config/parameters.yml`, backups of `app/config/parameters.php` (`.bak`, `~`, `.old`, `.orig`, `.save`) and of `config/settings.inc.php` (1.6) | `database_password` / `_DB_PASSWD_` with `cookie_key` / `_COOKIE_KEY_` | **critical**: database password and cookie keys | `app/.htaccess`, `config/.htaccess` deny all [FACT]; which versions still keep `parameters.yml`: UNKNOWN |
| `/composer.lock`, `/vendor/composer/installed.json` | Composer's JSON | medium (project files public); versions used in PR 2 (§3.3) | FACT (deny rules) |
| `/docs/CHANGELOG.txt` | version lines | low (version public) | §3.2 |
| `/var/logs/…` | log lines | high | log file names per version: UNKNOWN (1.7/8 `fingers_crossed` handler in `config_prod.yml`) |
| `/.git/config` | `[core]` | high | shared with Laravel |

**Refined at implementation (2026-11-30, within the contract): nothing is
run on the shop.** Opening the admin login of a 1.7/8 shop whose folder is
still `admin` renames that folder (`AdminLoginController::initContent`,
8.2.9 `:108–122` [FACT]: the rename runs on the login page itself), and
opening the installer starts a PHP session (`install-dev/classes/
session.php:82` [FACT]). Both folders are therefore seen through a static
stylesheet only, and the installer's guard is told by the version (the
guard is in 8.2.9 / 9.2.1, `install-dev/index.php:46–50` [FACT]), not by
running it.

**The installer** (review pass 1, R4). Three separate things, never merged:
- *Exposure* (observed): the installer folder answers → `PS-INST-001`,
  **high** - anyone can open the installer of a live shop. On a version
  with the guard (8.2.9+ / 9.2.1+) → **low**, "delete the folder".
- *Advisories* (by version): `GHSA-8rxw-79mh-gmm5` (re-run, high 8.1;
  `< 8.2.9`, `>= 9.0.0, < 9.2.1`) and `GHSA-h2q4-7fp7-m5jp` (object
  injection → RCE, high 8.1; `>= 8.0.0, < 8.2.9`, `>= 9.0.0, < 9.2.1`) are
  core findings of §2.1 with their own severity, only when the version
  matches. The installer finding links to them; it does not raise its own
  severity from them.
- *Unknown version* with the installer open: the exposure finding says
  that two advisories may apply, `requires_manual_verification`; RCE is
  never claimed confirmed.
No installer form is ever submitted and no cookie is sent to it.

The webservice endpoint (§3.1) is a sign of PrestaShop, not a finding:
whether the webservice is enabled cannot be told without a key.

Debug mode (`_PS_MODE_DEV_`): the repository has it `true`, the release
builder sets it `false` [FACT]; when on, PHP's `display_errors` is on
[FACT, `config/defines.inc.php:28–40`]. From outside it shows only if a
page prints a PHP notice or warning: a page with `Notice:` / `Warning:` and
a server path is reported as "PHP errors shown to visitors" (medium);
nothing seen is not "off" [HYPOTHESIS: how often front pages print notices].

Shared items through `webprobe`: HTTPS, http → https, certificate, HSTS,
nosniff, framing. The `PrestaShop-…` cookie is always `HttpOnly`
(`Cookie.php:380–395` [FACT]); `Secure` depends on "SSL everywhere"
(`config.inc.php:166` [FACT]): a shop on HTTPS sending the cookie without
`Secure` → medium.

Every recommendation is manual (USER decision 2026-11-27): words, never a
command built from the site's data, nothing applied by NetAudit.

### 3.5 False positives and limits

- `webprobe.answered()` (`webprobe.py:120`) treats 403 and any 200 as an
  answer; it is not a WAF classifier (review pass 1, R3). PrestaShop's
  check adds a `blocked` / ambiguous outcome: a 403/429/503, or a 200 page
  of a known challenge (Cloudflare, Sucuri, Imperva markers) without
  PrestaShop markers → "not checked: the site's protection answered", never
  `not_prestashop`, never "closed". Each change to a shared `webprobe`
  helper keeps the WordPress and Laravel tests green and gets its own test.
- Soft 404 / SPA answers: content markers; controls for a real 404, a soft
  404 and a challenge page on every probe kind.
- Version by hash: exact when exactly one matches, silent otherwise; never
  "up to date" without a match.
- A version match is "affected by version number", not proof of exploit:
  most core advisories need an employee account or a module to be in use.
  The finding says what the advisory needs (from its text), without
  inventing it.
- Module lists are partial by nature (home page only); FOP lists only what
  it was told about; ranges in free text are compared only when they parse.
- GitHub's anonymous limit is per address: one refresh a day (one request
  for the advisories, a few for releases) is far below it; a refused
  refresh keeps the previous copy and says its age, like Wordfence.
- Only shops the operator owns or is allowed to test, as for WordPress and
  Laravel; the tab is behind the Web login, not a public scanner.

## 4. On the server (SSH, READ_ONLY) (PR 3)

- Find every install under `/var/www`, `/home`, `/srv` (depth and count
  limits as `laravel_server`): `config/defines.inc.php` next to
  `app/AppKernel.php` (1.7+) or `config/settings.inc.php` (1.6).
- Version by reading files, never by running PHP: `src/Core/Version.php`
  `const VERSION = '…'` (8.2.9 `:35`, 9.2.1 `:15` [FACT]);
  `app/AppKernel.php` `const VERSION = '1.7.8.11'` in 1.7 [FACT];
  `_PS_VERSION_` in `config/settings.inc.php` for 1.6 [HYPOTHESIS].
- Core integrity: `md5sum` of core files against
  `api.prestashop.com/xml/md5/<version>.xml` (8.2.9: 23 779 files; 9.2.1
  and 1.7.8.11 also answer [FACT]). The manifest is untrusted input: a
  path with `..`, an absolute path or a link is refused, never joined; the
  manifest's `admin` folder is mapped to the real admin folder only after
  that folder is identified on disk. Changed core files and `.php` files in
  `img/`, `upload/`, `download/` are findings (card skimmers and web shells
  live there [HYPOTHESIS: general knowledge, not measured]). `override/` is
  listed, not judged (legitimate customisations).
- Modules: every `modules/<name>/`, version from `config.xml` or the
  `$this->version = '…'` line of `<name>.php` (grep, not executed)
  [HYPOTHESIS for third-party modules]; the version the shop considers
  installed is in the database (`ps_module`), which this check does not
  read (no database password).
- Secrets: mode and owner of `app/config/parameters.php` (1.7+) or
  `config/settings.inc.php` (1.6) — readable by others → high; their
  content never read (database password, cookie keys).
- `_PS_MODE_DEV_`: only the `define` line of `config/defines.inc.php`
  (and `config/defines_custom.inc.php` if present [HYPOTHESIS]) → token
  `true`/`false`; on → high.
- `install/` or `install-dev/` present; the admin folder still named
  `admin`; `var/cache`, `var/logs` writable by others.
- Composer: `vendor/composer/installed.json` → OSV through `laravel_data`.
- Reading with the least rights and refusing paths others can change:
  `laravel_server`'s rules (§1), reused.

## 5. Result model and the tab

- The outcomes, verdicts, `checked` items and score of WordPress/Laravel,
  plus `blocked` (§3.5); "not checked" never reads as "fine";
  `not_prestashop` / `unreachable`.
- Ids (proposed, one scheme): `PS-VULN-001:core:<GHSA>` one finding per
  matched core advisory (severity from the advisory); `PS-CORE-002` a newer
  patch of this line exists; `PS-VULN-002:<module>:<id>` module advisory
  (PR 2); `PS-INST-001` installer; `PS-ADM-001` default admin folder;
  `PS-CFG-001` configuration public; `PS-FILE-00x` public files;
  `PS-DBG-001` PHP errors shown; `PS-TLS-*` / `PS-HDR-*` through
  `webprobe`; `PS-SRV-*` on the server (PR 3).
- A **PrestaShop tab** next to Laravel: site address, Check, the same view
  (verdict, what was checked, findings; in PR 2 a modules table with
  "version / source / advisories"); the data sources and their notices
  (PrestaShop's GitHub advisories, GitHub Advisory Database CC BY 4.0; in
  PR 2 Friends of Presta CC BY-SA 4.0) under the report. SSH: in the Audit
  tab, like `laravel_server`.

## 6. E2E stand in CI

Official images `prestashop/prestashop` with MariaDB, as the WordPress
stand: (1) an Apache shop on an 8.x below 8.2.9 (known core advisories,
cookie version match, Apache rules hold, webservice off); (2) the same
version through nginx + PHP-FPM without PrestaShop's rules, `install/`
left, `composer.lock` and `docs/CHANGELOG.txt` reachable, webservice on;
(3) in PR 2, a module `config.xml` reachable. No-key controls: the
endpoint answers 401 with the realm in both, whether enabled or not.
Which tags exist on Docker Hub and whether the image's auto-install
removes `install/`: UNKNOWN until the stand is built. The SSH part (PR 3)
reuses the SSH stand with an extracted release.

## 7. Not checked yet

- No running PrestaShop was probed: the cookie on the first GET (or a
  redirect), the page markers, the installer and login page markers,
  `docs/CHANGELOG.txt`'s format, the log names — all from source,
  confirmed on the stand (§6).
- Terms of the repository advisories (beyond GitHub's API terms), of
  `api.prestashop.com`, and of keeping a local Friends of Presta index:
  UNKNOWN; the last one settled before PR 2.
- How many shops still have `/install` or a public `config.xml`: UNKNOWN
  (no scanning of others' shops).

## 8. Draft contract (for USER approval)

- **PS1. Category and tab `prestashop`** (RU/EN), like Laravel.
- **PS2. `prestashop_external`** (PASSIVE, GET only): §3.1, §3.2, §3.4,
  §3.5 and the shared items; result model §5.
- **PS3. Core vulnerabilities and support**: the repository advisories
  and OSV merged by GHSA id under the range policy of §2.1 (OSV's reviewed
  ranges, the reviewed git-ancestry table, affected and ambiguous side by
  side), cached at most daily with the stated stale age; "newer patch of this line" from GitHub releases (§2.4).
- **PS4. Modules** (PR 2): names and public versions (§3.3); official
  modules via OSV; third-party via a daily Friends of Presta index, after
  its terms are settled.
- **PS5. `prestashop_server`** (SSH, READ_ONLY) (PR 3): §4.
- **PS6. Tests in each PR**: RED/GREEN on recorded fixtures without network
  (the exact advisory records of §2.1 incl. `GHSA-45vm` with and without
  its ancestry entry, an empty record, affected and ambiguous together,
  the OSV-only record; redirect-only cookie, several
  matches, challenge 200/403, real 404, soft 404, cut body, installer:
  1.7 / vulnerable 8.x and 9.x / guarded / unknown version, no-key
  webservice, cache failure / stale / invalid / paged answers, secret
  canaries in result/history/export/AI); the E2E stand (§6).

Questions for USER, with the recommended answer first:
1. Order. Recommended: PR 1 = PS1 + PS2 + PS3 + their PS6 tests and stand
   (the tab works: is it PrestaShop, which version, known core
   vulnerabilities including the November ones, open installer / config /
   files); PR 2 = PS4 (modules); PR 3 = PS5 (SSH). Alternative: PR 1 with
   PS4 included.
2. Third-party module data from Friends of Presta (CC BY-SA 4.0, shown with
   attribution, terms checked first): recommended yes, in PR 2.
   Alternative: official modules only.
3. A module seen without a version, with an advisory: recommended a
   "possibly affected — check on the server" item, not counted in the
   score, also for "all versions" advisories. Alternative: every such
   match counts.
4. Live check. Recommended: the CI stand only; USER tries the tab on own
   shops after merge. Alternative: name a shop you own and allow about 40
   GET requests now.

## 9. PR 2 design: modules and libraries (USER 2026-12-05)

USER: «PR 2: модули», and «Да, в PR 2» to checking the libraries of a
public `vendor/composer/installed.json` or `composer.lock` too. Scope:
PS4 (§3.3, §8) plus those libraries. Base: `main` @ `6072fac` (PR 1
merged). Marks as at the top: FACT / HYPOTHESIS / UNKNOWN. Revision 2
after GPT/Codex review pass 1 of this section (R1-R4); revision 3 after
pass 2 (R1, R2 residuals): §9.2, §9.3, §9.7, §9.8.

### 9.1 Which modules a shop shows

- Names from the home page already read (no new request): asset paths
  `/modules/<name>/…` and module front controllers `/module/<name>/…` or
  `?fc=module&module=<name>`. Names are lowercased, kept only when they
  match `[a-z0-9_]{1,64}`, at most 40.
- Evidence (one GET of the home page of the shop USER named, 2026-12-05):
  12 module folders in asset paths and 3 more through front controllers
  [FACT]; all of them third-party but `blockreassurance`. The page was
  261 KB, read to the 256 KB cap: modules named after the cap are not
  seen [FACT].
- Limits, each also a machine `module_gaps` item (§9.5): the home page cut
  at the body cap; more than 40 names; "Smart cache for CSS/JS" bundles
  assets under `/themes/<theme>/assets/cache/` and hides their folders
  [HYPOTHESIS, PrestaShop setting]; only the home page is read.

### 9.2 Composer packages: what is a module (review R1)

- A Composer package is a **module only when its `type` is
  `prestashop-module`** [FACT: PrestaShop 8.2.8's `composer.lock` has 72
  `prestashop/*` packages: 66 `prestashop-module`, 4 `library`
  (`autoload`, `circuit-breaker`, `decimal`, `laminas-code-lts`), 1
  `prestashop-theme` (`classic`), 1 `bundle` (`translationtools-bundle`)].
  The vendor name decides nothing.
- **The type and the folder are two separate facts** (review pass 2 R1).
  A `prestashop-module` stays a module whatever is known of its folder.
  Its folder is **confirmed** only by `install-path` of `installed.json`
  (Composer 2), read relative to `vendor/composer/` and accepted only in
  the form `../../modules/<folder>` (one plain folder name); anything else
  leaves the folder unknown. From `composer.lock` the folder is only a
  **candidate**: the package's own `extra.installer-name` when given, else
  the name after the vendor (composer/installers: `installer-name` and the
  root `installer-paths` come before the default `modules/{$name}/`
  [FACT: `BaseInstaller::getInstallPath`, `PrestashopInstaller.php`]; the
  root `composer.json` is not read - the release removes it [FACT:
  `ReleaseCreator` patterns] - so a root override stays unknown). A
  candidate is confirmed when that folder is seen on the page (§9.1) or
  its `config.xml` names the same module.
- A module whose folder is not confirmed: no `config.xml` is asked for it
  and no Friends of Presta record is joined to it (both are keyed by the
  folder); it is a `module_gaps` item "folder not known". It never falls
  back to the library rules.
- Every other type (`library`, `bundle`, `prestashop-theme`, a missing
  type) is a **library**. One package is one thing: a module is never
  also judged as a library, so an advisory counts once.
- `laravel_data.lock_packages` keeps only name and version; PR 2 reads
  the same files with its own reader that keeps `type` and
  `install-path`, reusing `laravel_data`'s format checks for names and
  versions (a value not in Composer's format is a gap). Laravel's reader
  is not changed.

### 9.3 Which version is used (review R2, pass 2 residual)

What each source is - no inference from what is not observed:
- `installed.json` / `composer.lock` describe the release's Composer
  install: for a **library** in `vendor/` that is the installed version
  (Laravel's L3 rule); for a **module** it is a **shipped snapshot** only.
  A module's folder can be replaced from the back office, by hand or from
  a backup, so the snapshot is neither the current version nor a bound
  of it (review pass 2: no "no downgrade" assumption).
- `/modules/<folder>/config.xml` is a file of the module's own folder,
  written when the back office lists the modules [HYPOTHESIS]: its version
  is the **declared** one (like the cookie of §3.2) - it can be stale, and
  is said so. It is the only source of a module's version that is used to
  judge.
- OSV is asked by exact version: its answer is about that version only,
  never a catalogue of the package's other versions [FACT: OSV `query`
  and `querybatch` take a version; review pass 2 probe]. Friends of
  Presta records carry their ranges, so they can be compared with any
  version or listed for an unknown one.

**Libraries** (Laravel's L3 rule, unchanged): `installed.json` first,
else `composer.lock` (said "locked"); different versions in the two →
`installed.json`, said so; a file cut at 4 MB or not in Composer's shape
is not read and is a gap. The version is known: OSV matches are findings
(`PS-LIB-001`), "none known in OSV.dev" otherwise.

**Modules**:

| What was read for the module (folder confirmed, §9.2) | Version used | Advisories |
|---|---|---|
| `config.xml` of the folder, valid for that module | declared (config.xml); the shipped snapshot, if any, is named beside it, not compared | OSV and Friends of Presta matches → findings `PS-VULN-002`; none → "none known for the declared version" |
| Composer snapshot only | **unknown** | OSV for the snapshot version and Friends of Presta records that cover it → "possibly affected - the shipped version X has it; check the installed version on the server" items; plus a `module_gaps` item "current version unknown" **always**, an empty OSV answer included |
| neither (seen on the page only) | unknown | Friends of Presta records of the folder → "possibly affected" items; OSV is not asked (no version); a `module_gaps` item "version unknown, not compared" |
| folder not confirmed | unknown | as the row above for OSV-by-snapshot only; no Friends of Presta join; `module_gaps` "folder not known" |
| a source cut, invalid or refused | that source is not used | a `module_gaps` item names it |

A module is never "none known" or "not affected" unless its `config.xml`
was read; "possibly affected" items are never findings and never in the
score (USER §8 question 3).

### 9.4 Requests and their budget (review R3)

- `config.xml` is asked for the modules whose folder is seen on the page
  or confirmed by `install-path` (seen ones first, in the page's order) -
  it is the only source that gives a module a version (§9.3). A **budget of 20 HTTP attempts** in all, counted per
  request sent: no retry and no redirect followed for these probes (a
  redirect, a timeout or a 5xx is a gap and costs its attempt); when the
  budget is spent, the modules left are a `module_gaps` item and the
  score is incomplete. The rule of PR 1 stays: no probe leads to a
  dynamic page.
- `installed.json` and `composer.lock` are the PR 1 probes, read with a
  4 MB cap instead of 256 KB: no new request.
- OSV.dev (one batch for modules and libraries together, at most 500
  packages; then at most 100 advisory records read in full, each GET
  tried twice on a transport error - `laravel_data`): at most 1 POST and
  200 GETs a check, plus the core's own OSV query of PR 1. Records past
  100 are still reported by id; packages past 500 are a gap.
- Friends of Presta: one GET of the archive a day (§9.5), none per check.
- Nothing about the shop leaves NetAudit but package names and versions
  in the OSV batch, as in Laravel.

### 9.5 Vulnerability data

- **Official modules and libraries**: OSV.dev, Packagist, through
  `laravel_data.vulnerabilities` [FACT: `prestashop/blockwishlist 2.1.0`
  → CVE-2022-31101, §2.2; on the shop USER named, 155 packages, 98
  records in 11 packages, 2026-12-05]. OSV can lag the projects' own
  advisories (FINDINGS 2026-11-30): "none known" says "in OSV.dev".
- **Third-party modules: Friends of Presta**, the repository archive
  `codeload.github.com/friends-of-presta/security-advisories/tar.gz/refs/heads/main`
  (313 KB, 231 advisories on 2026-12-05 [FACT]), at most once a day into a
  copy next to the database, with the PrestaShop copy's rules (0600, a
  temporary file moved into place, kept up to 7 days, an hour's pause
  after a failure, a new copy with fewer than half the records refused).
- Reading the archive (review, additions): at most 2 MB compressed, 16 MB
  decompressed in all, 5000 tar headers, 20 seconds; only regular members
  `<top>/_posts/*.md` of at most 64 KB are read, at most 2000; links,
  devices, absolute or `..` names and other files are skipped; nothing is
  extracted to disk. A limit reached is a failed refresh: the previous
  copy is kept, never "none known".
- Kept per advisory: category, module (first token of `* **Product**:`,
  lowercased), version ranges (grammar below), CVE, severity word (front
  matter `severity: "high (7.5)"`), title, **authors** (front matter
  `author:` list, every name), and the link to the file on GitHub
  (`github.com/friends-of-presta/security-advisories/blob/main/_posts/<file>`).
- Coverage limits, said in the notice: only `module`/`modules`
  advisories are matched to folders; a `core` or `dependancies` one is
  not, even when it is about a module (`2025-01-22-ps_contactinfo.md`:
  category `core`, Product `PrestaShop`, about `ps_contactinfo` [FACT]) -
  official modules have their own OSV path. A Product written as a
  display name that does not lowercase to the folder matches nothing
  (`NdkAdvancedCustomizationFields` vs `ndk_advanced_custom_fields`
  [FACT]); aliases are not guessed.
- `* **Impacted release**:` grammar (§2.3: 185 of 231 parse [FACT]):
  `<` or `<=` X; `>` or `>=` A, then `and` / `,` / `&`, then `<` or `<=`
  B; an optional trailing `(…)` note; "All versions…" → every version.
  Anything else is "ambiguous: check by hand", never "not affected", and
  makes the module's item a gap.
- On the shop USER named, one visible module has an advisory:
  `facebookconversiontrackingplus` `<= 2.4.8` (2.4.9 fixed), high, by
  TouchWeb.fr, 202 ecommerce.com and Friends-Of-Presta.org [FACT,
  2026-12-05]; its version is not visible from outside.

### 9.6 Terms of the Friends of Presta data (review R4)

- Each advisory is CC BY-SA 4.0 (`_posts/LICENSE`; the `license` field of
  `search.json`) [FACT].
- What NetAudit keeps is **Friends of Presta-derived data**: per advisory
  its facts (module, ranges, CVE, severity), its title and its authors.
  That data, in the local copy and wherever it is shown (findings,
  "possibly affected" items, notices, saved reports, exports), stays
  under **CC BY-SA 4.0**, marked so; nothing else of NetAudit's (code,
  other data, the rest of a report) is said to be under it, and nothing
  is claimed beyond that.
- Attribution (licence §3(a)(1)): each item or finding from it names the
  advisory's authors as given, links the advisory, and the report's
  notice says "Security advisories by Friends of Presta and the authors
  named with each item, CC BY-SA 4.0 (link); shortened to module,
  versions, CVE, severity, title and authors" - the creators, the
  licence notice and the indication of changes. The notice is present
  whenever any Friends of Presta item is, scored or not.
- ShareAlike (§3(b)): the shortened records are adapted material; when a
  report holding them is passed on, they go with this same licence notice
  (they are not relicensed). The copy itself is the operator's cache and
  is not published by NetAudit.
- This is how we read the licence, not a legal verdict (review pass 1).

### 9.7 Result

- `PS-VULN-002:<module>:<id>` - a module advisory for a known version
  (§9.3) (id: OSV's GHSA, or Friends of Presta's CVE, else the file
  name); severity from the source (Friends of Presta's word; none →
  medium); detail: version, its source, "by version number, not tested on
  the shop"; for Friends of Presta also the authors and the licence mark.
- `PS-LIB-001:<package>:<id>` - a library advisory (OSV), the version "as
  installed" or "as locked". One package gets one of the two ids, never
  both (§9.2).
- "Possibly affected - check the version on the server": a checked item
  in `module_vulns`, never a finding, never in the score (§9.3 table).
- Items: `modules` (names seen, versions and their sources), `module_vulns`,
  `module_gaps` (cut home page, the 40-name and 20-attempt limits, cut or
  invalid Composer files or config.xml, contradicting sources, ambiguous
  ranges, unanswered packages, a failed Friends of Presta copy),
  `libraries`, `library_gaps`. Every gap is `not_checked`, so the score
  says it is incomplete; a failed data source is never "none known".
- Only listed fields are kept: from Composer files a package's name,
  version, type, `install-path` and `extra.installer-name`; from
  `config.xml` the module name and version; never raw contents (an
  untrusted server may put anything in them). A synthetic secret canary in
  every parsed file must not reach the result, a saved report or the AI
  prompt. The tab escapes every new field (module, version,
  source, advisory, authors, link) as the PR 1 view does.

### 9.8 Acceptance cases (RED before GREEN)

1. Lock fixtures from PrestaShop 8.2.8's real `composer.lock`:
   `prestashop/blockwishlist` → module, folder candidate `blockwishlist`;
   `prestashop/decimal` → library; `prestashop/classic` → library list,
   not a module; `installed.json` `install-path`
   `../../modules/blockwishlist` → folder confirmed; a
   `prestashop-module` with `../../custom-modules/example` or no path →
   still a module, folder not known, never a library; a package
   `vendor/pkg` with `extra.installer-name: actual` → candidate `actual`,
   no advisory of a folder `pkg` given to it; one advisory never counted
   twice.
2. Version table §9.3 (review pass 2 cases): snapshot 2.4.9, real folder
   2.4.8 (not observed), no config.xml, advisory `<= 2.4.8` → no "clean",
   a gap "current version unknown" and no finding; snapshot 1.0, real
   2.1, advisory `[2.0, 2.2)`, OSV empty for 1.0 → gap kept, never "none
   known"; config.xml 2.1 with the same advisory → finding (control); an
   official module seen without any version → "version unknown, not
   compared", OSV not asked, never "none known"; a cut or invalid
   installed.json with a readable lock (lock used for libraries, gap
   named).
3. Budget: 25 modules → 20 attempts and a gap; a timeout, a 5xx and a
   redirect each cost one attempt and are gaps; no dynamic page asked;
   OSV calls bounded (1 POST, ≤ 200 GETs, counted by the fake).
4. Friends of Presta archive: each range form, "all versions", a broken
   range; display-name Product; a `core` advisory about a module not
   matched; a member that is a link, `../x.md`, an absolute name, over
   64 KB, outside `_posts/`; archive over 2 MB / 16 MB / 5000 headers →
   failed refresh with the old copy kept; refresh daily, stale ≤ 7 days,
   pause, plausibility.
5. Attribution: a three-author advisory keeps all three in the item and
   in the finding; the notice is present with only an unknown-version
   item.
6. The tab: the modules table and every new field escaped (`<script>` in
   a module name, author and title).
7. E2E (ps2, no rules): installed.json public → official modules with
   versions "shipped" and libraries "as installed"; whether config.xml
   exists on a fresh 8.2.8 install: UNKNOWN, recorded from CI.
