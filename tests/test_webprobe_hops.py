"""
webprobe additions for the PrestaShop check (docs/research/prestashop_audit.md
§3.2, §3.5; review pass 1 R3): every redirect answer's cookies are kept in
Page.hops (the final answer's stay in Page.cookies, as WordPress and
Laravel read them), and challenge() tells a protection page from a site's
own answer. No network: httpx.MockTransport.
"""

from __future__ import annotations

import httpx

from netaudit_pkg import webprobe


def _transport(routes):
    def handler(request):
        status, headers, body = routes[str(request.url)]
        return httpx.Response(status, headers=headers, content=body.encode())
    return httpx.MockTransport(handler)


def test_redirect_cookies_are_kept_per_hop():
    routes = {'https://shop.test/': (302, [('Location', 'https://shop.test/en/'),
                                          ('Set-Cookie', 'PrestaShop-abc=1; path=/; secure; httponly')], ''),
              'https://shop.test/en/': (200, [('Set-Cookie', 'final=2; path=/')], 'home')}
    page = webprobe.fetch('https://shop.test/', transport=_transport(routes))
    assert page.status == 200 and page.url == 'https://shop.test/en/'
    assert page.cookies == ['final=2; path=/']
    assert page.hops == [{'url': 'https://shop.test/', 'status': 302,
                          'cookies': ['PrestaShop-abc=1; path=/; secure; httponly']}]


def test_no_redirect_no_hops():
    page = webprobe.fetch('https://shop.test/', transport=_transport({'https://shop.test/': (200, [], 'home')}))
    assert page.hops == []


def test_a_cloudflare_challenge_is_named():
    page = webprobe.Page(403, 'https://shop.test/', {'cf-mitigated': 'challenge'}, 'x')
    assert webprobe.challenge(page) == 'Cloudflare'
    page = webprobe.Page(200, 'https://shop.test/', {'server': 'cloudflare'},
                         '<title>Just a moment...</title><script src="/cdn-cgi/challenge-platform/x"></script>')
    assert webprobe.challenge(page) == 'Cloudflare'


def test_other_protections_are_named():
    assert webprobe.challenge(webprobe.Page(403, 'u', {}, '<title>Sucuri WebSite Firewall - Access Denied</title>')) \
        == 'Sucuri'
    assert webprobe.challenge(webprobe.Page(200, 'u', {}, 'Request unsuccessful. Incapsula incident ID: 1')) \
        == 'Imperva Incapsula'


def test_a_site_own_answer_is_no_challenge():
    assert webprobe.challenge(webprobe.Page(403, 'u', {'server': 'cloudflare'}, '<h1>Forbidden</h1>')) is None
    assert webprobe.challenge(webprobe.Page(200, 'u', {}, '<html>shop</html>')) is None
    assert webprobe.challenge(None) is None
