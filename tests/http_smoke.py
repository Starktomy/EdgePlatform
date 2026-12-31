"""Exercise all local API operations over TLS, using only the disposable dev stack."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http.client import HTTPSConnection
import json
from pathlib import Path
import re
import secrets
import ssl
import sys
from time import monotonic, sleep, time
from urllib.parse import urlsplit

from jsonschema import Draft4Validator
from commercial_smoke import exercise_accounts, exercise_catalog, exercise_customer_ops, exercise_billing, exercise_site_controls
from fleet_smoke import test_fleet
from forward_smoke import exercise_forward
from cdn_service_smoke import exercise_cdn
from cdn_delivery_smoke import exercise_cdn_delivery
from subscription_smoke import exercise_subscriptions
from proxy_smoke import exercise_proxy
from routing_smoke import exercise_routing

if not __debug__:
    raise SystemExit("Run this test with assertions enabled")

directory = Path(sys.argv[1])
portal, console = re.search(
    r'Portal (https://localhost:\d+) +Console (https://127.0.0.1:\d+)',
    (directory / 'api.log').read_text()).groups()
tls = ssl.create_default_context(cafile=str(directory / 'cert.pem'))
spec = json.loads(Path('contracts/http/openapi.json').read_text())
operations = {(m, p): op for p, row in spec['paths'].items() for m, op in row.items()
              if op.get('x-implementation') == 'local'}
visited = set()


def verify_contract(method, path, reply, status):
    if path.startswith('/s/'):
        route = '/s/{token}'
        key = (method.lower(), route)
    else:
        route = re.sub(r'/[0-9a-f]{32}(?=/|$)', '/{id}', path.split('?')[0])
        route = route.replace('/organizations/{id}', '/organizations/{org}')
        route = route.replace('/projects/{id}', '/projects/{project}')
        route = route.replace('/probes/{id}', '/probes/{job}')
        route = route.replace('/cdn/sites/{id}', '/cdn/sites/{site}')
        route = route.replace('/cdn/pools/{id}/cluster', '/cdn/pools/{pool}/cluster')
        route = route.replace('/cdn/machines/{id}/releases', '/cdn/machines/{machine}/releases')
        route = route.replace('/admin/bgp/changes/{id}', '/admin/bgp/changes/{change}')
        route = route.replace('/proxy/machines/{id}/', '/proxy/machines/{machine}/')
        route = route.replace('/proxy/egress-pools/{id}', '/proxy/egress-pools/{pool}')
        route = route.replace('/proxy/entitlements/{id}/rights', '/proxy/entitlements/{entitlement}/rights')
        route = route.replace('/proxy/entitlements/{id}/quota', '/proxy/entitlements/{entitlement}/quota')
        route = route.replace('/steering/{id}', '/steering/{claim}')
        route = route.replace('/hooks/payments/{id}', '/hooks/payments/{channel}')
        key = (method.lower(), '/api/v1' + route)
    op = operations[key]
    response = op['responses'][str(status) if str(status) in op['responses'] else 'default']
    kind, = response['content'].keys()
    schema = dict(response['content'][kind]['schema'], components=spec['components'])
    # Don't include the response or any credentials when reporting an error.
    for err in Draft4Validator(schema).iter_errors(reply):
        raise AssertionError((key, err.json_path, err.validator))
    if status < 500:
        visited.add(key)
    return kind


def code(email, purpose):
    entries = (directory / 'mailbox.jsonl').read_text().splitlines()
    return next(v['code'] for v in map(json.loads, reversed(entries))
                if v['email'] == email and v['purpose'] == purpose)


class Browser:
    def __init__(self, origin):
        self.origin = origin
        self.cookie = ''
        self.csrf = ''
        self.staff = origin == console
        self.name = '__Host-console' if self.staff else '__Host-portal'

    def request(self, path, body=None, *, want=200, key=None, headers=None, method=None, retry_throttle=True):
        method = method or ('POST' if body is not None else 'GET')
        head = {'Origin': self.origin, 'Content-Type': 'application/json'}
        if self.cookie:
            head['Cookie'] = self.cookie
            if method != 'GET':
                head['Idempotency-Key'] = key or secrets.token_hex(12)
                head['X-CSRF-Token'] = self.csrf
        head.update(headers or {})
        url = urlsplit(self.origin)
        conn = HTTPSConnection(url.hostname, url.port, context=tls, timeout=10)
        try:
            conn.request(method, '/api/v1' + path, None if body is None else json.dumps(body), head)
            res = conn.getresponse()
            self.owner = res.getheader('X-Edge-Dev-Owner')
            assert self.owner and re.fullmatch('[0-9a-f]{32}', self.owner)
            # Many independent staff sign-ins share one loopback IP. Retry
            # only explicit throttles, once after the next minute boundary.
            if res.status == 429 and want == 200 and retry_throttle and path in ('/admin/auth/sessions', '/admin/auth/mfa'):
                assert json.load(res)['code'] == 'rate_limited'
                conn.close()
                sleep(60.1 - time() % 60)
                return self.request(path, body, want=want, key=key, headers=headers, method=method, retry_throttle=False)
            assert res.status == want, (method, path, res.status, want)
            if res.status == 200 and path in ('/public/node-installer', '/public/control-ca.pem'):
                data = res.read().decode()
                kind = verify_contract(method, path, data, res.status)
                assert res.getheader('Content-Type').split(';')[0] == kind
                assert 'no-store' in res.getheader('Cache-Control')
                return data
            data = json.load(res)
            kind = verify_contract(method, path, data, res.status)
            assert res.getheader('Content-Type') == kind
            assert 'no-store' in res.getheader('Cache-Control')
            rid = res.getheader('X-Request-ID')
            assert re.fullmatch('[0-9a-f]{32}', rid) and data.get('request_id', rid) == rid
            cookie = res.getheader('Set-Cookie')
            if data.get('status') == 'authenticated':
                assert cookie.startswith(self.name + '=')
                assert all(p in cookie for p in ('Path=/', 'Secure', 'HttpOnly', 'SameSite=Strict'))
                assert 'Domain=' not in cookie
                self.cookie = cookie.split(';', 1)[0]
                self.csrf = data['csrf_token']
            elif path in ('/me/password-changes','/me/mfa','/admin/me/password-changes','/admin/me/mfa') and res.status == 200:
                assert cookie.startswith(self.name + '=;') and 'Max-Age=0' in cookie
            elif (method == 'DELETE' and res.status == 200
                  and path.startswith(('/admin/auth/sessions/', '/me/sessions/'))):
                assert data.get('status') == 'revoked'
                assert cookie.startswith(self.name + '=;') and 'Max-Age=0' in cookie
            else:
                assert cookie is None
            return data
        finally:
            conn.close()

    def profile(self):
        self.me = '/admin/me' if self.staff else '/me'
        profile = self.request(self.me)
        assert profile['csrf_token'] == self.csrf
        self.session = profile['session_id']
        return profile

    def logout(self):
        path = ('/admin/auth/sessions/' if self.staff else '/me/sessions/') + self.session
        self.request(path, method='DELETE', want=428)
        self.request(path, method='DELETE', headers={'If-Match': '*'})
        self.request(self.me, want=401)  # Re-send the revoked cookie.


def public_get(path, want=200):
    route = "/s/{token}" if path.startswith("/s/") else path.split("?")[0]
    url = urlsplit(portal)
    conn = HTTPSConnection(url.hostname, url.port, context=tls, timeout=10)
    try:
        conn.request("GET", path, headers={"Accept": "application/json"})
        res = conn.getresponse()
        raw = res.read()
        try:
            data = json.loads(raw)
        except ValueError:
            raise AssertionError((route, res.status, want, "invalid JSON")) from None
        assert res.status == want, (route, res.status, want)
        kind = verify_contract("GET", path, data, res.status)
        assert res.getheader("Content-Type") == kind
        assert "no-store" in res.getheader("Cache-Control")
        return data
    finally:
        conn.close()


def register(email):
    browser = Browser(portal)
    login = dict(email=email, password=secrets.token_urlsafe(20))
    challenge = browser.request('/auth/email-challenges', dict(email=email, purpose='register'))
    data = dict(login, challenge_id=challenge['resource_id'], code=code(email, 'register'))
    browser.request('/auth/registrations', data)
    browser.request('/auth/registrations', data, want=401)
    browser.request('/auth/sessions', login)
    assert 'owner' in browser.profile()['roles']
    org, = browser.request('/organizations')['items']
    browser.org = '/organizations/' + org['id']
    project, = browser.request(browser.org + '/projects')['items']
    assert project['organization_id'] == org['id']
    browser.project = project['id']
    return browser


a = register("one@example.test")
b = register("two@example.test")
assert a.org != b.org and a.project != b.project
plans = a.request('/public/catalog')['items']
assert [p['products'] for p in plans] == [['subscription'], ['forward'], ['cdn']]
assert [p['prices'][0]['amount_minor'] for p in plans] == ['2900', '4900', '6900']
item = dict(price_id=plans[0]['prices'][0]['id'], quantity=2)
draft = dict(project_id=a.project, items=[item], currency='CNY', use_balance=False)
quotes = a.org + '/quotes'
orders = a.org + '/orders'
b.request(a.org + '/projects', want=403)
b.request(quotes, draft, want=403)
b.request(b.org + '/quotes', draft, want=404)
a.request(quotes, draft, headers={'Origin': console}, want=403)
a.request(quotes, draft, headers={'X-CSRF-Token': b.csrf}, want=403)
a.request(quotes, draft, headers={'Idempotency-Key': ''}, want=400)
a.request(quotes, dict(draft, amount_minor='0'), want=400)
first = a.request(quotes, draft, key='q1')
assert first['amount_minor'] == '5800'
assert a.request(quotes, draft, key='q1') == first
one = dict(draft, items=[dict(item, quantity=1)])
a.request(quotes, one, key='q1', want=409)
checkout = dict(quote_id=first['id'])
b.request(orders, checkout, want=403)
b.request(b.org + '/orders', checkout, want=404)

with ThreadPoolExecutor(max_workers=6) as pool:
    results = list(pool.map(lambda _: a.request(orders, checkout, key='checkout'), range(6)))
order_id, = {r['resource_id'] for r in results}
assert all(r['status'] == 'pending' for r in results)
a.request(orders, checkout, key='other', want=409)
assert len(a.request(orders)['items']) == 1
order = a.request(orders + '/' + order_id)
assert order['amount_minor'] == '5800' and order['state'] == 'pending'
b.request(orders + '/' + order_id, want=403)
b.request(b.org + '/orders/' + order_id, want=404)
assert b.request(b.org + '/orders')['items'] == []
second = a.request(quotes, one)
a.request(orders, dict(quote_id=second['id']), key='checkout', want=409)
other = a.request(orders, dict(quote_id=second['id']))['resource_id']
page = a.request(orders + '?limit=1')
cursor = page['next_cursor']
last = a.request(orders + '?cursor=' + cursor)
assert 'next_cursor' not in last
assert {p['items'][0]['id'] for p in (page, last)} == {order_id, other}
a.request(orders + '?cursor=' + cursor + 'x', want=400)
b.request(b.org + '/orders?cursor=' + cursor, want=400)
cancel_quote = a.request(quotes, one)
cancelled_order = a.request(orders, dict(quote_id=cancel_quote['id']))['resource_id']
cancellation = orders + '/' + cancelled_order + '/cancellations'
b.request(cancellation, dict(reason='Wrong tenant'), want=403)
b.request(b.org + '/orders/' + cancelled_order + '/cancellations', dict(reason='Wrong tenant'), want=404)
a.request(cancellation, dict(reason=''), want=400)
a.request(cancellation, dict(reason='x' * 257), want=400)
cancelled = a.request(cancellation, dict(reason='不再需要'), key='cancel-order')
assert cancelled['status'] == 'cancelled' and cancelled['resource_id'] == cancelled_order
retry = a.request(cancellation, dict(reason='不再需要'), key='cancel-order')
assert retry['resource_id'] == cancelled_order and retry['status'] == 'cancelled'
a.request(cancellation, dict(reason='不再需要'), key='cancel-order-again', want=409)
assert a.request(orders + '/' + cancelled_order)['state'] == 'cancelled'
print("OK  Register, tenant isolation, quote, 6 concurrent order submissions, order detail and pagination")

def completed(customer, order):
    deadline = monotonic() + 8
    while monotonic() < deadline:
        state = customer.request(customer.org + '/orders/' + order)['state']
        if state == 'completed':
            return
        assert state in {'paid', 'fulfilling'}, state
        sleep(0.08)
    raise AssertionError("worker did not finish in time")


def all_rows(browser, path):
    items = []
    next_path = path + '?limit=1'
    while next_path:
        page = browser.request(next_path)
        assert len(page['items']) <= 1
        items.extend(page['items'])
        assert len(items) <= 10
        cursor = page.get('next_cursor')
        next_path = path + '?limit=1&cursor=' + cursor if cursor else None
    assert len({r['id'] for r in items}) == len(items)
    return items


methods = a.org + '/payment-methods'
method, = a.request(methods)['items']
assert method['name'] == '本地模拟支付'
pay = dict(method_id=method['id'])
endpoint = orders + '/' + order_id + '/checkout'
contracts = a.org + '/contracts'
transactions = a.org + '/transactions'
rights = '/projects/' + a.project + '/entitlements'
for path in (methods, contracts, transactions):
    b.request(path, want=403)
b.request(rights, want=404)
b.request(endpoint, pay, want=403)
b.request(b.org + '/orders/' + order_id + '/checkout', pay, want=404)
a.request(endpoint, dict(pay, amount_minor='1'), want=400)
a.request(endpoint, dict(method_id='0' * 32), want=404)
a.request(endpoint, pay, headers={'X-CSRF-Token': b.csrf}, want=403)
assert all(a.request(path)['items'] == [] for path in (contracts, transactions, rights))
with ThreadPoolExecutor(max_workers=6) as pool:
    attempts = list(pool.map(lambda _: a.request(endpoint, pay, key='pay-1'), range(6)))
assert all(attempt == attempts[0] and attempt['state'] == 'succeeded' for attempt in attempts)
completed(a, order_id)
assert a.request(endpoint, pay, key='pay-1') == attempts[0]
a.request(endpoint, pay, key='new-key', want=409)
a.request(orders + '/' + other + '/checkout', pay, key='pay-1', want=409)
record, = all_rows(a, transactions)
assert record['order_id'] == order_id and record['amount_minor'] == '5800'
assert record['currency'] == 'CNY'
assert len(all_rows(a, contracts)) == len(all_rows(a, rights)) == 2

combo = dict(draft, items=[dict(price_id=plan['prices'][0]['id'], quantity=1) for plan in plans[1:]])
combo_quote = a.request(quotes, combo)
combo_id = a.request(orders, dict(quote_id=combo_quote['id']))['resource_id']
a.request(orders + '/' + combo_id + '/checkout', pay, key='pay-2')
completed(a, combo_id)
paid = {order_id: '5800', combo_id: '11800'}
receipts = all_rows(a, transactions)
assert {v['order_id']: v['amount_minor'] for v in receipts} == paid and len(receipts) == 2
by_contract = {c['id']: c for c in all_rows(a, contracts)}
grants = all_rows(a, rights)
assert len(by_contract) == len(grants) == 4
assert sorted(r['kind'] for r in grants) == ['cdn', 'forward', 'subscription', 'subscription']
for right in grants:
    contract = by_contract[right['contract_id']]
    assert contract['state'] == right['state'] == 'active' and not contract['auto_renew']
    assert contract['project_id'] == a.project and contract['order_id'] in paid
    assert contract['expires_at'] == right['valid_until']
    posted = next(v['posted_at'] for v in receipts if v['order_id'] == contract['order_id'])
    duration = datetime.fromisoformat(right['valid_until']) - datetime.fromisoformat(posted)
    assert 28 <= duration.days <= 31
assert b.request(b.org + '/contracts')['items'] == b.request(b.org + '/transactions')['items'] == []
assert b.request('/projects/' + b.project + '/entitlements')['items'] == []
assert a.request(orders + '/' + other)['state'] == 'pending'
print('OK  Concurrent sandbox payment, duplicate rejection, monthly grants, contracts and receipts')

staff = Browser(console)
email = 'finance@example.test'
login = dict(email=email, password=(directory / 'staff-password').read_text().strip())
result = staff.request('/admin/auth/sessions', login)
assert result['status'] == 'mfa_required' and not staff.cookie
staff.request('/admin/orders', want=401)
staff.request('/admin/payments', want=401)
staff.request('/admin/orders', headers={'Cookie': a.cookie.replace(a.name, staff.name)}, want=401)
proof = dict(challenge_id=result['challenge_id'], code=code(email, 'staff_mfa'))
staff.request('/admin/auth/mfa', proof)
staff.request('/admin/auth/mfa', proof, want=401)
assert 'finance' in staff.profile()['roles']
assert {o['id']: o['state'] for o in staff.request('/admin/orders')['items']} == {
    other: 'pending', order_id: 'completed', combo_id: 'completed', cancelled_order: 'cancelled'}
payments = all_rows(staff, '/admin/payments')
assert len(payments) == 2 and all(v['state'] == 'booked' for v in payments)
assert {v['order_id']: v['amount_minor'] for v in payments} == paid
a.request('/me', headers={'Cookie': staff.cookie.replace(staff.name, a.name)}, want=401)
staff.request('/admin/orders?cursor=' + cursor, want=400)
before_failover = a.request(orders + '?cursor=' + cursor)
exercise_catalog(directory, console, Browser, code, a, staff)
exercise_customer_ops(directory, console, Browser, code, register, staff)
test_fleet(directory, console, Browser, staff, code)
# One entire API process is gone. Existing web sessions, cursors and
# idempotency records must still work, and the survivor must fulfill orders.
assert a.profile()['csrf_token'] == a.csrf
assert a.request(orders + '?cursor=' + cursor) == before_failover
assert a.request(endpoint, pay, key='pay-1') == attempts[0]
assert staff.profile()['roles'] == ['finance'] and staff.owner == a.owner
a.request(orders + '/' + other + '/checkout', pay, key='survivor-checkout')
completed(a, other)
assert len(all_rows(a, contracts)) == 5
assert len(all_rows(a, transactions)) == 3
print('OK  Full replica loss, existing sessions, pagination, payment replay and new fulfillment')
machine = Browser(console)
machine_email = 'machine@example.test'
machine_login = machine.request('/admin/auth/sessions', {
    'email': machine_email, 'password': (directory / 'machine-password').read_text().strip()})
machine.request('/admin/auth/mfa', {
    'challenge_id': machine_login['challenge_id'], 'code': code(machine_email, 'staff_mfa')})
assert machine.profile()['roles'] == ['machine']
ca = machine.request('/public/control-ca.pem')
assert ca == (directory / 'machine-ca.pem').read_text()
installer = machine.request('/public/node-installer')
assert installer.startswith('#!/bin/sh') and ca in installer and 'PRIVATE KEY-----' not in installer
endpoints = [(directory / f'control-{index}.addr').read_text().strip() for index in (1, 2)]
exercise_forward(directory, machine, a, b, grants, endpoints)
cdn_staff = Browser(console)
cdn_email = 'cdn@example.test'
cdn_login = cdn_staff.request('/admin/auth/sessions', {
    'email': cdn_email, 'password': (directory / 'staff-password').read_text().strip()})
cdn_staff.request('/admin/auth/mfa', {
    'challenge_id': cdn_login['challenge_id'], 'code': code(cdn_email, 'staff_mfa')})
assert cdn_staff.profile()['roles'] == ['cdn']
site_without_waf = exercise_cdn(a, b, grants, cdn_staff, staff, machine)
def security_admin():
    admin = Browser(console)
    email = "superadmin@example.test"
    login = admin.request("/admin/auth/sessions", {
        "email": email, "password": (directory / "staff-password").read_text().strip()})
    admin.request("/admin/auth/mfa", {
        "challenge_id": login["challenge_id"], "code": code(email, "staff_mfa")})
    assert admin.profile()["roles"] == ["superadmin"]
    return admin

exercise_cdn_delivery(directory, a, grants, cdn_staff, machine, security_admin)
exercise_subscriptions(portal, a, b, grants, public_get)
proxy_staff = Browser(console)
proxy_email = 'proxy@example.test'
proxy_login = proxy_staff.request('/admin/auth/sessions', {
    'email': proxy_email, 'password': (directory / 'staff-password').read_text().strip()})
proxy_staff.request('/admin/auth/mfa', {
    'challenge_id': proxy_login['challenge_id'], 'code': code(proxy_email, 'staff_mfa')})
assert proxy_staff.profile()['roles'] == ['proxy']
exercise_proxy(directory, a, grants, proxy_staff, machine, public_get)
exercise_routing(directory, console, Browser, code)
# Exercise every newly implemented management route over the authenticated
# boundaries. Detailed success paths are covered by the database integration
# suites; this pass verifies routing, authorization, request parsing and the
# published error contract without provisioning external DNS or BGP peers.
network_paths = [
    ("GET", "/admin/bgp/approval-policy"), ("PUT", "/admin/bgp/approval-policy"),
    ("GET", "/admin/security"), ("POST", "/admin/security"),
    ("GET", "/admin/bgp/peers"), ("GET", "/admin/bgp/routes"),
    ("GET", "/admin/bgp/topology"), ("POST", "/admin/bgp/topology/preview"), ("GET", "/admin/bgp/changes"),
    ("GET", "/admin/bgp/health"), ("GET", "/admin/bgp/authorizations"),
    ("POST", "/admin/bgp/authorizations"), ("POST", "/admin/bgp/links"),
    ("POST", "/admin/bgp/anycast/preview"), ("POST", "/admin/bgp/changes"),
    ("POST", "/admin/bgp/changes/" + "0" * 32 + "/plans"),
    ("POST", "/admin/bgp/changes/" + "0" * 32 + "/approvals"),
    ("POST", "/admin/bgp/changes/" + "0" * 32 + "/releases"),
    ("POST", "/admin/bgp/changes/" + "0" * 32 + "/rollbacks"),
]
# A finance session must not gain access through the extra staff entry points.
site_path = "/admin/cdn/sites/" + site_without_waf
business_paths = [
    ("PUT", "/admin/proxy/groups/" + "0" * 32),
    ("PATCH", "/admin/proxy/services/" + "0" * 32),
    ("PUT", "/admin/proxy/endpoints/" + "0" * 32 + "/address"),
    ("POST", "/admin/cdn/sites"),
    ("PATCH", site_path), ("PUT", site_path + "/origins"), ("PUT", site_path + "/waf"),
    *(("POST", site_path + "/" + action) for action in
      ("domains", "verifications", "purges", "prefetches", "releases", "rollbacks")),
    ("PUT", "/admin/settings/subscription-delivery"),
]
for method, path in network_paths + business_paths:
    staff.request(path, {} if method == "POST" else None, method=method, want=403)
staff.request("/admin/cdn/waf-templates", {"name": "x", "rules": []}, want=403)
staff.request("/admin/cdn/sites/" + "0" * 32 + "/replicas", want=403)
staff.request("/admin/cdn/sites/" + "0" * 32 + "/replicas", {}, want=403)
staff.request("/admin/cdn/sites/" + "0" * 32 + "/replicas/publish", {}, want=403)
a.request('/projects/' + a.project + '/cdn/dns/connections')
a.request('/projects/' + a.project + '/cdn/dns/connections', {}, want=400)
a.request('/projects/' + a.project + '/cdn/dns/records', {}, want=400)
a.request('/projects/' + a.project + '/cdn/sites/' + '0' * 32 + '/purges', {"paths": ["/"]}, want=404)
a.request('/projects/' + a.project + '/cdn/sites/' + '0' * 32 + '/certificates', want=404)
a.request('/projects/' + a.project + '/cdn/sites/' + '0' * 32 + '/certificates',
          {"claim_id": "0" * 32, "method": "upload"}, want=409)
a.request('/projects/' + a.project + '/cdn/sites/' + '0' * 32 + '/waf',
          {"policy_id": "0" * 32, "mode": "enforce"}, method="PUT",
          headers={"If-Match": "0"}, want=404)

exercise_accounts(directory, console, Browser, code, a, b, staff)
exercise_billing(a, staff, order_id)
for rows in (all_rows(a, transactions), all_rows(staff, '/admin/payments')):
    entry, = [row for row in rows if row['order_id'] == order_id]
    assert entry['amount_minor'] == '5800' and entry['refunded_minor'] == '1' and entry['net_minor'] == '5799'
exercise_site_controls(a, cdn_staff, site_without_waf)
for browser in (a, b, staff, machine, cdn_staff, proxy_staff):
    browser.logout()
# Test settings access on the development replica. Real SMTP delivery and
# managed control updates run against the paired production replicas.
admin = security_admin()
assert not admin.request('/admin/settings/control')['managed']
admin.request('/admin/settings/subscription-delivery')
admin.request('/admin/settings/control', {'domain':'offline.example.test'}, method='PUT',
              headers={'If-Match':'"0"'}, want=409)
assert admin.request('/admin/settings/smtp') == {'configured': False, 'revision': 0}
admin.request('/admin/settings/smtp', {}, method='PUT', headers={'If-Match':'"0"'}, want=400)
password = (directory / 'staff-password').read_text().strip()
mfa = '/admin/me/mfa'
challenge = admin.request(mfa+'/challenges', dict(action='disable', password=password))
admin.request(mfa, dict(action='disable', challenge_id=challenge['resource_id'],
                        code=code('superadmin@example.test', 'staff_mfa_disable')))
admin.request('/admin/me', want=401)
login = dict(email='superadmin@example.test', password=password)
assert admin.request('/admin/auth/sessions', login)['status'] == 'authenticated'
assert not admin.profile()['email_mfa']
admin.request('/admin/me/password-changes', dict(old_password=password, new_password=secrets.token_urlsafe(30)))
admin.request('/admin/me', want=401)
assert visited == set(operations), set(operations) - visited
print(f"OK  Staff MFA, session isolation, logout, contract responses for {len(visited)} operations")
