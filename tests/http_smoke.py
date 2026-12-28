"""Exercise all local API operations over TLS, using only the disposable dev stack."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPSConnection
import json
from pathlib import Path
import re
import secrets
import ssl
import sys
from urllib.parse import urlsplit

from jsonschema import Draft4Validator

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
    route = re.sub(r'/[0-9a-f]{32}(?=/|$)', '/{id}', path.split('?')[0])
    route = route.replace('/organizations/{id}', '/organizations/{org}')
    key = (method.lower(), '/api/v1' + route)
    op = operations[key]
    response = op['responses']['200' if status == 200 else 'default']
    kind, = response['content'].keys()
    schema = dict(response['content'][kind]['schema'], components=spec['components'])
    # Don't include the response or any credentials when reporting an error.
    for err in Draft4Validator(schema).iter_errors(reply):
        raise AssertionError((key, err.json_path, err.validator))
    if status == 200:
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

    def request(self, path, body=None, *, want=200, key=None, headers=None, method=None):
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
            assert res.status == want, (method, path, res.status, want)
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
            elif data.get('status') == 'revoked':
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
print("OK  Register, tenant isolation, quote, 6 concurrent checkouts, order detail and pagination")

staff = Browser(console)
email = 'finance@example.test'
login = dict(email=email, password=(directory / 'staff-password').read_text().strip())
result = staff.request('/admin/auth/sessions', login)
assert result['status'] == 'mfa_required' and not staff.cookie
staff.request('/admin/orders', want=401)
staff.request('/admin/orders', headers={'Cookie': a.cookie.replace(a.name, staff.name)}, want=401)
proof = dict(challenge_id=result['challenge_id'], code=code(email, 'staff_mfa'))
staff.request('/admin/auth/mfa', proof)
staff.request('/admin/auth/mfa', proof, want=401)
assert 'finance' in staff.profile()['roles']
assert {o['id'] for o in staff.request('/admin/orders')['items']} == {other, order_id}
a.request('/me', headers={'Cookie': staff.cookie.replace(staff.name, a.name)}, want=401)
staff.request('/admin/orders?cursor=' + cursor, want=400)
for browser in (a, b, staff):
    browser.logout()
assert visited == set(operations), set(operations) - visited
print(f"OK  Staff MFA, session isolation, logout, contract responses for {len(visited)} operations")
