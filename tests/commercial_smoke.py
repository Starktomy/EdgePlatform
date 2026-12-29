"""Check commercial customer and operator workflows against the live HTTPS contracts."""


def exercise_accounts(directory, console, browser, code, a, b, finance):
    support = browser(console)
    email = 'support@example.test'
    challenge = support.request('/admin/auth/sessions', {
        'email': email, 'password': (directory / 'staff-password').read_text().strip()})
    support.request('/admin/auth/mfa', {
        'challenge_id': challenge['challenge_id'], 'code': code(email, 'staff_mfa')})
    assert support.profile()['roles'] == ['support']
    support.request('/admin/orders', want=403)
    finance.request('/admin/tickets', want=403)
    members = a.org + '/members'
    projects = a.org + '/projects'
    owner, = a.request(members)['items']
    assert owner['role_key'] == 'owner'
    member = a.request(members, dict(email='two@example.test', role_key='member'))['resource_id']
    match = {'If-Match': '*'}
    a.request(members + '/' + member, dict(role_key='admin'), method='PATCH', headers=match)
    b.request(members + '/' + member, dict(role_key='owner'), method='PATCH', headers=match, want=403)
    a.request(members + '/' + member, dict(role_key='member'), method='PATCH', headers=match)
    project = a.request(projects, dict(name='Support scope'))['resource_id']
    roles = projects + '/' + project + '/roles'
    a.request(roles + '/' + member, dict(role_key='reader'), method='PUT', headers=match)
    assert len(a.request(roles)['items']) == 2
    tickets = '/projects/' + project + '/tickets'
    ticket = a.request(tickets, dict(subject='Help', message='First', priority=2))
    path = tickets + '/' + ticket['id']
    assert b.request(path) == ticket
    b.request(path + '/messages', dict(message='reader'), want=403)
    a.request(roles + '/' + member, method='DELETE', headers=match)
    b.request(path, want=403)
    a.request(members + '/' + member, method='DELETE', headers=match)
    assert a.request(tickets)['items'][0]['id'] == ticket['id']
    reply = a.request(path + '/messages', dict(message='Details'), key='reply')
    assert a.request(path + '/messages', dict(message='Details'), key='reply') == reply
    assert len(reply['messages']) == 2
    admin = '/admin/tickets/' + ticket['id']
    assert support.request('/admin/tickets')['items'][0]['id'] == ticket['id']
    assert support.request(admin) == reply
    support.request(admin + '/messages', dict(message='Resolved'))
    assert a.request(path + '/closures', {})['state'] == 'closed'
    assert support.request(admin + '/closures', {})['state'] == 'closed'
    a.request(path + '/messages', dict(message='late'), want=409)
    support.logout()
    print('OK  Organization owner protection, project access revocation, staff MFA and ticket replies')


def exercise_billing(a, finance, order_id):
    contract = next(item for item in a.request(a.org + '/contracts')['items'] if item['order_id'] == order_id)
    base = a.org + '/contracts/' + contract['id']
    quote = a.request(base + '/renewals', dict(price_id=contract['price_id']))
    assert quote['amount_minor'] == contract['renewal_amount_minor']
    assert 0 < int(quote['amount_minor']) < int(a.request(a.org + '/orders/' + order_id)['amount_minor'])
    a.request(base + '/renewal-mandates', {}, want=400)
    a.request(base, {}, method='PATCH', headers={'If-Match': '*'}, want=400)
    a.request(base, dict(auto_renew=False), method='PATCH', headers={'If-Match': '*'})
    a.request('/hooks/payments/' + '0' * 32, {}, want=400)
    finance.request('/admin/payment-channels')
    finance.request('/admin/payment-channels', {}, want=400)
    refund = a.request(a.org + '/orders/' + order_id + '/refund-requests',
                       dict(amount_minor='1', reason='Test partial refund'))
    path = '/admin/refunds/' + refund['id']
    finance.request('/admin/refunds', {}, want=400)
    assert finance.request('/admin/refunds')['items'][0]['id'] == refund['id']
    finance.request(path + '/reviews', dict(decision='approve', reason='Smoke'))
    assert finance.request(path + '/submissions', {})['state'] == 'settled'
    assert a.request(a.org + '/refunds')['items'][0]['state'] == 'settled'
    finance.request('/admin/reconciliations')
    finance.request('/admin/reconciliations', {}, want=400)
    print('OK  Renewal quote, invalid webhook, sandbox partial refund and ledger review')


def exercise_site_controls(a, operator, site):
    root = '/projects/' + a.project + '/cdn'
    base = root + '/sites/' + site
    admin = '/admin/cdn/sites/' + site
    a.request(root + '/waf-policies')
    operator.request('/admin/cdn/waf-templates')
    for client, prefix in [(a, base), (operator, admin)]:
        client.request(prefix + '/access-logs')
        client.request(prefix + '/analytics')
        client.request(prefix + '/waf', want=404)
    a.request(base + '/regions')
    a.request(base + '/steering')
    policy = base + '/steering/' + '0' * 32
    match = {'If-Match': '*'}
    a.request(policy, {}, method='PUT', headers=match, want=400)
    a.request(policy, method='DELETE', headers=match, want=404)
    a.request(policy + '/reconcile', {}, want=404)
    for action in ('prefetches', 'releases', 'rollbacks'):
        a.request(base + '/' + action, {}, want=400)
    print('OK  Customer and operator CDN observability, placement and DNS policy checks')


def exercise_customer_ops(directory, console, browser, code, register, finance):
    from secrets import token_urlsafe
    from time import monotonic, sleep

    operator = browser(console)
    email = 'customers@example.test'
    login = operator.request('/admin/auth/sessions', dict(
        email=email, password=(directory / 'staff-password').read_text().strip()))
    operator.request('/admin/auth/mfa', dict(challenge_id=login['challenge_id'], code=code(email, 'staff_mfa')))
    assert operator.profile()['roles'] == ['customers']
    base = '/admin/customers'
    finance.request(base, want=403)
    operator.request('/admin/orders', want=403)
    operator.request('/admin/tickets', want=403)
    email = 'security@example.test'
    customer = register(email)
    account = customer.profile()
    path = base + '/' + account['id']
    match = {'If-Match': '"' + account['revision'] + '"'}
    customer.request('/me', dict(name='Customer'), method='PATCH', want=428)
    customer.request('/me', dict(name='Customer'), method='PATCH', headers=match)
    operator.request(path, dict(name='Conflict'), method='PATCH', headers=match, want=412)
    found, = operator.request(base + '?search=security%40example.test')['items']
    assert found['name'] == 'Customer' and found['id'] == account['id'] and found['active_sessions'] == 1

    def current():
        return {'If-Match': '"' + operator.request(path)['revision'] + '"'}

    operator.request(path, dict(name='Updated'), method='PATCH', headers=current())
    assert customer.profile()['name'] == 'Updated'
    assert len(customer.request('/me/sessions')['items']) == 1
    challenge = customer.request('/auth/email-challenges', dict(email=email, purpose='recover'))
    deadline = monotonic() + 5
    while True:
        try:
            proof = code(email, 'recover')
            break
        except StopIteration:
            assert monotonic() < deadline
            sleep(0.05)
    password = token_urlsafe(24)
    customer.request('/auth/recoveries', dict(challenge_id=challenge['resource_id'], code=proof, new_password=password))
    customer.request('/me', want=401)
    customer.request('/auth/sessions', dict(email=email, password=password))
    credentials = dict(email=email, password=token_urlsafe(24))
    customer.request('/me/password-changes', dict(old_password=password, new_password=credentials['password']))
    customer.request('/me', want=401)
    customer.request('/auth/sessions', credentials)
    operator.request(path + '/session-revocations', dict(reason='Review'), headers=current())
    customer.request('/me', want=401)
    customer.request('/auth/sessions', credentials)
    ver = current()
    for _ in range(2):
        operator.request(path + '/suspensions', dict(reason='Review'), headers=ver, key='hold')
    assert operator.request(path)['state'] == 'suspended'
    customer.request('/me', want=401)
    customer.request('/auth/sessions', credentials, want=401)
    operator.request(path + '/resumptions', dict(reason='Reviewed'), headers=current())
    assert len(operator.request(path)['recent_actions']) == 5
    customer.request('/auth/sessions', credentials)
    customer.profile()
    customer.logout()
    operator.logout()
    print('OK  Customer directory isolation, profile versions, recovery, staff revocation and suspension')
