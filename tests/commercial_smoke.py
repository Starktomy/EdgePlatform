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
    exercise_publications(support, finance, a, b, browser(a.origin))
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
    summary = operator.request(admin + '/cache-summary')
    for unit in ('requests', 'bytes'):
        assert int(summary['total_' + unit]) == sum(int(summary[k + '_' + unit]) for k in ('hit', 'miss', 'bypass'))
    a.request(root + '/waf-policies')
    operator.request('/admin/cdn/waf-templates')
    for client, prefix in [(a, base), (operator, admin)]:
        client.request(prefix + '/access-logs')
        for endpoint in ('waf-events','waf-stats'):
            assert client.request(prefix + '/' + endpoint)['items'] == []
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
    assert not customer.profile()['email_mfa']
    for action in ('enable','disable'):
        factor = customer.request('/me/mfa/challenges', dict(action=action, password=credentials['password']))
        proof = dict(action=action, challenge_id=factor['resource_id'], code=code(email, 'customer_mfa_' + action))
        customer.request('/me/mfa', proof)
        customer.request('/me', want=401)
        login = customer.request('/auth/sessions', credentials)
        if action == 'enable':
            assert login['status'] == 'mfa_required' and 'csrf_token' not in login
            customer.request('/me', want=401)
            verify = dict(challenge_id=login['challenge_id'], code=code(email, 'customer_mfa'))
            customer.request('/auth/mfa', verify)
            customer.request('/auth/mfa', verify, want=401)
        assert customer.profile()['email_mfa'] == (action == 'enable')
    customer.logout()
    operator.logout()
    print('OK  Customer directory isolation, profile versions, recovery, staff revocation and suspension')


def exercise_publications(support, finance, customer, other, guest):
    prefs = '/me/notification-preferences'
    notices = '/me/notices'
    replies = customer.request(notices)['items']
    assert len(replies) == 1 and replies[0]['kind'] == 'ticket_reply'
    assert 'Resolved' not in replies[0]['text']
    assert customer.request(prefs) == {'ticket_reply': True}
    customer.request(prefs, {'ticket_reply': False})
    assert customer.request(prefs) == {'ticket_reply': False}
    assert other.request(notices)['items'] == []
    guest.request(notices, want=401)
    guest.request('/public/knowledge')
    paths = ('/admin/notices', '/admin/knowledge', '/admin/notifications')
    for path in paths:
        finance.request(path, want=403)
        finance.request(path, {}, want=403)
        assert support.request(path)['items'] == []
    updates, guides, messages = paths
    content = dict(title='Maintenance', text='Notice content', locale='en')
    notice = support.request(updates, content, key='announcement')['resource_id']
    assert support.request(updates, content, key='announcement')['resource_id'] == notice
    support.request(updates, dict(content, title='Changed'), key='announcement', want=409)
    guide = dict(content, title='Help', category='Billing')
    old = support.request(guides, guide)['resource_id']
    new = support.request(guides, dict(guide, title='Guide', replaces=old))['resource_id']
    result, = guest.request('/public/knowledge?search=billing')['items']
    assert result['id'] == new and result['revision'] == '2' and 'author_id' not in result
    assert len(support.request(guides)['items']) == 2
    private = support.request(messages, dict(content, customer_id=customer.profile()['id']))['resource_id']
    assert support.request(messages)['items'][0]['customer_id'] == customer.profile()['id']
    other.request(notices + '/' + private + '/reads', {}, want=404)
    assert {x['id'] for x in other.request(notices)['items']} == {notice}
    for _ in range(2):
        customer.request(notices + '/' + notice + '/reads', {})
    assert 'read_at' not in other.request(notices)['items'][0]
    inbox = customer.request(notices + '?limit=1')
    assert inbox['items'][0]['id'] == private and 'customer_id' not in inbox['items'][0]
    entry = customer.request(notices + '?cursor=' + inbox['next_cursor'])['items'][0]
    assert entry['id'] == notice and entry['read_at']
    other.request(notices + '?cursor=' + inbox['next_cursor'], want=400)
    for path, item in zip(paths, (notice, new, private)):
        support.request(path + '/' + item, method='DELETE', want=428)
        support.request(path + '/' + item, method='DELETE', headers={'If-Match': '*'})
    assert customer.request(notices)['items'] == replies
    assert guest.request('/public/knowledge')['items'] == []
    print('OK  Public knowledge revisions, private notifications, receipts, ticket preferences and withdrawal')


def exercise_catalog(directory, console, browser, code, customer, finance):
    clerk = browser(console)
    email = 'catalog@example.test'
    challenge = clerk.request('/admin/auth/sessions', {
        'email': email, 'password': (directory / 'staff-password').read_text().strip()})
    clerk.request('/admin/auth/mfa', dict(challenge_id=challenge['challenge_id'], code=code(email, 'staff_mfa')))
    assert clerk.profile()['roles'] == ['catalog']
    base = '/admin/products'
    finance.request(base, want=403)
    finance.request(base, dict(name='Denied'), want=403)
    clerk.request('/admin/orders', want=403)
    clerk.request('/admin/customers', want=403)
    before = customer.request('/public/catalog')
    draft = dict(name='Global bundle', sort_order=999)
    product = clerk.request(base, draft, key='new')['resource_id']
    assert clerk.request(base, draft, key='new')['resource_id'] == product
    path = base + '/' + product
    versions = path + '/versions'
    publish = path + '/publications'

    def current():
        row = clerk.request(path)
        assert row == next(x for x in clerk.request(base)['items'] if x['id'] == product)
        return {'If-Match': '"' + row['revision'] + '"'}

    data = dict(products=['cdn', 'forward'], amount_minor='1700', summary='Monthly bundle')
    old = current()
    clerk.request(versions, data, want=428)
    clerk.request(versions, dict(data, products=['bgp']), headers=old, want=400)
    version = clerk.request(versions, data, headers=old, key='v1')['resource_id']
    assert clerk.request(versions, data, headers=old, key='v1')['resource_id'] == version
    assert customer.request('/public/catalog') == before
    first, = clerk.request(versions)['items']
    assert first['id'] == version and not first['published']
    sale = dict(version_id=version, action='publish')
    clerk.request(publish, sale, headers=old, want=412)
    clerk.request(publish, sale, headers=current())
    entry = customer.request('/public/catalog')['items'][-1]
    assert entry['summary'] == data['summary'] and entry['products'] == data['products']
    line = dict(price_id=entry['prices'][0]['id'], quantity=1)
    quote = customer.request(customer.org + '/quotes', dict(project_id=customer.project, items=[line],
                                                            use_balance=False, currency='CNY'))
    assert quote['amount_minor'] == '1700'
    updated = clerk.request(versions, dict(data, amount_minor='2200'), headers=current())['resource_id']
    clerk.request(publish, dict(version_id=updated, action='publish'), headers=current())
    customer.request(customer.org + '/orders', dict(quote_id=quote['id']), want=409)
    assert customer.request('/public/catalog')['items'][-1]['prices'][0]['amount_minor'] == '2200'
    page = clerk.request(versions + '?limit=1')
    assert page['items'][0]['published']
    assert clerk.request(versions + '?cursor=' + page['next_cursor'])['items'][0]['id'] == version
    clerk.request(publish, dict(version_id=updated, action='hide'), headers=current())
    assert customer.request('/public/catalog') == before
    clerk.logout()
    print('OK  Catalog authorization, immutable bundles, price replacement, stale quote and withdrawal')
