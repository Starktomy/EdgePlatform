"""Drive a real EdgeConsole against a new controller and a local TLS mail sink."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import selectors
import subprocess
from tempfile import TemporaryDirectory

from replica_smoke import ROOT, Website, certificates, configuration, database, mailbox, serve, write


def exercise(stack, work):
    api = Path(os.environ['EDGE_API_BIN']).resolve(strict=True)
    admin, app, query = database(stack, work)
    cert = certificates(work / 'tls', browser=True)
    env = dict(os.environ, SSL_CERT_FILE=cert['ca_file'])
    smtp, code = stack.enter_context(mailbox(cert))
    a, _ = configuration(work, app, cert, smtp)
    del a['smtp']
    a['console']['origin'] = 'https://' + a['console']['listen']
    initial = work / 'initial.json'
    subprocess.run([api, 'migrate', '--config', write(work / 'migration.json', dict(database=admin)),
                    '--schema', ROOT / 'db/schema.sql', '--initial-admin-file', initial],
                   env=env, check=True, timeout=30, stdout=subprocess.DEVNULL)
    # A single active CDN grant in the disposable database lets the operator
    # exercise the real tenant selection, domain checks and version history.
    query("""
        SET @org=RANDOM_BYTES(16), @project=RANDOM_BYTES(16), @product=RANDOM_BYTES(16),
            @version=RANDOM_BYTES(16), @order=RANDOM_BYTES(16), @item=RANDOM_BYTES(16), @contract=RANDOM_BYTES(16);
        INSERT INTO organizations(id,name) VALUES(@org,'admin-test');
        INSERT INTO projects(id,org_id,name) VALUES(@project,@org,'admin-test');
        INSERT INTO products(id,name,state,sort_order,created_at) VALUES(@product,'CDN','published',0,UTC_TIMESTAMP(6));
        INSERT INTO plan_versions(id,product_id,revision,terms) VALUES(@version,@product,1,'{}');
        INSERT INTO plan_items(plan_version,line_no,kind,policy) VALUES(@version,1,'cdn','{}');
        INSERT INTO orders(id,org_id,project_id,request_key,request_digest,state,amount_minor,currency,quote)
        VALUES(@order,@org,@project,'cdn-fixture',RANDOM_BYTES(32),'paid',100,'CNY','{}');
        INSERT INTO order_items(id,order_id,project_id,plan_version,amount_minor,action_key)
        VALUES(@item,@order,@project,@version,100,'new');
        INSERT INTO contracts(id,project_id,original_item,plan_version,valid_until,state)
        VALUES(@contract,@project,@item,@version,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR,'active');
        INSERT INTO entitlements(id,project_id,contract_id,plan_version,line_no,kind,revision,state)
        VALUES(RANDOM_BYTES(16),@project,@contract,@version,1,'cdn',1,'active');
    """)
    serve(stack, api, env, write(work / 'server.json', a), a, [Website('console', cert)])
    email = 'admin@example.test'
    proc = stack.enter_context(subprocess.Popen(['node', ROOT / 'tests/browser/staff_security.mjs'],
                                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
    try:
        ready = stack.enter_context(selectors.DefaultSelector())
        ready.register(proc.stdout, selectors.EVENT_READ)
        print(json.dumps(dict(url='https://' + a['console']['listen'], email=email, smtp=smtp,
                              initial=json.loads(initial.read_text()))), file=proc.stdin, flush=True)
        for action in ('enable', 'login', 'disable'):
            assert ready.select(35) and proc.stdout.readline().strip() == action, action
            if action == 'enable':
                assert code(smtp['from']) == 'smtp_test'
            print(json.dumps(code(email)), file=proc.stdin, flush=True)
        assert proc.wait(timeout=25) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
    print('OK  Superadmin modules and writes, desktop and mobile console, password, SMTP and email factor lifecycle')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run with assertions enabled')
    os.umask(0o077)
    with ExitStack() as stack:
        exercise(stack, Path(stack.enter_context(TemporaryDirectory(prefix='edge-staff-'))))
