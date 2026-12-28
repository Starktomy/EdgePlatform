"""Check the common contract and generated sources without starting any service."""
import csv
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from openapi_spec_validator import validate

root = Path(__file__).resolve().parents[1]
spec = json.loads((root/'contracts/http/openapi.json').read_text())
validate(spec)
rows = list(csv.reader((root/'contracts/http/routes.csv').open(encoding='utf-8-sig')))[1:]
ops = {(v.upper(), p): data for p, ver in spec['paths'].items() for v, data in ver.items()}
assert len(ops) == len(rows) == len(set((r[2], r[3]) for r in rows))
local_ops = {k for k, op in ops.items() if op.get("x-implementation") == "local"}
http_server = (root / 'apps/api/internal/httpapi/http.go').read_text()
assert local_ops == set(re.findall(r's\.route\(routes, "(\w+) ([^"]+)"', http_server))
for audience, group, method, path, permission, mode in rows:
    assert ((method, path) in local_ops) == (mode == '本地已实现')
    op = ops[(method, path)]
    assert op['x-permission'] == permission and op['x-audience'] == audience
    assert op['x-reserved'] == ('预留' in mode)
    assert (audience == '员工') == path.startswith('/api/v1/admin/')
    assert path.startswith('/api/v1/') or path == '/s/{token}'
    assert '/rpc/' not in path
    sec = {s for a in op['security'] for s in a}
    if audience != '员工':
        assert not re.search('staff|bgp|machine|routing|bird|wireguard|/admin/', path+permission, re.I)
        assert 'staff' not in sec
    if audience == '客户':
        assert 'customer' in sec
    if '/admin/bgp/' in path:
        assert sec == {'staff'} and permission.startswith('staff.network.')
    if '/assistant/' in path:
        assert op['x-reserved']
    if audience == '员工' and permission != 'staff.challenge':
        assert sec == {'staff'}
    if method in ('PATCH', 'PUT', 'DELETE'):
        assert any(p['name'] == 'If-Match' and p['required'] for p in op['parameters'])
assert not re.search('xhttp|splithttp|xray|decryption', json.dumps(spec), re.I)
for f in [*root.glob('apps/*/go.mod'), *root.glob('apps/**/*.go'), *root.glob('contracts/**/*.go'),
          *root.glob('contracts/proto/*.proto')]:
    if not f.name.endswith('_test.go'):
        assert not re.search('xhttp|splithttp|xray', f.read_text(), re.I), f
print(f'{len(ops)} HTTP operations ({len(local_ops)} local) / {len(spec["components"]["schemas"])} structures')

ddl = (root/'db/schema.sql').read_text()
tables = {k:v for k,v in re.findall(r'CREATE TABLE (\w+) \(\n(.*?)\n\) DEFAULT', ddl, re.S)}
graph = json.loads((root/'apps/api/internal/lifecycle/states.json').read_text())
with_states = {k for k,v in tables.items() if re.search(r'^  (state|lifecycle|status) ', v, re.M)}
assert set(graph) == with_states, set(graph) ^ with_states
for name, edges in graph.items():
    size = int(re.search(r'^  (?:state|lifecycle|status) VARCHAR\((\d+)\)', tables[name], re.M)[1])
    assert all(len(word) <= size for states in edges.values() for word in states)
print(f'{len(with_states)} state graphs')
subprocess.run([sys.executable, 'tools/models.py', '--check'], cwd=root, check=True)
with tempfile.TemporaryDirectory() as d:
    folder = root/'contracts/proto'
    files = sorted(p.name for p in folder.glob('*.proto'))
    subprocess.run([sys.executable, '-m', 'grpc_tools.protoc', '-I.', '--include_imports',
                    '--descriptor_set_out='+d+'/contracts.pb', *files], cwd=folder, check=True)
    print(f'{len(files)} protobuf contracts compiled')
