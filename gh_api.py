import json, urllib.request, sys

TOKEN = sys.argv[1]
action = sys.argv[2] if len(sys.argv) > 2 else 'create'

def api(url, data=None, method=None):
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                 headers={'Authorization': 'token ' + TOKEN,
                                          'Accept': 'application/vnd.github+json',
                                          'User-Agent': 'harness'})
    if method:
        req.method = method
    if data is not None:
        req.add_header('Content-Type', 'application/json')
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors='replace')

if action == 'create':
    st, r = api('https://api.github.com/user/repos', {
        'name': 'sim-harness', 'private': True, 'description': 'ci scratch', 'auto_init': False})
    print('create', st, r if isinstance(r, str) else {k: r.get(k) for k in ('full_name', 'private', 'message')})
elif action == 'delete':
    st, r = api('https://api.github.com/repos/megonine/sim-harness', method='DELETE')
    print('delete', st, r)
elif action == 'runs':
    st, r = api('https://api.github.com/repos/megonine/sim-harness/actions/runs?per_page=5')
    print('runs', st)
    if isinstance(r, dict):
        for run in r.get('workflow_runs', []):
            print(run['id'], run['status'], run['conclusion'], run['head_sha'][:8], run['created_at'])
