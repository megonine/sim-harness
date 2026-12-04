import json, urllib.request, sys

TOKEN = sys.argv[1]
REPO = 'megonine/sim-harness'
action = sys.argv[2] if len(sys.argv) > 2 else 'list'

def api(url, method='GET'):
    req = urllib.request.Request(url, headers={'Authorization': 'token ' + TOKEN,
                                              'Accept': 'application/vnd.github+json',
                                              'User-Agent': 'harness'},
                                 method=method)
    with urllib.request.urlopen(req, timeout=60) as r:
        b = r.read()
        return json.loads(b) if b else {}

runs = api('https://api.github.com/repos/%s/actions/runs?per_page=30' % REPO)['workflow_runs']
for r in runs:
    print(r['id'], r['name'], r['status'], r['conclusion'], r['created_at'], r['head_sha'][:8])
    if action == 'cancel' and r['status'] in ('queued', 'in_progress') and r['name'] == 'probe':
        try:
            api('https://api.github.com/repos/%s/actions/runs/%s/cancel' % (REPO, r['id']), 'POST')
            print('   cancelled')
        except Exception as e:
            print('   cancel err', e)
