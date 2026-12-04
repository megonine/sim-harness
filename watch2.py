import json, urllib.request, subprocess, sys, time

TOKEN = sys.argv[1]
REPO = 'megonine/sim-harness'
WF = 'sim-harness'
DEADLINE = time.time() + int(sys.argv[2]) if len(sys.argv) > 2 else time.time() + 1200

def api(url, method='GET'):
    req = urllib.request.Request(url, headers={'Authorization': 'token ' + TOKEN,
                                              'Accept': 'application/vnd.github+json',
                                              'User-Agent': 'harness'}, method=method)
    with urllib.request.urlopen(req, timeout=60) as r:
        b = r.read()
        return json.loads(b) if b else {}

def latest():
    runs = api('https://api.github.com/repos/%s/actions/runs?per_page=10' % REPO)['workflow_runs']
    for r in runs:
        if r['name'] == WF:
            return r
    return None

run = None
while run is None or run['status'] != 'completed':
    run = latest()
    print(time.strftime('%H:%M:%S'), 'run', run['id'], run['status'], run['conclusion'], flush=True)
    if time.time() > DEADLINE:
        break
    time.sleep(20)

run = api('https://api.github.com/repos/%s/actions/runs/%s' % (REPO, run['id']))
print('FINAL', run['id'], run['status'], run['conclusion'])
jobs = api('https://api.github.com/repos/%s/actions/runs/%s/jobs' % (REPO, run['id']))['jobs']
for j in jobs:
    print('JOB', j['id'], j['name'], j['status'], j['conclusion'], flush=True)
    url = 'https://api.github.com/repos/%s/actions/jobs/%s/logs' % (REPO, j['id'])
    out = subprocess.run(['curl', '-sL', '-H', 'Authorization: token ' + TOKEN, url],
                         capture_output=True)
    txt = out.stdout.decode(errors='replace')
    print('===== LOG %d bytes =====' % len(txt))
    print(txt)
