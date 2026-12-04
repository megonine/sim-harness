import json, urllib.request, sys, time

TOKEN = sys.argv[1]
REPO = 'megonine/sim-harness'
WF = sys.argv[2] if len(sys.argv) > 2 else 'sim-harness'
WAIT = int(sys.argv[3]) if len(sys.argv) > 3 else 0

def api(url, raw=False):
    req = urllib.request.Request(url, headers={'Authorization': 'token ' + TOKEN,
                                              'Accept': 'application/vnd.github+json',
                                              'User-Agent': 'harness'})
    req.method = 'GET'
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read()
        return data if raw else json.loads(data)

def find_run():
    d = api('https://api.github.com/repos/%s/actions/runs?per_page=20' % REPO)
    for run in d.get('workflow_runs', []):
        if run['name'] == WF:
            return run
    return None

start = time.time()
run = None
while time.time() - start < WAIT + 5:
    run = find_run()
    if run:
        break
    time.sleep(10)
if not run:
    print('no run found'); sys.exit(1)
print('RUN', run['id'], run['status'], run['conclusion'], run['created_at'], run['head_sha'][:8])

while True:
    jobs = api('https://api.github.com/repos/%s/actions/runs/%s/jobs' % (REPO, run['id']))['jobs']
    print('--- jobs:', [(j['name'], j['status'], j['conclusion'], j.get('runner_name')) for j in jobs])
    if all(j['status'] == 'completed' for j in jobs):
        break
    if time.time() - start > WAIT + 900:
        print('TIMEOUT waiting')
        break
    time.sleep(20)

for j in jobs:
    print('\n================= LOG for', j['name'], j['status'], j['conclusion'], '=================')
    try:
        log = api('https://api.github.com/repos/%s/actions/jobs/%s/logs' % (REPO, j['id']), raw=True)
        txt = log.decode(errors='replace')
        # strip ANSI timestamps
        print(txt[-30000:])
    except Exception as e:
        print('no log:', e)
