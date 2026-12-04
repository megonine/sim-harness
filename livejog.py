import json, urllib.request, subprocess, sys

TOKEN = sys.argv[1]
REPO = 'megonine/sim-harness'
RUN = sys.argv[2]

def api(url):
    req = urllib.request.Request(url, headers={'Authorization': 'token ' + TOKEN,
                                              'Accept': 'application/vnd.github+json',
                                              'User-Agent': 'harness'})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())

jobs = api('https://api.github.com/repos/%s/actions/runs/%s/jobs' % (REPO, RUN))['jobs']
for j in jobs:
    print('JOB', j['id'], j['name'], j['status'], j['conclusion'])
    print('STEPS:', [(s['name'], s['status'], s['conclusion']) for s in j.get('steps', [])])
    url = 'https://api.github.com/repos/%s/actions/jobs/%s/logs' % (REPO, j['id'])
    out = subprocess.run(['curl', '-sL', '-H', 'Authorization: token ' + TOKEN, url], capture_output=True)
    txt = out.stdout.decode(errors='replace')
    print('LOG len', len(txt))
    print(txt[-25000:])
