import json, urllib.request, sys

TOKEN = sys.argv[1]
url = sys.argv[2]

req = urllib.request.Request(url, headers={'Authorization': 'token ' + TOKEN,
                                          'Accept': 'application/vnd.github+json',
                                          'User-Agent': 'harness'})
try:
    with urllib.request.urlopen(req, timeout=60) as r:
        d = json.loads(r.read())
except urllib.error.HTTPError as e:
    print('HTTP', e.code, e.read().decode(errors='replace')[:3000]); sys.exit(1)

def walk(o, prefix=''):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in ('id','status','conclusion','name','head_branch','event','created_at','updated_at','path','run_number','workflow_name','html_url','cancelled_at','started_at','completed_at','total_count','message','title','run_started_at'):
                print(prefix + k, '=', str(v)[:200])
            else:
                walk(v, prefix + k + '.')
    elif isinstance(o, list):
        for i, v in enumerate(o[:5]):
            walk(v, prefix + '[%d].' % i)

walk(d)
