import json, urllib.request, urllib.parse, sys, time

TOKEN = sys.argv[1]
queries = sys.argv[2:]

def search_code(q):
    url = 'https://api.github.com/search/code?q=' + urllib.parse.quote(q) + '&per_page=30'
    req = urllib.request.Request(url, headers={'Authorization': 'token ' + TOKEN,
                                              'Accept': 'application/vnd.github+json',
                                              'User-Agent': 'harness'})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return {'error': e.code, 'text': e.read().decode(errors='replace')[:300]}

for q in queries:
    d = search_code(q)
    print('===', q, '->', d.get('total_count', d.get('error')))
    if 'items' in d:
        for it in d['items'][:15]:
            print('   ', it['repository']['full_name'], it['path'])
    elif 'text' in d:
        print('   ', d['text'])
    time.sleep(2)
