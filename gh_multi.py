import json, urllib.request, sys

TOKEN = sys.argv[1]
urls = sys.argv[2:]

for url in urls:
    req = urllib.request.Request(url, headers={'Authorization': 'token ' + TOKEN,
                                              'Accept': 'application/vnd.github+json',
                                              'User-Agent': 'harness'})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            print('==', url, r.status)
            print(r.read().decode(errors='replace')[:2500])
    except urllib.error.HTTPError as e:
        print('==', url, 'HTTP', e.code)
        print(e.read().decode(errors='replace')[:1000])
    print()
