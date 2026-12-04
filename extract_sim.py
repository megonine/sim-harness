import re, sys

p = r"D:\fedex\work\research\gh\runlog5.txt"
raw = open(p, 'rb').read()
if raw[:2] in (b'\xff\xfe', b'\xfe\xff'):
    log = raw.decode('utf-16', 'replace')
else:
    log = raw.decode('utf-8', 'replace')
log = re.sub(r'\x1b\[[0-9;]*m', '', log)

def grab(pat):
    return re.findall(pat, log)

headers = grab(r'getSensorData result string len=\d+ value=(5,i,[^\r\n]+)')
plains = grab(r'build arg string len=\d+ value=(4\.2\.0-1,2,-94,[^\r\n]+)')
print('headers found:', len(headers), 'plains:', len(plains))
for i, h in enumerate(headers):
    open(r"D:\fedex\work\research\gh\sensor_sim_%d.txt" % i, 'w').write(h)
    print('header', i, 'len', len(h), h[:80])
seen = set()
idx = 0
for pl in plains:
    if pl in seen:
        continue
    seen.add(pl)
    open(r"D:\fedex\work\research\gh\plain_sim_%d.txt" % idx, 'w').write(pl)
    print('plain', idx, 'len', len(pl), pl[:120])
    idx += 1
