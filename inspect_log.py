import re
raw = open(r'D:\fedex\work\research\gh\runlog5.txt', 'rb').read()
log = raw.decode('utf-16', 'replace') if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else raw.decode('utf-8', 'replace')
log = re.sub(r'\x1b\[[0-9;]*m', '', log)
for pat in ['addPublicKey arg', 'HOOK +[CYFRSACrypt', 'dump exception', 'secureSensorData',
            'BAP INFO', 'BAP WARN', 'TAG:', 'finalMetadata']:
    print('====', pat, len(re.findall(re.escape(pat), log)))
    for m in list(re.finditer(re.escape(pat), log))[:5]:
        s = log[max(0, m.start() - 140):m.start() + 300].replace('\n', ' | ')
        print('   ', s[:440])
