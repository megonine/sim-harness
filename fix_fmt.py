p = r'D:\fedex\work\research\gh\main.m'
s = open(p, encoding='utf-8').read()

repls = [
    ('clogf("HOOK encryptData result=%@ err=%@\\n", r, (err && *err) ? *err : nil);',
     'dumpObjC(r, "encryptData result"); dumpObjC((err && *err) ? (id)*err : nil, "encryptData err");'),
    ('clogf("HOOK addPublicKey fallback -> %p err=%@\\n", r, (err && *err) ? *err : nil);',
     'clogf("HOOK addPublicKey fallback -> %p\\n", r); dumpObjC((err && *err) ? (id)*err : nil, "addPublicKey err");'),
    ('clogf("direct encrypt err=%@\\n", err);',
     'dumpObjC(err, "direct encrypt err");'),
]
for a, b in repls:
    if a in s:
        s = s.replace(a, b)
        print('replaced:', a[:60])
    else:
        print('NOT FOUND:', a[:60])
open(p, 'w', encoding='utf-8').write(s)
