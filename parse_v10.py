import glob, os, json, re

HERE = r'D:\fedex\work\research\gh'
SEP = "-1,2,-94,"


def parse_plaintext(text):
    idx = text.find(SEP)
    prefix = text[:idx] if idx >= 0 else text
    fields = []
    if idx >= 0:
        for part in text[idx + len(SEP):].split(SEP):
            i = part.find(',')
            fields.append((part[:i], part[i + 1:]) if i >= 0 else (part, ""))
    return prefix, fields


def parse_env(h):
    segs = h.split("$")
    hdr = segs[0].split(",")
    return segs, hdr


for f in sorted(glob.glob(os.path.join(HERE, 'artifact_v10', 'docs_fedex_p3', 'build_*.txt'))):
    t = open(f, encoding='utf-8', errors='replace').read().strip()
    prefix, fields = parse_plaintext(t)
    print('=' * 100)
    print(os.path.basename(f), 'len', len(t), 'prefix', prefix)
    for fid, val in fields:
        print('  %-5s %s' % (fid, val[:180]))

for f in sorted(glob.glob(os.path.join(HERE, 'artifact_v10', 'docs_fedex_p3', 'sensor_*.txt'))):
    h = open(f, encoding='utf-8', errors='replace').read().strip()
    segs, hdr = parse_env(h)
    print('=' * 100)
    print(os.path.basename(f), 'len', len(h), 'segments', len(segs))
    print('  header:', hdr[:2], 'rsa lens', [len(x) for x in hdr[2:]])
    print('  payload len', len(segs[1]) if len(segs) > 1 else None)
    print('  timing', segs[2] if len(segs) > 2 else None)
    for i, s in enumerate(segs):
        print('  seg%d len=%d %s' % (i, len(s), s[:160]))
