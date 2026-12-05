import glob, os, re, itertools

HERE = r'D:\fedex\work\research\gh'
SEP = "-1,2,-94,"


def parse(text):
    idx = text.find(SEP)
    out = {}
    for part in text[idx + len(SEP):].split(SEP):
        i = part.find(',')
        out[part[:i]] = part[i + 1:]
    return out


samples = []
for pat in ['plain_sim_*.txt', 'docs_*/build_*.txt', 'docs_*/plain_*.txt']:
    for f in sorted(glob.glob(os.path.join(HERE, pat))):
        t = open(f, encoding='utf-8', errors='replace').read().strip()
        if t.startswith('4.2.0'):
            d = parse(t)
            if '-170' in d:
                samples.append((os.path.basename(f), d['-170']))

print('samples with -170:', len(samples))
for n, v in samples:
    print(' ', n, '->', v)

# brute force coefficients a1..a4 in 1..16 assuming
# val1=a1*v1; val2=a2*v2 ^ val1; val3=a3*v3 ^ val2; val4=a4*v4 ^ val3
def fits(vals, a):
    v1, v2, v3, v4 = vals
    a1, a2, a3, a4 = a
    if v1 % a1: return None
    x1 = v1 // a1
    if not (1 <= x1 <= 1000): return None
    t2 = v2 ^ v1
    if t2 % a2: return None
    x2 = t2 // a2
    if not (1 <= x2 <= 1000): return None
    t3 = v3 ^ v2
    if t3 % a3: return None
    x3 = t3 // a3
    if not (1 <= x3 <= 1000): return None
    t4 = v4 ^ v3
    if t4 % a4: return None
    x4 = t4 // a4
    if not (1 <= x4 <= 1000): return None
    return (x1, x2, x3, x4)

sets = []
for n, s in samples:
    vals = tuple(int(x) for x in s.split(','))
    good = [a for a in itertools.product(range(1, 17), repeat=4) if fits(vals, a)]
    sets.append((n, vals, good))
    print('\n', n, vals, 'coefficient sets:', len(good))
    for a in good[:20]:
        print('   ', a, '->', fits(vals, a))

# intersection across samples that have any fits
common = None
for n, vals, good in sets:
    if not good:
        continue
    g = set(good)
    common = g if common is None else (common & g)
print('\ncommon coefficient sets across all fitting samples:', len(common) if common is not None else None)
if common:
    for a in sorted(common)[:40]:
        print('  ', a)
