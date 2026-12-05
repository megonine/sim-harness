import glob, os

HERE = r'D:\fedex\work\research\gh'
SEP = "-1,2,-94,"


def parse(text):
    idx = text.find(SEP)
    out = {}
    if idx < 0:
        return out
    for part in text[idx + len(SEP):].split(SEP):
        i = part.find(',')
        out[part[:i]] = part[i + 1:]
    return out


samples = []
for pat in ['plain_sim_*.txt', 'docs_*/build_*.txt']:
    for f in sorted(glob.glob(os.path.join(HERE, pat))):
        t = open(f, encoding='utf-8', errors='replace').read().strip()
        if t.startswith('4.2.0'):
            d = parse(t)
            if '-170' in d:
                samples.append((os.path.join(os.path.basename(os.path.dirname(f)), os.path.basename(f)), d['-170']))

# CyberFend 4.x formula (xVE-e part2):
# v13,v15,v17,v19 = MT_rand(1,1000)
# v14 = MT_rand(1,6)   if addOne      else 0
# v16 = MT_rand(1,7)   if sampleTest  else 0
# v18 = MT_rand(1,8)   if presentData else 0
# v20 = MT_rand(1,4)   if testOne     else 0
# val1 = v14 + 7*v13
# val2 = (v16 + 8*v15) ^ val1
# val3 = (v18 + 9*v17) ^ val2
# val4 = (v20 + 5*v19) ^ val3

def solve(vals):
    val1, val2, val3, val4 = vals
    out = []
    a1s = [0] + list(range(1, 7))
    a2s = [0] + list(range(1, 8))
    a3s = [0] + list(range(1, 9))
    a4s = [0] + list(range(1, 5))
    for a1 in a1s:
        t1 = val1 - a1
        if t1 <= 0 or t1 % 7:
            continue
        v13 = t1 // 7
        if not (1 <= v13 <= 1000):
            continue
        for a2 in a2s:
            t2 = (val2 ^ val1) - a2
            if t2 <= 0 or t2 % 8:
                continue
            v15 = t2 // 8
            if not (1 <= v15 <= 1000):
                continue
            for a3 in a3s:
                t3 = (val3 ^ val2) - a3
                if t3 <= 0 or t3 % 9:
                    continue
                v17 = t3 // 9
                if not (1 <= v17 <= 1000):
                    continue
                for a4 in a4s:
                    t4 = (val4 ^ val3) - a4
                    if t4 <= 0 or t4 % 5:
                        continue
                    v19 = t4 // 5
                    if not (1 <= v19 <= 1000):
                        continue
                    out.append(((a1, a2, a3, a4), (v13, v15, v17, v19)))
    return out


for name, s in samples:
    vals = tuple(int(x) for x in s.split(','))
    sols = solve(vals)
    print('\n', name, vals, 'solutions:', len(sols))
    for a, v in sols[:12]:
        print('   addends', a, ' MT rand', v)
