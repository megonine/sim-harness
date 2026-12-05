import glob, os

HERE = r'D:\fedex\work\research\gh'
SEP = "-1,2,-94,"


def get170(path):
    t = open(path, encoding='utf-8', errors='replace').read().strip()
    idx = t.find(SEP)
    for part in t[idx + len(SEP):].split(SEP):
        i = part.find(',')
        if part[:i] == '-170':
            return tuple(int(x) for x in part[i + 1:].split(','))
    return None


def solve(vals):
    val1, val2, val3, val4 = vals
    out = []
    for a1 in [0] + list(range(1, 7)):
        t1 = val1 - a1
        if t1 <= 0 or t1 % 7: continue
        v13 = t1 // 7
        if not 1 <= v13 <= 1000: continue
        for a2 in [0] + list(range(1, 8)):
            t2 = (val2 ^ val1) - a2
            if t2 <= 0 or t2 % 8: continue
            v15 = t2 // 8
            if not 1 <= v15 <= 1000: continue
            for a3 in [0] + list(range(1, 9)):
                t3 = (val3 ^ val2) - a3
                if t3 <= 0 or t3 % 9: continue
                v17 = t3 // 9
                if not 1 <= v17 <= 1000: continue
                for a4 in [0] + list(range(1, 5)):
                    t4 = (val4 ^ val3) - a4
                    if t4 <= 0 or t4 % 5: continue
                    v19 = t4 // 5
                    if not 1 <= v19 <= 1000: continue
                    out.append(((a1, a2, a3, a4), (v13, v15, v17, v19)))
    return out


files = sorted(glob.glob(os.path.join(HERE, 'artifact_v10', 'docs_fedex_p3', 'build_*.txt')))
for f in files:
    vals = get170(f)
    sols = solve(vals)
    print(os.path.basename(f), vals, 'solutions', len(sols))
    for a, v in sols[:3]:
        print('   addends', a, 'rands', v)
