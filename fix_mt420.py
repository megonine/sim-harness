p = r'D:\fedex\work\akamai\sensor_ios420.py'
s = open(p, encoding='utf-8').read()

old = '''def mt_verification(rng):
    seed = rng.randint(0, 0xFFFFFFFF)
    mt = MT(seed)
    vals = [mt.next() for _ in range(4)]
    return ",".join(str(v) for v in vals)
'''
new = '''def mt_rand_range(mt, lo, hi):
    """Bounded MT19937 draw, same rejection rule as the CyberFend 4.x core."""
    if lo == hi:
        return lo
    rs = (hi - lo + 1) & 0xFFFFFFFF
    while True:
        val = mt.next()
        result = val % rs
        if (((val - result + rs - 1) & 0xFFFFFFFF) < 0xFFFFFFFF):
            return lo + result


def mt_verification(rng):
    """-170 quadruple, CyberFend 4.x formula (xVE-e, part 2 "Phase 3").

        v13 = MT_rand(1,1000)
        v14 = MT_rand(1,6)   if addOne      else 0
        v15 = MT_rand(1,1000)
        v16 = MT_rand(1,7)   if sampleTest  else 0
        v17 = MT_rand(1,1000)
        v18 = MT_rand(1,8)   if presentData else 0
        v19 = MT_rand(1,1000)
        v20 = MT_rand(1,4)   if testOne     else 0
        val1 = v14 + 7*v13
        val2 = (v16 + 8*v15) ^ val1
        val3 = (v18 + 9*v17) ^ val2
        val4 = (v20 + 5*v19) ^ val3

    Six simulator-produced FedEx iOS 4.2.0 samples were solved against this
    formula: every sample has a UNIQUE solution, and all six have
    addOne enabled (v14 in 1..6) while sampleTest/presentData/testOne are off
    (v16=v18=v20=0).  That is the mode reproduced here.
    """
    seed = rng.randint(0, 0xFFFFFFFF)
    mt = MT(seed)
    v13 = mt_rand_range(mt, 1, 1000)
    v14 = mt_rand_range(mt, 1, 6)          # addOne flag ON (observed)
    v15 = mt_rand_range(mt, 1, 1000)
    v17 = mt_rand_range(mt, 1, 1000)
    v19 = mt_rand_range(mt, 1, 1000)
    val1 = (v14 + 7 * v13) & 0xFFFFFFFF
    val2 = (0 + 8 * v15) ^ val1
    val3 = (0 + 9 * v17) ^ val2
    val4 = (0 + 5 * v19) ^ val3
    return ",".join(str(v) for v in (val1, val2, val3, val4))
'''
if old not in s:
    raise SystemExit('mt_verification block not found')
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8').write(s)
print('sensor_ios420.py -170 fixed')
