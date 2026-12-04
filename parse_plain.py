import sys, json

pl = open(r"D:\fedex\work\research\gh\plain_sim_1.txt").read()
print('len', len(pl))
parts = pl.split('-1,2,-94,')
print('prefix:', repr(parts[0]))
print('n fields:', len(parts) - 1)
for p in parts[1:]:
    # p = "-100,-1,uaend,..." -> id,value
    i = p.find(',')
    fid = p[:i] if i >= 0 else p
    val = p[i+1:] if i >= 0 else ''
    print('%-6s %s' % (fid, val[:220]))

print('\n=== header segments ===')
h = open(r"D:\fedex\work\research\gh\sensor_sim_0.txt").read()
segs = h.split('$')
for i, s in enumerate(segs):
    print(i, 'len', len(s), repr(s[:90]))
