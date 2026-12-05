p = r'D:\fedex\work\research\gh\main.m'
s = open(p, encoding='utf-8').read()
anchor = 'static int gBuildN = 0;\nstatic int gSensorN = 0;\n'
assert anchor in s
s = s.replace(anchor, anchor + '\nstatic void dumpObjC(id arg, const char *tag);\n', 1)
open(p, 'w', encoding='utf-8').write(s)
print('forward declaration added')
