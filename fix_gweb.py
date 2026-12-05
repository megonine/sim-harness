p = r'D:\fedex\work\research\gh\main.m'
s = open(p, encoding='utf-8').read()
old = '''        if (gWeb && [gWeb respondsToSelector:sel_registerName("getBmpServerSideSignal")]) {
            id wv = ((id (*)(id, SEL))objc_msgSend)((id)gWeb, sel_registerName("allocation"));
            (void)wv;
        }
'''
assert old in s, 'gWeb block not found'
s = s.replace(old, '', 1)
open(p, 'w', encoding='utf-8').write(s)
print('removed risky gWeb block')
