import sys

p = r'D:\fedex\work\research\gh\main.m'
s = open(p, encoding='utf-8').read()

anchor = '/* ------------------------------------------------------------- sample files */'
key_block = r'''/* The FedEx iOS RSA public key (extracted from AkamaiBAP __cstring). */
static const char *kKeyPEM =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDhctPd3k22yEN7GsaeFeVsQS8N"
    "A8Ux76FUQEb017JS+l4q1shCY7TwTN6YkxyfIaJgfUlvkss8qvTSF36AlcXpVXxv"
    "JipjB1X6ZGaRoP15B6lACXmqiyraptnEfuuw/j9o72IBuDjVP2Hwj+vFtgpeyiju"
    "t8Hm01jh5KWbPbdOcwIDAQAB\n"
    "-----END PUBLIC KEY-----\n";

/* ------------------------------------------------------------- sample files */'''
assert anchor in s
s = s.replace(anchor, key_block, 1)

hook = r'''
static IMP gOrigEncryptKey = NULL;
static id hooked_encryptKey(id self, SEL _cmd, id data, void *key, BOOL isSign, NSError **err) {
    clogf("HOOK +[CYFRSACrypt encryptData:withKeyRef:isSign:%d,error:] dataLen=%lu key=%p\n",
          isSign, (unsigned long)([data respondsToSelector:@selector(length)] ? [data length] : 0), key);
    id r = ((id (*)(id, SEL, id, void *, BOOL, NSError **))gOrigEncryptKey)(self, _cmd, data, key, isSign, err);
    clogf("HOOK encryptData result=%@ err=%@\n", r, (err && *err) ? *err : nil);
    if ([r respondsToSelector:@selector(length)]) clogf("HOOK encryptData resultLen=%lu\n", (unsigned long)[r length]);
    return r;
}

static void dumpObjC(id arg, const char *tag) {'''
marker = 'static void dumpObjC(id arg, const char *tag) {'
assert marker in s
s = s.replace(marker, hook, 1)

old_swz = '    swzClass(gRsa, "addPublicKey:error:", &gOrigAddPublicKey, (IMP)hooked_addPublicKey);'
new_swz = ('    swzClass(gRsa, "addPublicKey:error:", &gOrigAddPublicKey, (IMP)hooked_addPublicKey);\n'
           '    swzClass(gRsa, "encryptData:withKeyRef:isSign:error:", &gOrigEncryptKey, (IMP)hooked_encryptKey);')
assert old_swz in s
s = s.replace(old_swz, new_swz, 1)

old_start = '    install_crash_handlers();\n    clogf("=== harness start pid=%d\\n", getpid());'
new_start = ('    install_crash_handlers();\n'
             '    [[NSString stringWithUTF8String:kKeyPEM] writeToFile:[d stringByAppendingPathComponent:@"key.pem"]\n'
             '        atomically:YES encoding:NSUTF8StringEncoding error:nil];\n'
             '    clogf("=== harness start pid=%d\\n", getpid());')
assert old_start in s, 'start anchor missing'
s = s.replace(old_start, new_start, 1)

old_enc = '''            id r = ((id (*)(id, SEL, id, id, NSError **))objc_msgSend)(
                (id)gRsa, sel_registerName("encryptData:publicKey:error:"), aes,
                [NSString stringWithContentsOfFile:[gDocsPath stringByAppendingPathComponent:@"key.pem"]
                                          encoding:NSUTF8StringEncoding error:nil], &err);'''
new_enc = '''            NSString *keypem = [[[NSString alloc] initWithUTF8String:kKeyPEM] autorelease];
            id r = ((id (*)(id, SEL, id, id, NSError **))objc_msgSend)(
                (id)gRsa, sel_registerName("encryptData:publicKey:error:"), aes, keypem, &err);'''
if old_enc in s:
    s = s.replace(old_enc, new_enc, 1)
else:
    print('WARN: encrypt block not found verbatim; skipping')

open(p, 'w', encoding='utf-8').write(s)
print('patched main.m OK')
