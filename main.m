#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <WebKit/WebKit.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <execinfo.h>
#import <fcntl.h>
#import <signal.h>
#import <unistd.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <sys/utsname.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <ifaddrs.h>
#import <string.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>

/* ------------------------------------------------------------------ logging
 * MRC: everything that outlives the pool must be retained.
 * Logging is plain C + write(2) so it cannot crash on Foundation objects. */
static int gLogFd = -1;
static int gCrashFd = -1;
static char gLogPath[1024];
static char gDocsPath[1024];

static void clogf(const char *fmt, ...) {
    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) {
        if (n > (int)sizeof(buf)) n = sizeof(buf);
        if (gLogFd >= 0) write(gLogFd, buf, n);
    }
}

static void clogs(NSString *s) {
    if (!s) { clogf("(nil)\n"); return; }
    const char *c = [s UTF8String];
    if (!c) { clogf("(unconvertible)\n"); return; }
    size_t len = strlen(c);
    if (len > 12000) len = 12000;
    if (gLogFd >= 0) write(gLogFd, c, len);
    if (gLogFd >= 0) write(gLogFd, "\n", 1);
}

static void logDict(NSString *tag, NSDictionary *dict) {
    clogf("DEFAULTS[%s] count=%lu\n", [tag UTF8String], (unsigned long)[dict count]);
    NSArray *keys = [dict allKeys];
    keys = [keys sortedArrayUsingSelector:@selector(compare:)];
    for (id k in keys) {
        NSString *ks = [k description];
        NSString *kl = [ks lowercaseString];
        if (!([kl rangeOfString:@"akamai"].location != NSNotFound ||
              [kl rangeOfString:@"botman"].location != NSNotFound ||
              [kl rangeOfString:@"bap"].location != NSNotFound ||
              [kl rangeOfString:@"cpr"].location != NSNotFound ||
              [kl rangeOfString:@"signal"].location != NSNotFound ||
              [kl rangeOfString:@"sensor"].location != NSNotFound ||
              [kl rangeOfString:@"twv"].location != NSNotFound ||
              [kl rangeOfString:@"pow"].location != NSNotFound ||
              [kl rangeOfString:@"device"].location != NSNotFound)) continue;
        id v = [dict objectForKey:k];
        NSString *vs = [v description];
        if ([vs length] > 1200) vs = [vs substringToIndex:1200];
        clogf("  %s = ", [ks UTF8String]);
        clogs(vs);
    }
}

static void dumpDictAll(NSString *tag, NSDictionary *dict) {
    clogf("DEFAULTS-ALL[%s] count=%lu\n", [tag UTF8String], (unsigned long)[dict count]);
    NSArray *keys = [[dict allKeys] sortedArrayUsingSelector:@selector(compare:)];
    for (id k in keys) {
        id v = [dict objectForKey:k];
        NSString *vs = [v description];
        if ([vs length] > 900) vs = [vs substringToIndex:900];
        clogf("  %s = ", [[k description] UTF8String]);
        clogs(vs);
    }
}

static void dumpDefaults(void) {
    logDict(@"standard(filtered)", [[NSUserDefaults standardUserDefaults] dictionaryRepresentation]);
    dumpDictAll(@"standard", [[NSUserDefaults standardUserDefaults] dictionaryRepresentation]);
    for (NSString *suite in @[@"com.akamai.botman.defaults", @"com.akamai.bap",
                              @"com.akamai.botman", @"com.akamai.botman.sensordatacache",
                              @"com.fedex.mobile.home"]) {
        NSUserDefaults *u = [[NSUserDefaults alloc] initWithSuiteName:suite];
        if (u) { dumpDictAll(suite, [u dictionaryRepresentation]); [u release]; }
    }
}

static void crash_handler(int sig) {
    if (gCrashFd >= 0) {
        char buf[160];
        int n = snprintf(buf, sizeof(buf), "\n=== SIGNAL %d (%s) ===\n", sig, strsignal(sig));
        write(gCrashFd, buf, n);
        void *frames[96];
        int count = backtrace(frames, 96);
        backtrace_symbols_fd(frames, count, gCrashFd);
    }
    _exit(128 + sig);
}

static void install_crash_handlers(void) {
    char p[1200];
    snprintf(p, sizeof(p), "%s/crash.log", gDocsPath);
    gCrashFd = open(p, O_WRONLY | O_CREAT | O_APPEND, 0644);
    for (int sig = 0; sig < 32; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP || sig == SIGCONT) continue;
        signal(sig, crash_handler);
    }
}

/* The FedEx iOS RSA public key (extracted from AkamaiBAP __cstring). */
static const char *kKeyPEM =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDhctPd3k22yEN7GsaeFeVsQS8N"
    "A8Ux76FUQEb017JS+l4q1shCY7TwTN6YkxyfIaJgfUlvkss8qvTSF36AlcXpVXxv"
    "JipjB1X6ZGaRoP15B6lACXmqiyraptnEfuuw/j9o72IBuDjVP2Hwj+vFtgpeyiju"
    "t8Hm01jh5KWbPbdOcwIDAQAB\n"
    "-----END PUBLIC KEY-----\n";

/* ------------------------------------------------------------- sample files */
static int gBuildN = 0;
static int gSensorN = 0;

static void dumpObjC(id arg, const char *tag);

static void saveSample(NSString *tag, NSString *text) {
    if (!text) return;
    char p[1300];
    snprintf(p, sizeof(p), "%s/%s", gDocsPath, [tag UTF8String]);
    NSError *err = nil;
    if (![text writeToFile:[NSString stringWithUTF8String:p] atomically:YES
                  encoding:NSUTF8StringEncoding error:&err]) {
        clogf("sample save failed %s: %s\n", [tag UTF8String], [[err description] UTF8String]);
    } else {
        clogf("sample saved %s len=%lu\n", [tag UTF8String], (unsigned long)[text length]);
    }
}

/* Dump all object-typed ivars of an instance without knowing its header.
 * Scalar/struct ivars are skipped (object_getIvar is only valid for objects). */
static void dumpIvars(id obj, const char *tag) {
    if (!obj) { clogf("IVARS[%s] nil\n", tag); return; }
    Class c = object_getClass(obj);
    unsigned int n = 0;
    Ivar *ivars = class_copyIvarList(c, &n);
    clogf("IVARS[%s] class=%s count=%u\n", tag, class_getName(c), n);
    for (unsigned int i = 0; i < n && i < 64; i++) {
        const char *name = ivar_getName(ivars[i]);
        const char *type = ivar_getTypeEncoding(ivars[i]);
        id v = nil;
        if (type && (type[0] == '@' || type[0] == '#')) {
            @try { v = object_getIvar(obj, ivars[i]); } @catch (NSException *e) { v = nil; }
        }
        clogf("  IVAR %s type=%s value=", name ? name : "?", type ? type : "?");
        if (v) clogs([v description]); else clogf("(nil/scalar/unsupported)\n");
    }
    free(ivars);
}

/* ------------------------------------------------------------------- hooks */
static IMP gOrigAddPublicKey = NULL;
static IMP gOrigInitializeKeys = NULL;
static IMP gOrigBuild = NULL;
static IMP gOrigGetSensorData = NULL;
static IMP gOrigCollect = NULL;
static IMP gOrigBuildSensor = NULL;
static IMP gOrigBMPMsg = NULL, gOrigCPRMsg = NULL;
static IMP gOrigBMPSetSignal = NULL, gOrigCPRSetSignal = NULL;
static IMP gOrigBMPSetBmp = NULL;
static IMP gOrigSnapSet5 = NULL, gOrigSnapSet2 = NULL;
static IMP gOrigWebviewConfigure = NULL;
static IMP gOrigMgrInitDSC = NULL, gOrigMgrCfgDSC = NULL;
static IMP gOrigMgrCpr = NULL;
static IMP gOrigApiInfo = NULL, gOrigApiParams = NULL;
static IMP gOrigMgrFetchDSC = NULL, gOrigMgrDscInitBg = NULL, gOrigMgrCfgSignal = NULL;
static IMP gOrigSetupWebView = NULL, gOrigLoadRequest = NULL;
static IMP gOrigDidFinishNav = NULL, gOrigDidFinishBmp = NULL, gOrigDidFinishCpr = NULL;
static IMP gOrigRefreshBmp = NULL;

/* ======================================================================
 * v14 additions: HTTP capture, JS probe, signal injection, state dump.
 * ====================================================================== */
static IMP gOrigDataTask = NULL, gOrigDataTaskURL = NULL;
static IMP gOrigDataTaskPlain = NULL, gOrigDataTaskPlainURL = NULL;
static IMP gOrigUrlAppend = NULL, gOrigCprUrlAppend = NULL;
static IMP gOrigFailNav = NULL, gOrigFailProvNav = NULL, gOrigProcTerm = NULL;
static NSString *gSSS = nil;          /* latest edge-issued serversidesignal */
static NSString *gCprTokenSeen = nil, *gCprJsUrlSeen = nil, *gCprSignalSeen = nil;
static NSString *gBmpJsUrlSeen = nil, *gCprJsUrlFull = nil;
static NSString *gDscUrlSeen = nil;
static int gJsMsgN = 0;

static void appendLogFile(const char *name, NSString *line) {
    if (!line) return;
    char p[1300];
    snprintf(p, sizeof(p), "%s/%s", gDocsPath, name);
    FILE *f = fopen(p, "a");
    if (!f) return;
    const char *c = [line UTF8String];
    if (c) fwrite(c, 1, strlen(c), f);
    fputc('\n', f);
    fclose(f);
}

static void logRequest(id req, const char *tag) {
    if (!req) return;
    @try {
        NSString *u = nil, *m = nil;
        id hdr = nil, body = nil;
        if ([req respondsToSelector:@selector(URL)]) u = [[req URL] absoluteString];
        if ([req respondsToSelector:@selector(HTTPMethod)]) m = [req HTTPMethod];
        if ([req respondsToSelector:@selector(allHTTPHeaderFields)]) hdr = [req allHTTPHeaderFields];
        if ([req respondsToSelector:@selector(HTTPBody)]) body = [req HTTPBody];
        clogf("HTTP[%s] %s %s\n", tag, m ? [m UTF8String] : "(nil)", u ? [u UTF8String] : "(nil)");
        if (hdr) { clogf("HTTP[%s] headers=", tag); clogs([hdr description]); }
        if (body) {
            NSString *bs = [[[NSString alloc] initWithData:body encoding:NSUTF8StringEncoding] autorelease];
            clogf("HTTP[%s] bodyLen=%lu body=", tag, (unsigned long)[body length]);
            clogs(bs ? bs : @"(binary)");
        }
        appendLogFile("http.log", [NSString stringWithFormat:@"REQ %@ %@ %@", m ?: @"", u ?: @"", hdr ?: @""]);
    } @catch (NSException *e) { clogf("HTTP req exception %s\n", [[e reason] UTF8String]); }
}

static void logResponse(id resp, id data, id err, const char *tag) {
    @try {
        NSString *line = [NSString stringWithFormat:@"RESP %@", tag];
        if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
            NSHTTPURLResponse *h = (NSHTTPURLResponse *)resp;
            NSString *u = [[h URL] absoluteString];
            clogf("HTTP[%s] status=%ld url=%s\n", tag, (long)[h statusCode], u ? [u UTF8String] : "(nil)");
            line = [line stringByAppendingFormat:@" %ld %@", (long)[h statusCode], u ?: @""];
            clogf("HTTP[%s] respHeaders=", tag); clogs([[h allHeaderFields] description]);
        } else if (resp) {
            clogf("HTTP[%s] resp=", tag); clogs([resp description]);
        }
        if (data) {
            NSString *s = [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
            clogf("HTTP[%s] respLen=%lu body=", tag, (unsigned long)[data length]);
            clogs(s ?: @"(binary)");
            line = [line stringByAppendingFormat:@" len=%lu body=%@", (unsigned long)[data length], s ?: @"(binary)"];
        }
        if (err) { clogf("HTTP[%s] error=", tag); clogs([err description]); }
        appendLogFile("http.log", line);
    } @catch (NSException *e) { clogf("HTTP resp exception %s\n", [[e reason] UTF8String]); }
}

static id hooked_dataTask(id self, SEL _cmd, id req, id completion) {
    logRequest(req, "DATA");
    id wrapped = nil;
    if (completion) {
        id captured = completion;
        id block = ^(id data, id resp, id err) {
            logResponse(resp, data, err, "DATA");
            ((void (^)(id, id, id))captured)(data, resp, err);
        };
        wrapped = [block copy]; /* intentional leak: callee stores it after return */
    }
    return ((id (*)(id, SEL, id, id))gOrigDataTask)(self, _cmd, req, wrapped ? wrapped : completion);
}
static id hooked_dataTaskURL(id self, SEL _cmd, id url, id completion) {
    @try { clogf("HTTP[URLTASK] %s\n", [[url description] UTF8String]); } @catch (NSException *e) {}
    id wrapped = nil;
    if (completion) {
        id captured = completion;
        id block = ^(id data, id resp, id err) {
            logResponse(resp, data, err, "URLTASK");
            ((void (^)(id, id, id))captured)(data, resp, err);
        };
        wrapped = [block copy];
    }
    return ((id (*)(id, SEL, id, id))gOrigDataTaskURL)(self, _cmd, url, wrapped ? wrapped : completion);
}
static id hooked_dataTaskPlain(id self, SEL _cmd, id req) {
    logRequest(req, "DATA-PLAIN");
    return ((id (*)(id, SEL, id))gOrigDataTaskPlain)(self, _cmd, req);
}
static id hooked_dataTaskPlainURL(id self, SEL _cmd, id url) {
    @try { clogf("HTTP[URLTASK-PLAIN] %s\n", [[url description] UTF8String]); } @catch (NSException *e) {}
    return ((id (*)(id, SEL, id))gOrigDataTaskPlainURL)(self, _cmd, url);
}

static id hooked_urlAppend(id self, SEL _cmd, id base) {
    id r = ((id (*)(id, SEL, id))gOrigUrlAppend)(self, _cmd, base);
    clogf("URLBUILD[bmp] base="); clogs(base ? [base description] : @"(nil)");
    clogf("URLBUILD[bmp] result="); clogs(r ? [r description] : @"(nil)");
    if ([r isKindOfClass:[NSURL class]]) gBmpJsUrlSeen = [[(NSURL *)r absoluteString] copy];
    else if ([r isKindOfClass:[NSString class]]) gBmpJsUrlSeen = [(NSString *)r copy];
    appendLogFile("urlbuild.log", [NSString stringWithFormat:@"BMP base=%@ result=%@", base, r]);
    return r;
}
static id hooked_cprUrlAppend(id self, SEL _cmd, id qp, id jsURL, id token) {
    id r = ((id (*)(id, SEL, id, id, id))gOrigCprUrlAppend)(self, _cmd, qp, jsURL, token);
    clogf("URLBUILD[cpr] qp="); clogs(qp ? [qp description] : @"(nil)");
    clogf("URLBUILD[cpr] jsURL="); clogs(jsURL ? [jsURL description] : @"(nil)");
    clogf("URLBUILD[cpr] token="); clogs(token ? [token description] : @"(nil)");
    clogf("URLBUILD[cpr] result="); clogs(r ? [r description] : @"(nil)");
    if ([r isKindOfClass:[NSURL class]]) gCprJsUrlFull = [[(NSURL *)r absoluteString] copy];
    appendLogFile("urlbuild.log", [NSString stringWithFormat:@"CPR qp=%@ js=%@ tok=%@ result=%@", qp, jsURL, token, r]);
    return r;
}
static void hooked_failNav(id self, SEL _cmd, id wv, id nav, id err) {
    clogf("WEBVIEW didFailNavigation err="); clogs(err ? [err description] : @"(nil)");
    appendLogFile("webview_errors.log", [NSString stringWithFormat:@"didFailNavigation %@", err]);
    ((void (*)(id, SEL, id, id, id))gOrigFailNav)(self, _cmd, wv, nav, err);
}
static void hooked_failProvNav(id self, SEL _cmd, id wv, id nav, id err) {
    clogf("WEBVIEW didFailProvisionalNavigation err="); clogs(err ? [err description] : @"(nil)");
    appendLogFile("webview_errors.log", [NSString stringWithFormat:@"didFailProvisionalNavigation %@", err]);
    ((void (*)(id, SEL, id, id, id))gOrigFailProvNav)(self, _cmd, wv, nav, err);
}
static void hooked_procTerm(id self, SEL _cmd, id wv) {
    clogf("WEBVIEW webContentProcessDidTerminate\n");
    appendLogFile("webview_errors.log", @"webContentProcessDidTerminate");
    ((void (*)(id, SEL, id))gOrigProcTerm)(self, _cmd, wv);
}


static IMP gOrigEncryptKey = NULL;
static id hooked_encryptKey(id self, SEL _cmd, id data, void *key, BOOL isSign, NSError **err) {
    clogf("HOOK +[CYFRSACrypt encryptData:withKeyRef:isSign:%d,error:] dataLen=%lu key=%p\n",
          isSign, (unsigned long)([data respondsToSelector:@selector(length)] ? [data length] : 0), key);
    id r = ((id (*)(id, SEL, id, void *, BOOL, NSError **))gOrigEncryptKey)(self, _cmd, data, key, isSign, err);
    dumpObjC(r, "encryptData result"); dumpObjC((err && *err) ? (id)*err : nil, "encryptData err");
    if ([r respondsToSelector:@selector(length)]) clogf("HOOK encryptData resultLen=%lu\n", (unsigned long)[r length]);
    return r;
}

static void dumpObjC(id arg, const char *tag) {
    if (!arg) { clogf("%s = nil\n", tag); return; }
    @try {
        if ([arg isKindOfClass:[NSData class]]) {
            NSData *d = (NSData *)arg;
            clogf("%s NSData len=%lu\n", tag, (unsigned long)[d length]);
            NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
            if (s) { clogf("%s ascii=", tag); clogs(s); [s release]; }
        } else if ([arg isKindOfClass:[NSString class]]) {
            clogf("%s NSString len=%lu value=", tag, (unsigned long)[(NSString *)arg length]);
            clogs((NSString *)arg);
        } else {
            clogf("%s class=%s desc=", tag, object_getClassName(arg));
            clogs([arg description]);
        }
    } @catch (NSException *e) {
        clogf("%s dump exception %s\n", tag, [[e reason] UTF8String]);
    }
}

/* ---- RSA key construction from the PEM, bypassing the keychain -------- */
static NSData *pkcs1FromDER(NSData *der) {
    const uint8_t *p = (const uint8_t *)[der bytes];
    NSUInteger n = [der length];
    if (n < 30) return nil;
    if (p[0] != 0x30) return nil;
    /* SubjectPublicKeyInfo for a 1024-bit key:
       30 81 9F 30 0D 06 09 2A 86 48 86 F7 0D 01 01 01 05 00 03 81 8D 00
       then the PKCS#1 RSAPublicKey (30 81 89 02 81 81 ...) */
    if (n > 140 && p[0] == 0x30 && p[1] == 0x81 && p[2] == 0x9F && p[22] == 0x30)
        return [der subdataWithRange:NSMakeRange(22, n - 22)];
    /* generic: locate the BIT STRING (03 .. 00) and take what follows */
    for (NSUInteger i = 0; i + 2 < n; i++) {
        if (p[i] == 0x03 && (p[i + 1] == 0x81 || p[i + 1] == 0x82) && p[i + 2] == 0x00) {
            NSUInteger off = i + 3;
            while (off < n && p[off] != 0x30) off++;
            if (off + 4 < n && p[off] == 0x30) return [der subdataWithRange:NSMakeRange(off, n - off)];
        }
    }
    if (n >= 140 && p[0] == 0x30) return der;
    return nil;
}

static SecKeyRef buildPublicKeyFromString(NSString *pem) {
    NSString *s = pem;
    s = [s stringByReplacingOccurrencesOfString:@"-----BEGIN PUBLIC KEY-----" withString:@""];
    s = [s stringByReplacingOccurrencesOfString:@"-----END PUBLIC KEY-----" withString:@""];
    s = [s stringByReplacingOccurrencesOfString:@"-----BEGIN RSA PUBLIC KEY-----" withString:@""];
    s = [s stringByReplacingOccurrencesOfString:@"-----END RSA PUBLIC KEY-----" withString:@""];
    s = [s stringByReplacingOccurrencesOfString:@" " withString:@""];
    s = [s stringByReplacingOccurrencesOfString:@"\n" withString:@""];
    s = [s stringByReplacingOccurrencesOfString:@"\r" withString:@""];
    s = [s stringByReplacingOccurrencesOfString:@"\t" withString:@""];
    NSData *b64 = [s dataUsingEncoding:NSUTF8StringEncoding];
    NSData *der = [[[NSData alloc] initWithBase64EncodedData:b64 options:0] autorelease];
    if (!der) { clogf("key: base64 decode failed\n"); return NULL; }
    NSData *pkcs1 = pkcs1FromDER(der);
    if (!pkcs1) pkcs1 = der;
    clogf("key: der=%lu pkcs1=%lu\n", (unsigned long)[der length], (unsigned long)[pkcs1 length]);
    NSDictionary *attrs = [NSDictionary dictionaryWithObjectsAndKeys:
        (id)kSecAttrKeyTypeRSA, (id)kSecAttrKeyType,
        (id)kSecAttrKeyClassPublic, (id)kSecAttrKeyClass,
        [NSNumber numberWithInt:1024], (id)kSecAttrKeySizeInBits, nil];
    CFErrorRef cfErr = NULL;
    SecKeyRef key = SecKeyCreateWithData((CFDataRef)pkcs1, (CFDictionaryRef)attrs, &cfErr);
    if (!key) {
        clogf("key: SecKeyCreateWithData(pkcs1) failed\n");
        CFErrorRef e2 = NULL;
        key = SecKeyCreateWithData((CFDataRef)der, (CFDictionaryRef)attrs, &e2);
        if (!key) clogf("key: SecKeyCreateWithData(spki) failed too\n");
    }
    if (key) clogf("key: SecKeyCreateWithData OK key=%p block=%lu\n", key, (unsigned long)SecKeyGetBlockSize(key));
    return key;
}

static id hooked_addPublicKey(id self, SEL _cmd, id arg, NSError **err) {
    clogf("HOOK +[CYFRSACrypt addPublicKey:error:] argclass=%s\n", object_getClassName(arg));
    if ([arg isKindOfClass:[NSString class]]) {
        SecKeyRef k = buildPublicKeyFromString((NSString *)arg);
        if (k) {
            clogf("HOOK addPublicKey -> our SecKey %p (keychain bypass)\n", k);
            return (id)k;
        }
    }
    id r = ((id (*)(id, SEL, id, NSError **))gOrigAddPublicKey)(self, _cmd, arg, err);
    clogf("HOOK addPublicKey fallback -> %p\n", r); dumpObjC((err && *err) ? (id)*err : nil, "addPublicKey err");
    return r;
}

static void hooked_initializeKeys(id self, SEL _cmd) {
    clogf("HOOK -[CYFSecureSensorData initializeKeys] enter\n");
    ((void (*)(id, SEL))gOrigInitializeKeys)(self, _cmd);
    clogf("HOOK initializeKeys exit\n");
}

static id hooked_build(id self, SEL _cmd, id arg, NSError **err) {
    clogf("HOOK -[CYFSecureSensorData build:error:] enter\n");
    dumpObjC(arg, "build arg");
    if ([arg isKindOfClass:[NSString class]]) {
        char tag[64];
        snprintf(tag, sizeof(tag), "build_%03d.txt", ++gBuildN);
        saveSample([NSString stringWithUTF8String:tag], (NSString *)arg);
    }
    id r = ((id (*)(id, SEL, id, NSError **))gOrigBuild)(self, _cmd, arg, err);
    dumpObjC(r, "build result");
    if ([r isKindOfClass:[NSString class]]) {
        char tag[64];
        snprintf(tag, sizeof(tag), "encrypted_%03d.txt", gBuildN);
        saveSample([NSString stringWithUTF8String:tag], (NSString *)r);
    }
    return r;
}

static id hooked_getSensorData(id self, SEL _cmd) {
    clogf("HOOK +[CYFMonitor getSensorData]\n");
    id r = ((id (*)(id, SEL))gOrigGetSensorData)(self, _cmd);
    dumpObjC(r, "getSensorData result");
    if ([r isKindOfClass:[NSString class]]) {
        char tag[64];
        snprintf(tag, sizeof(tag), "sensor_%03d.txt", ++gSensorN);
        saveSample([NSString stringWithUTF8String:tag], (NSString *)r);
    }
    return r;
}

static id hooked_collect(id self, SEL _cmd) {
    clogf("HOOK -[CYFManager collectSensorData]\n");
    id r = ((id (*)(id, SEL))gOrigCollect)(self, _cmd);
    dumpObjC(r, "collectSensorData result");
    return r;
}
static id hooked_buildSensor(id self, SEL _cmd) {
    clogf("HOOK -[CYFManager buildSensorData]\n");
    id r = ((id (*)(id, SEL))gOrigBuildSensor)(self, _cmd);
    dumpObjC(r, "buildSensorData result");
    return r;
}

/* ---- JS signal hooks ---- */
static void logScriptMessage(const char *tag, id msg) {
    if (!msg) { clogf("%s msg=nil\n", tag); return; }
    @try {
        id name = nil, body = nil;
        if ([msg respondsToSelector:@selector(name)]) name = [msg name];
        if ([msg respondsToSelector:@selector(body)]) body = [msg body];
        clogf("SIGNAL[%s] name=", tag);
        clogs(name ? [name description] : @"(none)");
        clogf("SIGNAL[%s] body=", tag);
        clogs(body ? [body description] : @"(none)");
    } @catch (NSException *e) { clogf("SIGNAL[%s] exception %s\n", tag, [[e reason] UTF8String]); }
}

static id hooked_bmpMsg(id self, SEL _cmd, id ucc, id msg) {
    logScriptMessage("BMPJS", msg);
    return ((id (*)(id, SEL, id, id))gOrigBMPMsg)(self, _cmd, ucc, msg);
}
static id hooked_cprMsg(id self, SEL _cmd, id ucc, id msg) {
    logScriptMessage("CPRJS", msg);
    return ((id (*)(id, SEL, id, id))gOrigCPRMsg)(self, _cmd, ucc, msg);
}
static void hooked_bmpTrigger(id self, SEL _cmd, id arg) {
    dumpObjC(arg, "BMPJS triggerJS arg");
    ((void (*)(id, SEL, id))gOrigBMPSetSignal)(self, _cmd, arg);
}
static void hooked_setSignalBMP(id self, SEL _cmd, id arg) {
    dumpObjC(arg, "BMPJS setSignal");
    ((void (*)(id, SEL, id))gOrigBMPSetSignal)(self, _cmd, arg);
}
static void hooked_setSignalCPR(id self, SEL _cmd, id arg) {
    dumpObjC(arg, "CPRJS setSignal");
    ((void (*)(id, SEL, id))gOrigCPRSetSignal)(self, _cmd, arg);
}
static void hooked_setBmp(id self, SEL _cmd, id arg) {
    dumpObjC(arg, "BMPJS setBmpSignal");
    ((void (*)(id, SEL, id))gOrigBMPSetBmp)(self, _cmd, arg);
}
static void hooked_snapSet5(id self, SEL _cmd, id a1, id a2, id a3, id a4, id a5) {
    clogf("SNAPSHOT set:andBmpServerSignal:andCprToken:andCprCfiInfo:andTwvPayload:\n");
    dumpObjC(a1, "  snapshot data");
    dumpObjC(a2, "  bmpServerSignal");
    dumpObjC(a3, "  cprToken");
    dumpObjC(a4, "  cprCfiInfo");
    dumpObjC(a5, "  twvPayload");
    ((void (*)(id, SEL, id, id, id, id, id))gOrigSnapSet5)(self, _cmd, a1, a2, a3, a4, a5);
}
static void hooked_snapSet2(id self, SEL _cmd, id a1, id a2) {
    clogf("SNAPSHOT set:andBmpServerSignal:\n");
    dumpObjC(a1, "  snapshot data");
    dumpObjC(a2, "  bmpServerSignal");
    ((void (*)(id, SEL, id, id))gOrigSnapSet2)(self, _cmd, a1, a2);
}
static void hooked_webviewConfigure(id self, SEL _cmd, id a1, id a2, id a3, id a4) {
    clogf("WEBVIEW configure:withBmpSignal:withCprJsUrl:withCprToken:\n");
    dumpObjC(a1, "  bmpSignal");
    dumpObjC(a2, "  cprJsUrl");
    dumpObjC(a3, "  cprToken");
    dumpObjC(a4, "  extra");
    ((void (*)(id, SEL, id, id, id, id))gOrigWebviewConfigure)(self, _cmd, a1, a2, a3, a4);
}
static void hooked_mgrInitDSC(id self, SEL _cmd, id app, id sig) {
    clogf("MGR initializeDSCManagerWithApp:bmpServerSideSignal:\n");
    dumpObjC(app, "  app");
    dumpObjC(sig, "  bmpServerSideSignal");
    if ([sig isKindOfClass:[NSString class]]) { [gSSS release]; gSSS = [(NSString *)sig copy]; clogf("captured gSSS len=%lu\n", (unsigned long)[gSSS length]); }
    ((void (*)(id, SEL, id, id))gOrigMgrInitDSC)(self, _cmd, app, sig);
}
static void hooked_mgrCfgDSC(id self, SEL _cmd, id url, id sig) {
    clogf("MGR configureDscWithUrl:withBmpServerSideSignal:\n");
    dumpObjC(url, "  url");
    dumpObjC(sig, "  bmpServerSideSignal");
    ((void (*)(id, SEL, id, id))gOrigMgrCfgDSC)(self, _cmd, url, sig);
}
static void hooked_mgrCpr(id self, SEL _cmd, BOOL arg) {
    clogf("MGR buildCprSignalDataWithCachedSignal:%d\n", arg);
    ((void (*)(id, SEL, BOOL))gOrigMgrCpr)(self, _cmd, arg);
}
/* The SDK's API completions are `void (^)(NSDictionary *dict, NSError *error)`
 * (2 args).  v12 used a 3-arg block and segfaulted reading the non-existent
 * 3rd arg — a 2-arg block is safe whatever the true arity is. */
static void hooked_mgrFetchDSC(id self, SEL _cmd, BOOL force) {
    clogf("HOOK -[CYFManager fetchOrRefreshDSC:%d]\n", force);
    ((void (*)(id, SEL, BOOL))gOrigMgrFetchDSC)(self, _cmd, force);
}
static void hooked_mgrDscInitBg(id self, SEL _cmd, id arg) {
    clogf("HOOK -[CYFManager callDSCOnInitInBackground:]\n");
    dumpObjC(arg, "  dscInit arg");
    ((void (*)(id, SEL, id))gOrigMgrDscInitBg)(self, _cmd, arg);
}
static void hooked_mgrCfgSignal(id self, SEL _cmd, id sig) {
    clogf("HOOK -[CYFManager configureDscWithSignal:]\n");
    dumpObjC(sig, "  dsc signal");
    ((void (*)(id, SEL, id))gOrigMgrCfgSignal)(self, _cmd, sig);
}
static void hooked_setupWebView(id self, SEL _cmd) {
    clogf("HOOK -[DSCMgr setupWebView]\n");
    ((void (*)(id, SEL))gOrigSetupWebView)(self, _cmd);
    dumpIvars(self, "dscMgr-after-setupWebView");
}
static void hooked_loadRequest(id self, SEL _cmd, id url, id cprJsUrl, id cprToken) {
    clogf("HOOK -[DSCMgr loadRequestWithUrl:withCprJsUrl:withCprToken:]\n");
    dumpObjC(url, "  dsc url");
    dumpObjC(cprJsUrl, "  cprJsUrl");
    dumpObjC(cprToken, "  cprToken");
    ((void (*)(id, SEL, id, id, id))gOrigLoadRequest)(self, _cmd, url, cprJsUrl, cprToken);
}
static void hooked_didFinishNav(id self, SEL _cmd, id webView, id nav) {
    clogf("HOOK -[DSCMgr webView:didFinishNavigation:]\n");
    dumpObjC(webView, "  webView");
    dumpObjC(nav, "  navigation");
    ((void (*)(id, SEL, id, id))gOrigDidFinishNav)(self, _cmd, webView, nav);
}
static void hooked_didFinishBmp(id self, SEL _cmd) {
    clogf("HOOK -[DSCMgr didFinishLoadingBmp]\n");
    ((void (*)(id, SEL))gOrigDidFinishBmp)(self, _cmd);
}
static void hooked_didFinishCpr(id self, SEL _cmd) {
    clogf("HOOK -[DSCMgr didFinishLoadingCpr]\n");
    ((void (*)(id, SEL))gOrigDidFinishCpr)(self, _cmd);
}
static void hooked_refreshBmp(id self, SEL _cmd) {
    clogf("HOOK -[DSCMgr refreshBmpServerSignal]\n");
    ((void (*)(id, SEL))gOrigRefreshBmp)(self, _cmd);
}
static void hooked_apiInfo(id self, SEL _cmd, id baseUrl, id jsVersion, BOOL twv, id completion) {
    clogf("API getInfoWithBaseUrl:\n");
    dumpObjC(baseUrl, "  baseUrl");
    dumpObjC(jsVersion, "  jsVersion");
    clogf("  twvMode=%d completion=%p\n", twv, completion);
    id wrapped = nil;
    if (completion) {
        id captured = completion;
        id block = ^(id data, id error) {
            clogf("API getInfo completion\n");
            dumpObjC(data, "  getInfo data");
            dumpObjC(error, "  getInfo error");
            ((void (^)(id, id))captured)(data, error);
        };
        wrapped = [block copy];
    }
    ((void (*)(id, SEL, id, id, BOOL, id))gOrigApiInfo)(self, _cmd, baseUrl, jsVersion, twv, wrapped ? wrapped : completion);
    /* v14: do NOT release - the SDK keeps using the block after return */
    (void)wrapped;
}
static void hooked_apiParams(id self, SEL _cmd, id baseUrl, unsigned long type, id completion) {
    clogf("API getParamsWithBaseUrl:type=%lu\n", type);
    dumpObjC(baseUrl, "  baseUrl");
    id wrapped = nil;
    if (completion) {
        id captured = completion;
        id block = ^(id data, id error) {
            clogf("API getParams completion type=%lu\n", type);
            dumpObjC(data, "  getParams data");
            dumpObjC(error, "  getParams error");
            ((void (^)(id, id))captured)(data, error);
        };
        wrapped = [block copy];
    }
    ((void (*)(id, SEL, id, unsigned long, id))gOrigApiParams)(self, _cmd, baseUrl, type, wrapped ? wrapped : completion);
    /* v14: do NOT release - the SDK keeps using the block after return */
    (void)wrapped;
}


/* ------------------------------------------------- fishhook: sysctl/getifaddrs
 * Lets the harness feed the SDK a real-iPhone hw.model (comma!) and a public
 * IP instead of the simulator's "VirtualMac2" / 192.168.64.10, and log which
 * sysctl keys the SDK samples.  We patch the framework's bound import slots
 * directly (the framework is dlopen'd RTLD_NOW, so they hold real addresses).
 */
static int (*gRealSysctlbyname)(const char *, void *, size_t *, void *, size_t) = NULL;
static int (*gRealGetifaddrs)(struct ifaddrs **) = NULL;
static char *(*gRealGetenv)(const char *) = NULL;

static int my_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    clogf("SYSCTL %s\n", name ? name : "(null)");
    const char *fake = NULL;
    if (name && oldp && oldlenp && newp == NULL) {
        if (strcmp(name, "hw.model") == 0 || strcmp(name, "hw.machine") == 0)
            fake = getenv("HARNESS_MODEL");
        if (fake) {
            size_t need = strlen(fake) + 1;
            if (*oldlenp < need) {
                *oldlenp = need;
                errno = ENOMEM;
                return -1;
            }
            memcpy(oldp, fake, need);
            *oldlenp = need;
            clogf("SYSCTL %s -> %s (spoofed)\n", name, fake);
            return 0;
        }
    }
    return gRealSysctlbyname(name, oldp, oldlenp, newp, newlen);
}

static int my_getifaddrs(struct ifaddrs **ifap) {
    int r = gRealGetifaddrs(ifap);
    const char *fake = getenv("HARNESS_IP");
    if (r == 0 && fake && ifap) {
        struct in_addr fa;
        if (inet_pton(AF_INET, fake, &fa) == 1) {
            for (struct ifaddrs *ifa = *ifap; ifa; ifa = ifa->ifa_next) {
                if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_INET) {
                    if (strcmp(ifa->ifa_name, "en0") == 0 || strcmp(ifa->ifa_name, "en1") == 0) {
                        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
                        sin->sin_addr = fa;
                        clogf("GETIFADDRS %s -> %s (spoofed)\n", ifa->ifa_name, fake);
                    }
                }
            }
        }
    }
    return r;
}

static char *my_getenv(const char *name) {
    if (name && (strstr(name, "SIMULATOR") || strstr(name, "XCTest") || strstr(name, "DYLD")))
        clogf("GETENV %s\n", name);
    char *v = gRealGetenv(name);
    if (v && name && strstr(name, "SIMULATOR") && getenv("HARNESS_HIDE_SIM")) {
        clogf("GETENV %s -> NULL (hidden simulator)\n", name);
        return NULL;
    }
    return v;
}

static void patchImportSlotInImage(const char *path_substr, const char *sym_name, void *replacement) {
    void *real = dlsym(RTLD_DEFAULT, sym_name);
    if (!real) { clogf("fishhook: cannot resolve %s\n", sym_name); return; }
    int patched = 0;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *path = _dyld_get_image_name(i);
        if (!path || !strstr(path, path_substr)) continue;
        const struct mach_header *mh = _dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        if (mh->magic != MH_MAGIC_64) continue;
        const struct mach_header_64 *h = (const struct mach_header_64 *)mh;
        const uint8_t *lc = (const uint8_t *)(h + 1);
        for (uint32_t j = 0; j < h->ncmds; j++) {
            const struct load_command *cmd = (const struct load_command *)lc;
            if (cmd->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *sc = (const struct segment_command_64 *)cmd;
                if (!(sc->maxprot & VM_PROT_WRITE)) { lc += cmd->cmdsize; continue; }
                uint8_t *base = (uint8_t *)(sc->vmaddr + slide);
                vm_size_t size = sc->vmsize;
                kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)base, size, 0,
                                              VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
                if (kr != KERN_SUCCESS) { clogf("fishhook: vm_protect fail seg=%s kr=%d\n", sc->segname, kr); lc += cmd->cmdsize; continue; }
                for (vm_size_t k = 0; k + 8 <= size; k += 8) {
                    uintptr_t v = *(uintptr_t *)(base + k);
                    if (v == (uintptr_t)real) {
                        *(uintptr_t *)(base + k) = (uintptr_t)replacement;
                        patched++;
                    }
                }
            }
            lc += cmd->cmdsize;
        }
    }
    clogf("fishhook %s: real=%p replacement=%p patched=%d\n", sym_name, real, replacement, patched);
}

static void installFishhooks(void) {
    gRealSysctlbyname = (int (*)(const char *, void *, size_t *, void *, size_t))dlsym(RTLD_DEFAULT, "sysctlbyname");
    gRealGetifaddrs = (int (*)(struct ifaddrs **))dlsym(RTLD_DEFAULT, "getifaddrs");
    gRealGetenv = (char *(*)(const char *))dlsym(RTLD_DEFAULT, "getenv");
    patchImportSlotInImage("AkamaiBAP", "sysctlbyname", (void *)my_sysctlbyname);
    patchImportSlotInImage("AkamaiBAP", "getifaddrs", (void *)my_getifaddrs);
    patchImportSlotInImage("AkamaiBAP", "getenv", (void *)my_getenv);
}

/* --------------------------------------------------------------- swizzlers */
static void swzClass(Class c, const char *sel, IMP *orig, IMP repl) {
    if (!c) { clogf("swz: nil class %s\n", sel); return; }
    Method m = class_getClassMethod(c, sel_registerName(sel));
    if (!m) { clogf("swz: missing +%s\n", sel); return; }
    *orig = method_setImplementation(m, repl);
    clogf("swz +%s ok\n", sel);
}
static void swzInst(Class c, const char *sel, IMP *orig, IMP repl) {
    if (!c) { clogf("swz: nil class %s\n", sel); return; }
    Method m = class_getInstanceMethod(c, sel_registerName(sel));
    if (!m) { clogf("swz: missing -%s\n", sel); return; }
    *orig = method_setImplementation(m, repl);
    clogf("swz -%s ok\n", sel);
}

static void scanMemoryFor(const char *needle, const char *tag) {
    size_t nl = strlen(needle);
    vm_address_t addr = 0;
    int hits = 0;
    while (1) {
        vm_size_t size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj = MACH_PORT_NULL;
        if (vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64,
                         (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) break;
        if ((info.protection & VM_PROT_READ) && size > 0 && size < (1ULL << 32)) {
            const uint8_t *p = (const uint8_t *)addr;
            for (vm_size_t i = 0; i + nl < size; i++) {
                if (p[i] == (uint8_t)needle[0] && memcmp(p + i, needle, nl) == 0) {
                    clogf("MEMHIT[%s] 0x%llx text=%.300s\n", tag, (unsigned long long)(addr + i), (const char *)(p + i));
                    hits++;
                    if (hits > 3) return;
                    i += nl;
                }
            }
        }
        addr += size;
    }
    clogf("MEMSCAN[%s] %d hits\n", tag, hits);
}

/* ------------------------------------------------------------------ phases */
static Class gMon, gSsd, gRsa, gMgr, gSnap, gWeb, gBmpJS, gCprJS, gApm;
static NSString *gBaseURL = nil;
static int gBeat = 0;

static void beat(const char *phase) { clogf("HEARTBEAT %d %s\n", gBeat++, phase); }

static void loadFramework(void) {
    NSString *bundle = [[NSBundle mainBundle] bundlePath];
    NSString *fw = [[bundle stringByAppendingPathComponent:@"Frameworks/AkamaiBAP.framework/AkamaiBAP"] copy];
    dlerror();
    void *h = dlopen([fw UTF8String], RTLD_NOW | RTLD_GLOBAL);
    clogf("dlopen handle=%p err=%s\n", h, dlerror() ?: "(null)");
    [fw release];
    gMon = objc_getClass("CYFMonitor");
    gSsd = objc_getClass("CYFSecureSensorData");
    gRsa = objc_getClass("CYFRSACrypt");
    gMgr = objc_getClass("CYFManager");
    gSnap = objc_getClass("MCUwhgejpKcGklfRFf");
    gWeb = objc_getClass("lcnmvIPbIdXWk");
    gBmpJS = objc_getClass("CYFBMPJSInterface");
    gCprJS = objc_getClass("CYFCPRJSInterface");
    gApm = objc_getClass("CYFAPIManager");
    clogf("classes mon=%p ssd=%p rsa=%p mgr=%p snap=%p web=%p bmp=%p cpr=%p api=%p\n",
          gMon, gSsd, gRsa, gMgr, gSnap, gWeb, gBmpJS, gCprJS, gApm);
    installFishhooks();
}

static void installHooks(void) {
    swzClass(gRsa, "addPublicKey:error:", &gOrigAddPublicKey, (IMP)hooked_addPublicKey);
    swzClass(gRsa, "encryptData:withKeyRef:isSign:error:", &gOrigEncryptKey, (IMP)hooked_encryptKey);
    swzInst(gSsd, "initializeKeys", &gOrigInitializeKeys, (IMP)hooked_initializeKeys);
    swzInst(gSsd, "build:error:", &gOrigBuild, (IMP)hooked_build);
    swzClass(gMon, "getSensorData", &gOrigGetSensorData, (IMP)hooked_getSensorData);
    swzInst(gMgr, "collectSensorData", &gOrigCollect, (IMP)hooked_collect);
    swzInst(gMgr, "buildSensorData", &gOrigBuildSensor, (IMP)hooked_buildSensor);
    swzInst(gBmpJS, "userContentController:didReceiveScriptMessage:", &gOrigBMPMsg, (IMP)hooked_bmpMsg);
    swzInst(gCprJS, "userContentController:didReceiveScriptMessage:", &gOrigCPRMsg, (IMP)hooked_cprMsg);
    swzInst(gBmpJS, "setSignal:", &gOrigBMPSetSignal, (IMP)hooked_setSignalBMP);
    swzInst(gCprJS, "setSignal:", &gOrigCPRSetSignal, (IMP)hooked_setSignalCPR);
    swzInst(gBmpJS, "setBmpSignal:", &gOrigBMPSetBmp, (IMP)hooked_setBmp);
    swzInst(gSnap, "set:andBmpServerSignal:andCprToken:andCprCfiInfo:andTwvPayload:", &gOrigSnapSet5, (IMP)hooked_snapSet5);
    swzInst(gSnap, "set:andBmpServerSignal:", &gOrigSnapSet2, (IMP)hooked_snapSet2);
    swzInst(gWeb, "configure:withBmpSignal:withCprJsUrl:withCprToken:", &gOrigWebviewConfigure, (IMP)hooked_webviewConfigure);
    swzInst(gMgr, "initializeDSCManagerWithApp:bmpServerSideSignal:", &gOrigMgrInitDSC, (IMP)hooked_mgrInitDSC);
    swzInst(gMgr, "configureDscWithUrl:withBmpServerSideSignal:", &gOrigMgrCfgDSC, (IMP)hooked_mgrCfgDSC);
    swzInst(gMgr, "buildCprSignalDataWithCachedSignal:", &gOrigMgrCpr, (IMP)hooked_mgrCpr);
    swzInst(gApm, "getInfoWithBaseUrl:withJsVersion:twvMode:withCompletion:", &gOrigApiInfo, (IMP)hooked_apiInfo);
    swzInst(gApm, "getParamsWithBaseUrl:type:withCompletion:", &gOrigApiParams, (IMP)hooked_apiParams);
    swzInst(gMgr, "fetchOrRefreshDSC:", &gOrigMgrFetchDSC, (IMP)hooked_mgrFetchDSC);
    swzInst(gMgr, "callDSCOnInitInBackground:", &gOrigMgrDscInitBg, (IMP)hooked_mgrDscInitBg);
    swzInst(gMgr, "configureDscWithSignal:", &gOrigMgrCfgSignal, (IMP)hooked_mgrCfgSignal);
    swzInst(gWeb, "setupWebView", &gOrigSetupWebView, (IMP)hooked_setupWebView);
    swzInst(gWeb, "loadRequestWithUrl:withCprJsUrl:withCprToken:", &gOrigLoadRequest, (IMP)hooked_loadRequest);
    swzInst(gWeb, "webView:didFinishNavigation:", &gOrigDidFinishNav, (IMP)hooked_didFinishNav);
    swzInst(gWeb, "didFinishLoadingBmp", &gOrigDidFinishBmp, (IMP)hooked_didFinishBmp);
    swzInst(gWeb, "didFinishLoadingCpr", &gOrigDidFinishCpr, (IMP)hooked_didFinishCpr);
    swzInst(gWeb, "refreshBmpServerSignal", &gOrigRefreshBmp, (IMP)hooked_refreshBmp);
    /* ---- v14: URL builders, navigation failures ---- */
    swzInst(gWeb, "urlByAppendingTheQueryParams:", &gOrigUrlAppend, (IMP)hooked_urlAppend);
    swzInst(gWeb, "cprUrlByAppendingTheQueryParams:withJsURL:withToken:", &gOrigCprUrlAppend, (IMP)hooked_cprUrlAppend);
    swzInst(gWeb, "webView:didFailNavigation:withError:", &gOrigFailNav, (IMP)hooked_failNav);
    swzInst(gWeb, "webView:didFailProvisionalNavigation:withError:", &gOrigFailProvNav, (IMP)hooked_failProvNav);
    swzInst(gWeb, "webViewWebContentProcessDidTerminate:", &gOrigProcTerm, (IMP)hooked_procTerm);
    /* ---- v14: every SDK HTTP request/response ---- */
    {
        Class sess = objc_getClass("NSURLSession");
        swzInst(sess, "dataTaskWithRequest:completionHandler:", &gOrigDataTask, (IMP)hooked_dataTask);
        swzInst(sess, "dataTaskWithURL:completionHandler:", &gOrigDataTaskURL, (IMP)hooked_dataTaskURL);
        swzInst(sess, "dataTaskWithRequest:", &gOrigDataTaskPlain, (IMP)hooked_dataTaskPlain);
        swzInst(sess, "dataTaskWithURL:", &gOrigDataTaskPlainURL, (IMP)hooked_dataTaskPlainURL);
    }
    /* log the exact URLs / HTML the hidden WKWebView loads */
    Class wk = objc_getClass("WKWebView");
    static IMP origLoadReq = NULL, origLoadHTML = NULL;
    if (wk) {
        Method m1 = class_getInstanceMethod(wk, sel_registerName("loadRequest:"));
        if (m1) origLoadReq = method_setImplementation(m1, imp_implementationWithBlock(^(id self2, id req) {
            clogf("WKWebView loadRequest: ");
            dumpObjC(req, "  request");
            ((void (*)(id, SEL, id))origLoadReq)(self2, sel_registerName("loadRequest:"), req);
        }));
        Method m2 = class_getInstanceMethod(wk, sel_registerName("loadHTMLString:baseURL:"));
        if (m2) origLoadHTML = method_setImplementation(m2, imp_implementationWithBlock(^(id self2, id html, id base) {
            clogf("WKWebView loadHTMLString:baseURL: base=");
            dumpObjC(base, "  baseURL");
            dumpObjC(html, "  html");
            ((void (*)(id, SEL, id, id))origLoadHTML)(self2, sel_registerName("loadHTMLString:baseURL:"), html, base);
        }));
    }
}

static void phaseGetVersion(void) {
    beat("A:getVersion");
    @try {
        id v = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("getVersion"));
        dumpObjC(v, "getVersion");
    } @catch (NSException *e) { clogf("getVersion exception %s\n", [[e reason] UTF8String]); }
}

static void phaseKeys(void) {
    beat("B:initializeKeys");
    @try {
        id inst = ((id (*)(id, SEL))objc_msgSend)((id)gSsd, sel_registerName("sharedInstance"));
        dumpObjC(inst, "secureSensorData");
        if (inst) {
            ((void (*)(id, SEL))objc_msgSend)(inst, sel_registerName("initializeKeys"));
            clogf("initializeKeys returned\n");
        }
    } @catch (NSException *e) { clogf("initializeKeys exception %s\n", [[e reason] UTF8String]); }
    scanMemoryFor("MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ", "rsa-b64");
    /* exercise the RSA path directly: encrypt a 16-byte key through the SDK */
    @try {
        if ([gRsa respondsToSelector:sel_registerName("encryptData:publicKey:error:")]) {
            NSData *aes = [NSData dataWithBytes:"0123456789abcdef" length:16];
            NSError *err = nil;
            NSString *keypem = [[[NSString alloc] initWithUTF8String:kKeyPEM] autorelease];
            id r = ((id (*)(id, SEL, id, id, NSError **))objc_msgSend)(
                (id)gRsa, sel_registerName("encryptData:publicKey:error:"), aes, keypem, &err);
            dumpObjC(r, "direct encryptData:publicKey:");
            dumpObjC(err, "direct encrypt err");
        }
    } @catch (NSException *e) { clogf("direct encrypt exception %s\n", [[e reason] UTF8String]); }
}

static void phaseConfigure(void) {
    beat("C:configure");
    @try {
        if ([gMon respondsToSelector:sel_registerName("setLogLevel:")])
            ((void (*)(id, SEL, long long))objc_msgSend)((id)gMon, sel_registerName("setLogLevel:"), 4);
        const char *jsv = getenv("HARNESS_JSVER");
        if (jsv && [gMon respondsToSelector:sel_registerName("setCprJsVersion:")]) {
            NSString *v = [NSString stringWithUTF8String:jsv];
            ((void (*)(id, SEL, id))objc_msgSend)((id)gMon, sel_registerName("setCprJsVersion:"), v);
            clogf("setCprJsVersion:%s\n", jsv);
        }
        ((void (*)(id, SEL, id))objc_msgSend)((id)gMon, sel_registerName("configureSDK:"), gBaseURL);
        clogf("configureSDK:%s returned\n", [gBaseURL UTF8String]);
    } @catch (NSException *e) { clogf("configureSDK exception %s\n", [[e reason] UTF8String]); }
}

static void phaseSensor(int waitSeconds) {
    beat("D:pump");
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:waitSeconds]];
    phaseGetVersion();
    beat("D:getSensorData");
    @try {
        id sd = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("getSensorData"));
        dumpObjC(sd, "getSensorData");
    } @catch (NSException *e) { clogf("getSensorData exception %s\n", [[e reason] UTF8String]); }
    beat("D:manager");
    @try {
        id m = ((id (*)(id, SEL))objc_msgSend)((id)gMgr, sel_registerName("sharedManager"));
        dumpObjC(m, "manager");
        if (m) {
            if ([m respondsToSelector:sel_registerName("collectSensorData")]) {
                id c = ((id (*)(id, SEL))objc_msgSend)(m, sel_registerName("collectSensorData"));
                dumpObjC(c, "collectSensorData");
            }
            if ([m respondsToSelector:sel_registerName("buildSensorData")]) {
                id b = ((id (*)(id, SEL))objc_msgSend)(m, sel_registerName("buildSensorData"));
                dumpObjC(b, "buildSensorData");
            }
            if ([m respondsToSelector:sel_registerName("getDefaultOrCachedSensorData")]) {
                id d = ((id (*)(id, SEL))objc_msgSend)(m, sel_registerName("getDefaultOrCachedSensorData"));
                dumpObjC(d, "getDefaultOrCachedSensorData");
            }
        }
    } @catch (NSException *e) { clogf("manager exception %s\n", [[e reason] UTF8String]); }
    beat("D:collectTestData");
    @try {
        if ([gMon respondsToSelector:sel_registerName("collectTestData")]) {
            id t = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("collectTestData"));
            dumpObjC(t, "collectTestData");
        }
    } @catch (NSException *e) { clogf("collectTestData exception %s\n", [[e reason] UTF8String]); }
    /* second sensor call after the web view has had time to fetch the JS */
    beat("D:pump2");
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:waitSeconds]];
    @try {
        id sd2 = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("getSensorData"));
        dumpObjC(sd2, "getSensorData#2");
    } @catch (NSException *e) { clogf("getSensorData#2 exception %s\n", [[e reason] UTF8String]); }
    /* ask the SDK to refresh DSC, then take a third sensor sample */
    beat("D:fetchOrRefreshDSC");
    @try {
        SEL fr = sel_registerName("fetchOrRefreshDSC:");
        if ([gMon respondsToSelector:fr]) {
            ((void (*)(id, SEL, BOOL))objc_msgSend)((id)gMon, fr, NO);
            clogf("fetchOrRefreshDSC:NO returned\n");
        } else {
            clogf("CYFMonitor has no fetchOrRefreshDSC:\n");
        }
    } @catch (NSException *e) { clogf("fetchOrRefreshDSC exception %s\n", [[e reason] UTF8String]); }
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:4.0]];
    @try {
        id sd3 = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("getSensorData"));
        dumpObjC(sd3, "getSensorData#3");
        if ([sd3 isKindOfClass:[NSString class]]) {
            char tag[64];
            snprintf(tag, sizeof(tag), "sensor_%03d_after_dsc.txt", ++gSensorN);
            saveSample([NSString stringWithUTF8String:tag], (NSString *)sd3);
        }
    } @catch (NSException *e) { clogf("getSensorData#3 exception %s\n", [[e reason] UTF8String]); }

    /* let the hidden WKWebView load the edge JS and post its signals back */
    beat("D:dscwait");
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:3.0]];
    @try {
        id sd4 = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("getSensorData"));
        dumpObjC(sd4, "getSensorData#4");
        if ([sd4 isKindOfClass:[NSString class]]) {
            char tag[64];
            snprintf(tag, sizeof(tag), "sensor_%03d_after_js.txt", ++gSensorN);
            saveSample([NSString stringWithUTF8String:tag], (NSString *)sd4);
        }
    } @catch (NSException *e) { clogf("getSensorData#4 exception %s\n", [[e reason] UTF8String]); }

    /* dump the DSC manager + its webview/JS-interface objects */
    beat("D:dscstate");
    @try {
        id m2 = ((id (*)(id, SEL))objc_msgSend)((id)gMgr, sel_registerName("sharedManager"));
        dumpObjC(m2, "manager#2");
        dumpIvars(m2, "manager");
        SEL dmSel = sel_registerName("dscManager");
        if (m2 && [m2 respondsToSelector:dmSel]) {
            id dscm = ((id (*)(id, SEL))objc_msgSend)(m2, dmSel);
            dumpObjC(dscm, "dscManager");
            dumpIvars(dscm, "dscManager");
            for (NSString *seln in @[@"getBmpSignal", @"getBmpServerSideSignal",
                                     @"getCurrentCprSignal", @"getCprCfiInfo",
                                     @"getCprJsUrl", @"getCprToken", @"getTwvPayload",
                                     @"getDeviceId", @"getOrder"]) {
                SEL sl = sel_registerName([seln UTF8String]);
                if (dscm && [dscm respondsToSelector:sl])
                    dumpObjC(((id (*)(id, SEL))objc_msgSend)(dscm, sl), [seln UTF8String]);
            }
            id bi = nil, ci = nil;
            if ([dscm respondsToSelector:sel_registerName("bmpInterface")]) bi = ((id (*)(id, SEL))objc_msgSend)(dscm, sel_registerName("bmpInterface"));
            if ([dscm respondsToSelector:sel_registerName("cprInterface")]) ci = ((id (*)(id, SEL))objc_msgSend)(dscm, sel_registerName("cprInterface"));
            dumpObjC(bi, "bmpInterface");
            dumpIvars(bi, "bmpInterface");
            dumpObjC(ci, "cprInterface");
            dumpIvars(ci, "cprInterface");
            if (bi && [bi respondsToSelector:sel_registerName("getJsSignal")]) dumpObjC(((id (*)(id, SEL))objc_msgSend)(bi, sel_registerName("getJsSignal")), "bmp getJsSignal");
            if (ci && [ci respondsToSelector:sel_registerName("getJsSignal")]) dumpObjC(((id (*)(id, SEL))objc_msgSend)(ci, sel_registerName("getJsSignal")), "cpr getJsSignal");
            if (dscm && [dscm respondsToSelector:sel_registerName("webView")]) {
                id wv = ((id (*)(id, SEL))objc_msgSend)(dscm, sel_registerName("webView"));
                dumpObjC(wv, "dsc webView");
                if (wv && [wv respondsToSelector:sel_registerName("URL")])
                    dumpObjC(((id (*)(id, SEL))objc_msgSend)(wv, sel_registerName("URL")), "dsc webView.URL");
            }
        }
    } @catch (NSException *e) { clogf("dscstate exception %s\n", [[e reason] UTF8String]); }

    /* dump signal holders */
    beat("D:signals");
    @try {
        if (gSnap && [gSnap respondsToSelector:sel_registerName("sharedInstance")]) {
            id snap = ((id (*)(id, SEL))objc_msgSend)((id)gSnap, sel_registerName("sharedInstance"));
            dumpObjC(snap, "snapshot sharedInstance");
            dumpIvars(snap, "snapshot");
            for (NSString *seln in @[@"bmpServerSideSignal", @"getBmpServerSignal",
                                     @"getCprToken", @"cprToken", @"getCprSignal", @"cprSignal",
                                     @"getCprCfiInfo", @"cprCfiInfo", @"getTwvPayload", @"twvPayload"]) {
                SEL s = sel_registerName([seln UTF8String]);
                if ([snap respondsToSelector:s]) dumpObjC(((id (*)(id, SEL))objc_msgSend)(snap, s), [seln UTF8String]);
            }
        }
    } @catch (NSException *e) { clogf("signals dump exception %s\n", [[e reason] UTF8String]); }
    /* webview/CPR controller singleton ivars */
    beat("D:webview");
    @try {
        if (gWeb && [gWeb respondsToSelector:sel_registerName("sharedInstance")]) {
            id w = ((id (*)(id, SEL))objc_msgSend)((id)gWeb, sel_registerName("sharedInstance"));
            dumpObjC(w, "webview sharedInstance");
            dumpIvars(w, "webview");
        } else {
            clogf("webview: no sharedInstance (%p)\n", gWeb);
        }
        if (gBmpJS) dumpIvars(gBmpJS, "CYFBMPJSInterface(class)");
        if (gCprJS) dumpIvars(gCprJS, "CYFCPRJSInterface(class)");
    } @catch (NSException *e) { clogf("webview dump exception %s\n", [[e reason] UTF8String]); }
    /* NSUserDefaults cache, which is where the SDK stores the last signals */
    dumpDefaults();
}


/* ======================================================================
 * v14: signal injection + JS probe + state dump
 * ====================================================================== */
@interface DSJSHandler : NSObject <WKScriptMessageHandler>
@end
@implementation DSJSHandler
- (void)userContentController:(WKUserContentController *)ucc didReceiveScriptMessage:(WKScriptMessage *)m {
    NSString *n = nil;
    id body = nil;
    @try { n = [m name]; body = [m body]; } @catch (NSException *e) {}
    gJsMsgN++;
    clogf("JSCAP[%s] ", n ? [n UTF8String] : "?");
    clogs(body ? [body description] : @"(nil)");
    appendLogFile("js_messages.log", [NSString stringWithFormat:@"%@\t%@", n ?: @"?", body ?: @"(nil)"]);
}
@end

static NSString *kCaptureJS =
    @"(function(){"
    @"window.__dsh_msgs=[]; window.__dsh_err=null;"
    @"try{"
    @"  var rec=function(name,msg){ try{ window.__dsh_msgs.push({h:name,b:(typeof msg==='string'?msg:JSON.stringify(msg))}); }catch(e){ window.__dsh_msgs.push({h:name,b:'<unserializable>'}); } };"
    @"  var realWk=window.webkit;"
    @"  var mhProxy=new Proxy({},{ get:function(t,k){ if(typeof k!=='string') return undefined; var f=function(m){ rec(k,m); }; f.postMessage=f; return f; }, has:function(){ return true; } });"
    @"  try{ Object.defineProperty(window,'webkit',{ get:function(){ return {messageHandlers:mhProxy}; }, configurable:true }); }catch(e){ window.__dsh_err='defineProperty:'+e; }"
    @"  try{ if(realWk){ for(var k in realWk.messageHandlers){ rec('REALKEY',k); } } }catch(e){}"
    @"}catch(e){ window.__dsh_err=String(e); }"
    @"window.addEventListener('error',function(e){ try{ window.__dsh_msgs.push({h:'WERR',b:String(e.message)+' @'+e.filename+':'+e.lineno}); }catch(x){} });"
    @"window.addEventListener('unhandledrejection',function(e){ try{ window.__dsh_msgs.push({h:'REJ',b:String(e.reason)}); }catch(x){} });"
    @"})();";

static void saveDefaultsJson(void) {
    NSMutableString *out = [NSMutableString string];
    [out appendString:@"{\n"];
    NSMutableArray *suites = [NSMutableArray arrayWithObject:@"standard"];
    [suites addObjectsFromArray:@[@"com.akamai.botman.defaults", @"com.akamai.bap",
                                  @"com.akamai.botman", @"com.akamai.botman.sensordatacache",
                                  @"com.fedex.mobile.home"]];
    for (NSString *suite in suites) {
        NSDictionary *d = nil;
        if ([suite isEqualToString:@"standard"]) d = [[NSUserDefaults standardUserDefaults] dictionaryRepresentation];
        else { NSUserDefaults *u = [[NSUserDefaults alloc] initWithSuiteName:suite];
               if (u) { d = [u dictionaryRepresentation]; [u release]; } }
        [out appendFormat:@" %@: {\n", suite];
        for (id k in [[d allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
            id v = [d objectForKey:k];
            NSString *vs = nil;
            if ([v isKindOfClass:[NSData class]])
                vs = [NSString stringWithFormat:@"<base64 %@>", [(NSData *)v base64EncodedStringWithOptions:0]];
            else vs = [v description];
            [out appendFormat:@"   \"%@\": \"%@\",\n", k, vs];
        }
        [out appendString:@" },\n"];
    }
    [out appendString:@"}\n"];
    saveSample(@"defaults.json", out);
    clogf("defaults.json written (%lu bytes)\n", (unsigned long)[out length]);
}

static void dumpKeychain(void) {
    NSArray *classes = @[(id)kSecClassGenericPassword, (id)kSecClassInternetPassword,
                         (id)kSecClassKey, (id)kSecClassCertificate];
    NSMutableString *out = [NSMutableString string];
    int n = 0;
    for (id cls in classes) {
        NSDictionary *q = [NSDictionary dictionaryWithObjectsAndKeys:
            cls, (id)kSecClass,
            (id)kCFBooleanTrue, (id)kSecReturnAttributes,
            (id)kCFBooleanTrue, (id)kSecReturnData,
            (id)kSecMatchLimitAll, (id)kSecMatchLimit, nil];
        CFTypeRef res = NULL;
        OSStatus st = SecItemCopyMatching((CFDictionaryRef)q, &res);
        clogf("KEYCHAIN class=%s status=%d\n", [[cls description] UTF8String], (int)st);
        [out appendFormat:@"class %@ status %d\n", [cls description], (int)st];
        if (st == errSecSuccess && res) {
            NSArray *items = CFGetTypeID(res) == CFArrayGetTypeID()
                ? (NSArray *)res : [NSArray arrayWithObject:(id)res];
            for (id it in items) {
                [out appendFormat:@"  %@\n", [it description]];
                n++;
            }
            CFRelease(res);
        }
        if (st == errSecSuccess && n > 200) break;
    }
    saveSample(@"keychain.txt", out);
    clogf("keychain.txt written entries=%d\n", n);
}

static void phaseInjectSignals(void) {
    beat("E:inject");
    @try {
        id snap = nil;
        if (gSnap && [gSnap respondsToSelector:sel_registerName("sharedInstance")])
            snap = ((id (*)(id, SEL))objc_msgSend)((id)gSnap, sel_registerName("sharedInstance"));
        dumpObjC(snap, "snapshot#pre");
        dumpIvars(snap, "snapshot#pre");
        id data = nil;
        if (snap && [snap respondsToSelector:sel_registerName("get")])
            data = ((id (*)(id, SEL))objc_msgSend)(snap, sel_registerName("get"));
        dumpObjC(data, "snapshot.get");
        NSString *sss = @"SENTINEL-BMP-SSS-0001-AAAAAAAAAAAAAAAAAAAAAAAA";
        NSString *tok = @"SENTINEL-CPR-TOKEN-0002";
        NSString *cfi = @"SENTINEL-CPR-CFI-0003";
        NSString *twv = @"SENTINEL-TWV-0004";
        NSString *cpr = @"SENTINEL-CPR-SIGNAL-0005";
        /* (a) individual setters on the cache object */
        if (snap) {
            SEL s = sel_registerName("setBmpServerSideSignal:");
            if ([snap respondsToSelector:s]) { ((void (*)(id, SEL, id))objc_msgSend)(snap, s, sss); clogf("inject setBmpServerSideSignal\n"); }
            s = sel_registerName("setCprToken:");
            if ([snap respondsToSelector:s]) { ((void (*)(id, SEL, id))objc_msgSend)(snap, s, tok); clogf("inject setCprToken\n"); }
            s = sel_registerName("setCprCfiInfo:");
            if ([snap respondsToSelector:s]) { ((void (*)(id, SEL, id))objc_msgSend)(snap, s, cfi); clogf("inject setCprCfiInfo\n"); }
            s = sel_registerName("setTwvEncryptedPayload:");
            if ([snap respondsToSelector:s]) { ((void (*)(id, SEL, id))objc_msgSend)(snap, s, twv); clogf("inject setTwvEncryptedPayload\n"); }
        }
        /* (b) DSC webview manager current* setters */
        id mgr = ((id (*)(id, SEL))objc_msgSend)((id)gMgr, sel_registerName("sharedManager"));
        id dscm = nil;
        if (mgr && [mgr respondsToSelector:sel_registerName("dscManager")])
            dscm = ((id (*)(id, SEL))objc_msgSend)(mgr, sel_registerName("dscManager"));
        dumpObjC(dscm, "dscManager#inject");
        dumpIvars(dscm, "dscManager#inject");
        if (dscm) {
            SEL s = sel_registerName("setCurrentBmpServerSignal:");
            if ([dscm respondsToSelector:s]) { ((void (*)(id, SEL, id))objc_msgSend)(dscm, s, sss); clogf("inject dsc setCurrentBmpServerSignal\n"); }
            s = sel_registerName("setCurrentCprSignal:");
            if ([dscm respondsToSelector:s]) { ((void (*)(id, SEL, id))objc_msgSend)(dscm, s, cpr); clogf("inject dsc setCurrentCprSignal\n"); }
            s = sel_registerName("setCurrentCprToken:");
            if ([dscm respondsToSelector:s]) { ((void (*)(id, SEL, id))objc_msgSend)(dscm, s, tok); clogf("inject dsc setCurrentCprToken\n"); }
            s = sel_registerName("setCurrentCprCfiInfo:");
            if ([dscm respondsToSelector:s]) { ((void (*)(id, SEL, id))objc_msgSend)(dscm, s, cfi); clogf("inject dsc setCurrentCprCfiInfo\n"); }
            s = sel_registerName("setCurrentTwvPayload:");
            if ([dscm respondsToSelector:s]) { ((void (*)(id, SEL, id))objc_msgSend)(dscm, s, twv); clogf("inject dsc setCurrentTwvPayload\n"); }
        }
        /* (c) full 5-arg cache set (needs the base snapshot dict) */
        SEL s5 = sel_registerName("set:andBmpServerSignal:andCprToken:andCprCfiInfo:andTwvPayload:");
        if (snap && [snap respondsToSelector:s5]) {
            ((void (*)(id, SEL, id, id, id, id, id))objc_msgSend)(snap, s5, data, sss, tok, cfi, twv);
            clogf("inject set5 done\n");
        } else clogf("inject set5 missing\n");
        /* (d) read back what the SDK reports */
        if (dscm) {
            for (NSString *seln in @[@"getBmpServerSideSignal", @"getBmpSignal", @"getCurrentCprSignal",
                                     @"getCprCfiInfo", @"getCprToken", @"getTwvPayload", @"getDeviceId"]) {
                SEL sl = sel_registerName([seln UTF8String]);
                if ([dscm respondsToSelector:sl])
                    dumpObjC(((id (*)(id, SEL))objc_msgSend)(dscm, sl), [seln UTF8String]);
            }
        }
        if (snap) {
            for (NSString *seln in @[@"getBmpServerSignal", @"getCprToken", @"getCprCfiInfo",
                                     @"getTwvEncryptedPayload", @"getCurrentSSHash"]) {
                SEL sl = sel_registerName([seln UTF8String]);
                if ([snap respondsToSelector:sl])
                    dumpObjC(((id (*)(id, SEL))objc_msgSend)(snap, sl), [seln UTF8String]);
            }
        }
        /* (e) build fresh sensors and save */
        id sd = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("getSensorData"));
        dumpObjC(sd, "getSensorData#inject");
        if ([sd isKindOfClass:[NSString class]]) saveSample(@"sensor_inject_A.txt", (NSString *)sd);
        if (mgr) {
            SEL bs = sel_registerName("buildSensorData");
            if ([mgr respondsToSelector:bs]) {
                id b = ((id (*)(id, SEL))objc_msgSend)(mgr, bs);
                dumpObjC(b, "buildSensorData#injectA");
                if ([b isKindOfClass:[NSString class]]) saveSample(@"build_inject_A.txt", (NSString *)b);
            }
        }
        /* (f) second injection round with distinct values to confirm slot mapping */
        if (dscm) {
            SEL s = sel_registerName("setCurrentBmpServerSignal:");
            if ([dscm respondsToSelector:s]) ((void (*)(id, SEL, id))objc_msgSend)(dscm, s, @"SENTINEL-BMP-SSS-ROUND2");
            s = sel_registerName("setCurrentCprSignal:");
            if ([dscm respondsToSelector:s]) ((void (*)(id, SEL, id))objc_msgSend)(dscm, s, @"SENTINEL-CPR-SIGNAL-ROUND2");
            s = sel_registerName("setCurrentCprToken:");
            if ([dscm respondsToSelector:s]) ((void (*)(id, SEL, id))objc_msgSend)(dscm, s, @"SENTINEL-CPR-TOKEN-ROUND2");
        }
        sd = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("getSensorData"));
        dumpObjC(sd, "getSensorData#inject2");
        if ([sd isKindOfClass:[NSString class]]) saveSample(@"sensor_inject_B.txt", (NSString *)sd);
    } @catch (NSException *e) { clogf("inject exception %s\n", [[e reason] UTF8String]); }
}

static void phaseJsProbe(void) {
    beat("F:jsprobe");
    @try {
        id mgr = ((id (*)(id, SEL))objc_msgSend)((id)gMgr, sel_registerName("sharedManager"));
        id dscm = nil;
        if (mgr && [mgr respondsToSelector:sel_registerName("dscManager")])
            dscm = ((id (*)(id, SEL))objc_msgSend)(mgr, sel_registerName("dscManager"));
        dumpObjC(dscm, "dscManager#jsprobe");
        dumpIvars(dscm, "dscManager#jsprobe");
        id wv = nil;
        if (dscm && [dscm respondsToSelector:sel_registerName("webView")])
            wv = ((id (*)(id, SEL))objc_msgSend)(dscm, sel_registerName("webView"));
        dumpObjC(wv, "dscWebView#jsprobe");
        if (wv) {
            @try {
                id cfg = ((id (*)(id, SEL))objc_msgSend)(wv, sel_registerName("configuration"));
                dumpObjC(cfg, "webviewConfiguration");
                if (cfg && [cfg respondsToSelector:sel_registerName("userContentController")]) {
                    id ucc = ((id (*)(id, SEL))objc_msgSend)(cfg, sel_registerName("userContentController"));
                    dumpObjC(ucc, "userContentController");
                    dumpIvars(ucc, "userContentController");
                }
                id u = ((id (*)(id, SEL))objc_msgSend)(wv, sel_registerName("URL"));
                dumpObjC(u, "dscWebView.URL");
            } @catch (NSException *e) { clogf("wv dump exc %s\n", [[e reason] UTF8String]); }
        }
        NSString *base = @"https://api.fedex.com/_sec/sdk_challenge.js";
        NSString *jsUrl = nil;
        @try {
            if (dscm && [dscm respondsToSelector:sel_registerName("urlByAppendingTheQueryParams:")])
                jsUrl = ((id (*)(id, SEL, id))objc_msgSend)(dscm, sel_registerName("urlByAppendingTheQueryParams:"), base);
        } @catch (NSException *e) { clogf("uribuild exc %s\n", [[e reason] UTF8String]); }
        dumpObjC(jsUrl, "SDK-bmp-js-url");
        if (!jsUrl || ![jsUrl isKindOfClass:[NSString class]] || [jsUrl length] < 10) {
            jsUrl = [NSString stringWithFormat:@"%@?os=ios&sdkVersion=4.2.0&deviceId=%@&serverSideSignal=%@&token=%@",
                     base, [[NSUUID UUID] UUIDString], gSSS ?: @"", gCprTokenSeen ?: @""];
            clogf("JSPROBE using constructed url\n");
        }
        if (gBmpJsUrlSeen) { clogf("JSPROBE sdk builder seen="); clogs(gBmpJsUrlSeen); }
        clogf("JSPROBE load "); clogs(jsUrl);
        WKWebViewConfiguration *cfg = [[[WKWebViewConfiguration alloc] init] autorelease];
        @try { cfg.websiteDataStore = [WKWebsiteDataStore nonPersistentDataStore]; } @catch (NSException *e) {}
        WKUserContentController *ucc = [[[WKUserContentController alloc] init] autorelease];
        DSJSHandler *h = [[[DSJSHandler alloc] init] autorelease];
        for (NSString *n in @[@"bmp", @"cpr", @"jsBridge", @"bmpSignal", @"cprSignal",
                              @"akamaiBMP", @"akamaiCPR", @"dsc", @"tokens", @"signals"]) {
            @try { [ucc addScriptMessageHandler:h name:n]; } @catch (NSException *e) {}
        }
        WKUserScript *us = [[[WKUserScript alloc] initWithSource:kCaptureJS
                                                   injectionTime:WKUserScriptInjectionTimeAtDocumentStart
                                                forMainFrameOnly:NO] autorelease];
        [ucc addUserScript:us];
        cfg.userContentController = ucc;
        static WKWebView *jsView = nil;
        jsView = [[WKWebView alloc] initWithFrame:CGRectMake(0, 0, 320, 240) configuration:cfg];
        NSURL *u = [NSURL URLWithString:jsUrl];
        if (!u) { clogf("JSPROBE bad url, falling back\n"); u = [NSURL URLWithString:base]; }
        [(WKWebView *)jsView loadRequest:[NSURLRequest requestWithURL:u]];
        [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:12.0]];
        @try {
            [(WKWebView *)jsView evaluateJavaScript:
                @"JSON.stringify({msgs:window.__dsh_msgs||[],err:window.__dsh_err||null,href:location.href,"
                @"title:(document.title||''),types:(function(){var o=[];try{var mh=window.webkit&&window.webkit.messageHandlers;for(var k in mh)o.push(k);}catch(e){o.push('err:'+e);}return o;})()})"
                completionHandler:^(id res, NSError *err) {
                    clogf("JSPROBE result="); clogs(res ? [res description] : @"(nil)");
                    if (err) { clogf("JSPROBE evalerr="); clogs([err description]); }
                    if ([res isKindOfClass:[NSString class]]) appendLogFile("js_probe_result.json", (NSString *)res);
                }];
        } @catch (NSException *e) { clogf("JSPROBE eval exc %s\n", [[e reason] UTF8String]); }
        [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:3.0]];
        clogf("JSPROBE captured=%d\n", gJsMsgN);
        /* also load the same URL inside the SDK's own webview so its interfaces fire */
        if (wv && [wv isKindOfClass:objc_getClass("WKWebView")]) {
            clogf("JSPROBE forcing SDK webview load\n");
            @try { [(WKWebView *)wv loadRequest:[NSURLRequest requestWithURL:u]]; } @catch (NSException *e) {}
            [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:8.0]];
            [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:2.0]];
        }
    } @catch (NSException *e) { clogf("jsprobe exception %s\n", [[e reason] UTF8String]); }
}

static void runPhase(int phase) {
    loadFramework();
    installHooks();
    if (phase >= 1) phaseGetVersion();
    if (phase >= 2) phaseKeys();
    if (phase >= 3) {
        phaseConfigure();
        phaseSensor(6);
        saveDefaultsJson();
        dumpKeychain();
        phaseJsProbe();
        phaseInjectSignals();
        saveDefaultsJson();
        dumpKeychain();
    }
}

@interface HarnessDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, retain) UIWindow *window;
@end

@implementation HarnessDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *d = [[docs firstObject] copy];
    snprintf(gDocsPath, sizeof(gDocsPath), "%s", [d UTF8String]);
    snprintf(gLogPath, sizeof(gLogPath), "%s/harness.log", gDocsPath);
    gLogFd = open(gLogPath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    install_crash_handlers();
    [[NSString stringWithUTF8String:kKeyPEM] writeToFile:[d stringByAppendingPathComponent:@"key.pem"]
        atomically:YES encoding:NSUTF8StringEncoding error:nil];
    clogf("=== harness start pid=%d\n", getpid());
    struct utsname u; uname(&u);
    clogf("machine=%s release=%s\n", u.machine, u.release);

    const char *envb = getenv("HARNESS_BASE_URL");
    gBaseURL = envb ? [[NSString stringWithUTF8String:envb] copy] : [@"https://api.fedex.com" copy];
    const char *envp = getenv("HARNESS_PHASE");
    int phase = envp ? atoi(envp) : 3;
    clogf("baseURL=%s phase=%d\n", [gBaseURL UTF8String], phase);

    self.window = [[UIWindow alloc] initWithFrame:[[UIScreen mainScreen] bounds]];
    self.window.rootViewController = [UIViewController new];
    self.window.rootViewController.view.backgroundColor = [UIColor blackColor];
    [self.window makeKeyAndVisible];

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        @autoreleasepool {
            beat("phase start");
            runPhase(phase);
            beat("phase done");
            clogf("=== harness done phase=%d ===\n", phase);
            _exit(0);
        }
    });
    return YES;
}
@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([HarnessDelegate class]));
    }
}
