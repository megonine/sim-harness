#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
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

/* ------------------------------------------------------------------ logging
 * NOTE: this file is compiled MRC (no ARC). Anything retained beyond the
 * current autorelease pool MUST be explicitly retained/copied; the previous
 * harness version crashed in a dangling NSString path. Logging itself is
 * plain C + write(2) so it cannot fail on Foundation objects.
 */
static int gLogFd = -1;
static int gCrashFd = -1;
static char gLogPath[1024];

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
    if (!c) { clogf("(unconvertible NSString)\n"); return; }
    size_t len = strlen(c);
    if (len > 8000) len = 8000;
    if (gLogFd >= 0) write(gLogFd, c, len);
    if (gLogFd >= 0) write(gLogFd, "\n", 1);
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

static void install_crash_handlers(const char *dir) {
    char crashPath[1200];
    snprintf(crashPath, sizeof(crashPath), "%s/crash.log", dir);
    gCrashFd = open(crashPath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    for (int sig = 0; sig < 32; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP || sig == SIGCONT) continue;
        signal(sig, crash_handler);
    }
}

/* ------------------------------------------------------------------ hooks */
static IMP gOrigAddPublicKey = NULL;
static IMP gOrigInitializeKeys = NULL;
static IMP gOrigBuild = NULL;
static IMP gOrigGetSensorData = NULL;

static void dumpObjC(id arg, const char *tag) {
    if (!arg) { clogf("%s = nil\n", tag); return; }
    clogf("%s class=%s\n", tag, object_getClassName(arg));
    @try {
        if ([arg isKindOfClass:[NSData class]]) {
            NSData *d = (NSData *)arg;
            clogf("%s data length=%lu\n", tag, (unsigned long)[d length]);
            const uint8_t *b = (const uint8_t *)[d bytes];
            NSUInteger n = [d length];
            if (n > 768) n = 768;
            char hex[1600];
            int p = 0;
            for (NSUInteger i = 0; i < n && p < (int)sizeof(hex) - 3; i++) p += snprintf(hex + p, sizeof(hex) - p, "%02x", b[i]);
            clogf("%s hex=%s\n", tag, hex);
            NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
            if (s) { clogf("%s ascii=", tag); clogs(s); [s release]; }
        } else if ([arg isKindOfClass:[NSString class]]) {
            clogf("%s string len=%lu value=", tag, (unsigned long)[(NSString *)arg length]);
            clogs((NSString *)arg);
        } else {
            clogf("%s desc=", tag);
            clogs([arg description]);
        }
    } @catch (NSException *e) { clogf("%s dump exception %s: %s\n", tag, [[e name] UTF8String], [[e reason] UTF8String]); }
}

static id hooked_addPublicKey(id self, SEL _cmd, id arg, NSError **err) {
    clogf("HOOK +[CYFRSACrypt addPublicKey:error:]\n");
    dumpObjC(arg, "addPublicKey arg");
    id r = ((id (*)(id, SEL, id, NSError **))gOrigAddPublicKey)(self, _cmd, arg, err);
    clogf("HOOK addPublicKey returned %p\n", r);
    dumpObjC(r, "addPublicKey result");
    return r;
}
static void hooked_initializeKeys(id self, SEL _cmd) {
    clogf("HOOK -[CYFSecureSensorData initializeKeys] enter\n");
    ((void (*)(id, SEL))gOrigInitializeKeys)(self, _cmd);
    clogf("HOOK initializeKeys exit\n");
}
static id hooked_build(id self, SEL _cmd, id arg, NSError **err) {
    clogf("HOOK -[CYFSecureSensorData build:error:]\n");
    dumpObjC(arg, "build arg");
    id r = ((id (*)(id, SEL, id, NSError **))gOrigBuild)(self, _cmd, arg, err);
    dumpObjC(r, "build result");
    return r;
}
static id hooked_getSensorData(id self, SEL _cmd) {
    clogf("HOOK +[CYFMonitor getSensorData]\n");
    id r = ((id (*)(id, SEL))gOrigGetSensorData)(self, _cmd);
    dumpObjC(r, "getSensorData result");
    return r;
}

static void swizzleClass(Class c, const char *sel, IMP *orig, IMP repl) {
    if (!c) { clogf("swizzle: nil class for +%s\n", sel); return; }
    Method m = class_getClassMethod(c, sel_registerName(sel));
    if (!m) { clogf("swizzle: missing +%s\n", sel); return; }
    *orig = method_setImplementation(m, repl);
    clogf("swizzle +%s ok (orig=%p)\n", sel, *orig);
}
static void swizzleInstance(Class c, const char *sel, IMP *orig, IMP repl) {
    if (!c) { clogf("swizzle: nil class for -%s\n", sel); return; }
    Method m = class_getInstanceMethod(c, sel_registerName(sel));
    if (!m) { clogf("swizzle: missing -%s\n", sel); return; }
    *orig = method_setImplementation(m, repl);
    clogf("swizzle -%s ok (orig=%p)\n", sel, *orig);
}

/* ------------------------------------------------------- memory scanning */
static void scanMemoryFor(const char *needle, const char *tag, const char *savePath) {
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
                    vm_size_t avail = size - i;
                    vm_size_t cap = avail > 3000 ? 3000 : avail;
                    char *tmp = malloc(cap + 1);
                    memcpy(tmp, p + i, cap);
                    tmp[cap] = 0;
                    clogf("MEMHIT[%s] 0x%llx len<=%lu text=%.*s\n", tag,
                          (unsigned long long)(addr + i), (unsigned long)cap, (int)cap, tmp);
                    if (savePath) {
                        int fd = open(savePath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                        if (fd >= 0) { write(fd, p + i, cap); close(fd); }
                    }
                    free(tmp);
                    hits++;
                    if (hits > 4) return;
                    i += nl;
                }
            }
        }
        addr += size;
    }
    clogf("MEMSCAN[%s] %d hits\n", tag, hits);
}

/* ------------------------------------------------------------------ phases */
static Class gMon, gSsd, gRsa, gMgr;
static NSString *gBaseURL = nil;
static NSString *gDocs = nil;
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
    clogf("classes mon=%p ssd=%p rsa=%p mgr=%p\n", gMon, gSsd, gRsa, gMgr);
}

static void installHooks(void) {
    swizzleClass(gRsa, "addPublicKey:error:", &gOrigAddPublicKey, (IMP)hooked_addPublicKey);
    swizzleInstance(gSsd, "initializeKeys", &gOrigInitializeKeys, (IMP)hooked_initializeKeys);
    swizzleInstance(gSsd, "build:error:", &gOrigBuild, (IMP)hooked_build);
    swizzleClass(gMon, "getSensorData", &gOrigGetSensorData, (IMP)hooked_getSensorData);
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
        if (inst && [inst respondsToSelector:sel_registerName("initializeKeys")]) {
            ((void (*)(id, SEL))objc_msgSend)(inst, sel_registerName("initializeKeys"));
            clogf("initializeKeys returned\n");
        }
    } @catch (NSException *e) { clogf("initializeKeys exception %s\n", [[e reason] UTF8String]); }
    char save[1200];
    snprintf(save, sizeof(save), "%s/key_hit.txt", [gDocs UTF8String]);
    beat("B:scan");
    scanMemoryFor("MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ", "rsa-b64", save);
    scanMemoryFor("BEGIN PUBLIC KEY", "rsa-pem", NULL);
}

static void phaseConfigure(void) {
    beat("C:configure");
    @try {
        SEL cs = sel_registerName("configureSDK:");
        if ([gMon respondsToSelector:cs]) {
            ((void (*)(id, SEL, id))objc_msgSend)((id)gMon, cs, gBaseURL);
            clogf("configureSDK:%s returned\n", [gBaseURL UTF8String]);
        }
    } @catch (NSException *e) { clogf("configureSDK exception %s\n", [[e reason] UTF8String]); }
}

static void phaseSensor(void) {
    beat("D:getSensorData");
    @try {
        id sd = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("getSensorData"));
        dumpObjC(sd, "getSensorData");
        if (sd) {
            char path[1200];
            snprintf(path, sizeof(path), "%s/sensor.txt", [gDocs UTF8String]);
            [[sd description] writeToFile:[NSString stringWithUTF8String:path] atomically:YES
                                 encoding:NSUTF8StringEncoding error:nil];
            clogf("wrote sensor.txt\n");
        }
    } @catch (NSException *e) { clogf("getSensorData exception %s\n", [[e reason] UTF8String]); }

    beat("D:manager");
    if (gMgr) {
        @try {
            id m = ((id (*)(id, SEL))objc_msgSend)((id)gMgr, sel_registerName("sharedManager"));
            dumpObjC(m, "manager");
            if (m && [m respondsToSelector:sel_registerName("collectSensorData")]) {
                id c = ((id (*)(id, SEL))objc_msgSend)(m, sel_registerName("collectSensorData"));
                dumpObjC(c, "collectSensorData");
            }
            if (m && [m respondsToSelector:sel_registerName("buildSensorData")]) {
                id b = ((id (*)(id, SEL))objc_msgSend)(m, sel_registerName("buildSensorData"));
                dumpObjC(b, "buildSensorData");
            }
            if (m && [m respondsToSelector:sel_registerName("getDefaultOrCachedSensorData")]) {
                id d = ((id (*)(id, SEL))objc_msgSend)(m, sel_registerName("getDefaultOrCachedSensorData"));
                dumpObjC(d, "getDefaultOrCachedSensorData");
            }
        } @catch (NSException *e) { clogf("manager exception %s\n", [[e reason] UTF8String]); }
    }

    beat("D:collectTestData");
    @try {
        if ([gMon respondsToSelector:sel_registerName("collectTestData")]) {
            id t = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("collectTestData"));
            dumpObjC(t, "collectTestData");
        }
    } @catch (NSException *e) { clogf("collectTestData exception %s\n", [[e reason] UTF8String]); }
}

static void runPhase(int phase) {
    loadFramework();
    installHooks();
    if (phase >= 1) phaseGetVersion();
    if (phase >= 2) phaseKeys();
    if (phase >= 3) phaseConfigure();
    if (phase >= 4) {
        /* give the SDK runloop/network time before asking for the sensor */
        [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:6.0]];
        phaseSensor();
    }
    if (phase >= 5) {
        @try {
            if ([gMon respondsToSelector:sel_registerName("setLogLevel:")])
                ((void (*)(id, SEL, long long))objc_msgSend)((id)gMon, sel_registerName("setLogLevel:"), 4);
        } @catch (NSException *e) {}
    }
}

@interface HarnessDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, retain) UIWindow *window;
@end

@implementation HarnessDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    gDocs = [[NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject] copy];
    snprintf(gLogPath, sizeof(gLogPath), "%s/harness.log", [gDocs UTF8String]);
    gLogFd = open(gLogPath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    install_crash_handlers([gDocs UTF8String]);
    clogf("=== harness start pid=%d\n", getpid());
    struct utsname u; uname(&u);
    clogf("machine=%s release=%s\n", u.machine, u.release);

    const char *envb = getenv("HARNESS_BASE_URL");
    gBaseURL = envb ? [[NSString stringWithUTF8String:envb] copy] : [@"https://api.fedex.com" copy];
    const char *envp = getenv("HARNESS_PHASE");
    int phase = envp ? atoi(envp) : 2;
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
