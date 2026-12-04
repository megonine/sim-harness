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
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <sys/utsname.h>

static int gLogFd = -1;
static int gCrashFd = -1;
static NSString *gLogPath;
static NSMutableString *gOut;

static void logLine(NSString *s) {
    NSString *line = [NSString stringWithFormat:@"%@\n", s];
    const char *c = [line UTF8String];
    if (gLogFd >= 0) { write(gLogFd, c, strlen(c)); }
    NSLog(@"HARNESS %@", s);
    if (!gOut) gOut = [NSMutableString new];
    [gOut appendString:line];
    [gOut writeToFile:gLogPath atomically:NO encoding:NSUTF8StringEncoding error:nil];
}

#define LOG(...) logLine([NSString stringWithFormat:__VA_ARGS__])

static void crash_handler(int sig) {
    if (gCrashFd >= 0) {
        char buf[128];
        int n = snprintf(buf, sizeof(buf), "\n=== SIGNAL %d (%s) ===\n", sig, strsignal(sig));
        write(gCrashFd, buf, n);
        void *frames[96];
        int count = backtrace(frames, 96);
        backtrace_symbols_fd(frames, count, gCrashFd);
    }
    _exit(128 + sig);
}

static void uncaught_exception_handler(NSException *ex) {
    if (gCrashFd >= 0) {
        NSString *s = [NSString stringWithFormat:@"\n=== OBJC EXCEPTION %@: %@\n%@\n",
                       [ex name], [ex reason], [ex callStackSymbols]];
        write(gCrashFd, [s UTF8String], [s lengthOfBytesUsingEncoding:NSUTF8StringEncoding]);
    }
    _exit(129);
}

static void install_crash_handlers(NSString *dir) {
    NSString *crash = [dir stringByAppendingPathComponent:@"crash.log"];
    gCrashFd = open([crash UTF8String], O_WRONLY | O_CREAT | O_APPEND, 0644);
    for (int sig = 0; sig < 32; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP || sig == SIGCONT) continue;
        signal(sig, crash_handler);
    }
    NSSetUncaughtExceptionHandler(uncaught_exception_handler);
}

/* ------------------------------------------------------------------ hooks */
static IMP gOrigAddPublicKey = NULL;
static IMP gOrigInitializeKeys = NULL;
static IMP gOrigBuild = NULL;
static IMP gOrigGetSensorData = NULL;
static IMP gOrigCollect = NULL;
static IMP gOrigBuildSensor = NULL;

static void dumpArg(id arg, NSString *tag) {
    if (!arg) { LOG(@"%@ = nil", tag); return; }
    LOG(@"%@ = <%@> len=%lu %.900@", tag, [arg class],
        (unsigned long)([arg respondsToSelector:@selector(length)] ? [arg length] : 0), arg);
    if ([arg isKindOfClass:[NSData class]]) {
        NSData *d = (NSData *)arg;
        const uint8_t *b = [d bytes];
        NSMutableString *hex = [NSMutableString string];
        NSUInteger n = MIN([d length], 1024);
        for (NSUInteger i = 0; i < n; i++) [hex appendFormat:@"%02x", b[i]];
        LOG(@"%@ hex=%@", tag, hex);
        NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
        if (s) LOG(@"%@ ascii=%@", tag, s);
    }
}

static id hooked_addPublicKey(id self, SEL _cmd, id arg, NSError **err) {
    LOG(@"HOOK +[CYFRSACrypt addPublicKey:error:]");
    dumpArg(arg, @"addPublicKey arg");
    id r = ((id (*)(id, SEL, id, NSError **))gOrigAddPublicKey)(self, _cmd, arg, err);
    LOG(@"HOOK addPublicKey returned %p err=%@", r, err ? *err : nil);
    return r;
}
static void hooked_initializeKeys(id self, SEL _cmd) {
    LOG(@"HOOK -[CYFSecureSensorData initializeKeys] enter");
    ((void (*)(id, SEL))gOrigInitializeKeys)(self, _cmd);
    LOG(@"HOOK initializeKeys exit");
}
static id hooked_build(id self, SEL _cmd, id arg, NSError **err) {
    LOG(@"HOOK -[CYFSecureSensorData build:error:]");
    dumpArg(arg, @"build arg");
    id r = ((id (*)(id, SEL, id, NSError **))gOrigBuild)(self, _cmd, arg, err);
    LOG(@"HOOK build -> %@", r);
    return r;
}
static id hooked_getSensorData(id self, SEL _cmd) {
    LOG(@"HOOK +[CYFMonitor getSensorData]");
    id r = ((id (*)(id, SEL))gOrigGetSensorData)(self, _cmd);
    LOG(@"HOOK getSensorData -> %.2000@", r);
    return r;
}
static id hooked_collect(id self, SEL _cmd, long long arg) {
    LOG(@"HOOK -[CYFManager collectSensorData:%lld]", arg);
    id r = ((id (*)(id, SEL, long long))gOrigCollect)(self, _cmd, arg);
    LOG(@"HOOK collectSensorData -> %.2000@", r);
    return r;
}
static id hooked_buildSensor(id self, SEL _cmd, long long arg) {
    LOG(@"HOOK -[CYFManager buildSensorData:%lld]", arg);
    id r = ((id (*)(id, SEL, long long))gOrigBuildSensor)(self, _cmd, arg);
    LOG(@"HOOK buildSensorData -> %.2000@", r);
    return r;
}

static void swizzleClass(Class c, const char *sel, IMP *orig, IMP repl) {
    if (!c) { LOG(@"swizzle: class missing %s", sel); return; }
    Method m = class_getClassMethod(c, sel_registerName(sel));
    if (!m) { LOG(@"swizzle: missing +%s", sel); return; }
    *orig = method_setImplementation(m, repl);
    LOG(@"swizzle +%s ok", sel);
}
static void swizzleInstance(Class c, const char *sel, IMP *orig, IMP repl) {
    if (!c) { LOG(@"swizzle: class missing %s", sel); return; }
    Method m = class_getInstanceMethod(c, sel_registerName(sel));
    if (!m) { LOG(@"swizzle: missing -%s", sel); return; }
    *orig = method_setImplementation(m, repl);
    LOG(@"swizzle -%s ok", sel);
}

/* ------------------------------------------------------- memory scanning */
static void scanMemoryFor(NSString *needle, NSString *tag, NSString *saveTo) {
    NSData *nd = [needle dataUsingEncoding:NSUTF8StringEncoding];
    if (!nd) return;
    const uint8_t *np = [nd bytes];
    NSUInteger nl = [nd length];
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
                if (p[i] == np[0] && memcmp(p + i, np, nl) == 0) {
                    NSUInteger cap = MIN(size - i, 3000);
                    NSData *d = [NSData dataWithBytes:p + i length:cap];
                    NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
                    LOG(@"MEMHIT[%@] 0x%llx %.1900@", tag, (unsigned long long)(addr + i), s ?: @"<bin>");
                    if (saveTo) {
                        NSData *dd = d;
                        [dd writeToFile:saveTo atomically:NO];
                        LOG(@"saved hit to %@", saveTo);
                    }
                    hits++;
                    if (hits > 4) return;
                    i += nl;
                }
            }
        }
        addr += size;
    }
    LOG(@"MEMSCAN[%@] %d hits", tag, hits);
}

static Class gMon, gSsd, gRsa, gMgr;
static NSString *gBaseURL;
static int gHeartbeat = 0;

static void heartbeat(NSString *phase) {
    LOG(@"HEARTBEAT %d phase=%@", gHeartbeat++, phase);
}

static void phaseA_version(void) {
    heartbeat(@"A:getVersion");
    if (gMon) {
        @try {
            id v = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("getVersion"));
            LOG(@"getVersion = %@", v);
        } @catch (NSException *e) { LOG(@"getVersion exception %@", e); }
    }
    heartbeat(@"A:done");
}

static void phaseB_keys(void) {
    heartbeat(@"B:initializeKeys");
    if (gSsd) {
        @try {
            id inst = ((id (*)(id, SEL))objc_msgSend)((id)gSsd, sel_registerName("sharedInstance"));
            LOG(@"secureSensorData = %@", inst);
            if (inst) ((void (*)(id, SEL))objc_msgSend)(inst, sel_registerName("initializeKeys"));
            LOG(@"initializeKeys returned");
        } @catch (NSException *e) { LOG(@"initializeKeys exception %@", e); }
    }
    heartbeat(@"B:scan");
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    scanMemoryFor(@"MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ", @"rsa",
                  [docs stringByAppendingPathComponent:@"key_hit.txt"]);
    heartbeat(@"B:done");
}

static void phaseC_configure(void) {
    heartbeat(@"C:configure");
    if (!gMon || !gBaseURL) return;
    @try {
        SEL cs = sel_registerName("configureSDK:");
        if ([gMon respondsToSelector:cs]) {
            ((void (*)(id, SEL, id))objc_msgSend)((id)gMon, cs, gBaseURL);
            LOG(@"configureSDK:%@ returned", gBaseURL);
        } else {
            LOG(@"CYFMonitor does not respond to configureSDK:");
        }
    } @catch (NSException *e) { LOG(@"configureSDK exception %@", e); }
    heartbeat(@"C:done");
}

static void phaseD_sensor(void) {
    heartbeat(@"D:getSensorData");
    @try {
        id sd = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("getSensorData"));
        LOG(@"getSensorData = %.2500@", sd);
        if (sd) {
            NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
            [sd writeToFile:[docs stringByAppendingPathComponent:@"sensor.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
            LOG(@"wrote sensor.txt");
        }
    } @catch (NSException *e) { LOG(@"getSensorData exception %@", e); }
    heartbeat(@"D:manager");
    if (gMgr) {
        @try {
            id m = ((id (*)(id, SEL))objc_msgSend)((id)gMgr, sel_registerName("sharedManager"));
            LOG(@"manager = %@", m);
            if ([m respondsToSelector:sel_registerName("collectSensorData:")]) {
                id c = ((id (*)(id, SEL, long long))objc_msgSend)(m, sel_registerName("collectSensorData:"), 0);
                LOG(@"collectSensorData:0 = %.2500@", c);
            }
            if ([m respondsToSelector:sel_registerName("buildSensorData:")]) {
                id b = ((id (*)(id, SEL, long long))objc_msgSend)(m, sel_registerName("buildSensorData:"), 0);
                LOG(@"buildSensorData:0 = %.2500@", b);
            }
        } @catch (NSException *e) { LOG(@"manager exception %@", e); }
    }
    heartbeat(@"D:done");
    LOG(@"trying +[CYFMonitor collectTestData]");
    if (gMon && [gMon respondsToSelector:sel_registerName("collectTestData")]) {
        @try {
            id t = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("collectTestData"));
            LOG(@"collectTestData = %.2500@", t);
        } @catch (NSException *e) { LOG(@"collectTestData exception %@", e); }
    }
}

@interface HarnessDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@end

@implementation HarnessDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    gLogPath = [docs stringByAppendingPathComponent:@"harness.log"];
    gLogFd = open([gLogPath UTF8String], O_WRONLY | O_CREAT | O_APPEND, 0644);
    install_crash_handlers(docs);
    LOG(@"=== harness start pid=%d", getpid());
    struct utsname u; uname(&u);
    LOG(@"machine=%s release=%s", u.machine, u.release);

    const char *envb = getenv("HARNESS_BASE_URL");
    gBaseURL = envb ? [NSString stringWithUTF8String:envb] : @"https://api.fedex.com";
    LOG(@"baseURL=%@", gBaseURL);

    /* keep the run loop alive with a window */
    self.window = [[UIWindow alloc] initWithFrame:[[UIScreen mainScreen] bounds]];
    self.window.rootViewController = [UIViewController new];
    self.window.rootViewController.view.backgroundColor = [UIColor blackColor];
    [self.window makeKeyAndVisible];

    heartbeat(@"dlopen");
    NSString *bundle = [[NSBundle mainBundle] bundlePath];
    NSString *fw = [bundle stringByAppendingPathComponent:@"Frameworks/AkamaiBAP.framework/AkamaiBAP"];
    dlerror();
    void *h = dlopen([fw UTF8String], RTLD_NOW | RTLD_GLOBAL);
    LOG(@"dlopen handle=%p err=%s", h, dlerror() ?: "(null)");
    heartbeat(@"dlopen done");

    gMon = objc_getClass("CYFMonitor");
    gSsd = objc_getClass("CYFSecureSensorData");
    gRsa = objc_getClass("CYFRSACrypt");
    gMgr = objc_getClass("CYFManager");
    LOG(@"classes mon=%p ssd=%p rsa=%p mgr=%p", gMon, gSsd, gRsa, gMgr);

    swizzleClass(gRsa, "addPublicKey:error:", &gOrigAddPublicKey, (IMP)hooked_addPublicKey);
    swizzleInstance(gSsd, "initializeKeys", &gOrigInitializeKeys, (IMP)hooked_initializeKeys);
    swizzleInstance(gSsd, "build:error:", &gOrigBuild, (IMP)hooked_build);
    swizzleClass(gMon, "getSensorData", &gOrigGetSensorData, (IMP)hooked_getSensorData);
    swizzleInstance(gMgr, "collectSensorData:", &gOrigCollect, (IMP)hooked_collect);
    swizzleInstance(gMgr, "buildSensorData:", &gOrigBuildSensor, (IMP)hooked_buildSensor);

    __block int beat = 0;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        phaseA_version();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            heartbeat(@"tick after A");
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                phaseB_keys();
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    phaseC_configure();
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        phaseD_sensor();
                        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                            LOG(@"=== harness done ===");
                            _exit(0);
                        });
                    });
                });
            });
        });
    });
    return YES;
}

- (void)applicationDidEnterBackground:(UIApplication *)application {}
@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([HarnessDelegate class]));
    }
}
