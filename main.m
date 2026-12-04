#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <sys/utsname.h>
#import <unistd.h>

static NSMutableString *gOut;
static int gArgc;
static char **gArgv;
static NSString *gOutPath;

static void LOG(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"HARNESS %@", s);
    if (!gOut) gOut = [NSMutableString new];
    [gOut appendFormat:@"%@\n", s];
    if (gOutPath) [gOut writeToFile:gOutPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

static void dumpObj(id obj, NSString *tag) {
    if (!obj) { LOG(@"%@ = nil", tag); return; }
    LOG(@"%@ = <%@ %p> desc=%.800@", tag, [obj class], obj, [obj description]);
    if ([obj isKindOfClass:[NSData class]]) {
        NSData *d = (NSData *)obj;
        LOG(@"%@ data length=%lu", (unsigned long)[d length]);
        const uint8_t *b = (const uint8_t *)[d bytes];
        NSMutableString *hex = [NSMutableString string];
        NSUInteger n = [d length];
        if (n > 700) n = 700;
        for (NSUInteger i = 0; i < n; i++) [hex appendFormat:@"%02x", b[i]];
        LOG(@"%@ data hex=%@", tag, hex);
        NSString *ascii = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
        if (ascii) LOG(@"%@ data ascii=%.1200@", tag, ascii);
    }
    if ([obj isKindOfClass:[NSString class]]) {
        LOG(@"%@ string length=%lu value=%.1500@", tag, (unsigned long)[(NSString *)obj length], obj);
    }
}

/* ------------------------------------------------------------------ hooks */
static IMP gOrigAddPublicKey = NULL;
static IMP gOrigInitializeKeys = NULL;
static IMP gOrigBuild = NULL;
static IMP gOrigGetSensorData = NULL;

static id hooked_addPublicKey(id self, SEL _cmd, id arg, NSError **err) {
    LOG(@"=== HOOK +[CYFRSACrypt addPublicKey:error:] called");
    dumpObj(arg, @"addPublicKey arg");
    if (err && *err) LOG(@"addPublicKey err(in)=%@", *err);
    id r = ((id (*)(id, SEL, id, NSError **))gOrigAddPublicKey)(self, _cmd, arg, err);
    dumpObj(r, @"addPublicKey result");
    if (err && *err) LOG(@"addPublicKey err(out)=%@", *err);
    return r;
}

static void hooked_initializeKeys(id self, SEL _cmd) {
    LOG(@"=== HOOK -[CYFSecureSensorData initializeKeys] called");
    ((void (*)(id, SEL))gOrigInitializeKeys)(self, _cmd);
    LOG(@"=== HOOK initializeKeys returned");
}

static id hooked_build(id self, SEL _cmd, id arg, NSError **err) {
    LOG(@"=== HOOK -[CYFSecureSensorData build:error:] called arg=%@", arg);
    dumpObj(arg, @"build arg");
    id r = ((id (*)(id, SEL, id, NSError **))gOrigBuild)(self, _cmd, arg, err);
    dumpObj(r, @"build result");
    if (err && *err) LOG(@"build err=%@", *err);
    return r;
}

static id hooked_getSensorData(id self, SEL _cmd) {
    LOG(@"=== HOOK +[CYFMonitor getSensorData] called");
    id r = ((id (*)(id, SEL))gOrigGetSensorData)(self, _cmd);
    dumpObj(r, @"getSensorData result");
    return r;
}

static void swizzleClass(Class c, const char *sel, IMP *orig, IMP repl) {
    if (!c) { LOG(@"swizzle: class missing for %s", sel); return; }
    Method m = class_getClassMethod(c, sel_registerName(sel));
    if (!m) { LOG(@"swizzle: class method %s not found on %@", sel, NSStringFromClass(c)); return; }
    *orig = method_setImplementation(m, repl);
    LOG(@"swizzle: installed +%s on %@", sel, NSStringFromClass(c));
}

static void swizzleInstance(Class c, const char *sel, IMP *orig, IMP repl) {
    if (!c) { LOG(@"swizzle: class missing for %s", sel); return; }
    Method m = class_getInstanceMethod(c, sel_registerName(sel));
    if (!m) { LOG(@"swizzle: instance method %s not found on %@", sel, NSStringFromClass(c)); return; }
    *orig = method_setImplementation(m, repl);
    LOG(@"swizzle: installed -%s on %@", sel, NSStringFromClass(c));
}

/* ------------------------------------------------------- memory scanning */
static void scanMemoryFor(NSString *needle, NSString *tag) {
    NSData *needleData = [needle dataUsingEncoding:NSUTF8StringEncoding];
    if (!needleData) return;
    const uint8_t *nd = (const uint8_t *)[needleData bytes];
    NSUInteger nl = [needleData length];
    vm_address_t addr = 0;
    int hits = 0;
    while (1) {
        vm_size_t size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t infoCnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object_name = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &infoCnt, &object_name);
        if (kr != KERN_SUCCESS) break;
        if ((info.protection & VM_PROT_READ) && size > 0 && size < (1ULL << 32)) {
            const uint8_t *p = (const uint8_t *)addr;
            for (vm_size_t i = 0; i + nl < size; i++) {
                if (p[i] == nd[0] && memcmp(p + i, nd, nl) == 0) {
                    NSUInteger avail = size - i;
                    NSUInteger cap = avail > 2000 ? 2000 : avail;
                    NSData *d = [NSData dataWithBytes:p + i length:cap];
                    NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
                    LOG(@"MEMHIT[%@] at 0x%llx: %.1400@", tag, (unsigned long long)(addr + i), s ?: @"<binary>");
                    hits++;
                    if (hits > 6) return;
                    i += nl;
                }
            }
        }
        addr += size;
    }
    LOG(@"MEMSCAN[%@] done, %d hits", tag, hits);
}

static void dumpFrameworkImage(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || !strstr(name, "AkamaiBAP")) continue;
        const struct mach_header *mh = _dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        LOG(@"IMAGE[%u] %s header=%p slide=%lld", i, name, mh, (long long)slide);
        if (mh->magic != MH_MAGIC_64) continue;
        const struct mach_header_64 *h = (const struct mach_header_64 *)mh;
        const uint8_t *p = (const uint8_t *)(h + 1);
        for (uint32_t j = 0; j < h->ncmds; j++) {
            const struct load_command *lc = (const struct load_command *)p;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *sc = (const struct segment_command_64 *)lc;
                NSString *seg = [NSString stringWithUTF8String:sc->segname];
                if (sc->vmsize && sc->vmsize < (64ULL << 20)) {
                    const uint8_t *addr = (const uint8_t *)(sc->vmaddr + slide);
                    NSData *d = [NSData dataWithBytes:addr length:sc->vmsize];
                    NSString *fn = [NSString stringWithFormat:@"Documents/seg_%@_0x%llx.bin", seg, sc->vmaddr];
                    [d writeToFile:[NSHomeDirectory() stringByAppendingPathComponent:fn] atomically:YES];
                    LOG(@"dumped segment %@ 0x%llx size 0x%llx", seg, sc->vmaddr, sc->vmsize);
                }
            }
            p += lc->cmdsize;
        }
    }
}

/* ------------------------------------------------------------------ test  */
static Class gMon = nil, gSsd = nil, gRsa = nil, gMgr = nil;
static NSString *gBaseURL = nil;

static void materializeAndDump(NSString *why) {
    LOG(@"--- materialize (%@) ---", why);
    if (gSsd) {
        @try {
            SEL si = sel_registerName("sharedInstance");
            id inst = nil;
            if ([gSsd respondsToSelector:si]) inst = ((id (*)(id, SEL))objc_msgSend)((id)gSsd, si);
            dumpObj(inst, @"CYFSecureSensorData instance");
            SEL ik = sel_registerName("initializeKeys");
            if (inst && [inst respondsToSelector:ik]) {
                LOG(@"calling initializeKeys");
                ((void (*)(id, SEL))objc_msgSend)(inst, ik);
                LOG(@"initializeKeys returned");
            }
        } @catch (NSException *ex) { LOG(@"initializeKeys exception: %@", ex); }
    }
    scanMemoryFor(@"MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ", @"rsa-b64-prefix");
    scanMemoryFor(@"BEGIN PUBLIC KEY", @"rsa-pem");
    scanMemoryFor(@"-1,2,-94,", @"separator");
    scanMemoryFor(@"&&&", @"triple-amp");
}

static void callGetSensorData(void) {
    if (!gMon) return;
    @try {
        LOG(@"calling +[CYFMonitor getSensorData]");
        id sd = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("getSensorData"));
        dumpObj(sd, @"getSensorData result");
        if (sd) {
            NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/sensor.txt"];
            [sd writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
            LOG(@"wrote Documents/sensor.txt");
            scanMemoryFor(@"-1,2,-94,", @"separator-after-sensor");
        }
    } @catch (NSException *ex) { LOG(@"getSensorData exception: %@", ex); }
}

static void runTests(void) {
    LOG(@"=== runTests baseURL=%@ ===", gBaseURL);
    Class mon = objc_getClass("CYFMonitor");
    gMon = mon; gSsd = objc_getClass("CYFSecureSensorData");
    gRsa = objc_getClass("CYFRSACrypt"); gMgr = objc_getClass("CYFManager");

    swizzleClass(gRsa, "addPublicKey:error:", &gOrigAddPublicKey, (IMP)hooked_addPublicKey);
    swizzleInstance(gSsd, "initializeKeys", &gOrigInitializeKeys, (IMP)hooked_initializeKeys);
    swizzleInstance(gSsd, "build:error:", &gOrigBuild, (IMP)hooked_build);
    swizzleClass(gMon, "getSensorData", &gOrigGetSensorData, (IMP)hooked_getSensorData);

    if (gMon && [gMon respondsToSelector:sel_registerName("getVersion")]) {
        @try {
            id v = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("getVersion"));
            dumpObj(v, @"getVersion");
        } @catch (NSException *ex) { LOG(@"getVersion exception: %@", ex); }
    }

    /* configure the SDK with the base URL the FedEx app uses */
    if (gMon && gBaseURL) {
        SEL cs = sel_registerName("configureSDK:");
        LOG(@"responds configureSDK: %d", [gMon respondsToSelector:cs]);
        if ([gMon respondsToSelector:cs]) {
            @try {
                ((void (*)(id, SEL, id))objc_msgSend)((id)gMon, cs, gBaseURL);
                LOG(@"configureSDK:%@ returned", gBaseURL);
            } @catch (NSException *ex) { LOG(@"configureSDK exception: %@", ex); }
        }
    }

    /* give the config fetch time, then dump key material and sensor */
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8ULL * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        materializeAndDump(@"after configure");
        dumpFrameworkImage();
        @try {
            if (gMgr && [gMgr respondsToSelector:sel_registerName("sharedManager")]) {
                id m = ((id (*)(id, SEL))objc_msgSend)((id)gMgr, sel_registerName("sharedManager"));
                dumpObj(m, @"CYFManager.sharedManager");
            }
        } @catch (NSException *ex) { LOG(@"sharedManager exception: %@", ex); }
        callGetSensorData();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3ULL * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            LOG(@"=== harness done ===");
            if (gOut) [gOut writeToFile:gOutPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
            exit(0);
        });
    });
}

@interface HarnessDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@end

@implementation HarnessDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    gOutPath = [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/harness.log"] copy];
    LOG(@"=== harness start pid=%d", getpid());
    struct utsname u; uname(&u);
    LOG(@"uname machine=%s release=%s", u.machine, u.release);
    LOG(@"NSHomeDirectory=%@", NSHomeDirectory());

    self.window = [[UIWindow alloc] initWithFrame:[[UIScreen mainScreen] bounds]];
    UIViewController *vc = [UIViewController new];
    vc.view.backgroundColor = [UIColor blackColor];
    self.window.rootViewController = vc;
    [self.window makeKeyAndVisible];

    const char *envBase = getenv("HARNESS_BASE_URL");
    gBaseURL = envBase ? [NSString stringWithUTF8String:envBase] : @"https://api.fedex.com";
    if (gArgc > 1) gBaseURL = [NSString stringWithUTF8String:gArgv[1]];

    NSString *bundle = [[NSBundle mainBundle] bundlePath];
    NSString *fw = [bundle stringByAppendingPathComponent:@"Frameworks/AkamaiBAP.framework/AkamaiBAP"];
    NSString *cp = [bundle stringByAppendingPathComponent:@"Frameworks/AkamaiBAP-companion.framework/AkamaiBAP-companion"];
    LOG(@"framework exists=%d", [[NSFileManager defaultManager] fileExistsAtPath:fw]);
    LOG(@"companion exists=%d", [[NSFileManager defaultManager] fileExistsAtPath:cp]);

    dlerror();
    void *h = dlopen([fw UTF8String], RTLD_NOW | RTLD_GLOBAL);
    LOG(@"dlopen(RTLD_NOW) handle=%p err=%s", h, dlerror() ?: "(null)");
    if (!h) {
        dlerror();
        void *hc = dlopen([cp UTF8String], RTLD_NOW | RTLD_GLOBAL);
        LOG(@"dlopen(companion) handle=%p err=%s", hc, dlerror() ?: "(null)");
        dlerror();
        h = dlopen([fw UTF8String], RTLD_NOW | RTLD_GLOBAL);
        LOG(@"dlopen(AkamaiBAP retry) handle=%p err=%s", h, dlerror() ?: "(null)");
    }

    int cnt = objc_getClassList(NULL, 0);
    Class *classes = (Class *)malloc(sizeof(Class) * cnt);
    cnt = objc_getClassList(classes, cnt);
    NSMutableString *cyf = [NSMutableString string];
    for (int i = 0; i < cnt; i++) {
        NSString *n = NSStringFromClass(classes[i]);
        if ([n hasPrefix:@"CYF"] || [n hasPrefix:@"MqSK"] || [n hasPrefix:@"OcLQ"] ||
            [n hasPrefix:@"lcn"] || [n hasPrefix:@"MCU"]) [cyf appendFormat:@"%@ ", n];
    }
    LOG(@"CYF classes(%d total): %@", cnt, cyf);
    free(classes);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2ULL * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        runTests();
    });
    return YES;
}
@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        gArgc = argc; gArgv = argv;
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([HarnessDelegate class]));
    }
}
