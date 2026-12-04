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
    LOG(@"%@ = <%@ %p> desc=%.600@", tag, [obj class], obj, [obj description]);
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
        if (ascii) LOG(@"%@ data ascii=%.1000@", tag, ascii);
    }
    if ([obj isKindOfClass:[NSString class]]) {
        LOG(@"%@ string length=%lu value=%.1000@", tag, (unsigned long)[(NSString *)obj length], obj);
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
    SEL s = sel_registerName(sel);
    Method m = class_getClassMethod(c, s);
    if (!m) { LOG(@"swizzle: class method %s not found on %@", sel, NSStringFromClass(c)); return; }
    *orig = method_setImplementation(m, repl);
    LOG(@"swizzle: installed +%s on %@ (orig=%p)", sel, NSStringFromClass(c), *orig);
}

static void swizzleInstance(Class c, const char *sel, IMP *orig, IMP repl) {
    if (!c) { LOG(@"swizzle: class missing for %s", sel); return; }
    SEL s = sel_registerName(sel);
    Method m = class_getInstanceMethod(c, s);
    if (!m) { LOG(@"swizzle: instance method %s not found on %@", sel, NSStringFromClass(c)); return; }
    *orig = method_setImplementation(m, repl);
    LOG(@"swizzle: installed -%s on %@ (orig=%p)", sel, NSStringFromClass(c), *orig);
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
        if ((info.protection & VM_PROT_READ) && info.protection != 0 && size > 0 && size < (1ULL << 32)) {
            const uint8_t *p = (const uint8_t *)addr;
            for (vm_size_t i = 0; i + nl < size; i++) {
                if (p[i] == nd[0] && memcmp(p + i, nd, nl) == 0) {
                    NSUInteger avail = size - i;
                    NSUInteger cap = avail > 1200 ? 1200 : avail;
                    NSData *d = [NSData dataWithBytes:p + i length:cap];
                    NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
                    LOG(@"MEMHIT[%@] at 0x%llx: %.800@", tag, (unsigned long long)(addr + i), s ?: @"<binary>");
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

/* Dump the runtime image of a framework: whole segments + decrypted __cstring */
static void dumpFrameworkImage(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        if (!strstr(name, "AkamaiBAP")) continue;
        const struct mach_header *mh = _dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        LOG(@"IMAGE[%u] %s header=%p slide=%lld", i, name, mh, (long long)slide);
        if (mh->magic != MH_MAGIC_64) { LOG(@"  not 64-bit"); continue; }
        const struct mach_header_64 *h = (const struct mach_header_64 *)mh;
        const uint8_t *p = (const uint8_t *)(h + 1);
        for (uint32_t j = 0; j < h->ncmds; j++) {
            const struct load_command *lc = (const struct load_command *)p;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *sc = (const struct segment_command_64 *)lc;
                NSString *seg = [NSString stringWithUTF8String:sc->segname];
                LOG(@"  SEG %@ vmaddr=0x%llx vmsize=0x%llx fileoff=0x%llx filesize=0x%llx",
                    seg, sc->vmaddr, sc->vmsize, sc->fileoff, sc->filesize);
                if (sc->vmsize && sc->vmsize < (64ULL << 20)) {
                    const uint8_t *addr = (const uint8_t *)(sc->vmaddr + slide);
                    NSData *d = [NSData dataWithBytes:addr length:sc->vmsize];
                    NSString *fn = [NSString stringWithFormat:@"Documents/seg_%@_0x%llx.bin", seg, sc->vmaddr];
                    NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:fn];
                    [d writeToFile:path atomically:YES];
                    LOG(@"  wrote %@ (%lu bytes)", fn, (unsigned long)sc->vmsize);
                }
            }
            p += lc->cmdsize;
        }
    }
}

/* ------------------------------------------------------------------- main */
int main(int argc, char **argv) {
    @autoreleasepool {
        setvbuf(stdout, NULL, _IONBF, 0);
        setvbuf(stderr, NULL, _IONBF, 0);
        gOutPath = [[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/harness.log"] copy];
        LOG(@"=== harness start pid=%d", getpid());
        struct utsname u;
        uname(&u);
        LOG(@"uname machine=%s release=%s", u.machine, u.release);
        LOG(@"NSHomeDirectory=%@", NSHomeDirectory());

        NSString *bundle = [[NSBundle mainBundle] bundlePath];
        NSString *fw = [bundle stringByAppendingPathComponent:@"Frameworks/AkamaiBAP.framework/AkamaiBAP"];
        NSString *cpath = [bundle stringByAppendingPathComponent:@"Frameworks/AkamaiBAP-companion.framework/AkamaiBAP-companion"];
        LOG(@"framework exists=%d path=%@", [[NSFileManager defaultManager] fileExistsAtPath:fw], fw);
        LOG(@"companion exists=%d path=%@", [[NSFileManager defaultManager] fileExistsAtPath:cpath], cpath);

        dlerror();
        void *h = dlopen([fw UTF8String], RTLD_NOW | RTLD_GLOBAL);
        const char *e1 = dlerror();
        LOG(@"dlopen(RTLD_NOW) handle=%p err=%s", h, e1 ?: "(null)");
        if (!h) {
            dlerror();
            h = dlopen([fw UTF8String], RTLD_LAZY | RTLD_GLOBAL);
            const char *e2 = dlerror();
            LOG(@"dlopen(RTLD_LAZY) handle=%p err=%s", h, e2 ?: "(null)");
        }
        if (!h) {
            dlerror();
            void *hc = dlopen([cpath UTF8String], RTLD_NOW | RTLD_GLOBAL);
            LOG(@"dlopen(companion) handle=%p err=%s", hc, dlerror() ?: "(null)");
            dlerror();
            h = dlopen([fw UTF8String], RTLD_NOW | RTLD_GLOBAL);
            LOG(@"dlopen(AkamaiBAP retry) handle=%p err=%s", h, dlerror() ?: "(null)");
        }
        if (!h) {
            LOG(@"FATAL: framework could not be loaded");
        }

        Class rsa = objc_getClass("CYFRSACrypt");
        Class ssd = objc_getClass("CYFSecureSensorData");
        Class mon = objc_getClass("CYFMonitor");
        Class mgr = objc_getClass("CYFManager");
        LOG(@"classes: CYFRSACrypt=%p CYFSecureSensorData=%p CYFMonitor=%p CYFManager=%p",
            rsa, ssd, mon, mgr);

        swizzleClass(rsa, "addPublicKey:error:", &gOrigAddPublicKey, (IMP)hooked_addPublicKey);
        swizzleInstance(ssd, "initializeKeys", &gOrigInitializeKeys, (IMP)hooked_initializeKeys);
        swizzleInstance(ssd, "build:error:", &gOrigBuild, (IMP)hooked_build);
        swizzleClass(mon, "getSensorData", &gOrigGetSensorData, (IMP)hooked_getSensorData);

        /* list classes added by the framework */
        int cnt = objc_getClassList(NULL, 0);
        Class *classes = (Class *)malloc(sizeof(Class) * cnt);
        cnt = objc_getClassList(classes, cnt);
        NSMutableString *cyf = [NSMutableString string];
        for (int i = 0; i < cnt; i++) {
            NSString *n = NSStringFromClass(classes[i]);
            if ([n hasPrefix:@"CYF"] || [n hasPrefix:@"MqSK"] || [n hasPrefix:@"OcLQ"] ||
                [n hasPrefix:@"lcn"] || [n hasPrefix:@"MCU"]) {
                [cyf appendFormat:@"%@ ", n];
            }
        }
        LOG(@"CYF classes(%d total): %@", cnt, cyf);
        free(classes);

        if (mon && [mon respondsToSelector:sel_registerName("getVersion")]) {
            @try {
                id v = ((id (*)(id, SEL))objc_msgSend)((id)mon, sel_registerName("getVersion"));
                dumpObj(v, @"getVersion");
            } @catch (NSException *ex) { LOG(@"getVersion exception: %@", ex); }
        }

        if (ssd) {
            @try {
                SEL si = sel_registerName("sharedInstance");
                id inst = nil;
                if ([ssd respondsToSelector:si]) {
                    inst = ((id (*)(id, SEL))objc_msgSend)((id)ssd, si);
                } else {
                    inst = ((id (*)(id, SEL))objc_msgSend)((id)ssd, sel_registerName("alloc"));
                    inst = ((id (*)(id, SEL))objc_msgSend)(inst, sel_registerName("init"));
                }
                dumpObj(inst, @"CYFSecureSensorData instance");
                if (inst && [inst respondsToSelector:sel_registerName("initializeKeys")]) {
                    LOG(@"calling -[CYFSecureSensorData initializeKeys]");
                    ((void (*)(id, SEL))objc_msgSend)(inst, sel_registerName("initializeKeys"));
                    LOG(@"initializeKeys returned");
                } else {
                    LOG(@"initializeKeys not available on instance %@", inst);
                }
            } @catch (NSException *ex) { LOG(@"initializeKeys exception: %@", ex); }
        }

        LOG(@"--- memory scans after initializeKeys ---");
        scanMemoryFor(@"MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ", @"rsa-b64-prefix");
        scanMemoryFor(@"BEGIN PUBLIC KEY", @"rsa-pem");
        scanMemoryFor(@"-1,2,-94,", @"separator");
        scanMemoryFor(@"&&&", @"triple-amp");

        LOG(@"--- dumping loaded framework image ---");
        dumpFrameworkImage();

        if (mgr && [mgr respondsToSelector:sel_registerName("sharedManager")]) {
            @try {
                id m = ((id (*)(id, SEL))objc_msgSend)((id)mgr, sel_registerName("sharedManager"));
                dumpObj(m, @"CYFManager.sharedManager");
            } @catch (NSException *ex) { LOG(@"sharedManager exception: %@", ex); }
        }

        if (mon) {
            @try {
                LOG(@"calling +[CYFMonitor getSensorData]");
                id sd = ((id (*)(id, SEL))objc_msgSend)((id)mon, sel_registerName("getSensorData"));
                dumpObj(sd, @"getSensorData(raw)");
                scanMemoryFor(@"-1,2,-94,", @"separator-after-sensor");
                scanMemoryFor(@"&&&", @"triple-amp-after-sensor");
            } @catch (NSException *ex) { LOG(@"getSensorData exception: %@", ex); }
        }

        LOG(@"=== harness done");
    }
    return 0;
}
