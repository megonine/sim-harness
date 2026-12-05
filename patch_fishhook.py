p = r'D:\fedex\work\research\gh\main.m'
s = open(p, encoding='utf-8').read()

block = r'''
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

'''
anchor = '/* --------------------------------------------------------------- swizzlers */'
assert anchor in s, 'swizzler anchor missing'
s = s.replace(anchor, block + anchor, 1)

# includes
includes = '''#include <ifaddrs.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/vm_map.h>
'''
s = s.replace('#include <sys/utsname.h>\n', '#include <sys/utsname.h>\n' + includes, 1)

# call installFishhooks after dlopen/class lookup in loadFramework
old = '    clogf("classes mon=%p ssd=%p rsa=%p mgr=%p snap=%p web=%p bmp=%p cpr=%p api=%p\\n",\n          gMon, gSsd, gRsa, gMgr, gSnap, gWeb, gBmpJS, gCprJS, gApm);'
new = old + '\n    installFishhooks();'
assert old in s, 'loadFramework anchor missing'
s = s.replace(old, new, 1)

open(p, 'w', encoding='utf-8').write(s)
print('fishhook patch applied to main.m')
