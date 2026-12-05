p = r'D:\fedex\work\research\gh\main.m'
s = open(p, encoding='utf-8').read()

# ---------------------------------------------------------------- 1. defaults: dump everything
old_dd = '''static void dumpDefaults(void) {
    logDict(@"standard", [[NSUserDefaults standardUserDefaults] dictionaryRepresentation]);
    for (NSString *suite in @[@"com.akamai.botman.defaults", @"com.akamai.bap",
                              @"com.akamai.botman", @"com.fedex.mobile.home"]) {
        NSUserDefaults *u = [[NSUserDefaults alloc] initWithSuiteName:suite];
        if (u) { logDict(suite, [u dictionaryRepresentation]); [u release]; }
    }
}'''
new_dd = '''static void dumpDictAll(NSString *tag, NSDictionary *dict) {
    clogf("DEFAULTS-ALL[%s] count=%lu\\n", [tag UTF8String], (unsigned long)[dict count]);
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
}'''
assert old_dd in s
s = s.replace(old_dd, new_dd, 1)

# ---------------------------------------------------------------- 2. wrap API completion blocks
old_api = '''static void hooked_apiInfo(id self, SEL _cmd, id baseUrl, id jsVersion, BOOL twv, id completion) {
    clogf("API getInfoWithBaseUrl:\\n");
    dumpObjC(baseUrl, "  baseUrl");
    dumpObjC(jsVersion, "  jsVersion");
    clogf("  twvMode=%d completion=%p\\n", twv, completion);
    ((void (*)(id, SEL, id, id, BOOL, id))gOrigApiInfo)(self, _cmd, baseUrl, jsVersion, twv, completion);
}
static void hooked_apiParams(id self, SEL _cmd, id baseUrl, unsigned long type, id completion) {
    clogf("API getParamsWithBaseUrl:type=%lu\\n", type);
    dumpObjC(baseUrl, "  baseUrl");
    ((void (*)(id, SEL, id, unsigned long, id))gOrigApiParams)(self, _cmd, baseUrl, type, completion);
}'''
new_api = '''static void hooked_apiInfo(id self, SEL _cmd, id baseUrl, id jsVersion, BOOL twv, id completion) {
    clogf("API getInfoWithBaseUrl:\\n");
    dumpObjC(baseUrl, "  baseUrl");
    dumpObjC(jsVersion, "  jsVersion");
    clogf("  twvMode=%d completion=%p\\n", twv, completion);
    id wrapped = nil;
    if (completion) {
        id captured = completion;
        id block = ^(id data, id response, id error) {
            clogf("API getInfo completion\\n");
            dumpObjC(data, "  getInfo data");
            dumpObjC(response, "  getInfo response");
            dumpObjC(error, "  getInfo error");
            ((void (^)(id, id, id))captured)(data, response, error);
        };
        wrapped = [block copy];
    }
    ((void (*)(id, SEL, id, id, BOOL, id))gOrigApiInfo)(self, _cmd, baseUrl, jsVersion, twv, wrapped ? wrapped : completion);
    if (wrapped) [wrapped release];
}
static void hooked_apiParams(id self, SEL _cmd, id baseUrl, unsigned long type, id completion) {
    clogf("API getParamsWithBaseUrl:type=%lu\\n", type);
    dumpObjC(baseUrl, "  baseUrl");
    id wrapped = nil;
    if (completion) {
        id captured = completion;
        id block = ^(id data, id response, id error) {
            clogf("API getParams completion type=%lu\\n", type);
            dumpObjC(data, "  getParams data");
            dumpObjC(response, "  getParams response");
            dumpObjC(error, "  getParams error");
            ((void (^)(id, id, id))captured)(data, response, error);
        };
        wrapped = [block copy];
    }
    ((void (*)(id, SEL, id, unsigned long, id))gOrigApiParams)(self, _cmd, baseUrl, type, wrapped ? wrapped : completion);
    if (wrapped) [wrapped release];
}'''
assert old_api in s
s = s.replace(old_api, new_api, 1)

# ---------------------------------------------------------------- 3. signal holder dump + DSC refresh
old_sig = '''    /* dump signal holders */
    beat("D:signals");
    @try {
        if (gSnap && [gSnap respondsToSelector:sel_registerName("sharedInstance")]) {
            id snap = ((id (*)(id, SEL))objc_msgSend)((id)gSnap, sel_registerName("sharedInstance"));
            dumpObjC(snap, "snapshot sharedInstance");
            for (NSString *seln in @[@"bmpServerSideSignal", @"getBmpServerSignal"]) {
                SEL s = sel_registerName([seln UTF8String]);
                if ([snap respondsToSelector:s]) dumpObjC(((id (*)(id, SEL))objc_msgSend)(snap, s), [seln UTF8String]);
            }
        }
    } @catch (NSException *e) { clogf("signals dump exception %s\\n", [[e reason] UTF8String]); }'''
new_sig = '''    /* ask the SDK to refresh DSC, then take a third sensor sample */
    beat("D:fetchOrRefreshDSC");
    @try {
        SEL fr = sel_registerName("fetchOrRefreshDSC:");
        if ([gMon respondsToSelector:fr]) {
            ((void (*)(id, SEL, BOOL))objc_msgSend)((id)gMon, fr, NO);
            clogf("fetchOrRefreshDSC:NO returned\\n");
        } else {
            clogf("CYFMonitor has no fetchOrRefreshDSC:\\n");
        }
    } @catch (NSException *e) { clogf("fetchOrRefreshDSC exception %s\\n", [[e reason] UTF8String]); }
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:4.0]];
    @try {
        id sd3 = ((id (*)(id, SEL))objc_msgSend)((id)gMon, sel_registerName("getSensorData"));
        dumpObjC(sd3, "getSensorData#3");
        if ([sd3 isKindOfClass:[NSString class]]) {
            char tag[64];
            snprintf(tag, sizeof(tag), "sensor_%03d_after_dsc.txt", ++gSensorN);
            saveSample([NSString stringWithUTF8String:tag], (NSString *)sd3);
        }
    } @catch (NSException *e) { clogf("getSensorData#3 exception %s\\n", [[e reason] UTF8String]); }

    /* dump signal holders */
    beat("D:signals");
    @try {
        if (gSnap && [gSnap respondsToSelector:sel_registerName("sharedInstance")]) {
            id snap = ((id (*)(id, SEL))objc_msgSend)((id)gSnap, sel_registerName("sharedInstance"));
            dumpObjC(snap, "snapshot sharedInstance");
            for (NSString *seln in @[@"bmpServerSideSignal", @"getBmpServerSignal",
                                     @"getCprToken", @"cprToken", @"getCprSignal", @"cprSignal",
                                     @"getCprCfiInfo", @"cprCfiInfo", @"getTwvPayload", @"twvPayload"]) {
                SEL s = sel_registerName([seln UTF8String]);
                if ([snap respondsToSelector:s]) dumpObjC(((id (*)(id, SEL))objc_msgSend)(snap, s), [seln UTF8String]);
            }
        }
    } @catch (NSException *e) { clogf("signals dump exception %s\\n", [[e reason] UTF8String]); }'''
assert old_sig in s
s = s.replace(old_sig, new_sig, 1)

open(p, 'w', encoding='utf-8').write(s)
print('main.m v11 patch applied')
