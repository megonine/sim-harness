p = r'D:\fedex\work\akamai\sensor_ios420.py'
s = open(p, encoding='utf-8').read()

# 1) signature/params: add app_version, model, device_name, ios_version overrides
old_sig = '''def generate(key_b64=KEY_D, out=None, device_id=None, ios_version="18.0",
             app_id="com.fedex.mobile.home", base_url="https://api.fedex.com",
             device_name="iPhone", ip="192.168.64.10", seed=None):'''
new_sig = '''def generate(key_b64=KEY_D, out=None, device_id=None, ios_version="18.0",
             app_id="com.fedex.mobile.home", app_version="7.33.1",
             base_url="https://api.fedex.com",
             device_name="iPhone", ip="192.168.64.10", model="iPhone15,3", seed=None):'''
assert old_sig in s
s = s.replace(old_sig, new_sig, 1)

old_call = '''    plaintext = build_plaintext(rng, device_id, ios_version, app_id, base_url,
                                device_name, ip)'''
new_call = '''    plaintext = build_plaintext(rng, device_id, ios_version, app_id, app_version,
                                base_url, device_name, ip, model)'''
assert old_call in s
s = s.replace(old_call, new_call, 1)

# 2) build_plaintext: new args + real field fixes
old_bt = '''def build_plaintext(rng, device_id, ios_version, app_id, base_url, device_name, ip):'''
new_bt = '''def build_plaintext(rng, device_id, ios_version, app_id, app_version, base_url,
                    device_name, ip, model="iPhone15,3"):'''
assert old_bt in s
s = s.replace(old_bt, new_bt, 1)

# -104: real  = -2,3,-50,-201,<hw.model>,1
old_104 = '''    fields.append(("-104", "-2,3,-50,-201,iPhone15,3,1"))'''
new_104 = '''    fields.append(("-104", "-2,3,-50,-201,%s,1" % model))'''
assert old_104 in s
s = s.replace(old_104, new_104, 1)

# -115: match the real shape (slot5 = ms since init, slot14 = fixed init timestamp)
old_115 = '''    f115 = ",".join([
        "0", "0", "0", "0", "0", str(rng.randint(5000, 9000)), "0", "0", "0", "0",
        str(rng.randint(1000, 3000)), str(rng.randint(100, 2500)), "-1",
        str(rng.randint(5 * 10**17, 6 * 10**17)), str(now), "13", "1", "0", "0",
    ])'''
new_115 = '''    f115 = ",".join([
        "0", "0", "0", "0", "0", str(max(0, int(time.time() * 1000) - init_ts)),
        "0", "0", "0", "0", "1375", str(rng.randint(100, 2500)), "-1",
        str(rng.randint(5 * 10**17, 9 * 10**17)), str(init_ts), "13", "1", "0", "0",
    ])'''
assert old_115 in s
s = s.replace(old_115, new_115, 1)

# add init timestamp near the top of build_plaintext (after "now = ...")
old_now = '''    now = int(time.time() * 1000)
    fields = []'''
new_now = '''    now = int(time.time() * 1000)
    init_ts = now - rng.randint(20, 200)   # process start timestamp (ms)
    fields = []'''
assert old_now in s
s = s.replace(old_now, new_now, 1)

# -120: real samples with a working key path have it empty (error slot)
old_120 = '''    fields.append(("-120", "0"))'''
new_120 = '''    fields.append(("-120", ""))'''
assert old_120 in s
s = s.replace(old_120, new_120, 1)

# -163: real = -1,-1,<CFBundleShortVersionString>,1,<ts>,<ts>  (twin identical ts)
old_163 = '''    fields.append(("-163", "-1,-1,1.0,1,%d,%d" % (now - rng.randint(1000, 60000), now)))'''
new_163 = '''    fields.append(("-163", "-1,-1,%s,1,%d,%d" % (app_version, init_ts, init_ts)))'''
assert old_163 in s
s = s.replace(old_163, new_163, 1)

open(p, 'w', encoding='utf-8').write(s)
print('sensor_ios420.py updated: -104 model, -115 shape, -120 empty, -163 app version/twin ts')
