import json

d = json.load(open(r"D:\fedex\work\akamai\classes.json"))
want = ['CYFBMPJSInterface', 'CYFCPRJSInterface', 'MCUwhgejpKcGklfRFf', 'CYFAPIManager',
        'lcnmvIPbIdXWk', 'CYFManager', 'CYFMonitor', 'CYFSecureSensorData', 'CYFRSACrypt',
        'CYFAdditionalDeviceInfoManager', 'CYFBMPSignalProvider', 'CYFCPRSignalProvider',
        'CYFNetworkHandler', 'CYFDSCNetworkMonitor']
for c in d:
    if c.get('name') in want:
        print('==', c['name'], 'methods:', len(c.get('methods', [])), 'class_methods:', len(c.get('class_methods', [])))
        for m in c.get('methods', []):
            n = m[0]
            if any(k in n for k in ('set:', 'Signal', 'signal', 'JS', 'js', 'Message', 'message',
                                    'getInfo', 'getParams', 'configure', 'initializeDSC', 'fetch',
                                    'handler', 'didReceive', 'trigger', 'snapshot')):
                print('   -', m)
        for m in c.get('class_methods', []):
            print('   +', m)
        print()
