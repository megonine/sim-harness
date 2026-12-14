import os, sys, json, time

from curl_cffi import requests as creq

LOGIN = "https://api.fedex.com/user/v2/login"
BODY = json.dumps({"LogInRequest": {"userName": "probe@example.com",
                                    "password": "00000000000000000000000000000000",
                                    "processingParameters": {"anonymousTransaction": True, "returnDetailedErrors": False,
                                                             "returnLocalizedDateTime": False}}})


def headers(ua, sensor=None):
    h = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-clientid": "l7xx561c95cfb8cf4a7891d8bcb947f4c34e",
        "X-clientversion": "7.33.1",
        "X-locale": "en_US",
        "User-Agent": ua,
    }
    if sensor:
        h["X-acf-sensor-data"] = sensor
    return h


def show(tag, r):
    h = {k.lower(): v for k, v in r.headers.items()}
    inter = {k: h[k] for k in ("server", "akamai-grn", "set-cookie", "content-type") if k in h}
    print("--- %-40s HTTP %-3d len=%d" % (tag, r.status_code, len(r.text)))
    print("      headers:", {k: (v[:80] if isinstance(v, str) else v) for k, v in inter.items()})
    print("      body:", r.text[:240].replace("\n", " "))


def main():
    path = sys.argv[1]
    proxy = None
    if "--proxy" in sys.argv:
        proxy = os.environ.get("HARNESS_PROXY", "").strip()
        if not proxy:
            raise SystemExit("--proxy requires a non-empty HARNESS_PROXY environment variable")
    with open(path) as source:
        sensor = source.read().strip()
    kw = dict(impersonate="safari_ios", timeout=45)
    if proxy:
        kw["proxies"] = {"http": proxy, "https": proxy}
    s = creq.Session(**kw)

    UAS = ["FedEx-MobileApp/7.33.1 (iPhone; iOS 26.2)",
           "FedEx-MobileApp/7.33.1 (iPhone; iOS 18.0)"]
    for ua in UAS:
        print("=== UA:", ua)
        r = s.get(LOGIN, headers=headers(ua))
        show("GET (no sensor)", r)
        print("      cookies:", list(s.cookies.get_dict().keys()))
        r = s.post(LOGIN, headers=headers(ua, sensor), data=BODY)
        show("POST (sensor)", r)
        abck = s.cookies.get("_abck")
        if abck:
            print("      _abck:", abck[:120])
        time.sleep(1.5)


if __name__ == "__main__":
    main()
