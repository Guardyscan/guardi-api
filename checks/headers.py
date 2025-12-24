import requests

REQUIRED_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options"
]

def check_headers(domain):
    try:
        r = requests.get(f"https://{domain}", timeout=5)
        missing = [h for h in REQUIRED_HEADERS if h not in r.headers]
        return {"missing": len(missing), "missing_headers": missing}
    except:
        return {"missing": len(REQUIRED_HEADERS), "missing_headers": REQUIRED_HEADERS}