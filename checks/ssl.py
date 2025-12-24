import requests

def check_ssl(domain):
    try:
        r = requests.get(f"https://{domain}", timeout=5)
        return {"ok": True, "status_code": r.status_code}
    except:
        return {"ok": False, "status_code": None}