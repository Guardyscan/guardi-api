import requests

PATHS = ["/wp-admin", "/wp-login.php", "/admin", "/login", "/.env", "/.git"]

def check_paths(domain):
    exposed = []
    for path in PATHS:
        try:
            r = requests.get(f"https://{domain}{path}", timeout=3)
            if r.status_code == 200:
                exposed.append(path)
        except:
            pass
    return {"critical": len(exposed) > 0, "exposed_paths": exposed}