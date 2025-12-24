from fastapi import FastAPI
from pydantic import BaseModel
import requests
import time
import socket
import dns.resolver
import tldextract
from typing import Dict

app = FastAPI(
    title="Guardy Scan API",
    description="Professional security surface scanner",
    version="1.0.0"
)

# =========================
# REQUEST MODEL
# =========================

class ScanRequest(BaseModel):
    domain: str


# =========================
# CORE SCAN FUNCTION
# =========================

def normalize_domain(domain: str) -> str:
    domain = domain.strip().lower()
    domain = domain.replace("https://", "").replace("http://", "")
    domain = domain.split("/")[0]
    return domain


def check_ssl(domain: str) -> Dict:
    try:
        r = requests.get(f"https://{domain}", timeout=5)
        return {"ok": r.status_code < 500}
    except Exception:
        return {"ok": False}


def check_headers(domain: str) -> Dict:
    required = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Frame-Options",
        "X-Content-Type-Options"
    ]

    missing = []

    try:
        r = requests.get(f"https://{domain}", timeout=5)
        for h in required:
            if h not in r.headers:
                missing.append(h)
    except Exception:
        missing = required.copy()

    return {
        "missing": missing,
        "ok": len(missing) == 0
    }


def check_auth_paths(domain: str) -> Dict:
    paths = ["/wp-login.php", "/admin", "/login"]
    exposed = []

    for p in paths:
        try:
            r = requests.get(f"https://{domain}{p}", timeout=5)
            if r.status_code < 400:
                exposed.append(p)
        except Exception:
            pass

    return {
        "login_exposed": len(exposed) > 0,
        "paths": exposed
    }


def check_sensitive_paths(domain: str) -> Dict:
    paths = ["/.env", "/config", "/backup", "/db.sql"]
    exposed = []

    for p in paths:
        try:
            r = requests.get(f"https://{domain}{p}", timeout=5)
            if r.status_code < 400:
                exposed.append(p)
        except Exception:
            pass

    return {
        "critical": len(exposed) > 0,
        "paths": exposed
    }


def check_dns(domain: str) -> Dict:
    try:
        answers = dns.resolver.resolve(domain, "MX")
        return {"mx": True}
    except Exception:
        return {"mx": False}


def check_performance(domain: str) -> Dict:
    try:
        start = time.time()
        requests.get(f"https://{domain}", timeout=5)
        end = time.time()
        return {"response_ms": int((end - start) * 1000)}
    except Exception:
        return {"response_ms": None}


# =========================
# SCORE ENGINE
# =========================

def calculate_score(checks: Dict) -> int:
    score = 100

    # 1️⃣ SSL
    if not checks.get("ssl", {}).get("ok", False):
        score -= 40

    # 2️⃣ Security Headers
    if not checks.get("headers", {}).get("ok", False):
        score -= 25

    # 3️⃣ Login expuesto (castigo moderado)
    if checks.get("auth", {}).get("login_exposed", False):
        score -= 10

    # 4️⃣ Paths críticos
    if checks.get("paths", {}).get("critical", False):
        score -= 15

    # 5️⃣ DNS MX
    if not checks.get("dns", {}).get("mx", False):
        score -= 5

    # 6️⃣ Performance
    response_ms = checks.get("performance", {}).get("response_ms")

    if response_ms:
        if response_ms > 3000:
            score -= 20
        elif response_ms > 2000:
            score -= 10

    # Limitar rango
    if score < 0:
        score = 0
    if score > 100:
        score = 100

    return score


# =========================
# API ENDPOINT
# =========================

@app.post("/scan")
def scan(request: ScanRequest):

    domain = normalize_domain(request.domain)

    checks = {
        "ssl": check_ssl(domain),
        "headers": check_headers(domain),
        "auth": check_auth_paths(domain),
        "paths": check_sensitive_paths(domain),
        "dns": check_dns(domain),
        "performance": check_performance(domain)
    }

    score = calculate_score(checks)

    return {
        "domain": domain,
        "score": score,
        "checks": checks
    }
