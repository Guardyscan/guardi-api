from checks.ssl import check_ssl
from checks.headers import check_headers
from checks.paths import check_paths
from checks.cms import check_cms
from checks.outdated import check_outdated
from checks.malware import check_malware
from checks.forms import check_forms
from checks.auth import check_auth
from checks.dns import check_dns
from checks.performance import check_performance

def run_scan(domain: str):
    checks = {
        "ssl": check_ssl(domain),
        "headers": check_headers(domain),
        "paths": check_paths(domain),
        "cms": check_cms(domain),
        "outdated": check_outdated(domain),
        "malware": check_malware(domain),
        "forms": check_forms(domain),
        "auth": check_auth(domain),
        "dns": check_dns(domain),
        "performance": check_performance(domain)
    }

    score = calculate_score(checks)

    return {
        "domain": domain,
        "score": score,
        "checks": checks
    }

def calculate_score(checks):
    score = 100
    if not checks["ssl"]["ok"]:
        score -= 20
    if checks["headers"]["missing"] > 2:
        score -= 15
    if checks["paths"]["critical"]:
        score -= 20
    if checks["malware"]["blacklisted"]:
        score -= 25
    if checks["performance"]["response_time_ms"] > 2000:
        score -= 10
    return max(score, 0)