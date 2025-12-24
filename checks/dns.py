import dns.resolver

def check_dns(domain):
    records = []
    try:
        dns.resolver.resolve(domain, "MX")
        records.append("MX")
    except:
        pass
    return {"records_found": records}