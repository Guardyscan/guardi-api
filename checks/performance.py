import requests
import time

def check_performance(domain):
    try:
        start = time.time()
        requests.get(f"https://{domain}", timeout=5)
        elapsed = int((time.time() - start) * 1000)
        return {"response_time_ms": elapsed}
    except:
        return {"response_time_ms": 9999}