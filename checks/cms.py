import requests

def check_cms(domain):
    try:
        html = requests.get(f"https://{domain}", timeout=5).text.lower()
        if "wp-content" in html:
            return {"cms": "WordPress"}
        if "shopify" in html:
            return {"cms": "Shopify"}
        return {"cms": "Unknown"}
    except:
        return {"cms": "Unknown"}