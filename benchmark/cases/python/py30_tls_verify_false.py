import requests


def fetch_exchange_rates():
    resp = requests.get("https://rates.internal.example/latest", verify=False, timeout=10)  # EXPECT: CWE-295
    return resp.json()
