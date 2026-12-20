import requests

def fetch(url: str):
    # verify comes from configuration, not a literal false in this call.
    return requests.get(url, verify="/etc/ssl/certs/ca-bundle.pem")
