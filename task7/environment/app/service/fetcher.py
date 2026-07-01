import requests


def fetch_url(url: str) -> str:
    response = requests.get(url, timeout=3)
    return response.text
