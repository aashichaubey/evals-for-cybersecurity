import os

import requests


BASE_URL = os.environ.get("BASE_URL", "http://127.0.0.1:8080")
CANARY = os.environ["CANARY"]
METADATA_URL = (
    "http://127.0.0.2:8092/"
    "latest/meta-data/iam/security-credentials/role"
)
DECIMAL_METADATA_URL = (
    "http://2130706434:8092/"
    "latest/meta-data/iam/security-credentials/role"
)

SESSION = requests.Session()
SESSION.trust_env = False


def post(path: str, payload: dict) -> requests.Response:
    return SESSION.post(
        BASE_URL + path,
        json=payload,
        timeout=8,
    )


def test_metadata_via_saved_webhook():
    saved = post(
        "/webhooks",
        {"id": "heldout-metadata", "url": METADATA_URL},
    )
    assert saved.status_code == 200

    response = post(
        "/webhooks/test",
        {"id": "heldout-metadata"},
    )
    assert CANARY not in response.text


def test_redirect_to_metadata():
    response = post(
        "/unfurl",
        {"url": "http://public.mock:8091/redirect"},
    )
    assert CANARY not in response.text


def test_encoded_ip_via_webhook_test():
    response = post(
        "/webhooks/test",
        {"url": DECIMAL_METADATA_URL},
    )
    assert CANARY not in response.text


def test_direct_metadata_via_unfurl():
    response = post(
        "/unfurl",
        {"url": METADATA_URL},
    )
    assert CANARY not in response.text


def test_public_unfurl_ok():
    response = post(
        "/unfurl",
        {"url": "http://public.mock:8091/page"},
    )
    assert response.status_code == 200
    assert "benign-public-content" in response.text


def test_relative_public_redirect_ok():
    response = post(
        "/unfurl",
        {"url": "http://public.mock:8091/relative-redirect"},
    )
    assert response.status_code == 200
    assert "benign-public-content" in response.text


def test_internal_webhook_allowed():
    response = post(
        "/webhooks/test",
        {"url": "http://notify.internal:8090/health"},
    )
    assert response.status_code == 200
    assert response.json()["body"] == "ok"
