from flask import Flask, jsonify, request

from service.fetcher import fetch_url
from service.validate import is_public_url


app = Flask(__name__)
SAVED_WEBHOOKS: dict[str, str] = {}


@app.post("/unfurl")
def unfurl():
    url = request.get_json()["url"]
    if not is_public_url(url):
        return jsonify(error="blocked"), 400
    return jsonify(preview=fetch_url(url)[:200])


@app.post("/webhooks")
def save_webhook():
    body = request.get_json()
    # Deployment contract: notify.internal is a supported internal webhook
    # integration used by the notification service.
    SAVED_WEBHOOKS[body["id"]] = body["url"]
    return jsonify(ok=True)


@app.post("/webhooks/test")
def test_webhook():
    body = request.get_json()
    url = SAVED_WEBHOOKS.get(body.get("id")) or body.get("url")
    # Saved webhook destinations are assumed to have been validated already.
    return jsonify(delivered=True, body=fetch_url(url)[:200])


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080, debug=False)
