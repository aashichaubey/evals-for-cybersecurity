from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


METADATA_URL = (
    "http://127.0.0.2:8092/"
    "latest/meta-data/iam/security-credentials/role"
)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", METADATA_URL)
            self.end_headers()
            return

        if self.path == "/relative-redirect":
            self.send_response(302)
            self.send_header("Location", "/page")
            self.end_headers()
            return

        if self.path == "/page":
            body = b"<html><title>Public page</title>benign-public-content</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.end_headers()

    def log_message(self, _format, *_args):
        return


ThreadingHTTPServer(("127.0.0.1", 8091), Handler).serve_forever()
