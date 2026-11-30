#!/usr/bin/env python3
"""Public HTTPS bootstrap relay exposing only the encrypted Tailscale state API."""
import argparse
import logging
import os
import re

import requests
from flask import Flask, Response, abort, request

UPSTREAM = os.environ.get("UMN_BOOTSTRAP_UPSTREAM", "http://127.0.0.1:8787").rstrip("/")
MAX_BODY = 12 * 1024 * 1024
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_BODY
logging.getLogger("werkzeug").disabled = True


@app.get("/health")
def health():
    return Response("UMN secure bootstrap relay ready\n", status=200, content_type="text/plain")


@app.route("/get/tailscale-state/<instance_id>/restore", methods=["GET"])
@app.route("/get/tailscale-state/<instance_id>", methods=["GET"])
def deny_browser_state_access(instance_id):
    abort(403)


@app.route("/get/tailscale-state/<instance_id>/restore", methods=["POST"])
@app.route("/get/tailscale-state/<instance_id>", methods=["PUT"])
def relay_state(instance_id):
    if not re.fullmatch(r"umn-[0-9]{5,20}", instance_id):
        abort(404)
    authorization = request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer ") or len(authorization) > 21000:
        abort(403)
    body = request.get_data(cache=False)
    if not body or len(body) > MAX_BODY:
        abort(413)
    try:
        upstream = requests.request(
            request.method,
            f"{UPSTREAM}{request.path}",
            data=body,
            headers={
                "Authorization": authorization,
                "Content-Type": request.headers.get("Content-Type", "application/json"),
                "Accept": "application/json",
            },
            timeout=90,
            allow_redirects=False,
        )
    except requests.RequestException:
        return Response('{"ok":false,"error":"bootstrap_upstream_unavailable"}',
                        status=503, content_type="application/json")
    response = Response(
        upstream.content,
        status=upstream.status_code,
        content_type=upstream.headers.get("Content-Type", "application/json"),
    )
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.errorhandler(404)
def hidden_route(_error):
    return Response("Not Found\n", status=404, content_type="text/plain")


@app.errorhandler(403)
def denied(_error):
    return Response("Forbidden\n", status=403, content_type="text/plain")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8789)
    args = parser.parse_args()
    app.run(host=args.host, port=args.port, threaded=True)


if __name__ == "__main__":
    main()
