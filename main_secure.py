from __future__ import annotations

import os
import secrets
from datetime import date
from urllib.parse import urljoin, urlparse

from flask import Flask, abort, redirect, render_template, request, session, url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

import user_management_secure as dbHandler

# Create the Flask app. Configure a private, stable SECRET_KEY in the environment
# for deployment; the generated fallback is only useful for local development.
app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_urlsafe(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=1800,
    MAX_CONTENT_LENGTH=16 * 1024,
)
# Validate a CSRF token on state-changing form requests. Each POST form in the
# templates must include Flask-WTF's hidden_tag() to send that token.
CSRFProtect(app)
# Trust forwarded request details only when a trusted reverse proxy is configured.
if os.environ.get("TRUST_PROXY") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)


def _safe_local_target(target: str) -> bool:
    # Reject external and protocol-relative destinations to prevent open redirects.
    if not target or "\\" in target or target.startswith("//"):
        return False
    parsed = urlparse(urljoin(request.host_url, target))
    return parsed.scheme in {"http", "https"} and parsed.netloc == request.host


@app.after_request
def add_security_headers(response):
    # Restrict browser behavior and make common content injection attacks harder.
    # Adjust CSP if the templates intentionally load resources from other origins.
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests",
    )
    return response


@app.route("/success.html", methods=["GET", "POST"])
def success():
    # Feedback is only available to authenticated users.
    if not session.get("username"):
        return redirect(url_for("home"))
    if request.method == "POST":
        # Bound feedback length before storing it; CSRFProtect checks the form token.
        feedback = request.form.get("feedback", "").strip()
        if not feedback or len(feedback) > 2000:
            abort(400)
        dbHandler.insertFeedback(feedback)
    return render_template("success.html", state=True, value=session["username"])


@app.route("/signup.html", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def signup():
    if request.method == "POST":
        # Read fields defensively and validate size/format before database writes.
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        dob = request.form.get("dob", "")
        if not (4 <= len(username) <= 64 and 8 <= len(password) <= 64):
            abort(400)
        try:
            date.fromisoformat(dob)
        except (TypeError, ValueError):
            abort(400)
        try:
            # insertUser hashes the password and uses parameterized SQL.
            dbHandler.insertUser(username, password, dob)
        except dbHandler.DuplicateUserError:
            return render_template("signup.html", error="Unable to create account with those details"), 409
        return redirect(url_for("home"))
    return render_template("signup.html")


@app.route("/index.html", methods=["GET", "POST"])
@app.route("/", methods=["GET", "POST"])
def home():
    target = request.args.get("url")
    if request.method == "GET" and target:
        if not _safe_local_target(target):
            abort(400)
        return redirect(target, code=302)
    if request.method == "POST":
        # Keep login inputs bounded and use one generic failure message.
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if len(username) > 64 or len(password) > 128:
            abort(400)
        if dbHandler.retrieveUsers(username, password):
            # Rotate the session contents on login to reduce session fixation risk.
            session.clear()
            session["username"] = username
            session.permanent = True
            return redirect(url_for("success"))
        return render_template("index.html", msg="Invalid username or password"), 401
    return render_template("index.html", msg=request.args.get("msg", ""))


@app.route("/logout", methods=["POST"])
def logout():
    # Clear the login session; this endpoint is POST-only and CSRF protected.
    session.clear()
    return redirect(url_for("home"))


if __name__ == "__main__":
    # Flask's built-in server is for local development, not production hosting.
    app.run(debug=False, host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")))
