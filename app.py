#!/usr/bin/env python3
"""
Secure Login System  (Flask + bcrypt + TOTP 2FA)
================================================
Demonstrates the core building blocks of secure authentication:

  * Registration & login with bcrypt-hashed passwords (never plaintext)
  * Input validation + SQL-injection protection (parameterised queries)
  * Session management with a logout route
  * CSRF token protection on every form
  * Optional Two-Factor Authentication (TOTP, works with Google Authenticator)

Run:
    pip install -r requirements.txt
    python app.py
    open http://127.0.0.1:5000
"""

import os
import re
import sqlite3
import secrets

import bcrypt
import pyotp
from flask import (Flask, request, session, redirect, url_for,
                   render_template, flash, g, abort)

DB_PATH = "users.db"

app = Flask(__name__)
# In production load this from an environment variable, never hard-code it.
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))

# Harden the session cookie. secure=True also requires HTTPS in production.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,     # JS cannot read the cookie (blocks XSS theft)
    SESSION_COOKIE_SAMESITE="Lax",    # limits cross-site sending (CSRF defence)
    # SESSION_COOKIE_SECURE=True,     # enable when served over HTTPS
)


# ---------------------------------------------------------------------------
# DATABASE  — always parameterised queries, never string formatting
# ---------------------------------------------------------------------------

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT UNIQUE NOT NULL,
            email         TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret   TEXT,
            is_2fa_enabled INTEGER NOT NULL DEFAULT 0
        )
    """)
    db.commit()
    db.close()


# ---------------------------------------------------------------------------
# PASSWORD HASHING  — bcrypt with a per-user salt (auto-generated)
# ---------------------------------------------------------------------------

def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt()).decode()


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode(), hashed.encode())
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# INPUT VALIDATION
# ---------------------------------------------------------------------------

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

def validate_registration(username, email, password):
    errors = []
    if not USERNAME_RE.match(username or ""):
        errors.append("Username must be 3-20 letters, numbers or underscores.")
    if not EMAIL_RE.match(email or ""):
        errors.append("Please enter a valid email address.")
    if len(password or "") < 8:
        errors.append("Password must be at least 8 characters.")
    elif not (re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        errors.append("Password must contain both letters and numbers.")
    return errors


# ---------------------------------------------------------------------------
# CSRF PROTECTION  — a simple per-session token checked on every POST
# ---------------------------------------------------------------------------

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]

app.jinja_env.globals["csrf_token"] = csrf_token   # usable in templates

def check_csrf():
    if request.method == "POST":
        if not secrets.compare_digest(request.form.get("csrf", ""),
                                      session.get("csrf", "")):
            abort(400, "Invalid CSRF token")


# ---------------------------------------------------------------------------
# ROUTES
# ---------------------------------------------------------------------------

@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        errors = validate_registration(username, email, password)
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("register.html", username=username, email=email)

        db = get_db()
        # Parameterised query -> user input can never alter the SQL.
        exists = db.execute(
            "SELECT 1 FROM users WHERE username = ? OR email = ?",
            (username, email)).fetchone()
        if exists:
            flash("That username or email is already registered.", "error")
            return render_template("register.html")

        db.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (username, email, hash_password(password)))
        db.commit()
        flash("Account created. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        # Same generic message whether user missing or password wrong,
        # so attackers can't tell which usernames exist.
        if user is None or not verify_password(password, user["password_hash"]):
            flash("Invalid username or password.", "error")
            return render_template("login.html")

        if user["is_2fa_enabled"]:
            # Hold the id aside; full login only after the 2FA code checks out.
            session["pending_2fa_user"] = user["id"]
            return redirect(url_for("verify_2fa"))

        _login_user(user["id"], user["username"])
        return redirect(url_for("dashboard"))

    return render_template("login.html")


def _login_user(user_id, username):
    session.clear()                       # prevent session fixation
    session["user_id"] = user_id
    session["username"] = username
    csrf_token()                          # issue a fresh CSRF token


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?",
                      (session["user_id"],)).fetchone()
    return render_template("dashboard.html", user=user)


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# TWO-FACTOR AUTHENTICATION (TOTP)
# ---------------------------------------------------------------------------

@app.route("/setup-2fa", methods=["GET", "POST"])
def setup_2fa():
    if "user_id" not in session:
        return redirect(url_for("login"))
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?",
                      (session["user_id"],)).fetchone()

    # Generate (or reuse) a secret and its provisioning URI for the QR code.
    secret = session.get("pending_totp") or pyotp.random_base32()
    session["pending_totp"] = secret
    uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=user["email"], issuer_name="SecureLoginDemo")

    if request.method == "POST":
        check_csrf()
        code = request.form.get("code", "").strip()
        if pyotp.TOTP(secret).verify(code, valid_window=1):
            db.execute(
                "UPDATE users SET totp_secret = ?, is_2fa_enabled = 1 WHERE id = ?",
                (secret, user["id"]))
            db.commit()
            session.pop("pending_totp", None)
            flash("Two-factor authentication is now enabled.", "success")
            return redirect(url_for("dashboard"))
        flash("That code was incorrect. Try again.", "error")

    return render_template("setup_2fa.html", secret=secret, uri=uri)


@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    uid = session.get("pending_2fa_user")
    if not uid:
        return redirect(url_for("login"))
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()

    if request.method == "POST":
        check_csrf()
        code = request.form.get("code", "").strip()
        if pyotp.TOTP(user["totp_secret"]).verify(code, valid_window=1):
            session.pop("pending_2fa_user", None)
            _login_user(user["id"], user["username"])
            return redirect(url_for("dashboard"))
        flash("Invalid authentication code.", "error")

    return render_template("verify_2fa.html")


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
