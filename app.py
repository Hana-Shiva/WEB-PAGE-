import os
import sqlite3
import secrets

import click
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, g, abort
)
from werkzeug.security import generate_password_hash, check_password_hash

from config import Config

app = Flask(__name__)
app.config.from_object(Config)

if not app.config.get("SECRET_KEY"):
    raise RuntimeError("SECRET_KEY is missing. Check your .env file.")

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


# ---------- DATABASE ----------

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs("database", exist_ok=True)

    db = sqlite3.connect(app.config["DATABASE"])
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)
    db.commit()
    db.close()


# ---------- CSRF PROTECTION ----------

def generate_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    return session["csrf_token"]


def check_csrf_token():
    submitted_token = request.form.get("csrf_token")
    saved_token = session.get("csrf_token")

    if not saved_token or not secrets.compare_digest(
        submitted_token or "", saved_token
    ):
        abort(400, description="Invalid security token.")


# ---------- LOGIN ----------

@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        check_csrf_token()

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            generate_csrf_token()

            return redirect(url_for("welcome"))

        return redirect(url_for("failed"))

    return render_template(
        "login.html",
        csrf_token=generate_csrf_token()
    )


# ---------- WELCOME PAGE ----------

@app.route("/welcome")
def welcome():
    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template(
        "welcome.html",
        username=session["username"],
        csrf_token=generate_csrf_token()
    )


# ---------- FAILED LOGIN PAGE ----------

@app.route("/failed")
def failed():
    return render_template("failed.html")


# ---------- LOGOUT ----------

@app.route("/logout", methods=["POST"])
def logout():
    check_csrf_token()
    session.clear()
    return redirect(url_for("login"))


# ---------- CREATE A USER FROM TERMINAL ----------

@app.cli.command("create-user")
def create_user():
    """Create a login account with a securely hashed password."""

    username = click.prompt("Enter username").strip()

    if not username:
        click.echo("Username cannot be empty.")
        return

    password = click.prompt(
        "Enter password",
        hide_input=True,
        confirmation_prompt=True
    )

    if len(password) < 8:
        click.echo("Password must contain at least 8 characters.")
        return

    db = get_db()

    try:
        db.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, generate_password_hash(password))
        )
        db.commit()
        click.echo("User created successfully!")

    except sqlite3.IntegrityError:
        click.echo("That username already exists.")


# Create the database table when the application starts.
with app.app_context():
    init_db()


if __name__ == "__main__":
    app.run(debug=True)