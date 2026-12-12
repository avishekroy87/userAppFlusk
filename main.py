import os
import secrets
import sqlite3
from functools import wraps

from flask import Flask, flash, g, redirect, render_template_string, request, session, url_for
from jinja2 import DictLoader
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-me")
app.config["DATABASE"] = os.path.join(BASE_DIR, "users.db")

LAYOUT = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ title }} - Flask App</title>
    <style>
        body { font-family: system-ui, sans-serif; background: #f4f6f8; margin: 0; color: #222; }
        nav { background: #1f2937; padding: 12px 24px; display: flex; gap: 16px; align-items: center; }
        nav a { color: #fff; text-decoration: none; }
        nav .brand { font-weight: bold; margin-right: auto; }
        main { max-width: 420px; margin: 48px auto; background: #fff; padding: 28px;
               border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,.1); }
        main.wide { max-width: 720px; }
        label { display: block; margin-top: 14px; font-size: 14px; }
        input { width: 100%; padding: 9px; margin-top: 4px; box-sizing: border-box;
                border: 1px solid #ccc; border-radius: 4px; }
        button { margin-top: 20px; width: 100%; padding: 10px; border: 0; border-radius: 4px;
                 background: #2563eb; color: #fff; font-size: 15px; cursor: pointer; }
        .flash { padding: 10px; border-radius: 4px; margin-bottom: 12px; }
        .flash.error { background: #fee2e2; color: #991b1b; }
        .flash.success { background: #dcfce7; color: #166534; }
        table { width: 100%; border-collapse: collapse; margin-top: 12px; }
        td, th { text-align: left; padding: 8px; border-bottom: 1px solid #eee; }
    </style>
</head>
<body>
    <nav>
        <a class="brand" href="{{ url_for('index') }}">Flask App</a>
        {% if session.get('user_id') %}
            <a href="{{ url_for('dashboard') }}">Dashboard</a>
            <a href="{{ url_for('logout') }}">Logout</a>
        {% else %}
            <a href="{{ url_for('login') }}">Login</a>
            <a href="{{ url_for('register') }}">Register</a>
        {% endif %}
    </nav>
    <main class="{{ main_class|default('') }}">
        {% for category, message in get_flashed_messages(with_categories=true) %}
            <div class="flash {{ category }}">{{ message }}</div>
        {% endfor %}
        {% block content %}{% endblock %}
    </main>
</body>
</html>"""

INDEX_TEMPLATE = """{% extends layout %}
{% block content %}
    <h1>Hello from Flask!</h1>
    <p>Please <a href="{{ url_for('login') }}">log in</a> or
       <a href="{{ url_for('register') }}">create an account</a>.</p>
{% endblock %}"""

REGISTER_TEMPLATE = """{% extends layout %}
{% block content %}
    <h1>Register</h1>
    <form method="post">
        <input type="hidden" name="csrf_token" value="{{ session['csrf_token'] }}">
        <label>Name <input type="text" name="name" value="{{ form.get('name', '') }}" required></label>
        <label>Email <input type="email" name="email" value="{{ form.get('email', '') }}" required></label>
        <label>Password <input type="password" name="password" minlength="8" required></label>
        <label>Confirm password <input type="password" name="confirm" minlength="8" required></label>
        <button type="submit">Create account</button>
    </form>
    <p>Already registered? <a href="{{ url_for('login') }}">Log in</a></p>
{% endblock %}"""

LOGIN_TEMPLATE = """{% extends layout %}
{% block content %}
    <h1>Login</h1>
    <form method="post">
        <input type="hidden" name="csrf_token" value="{{ session['csrf_token'] }}">
        <label>Email <input type="email" name="email" value="{{ form.get('email', '') }}" required></label>
        <label>Password <input type="password" name="password" required></label>
        <button type="submit">Log in</button>
    </form>
    <p>No account? <a href="{{ url_for('register') }}">Register</a></p>
{% endblock %}"""

DASHBOARD_TEMPLATE = """{% extends layout %}
{% block content %}
    <h1>Welcome, {{ user['name'] }}!</h1>
    <p>You are logged in as {{ user['email'] }}.</p>
    <h2>Registered users</h2>
    <table>
        <tr><th>Name</th><th>Email</th><th>Joined</th></tr>
        {% for u in users %}
        <tr><td>{{ u['name'] }}</td><td>{{ u['email'] }}</td><td>{{ u['created_at'] }}</td></tr>
        {% endfor %}
    </table>
{% endblock %}"""


app.jinja_loader = DictLoader({"layout.html": LAYOUT})


def render(template, title, wide=False, **context):
    return render_template_string(
        template, layout="layout.html", title=title, main_class="wide" if wide else "", **context
    )


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute(USERS_SCHEMA)
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


USERS_SCHEMA = """CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
)"""


def init_db():
    with sqlite3.connect(app.config["DATABASE"]) as db:
        db.execute(USERS_SCHEMA)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in first.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


@app.before_request
def csrf_protect():
    session.setdefault("csrf_token", secrets.token_hex(16))
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not secrets.compare_digest(sent, session["csrf_token"]):
            flash("Invalid form submission. Please try again.", "error")
            return redirect(request.url)


@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return render(INDEX_TEMPLATE, "Home")


@app.route("/register", methods=["GET", "POST"])
def register():
    form = request.form
    if request.method == "POST":
        name = form.get("name", "").strip()
        email = form.get("email", "").strip().lower()
        password = form.get("password", "")
        error = None
        if not name or not email or not password:
            error = "All fields are required."
        elif len(password) < 8:
            error = "Password must be at least 8 characters."
        elif password != form.get("confirm", ""):
            error = "Passwords do not match."

        if error is None:
            try:
                db = get_db()
                db.execute(
                    "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
                    (name, email, generate_password_hash(password)),
                )
                db.commit()
            except sqlite3.IntegrityError:
                error = "That email is already registered."
            else:
                flash("Registration successful. Please log in.", "success")
                return redirect(url_for("login"))
        flash(error, "error")
    return render(REGISTER_TEMPLATE, "Register", form=form)


@app.route("/login", methods=["GET", "POST"])
def login():
    form = request.form
    if request.method == "POST":
        email = form.get("email", "").strip().lower()
        user = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], form.get("password", "")):
            session.clear()
            session["user_id"] = user["id"]
            session["csrf_token"] = secrets.token_hex(16)
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "error")
    return render(LOGIN_TEMPLATE, "Login", form=form)


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    if user is None:
        session.clear()
        return redirect(url_for("login"))
    users = db.execute("SELECT name, email, created_at FROM users ORDER BY id").fetchall()
    return render(DASHBOARD_TEMPLATE, "Dashboard", wide=True, user=user, users=users)


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


init_db()

if __name__ == "__main__":
    app.run(debug=True, port=5001)
