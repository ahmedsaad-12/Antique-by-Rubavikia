import os
import re
import hmac
import secrets
import sqlite3
import time
from collections import defaultdict
from datetime import timedelta
from functools import wraps

from flask import (
    Flask, g, request, redirect, session, url_for, abort, render_template,
)

# ---------- إعدادات ----------
SECRET_KEY = os.getenv("SECRET_KEY")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")
DB_PATH = os.getenv("DB_PATH", "antiques.db")

if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY environment variable must be set")
if not ADMIN_PASSWORD or len(ADMIN_PASSWORD) < 12:
    raise RuntimeError("ADMIN_PASSWORD must be set and at least 12 chars")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("HTTPS", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=64 * 1024,
)

MAX_FIELD = 2000


# ---------- قاعدة البيانات ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
    return g.db


@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                price TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS knowledge (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                content TEXT NOT NULL
            )
        """)
        conn.commit()
    finally:
        conn.close()


# ---------- CSRF ----------
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


def csrf_protect(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if request.method == "POST":
            sent = request.form.get("_csrf", "")
            expected = session.get("_csrf", "")
            if not expected or not hmac.compare_digest(sent, expected):
                abort(400, "CSRF validation failed")
        return view(*a, **kw)
    return wrapped


app.jinja_env.globals["csrf_token"] = csrf_token


# ---------- المصادقة ----------
def admin_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if not session.get("admin"):
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapped


# ---------- تحديد معدل الدخول ----------
_attempts = defaultdict(list)
LOGIN_WINDOW = 300
LOGIN_MAX = 10


def too_many_attempts(ip: str) -> bool:
    now = time.time()
    _attempts[ip] = [t for t in _attempts[ip] if now - t < LOGIN_WINDOW]
    return len(_attempts[ip]) >= LOGIN_MAX


def record_attempt(ip: str):
    _attempts[ip].append(time.time())


# ---------- الوكيل ----------
STOP = {"في", "من", "على", "عن", "هل", "ما", "هو", "هي",
        "كم", "سعر", "ال", "و", "او", "ثم", "الى", "الي"}


def normalize(text: str):
    text = text.lower()
    text = text.translate(str.maketrans({
        "أ": "ا", "إ": "ا", "آ": "ا", "ة": "ه", "ى": "ي",
    }))
    return set(re.findall(r"[\w]+", text, flags=re.UNICODE))


def tokens(text: str):
    return normalize(text) - STOP


def answer_customer(question: str) -> str:
    q = tokens(question)
    if not q:
        return "اكتب سؤالًا أوضح من فضلك."

    conn = get_db()
    candidates = []

    for row in conn.execute("SELECT name, description, price FROM products"):
        score = len(q & tokens(f"{row['name']} {row['description']}"))
        if score:
            candidates.append((
                score,
                f"القطعة: {row['name']}\n"
                f"الوصف: {row['description']}\n"
                f"السعر: {row['price']}",
            ))

    for row in conn.execute("SELECT title, content FROM knowledge"):
        score = len(q & tokens(f"{row['title']} {row['content']}"))
        if score:
            candidates.append((score, f"{row['title']}\n{row['content']}"))

    if not candidates:
        return "لم أجد هذه المعلومة في بيانات المتجر بعد. يُرجى التواصل مع المدير للتأكد."

    candidates.sort(key=lambda x: x[0], reverse=True)
    best = candidates[0][0]
    top = [c for c in candidates if c[0] == best]

    if len(top) == 1:
        return top[0][1]
    return "وجدت أكثر من احتمال:\n\n" + "\n\n---\n\n".join(c[1] for c in top[:3])


# ---------- المسارات ----------
@app.get("/")
def home():
    conn = get_db()
    products = conn.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
    return render_template("home.html", products=products, answer="", question="")


@app.post("/ask")
@csrf_protect
def ask():
    question = (request.form.get("question") or "").strip()[:MAX_FIELD]
    answer = answer_customer(question) if question else ""
    conn = get_db()
    products = conn.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
    return render_template("home.html", products=products, answer=answer, question=question)


@app.route("/admin/login", methods=["GET", "POST"])
@csrf_protect
def login():
    error = ""
    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        if too_many_attempts(ip):
            return "محاولات كثيرة، حاول لاحقًا", 429

        password = (request.form.get("password") or "")[:256]
        if hmac.compare_digest(password, ADMIN_PASSWORD):
            session.clear()
            session["admin"] = True
            session["_csrf"] = secrets.token_urlsafe(32)
            session.permanent = True
            return redirect(url_for("admin"))

        record_attempt(ip)
        error = "كلمة المرور غير صحيحة"

    return render_template("login.html", error=error)


@app.post("/admin/logout")
@csrf_protect
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/admin", methods=["GET", "POST"])
@admin_required
@csrf_protect
def admin():
    message = ""
    conn = get_db()

    if request.method == "POST":
        action = request.form.get("action")

        if action == "product":
            name = (request.form.get("name") or "").strip()[:200]
            description = (request.form.get("description") or "").strip()[:MAX_FIELD]
            price = (request.form.get("price") or "").strip()[:100]
            if name and description and price:
                conn.execute(
                    "INSERT INTO products (name, description, price) VALUES (?, ?, ?)",
                    (name, description, price),
                )
                conn.commit()
                message = "تمت إضافة القطعة."
            else:
                message = "يرجى تعبئة جميع حقول القطعة."

        elif action == "knowledge":
            title = (request.form.get("title") or "").strip()[:200]
            content = (request.form.get("content") or "").strip()[:MAX_FIELD]
            if title and content:
                conn.execute(
                    "INSERT INTO knowledge (title, content) VALUES (?, ?)",
                    (title, content),
                )
                conn.commit()
                message = "تمت إضافة المعلومة إلى قاعدة معرفة الوكيل."
            else:
                message = "يرجى تعبئة عنوان المعلومة ومحتواها."

    products = conn.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
    notes = conn.execute("SELECT * FROM knowledge ORDER BY id DESC").fetchall()
    return render_template("admin.html", products=products, notes=notes, message=message)


init_db()

if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")