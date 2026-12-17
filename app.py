import os
import re
import json
import hmac
import secrets
import sqlite3
import time
from collections import defaultdict
from datetime import timedelta
from functools import wraps
from flask import Flask, g, request, redirect, session, url_for, abort, render_template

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
    MAX_CONTENT_LENGTH=40 * 1024 * 1024,
)

MAX_FIELD = 2000
UPLOAD_FOLDER = os.path.join(app.root_path, "static", "uploads")
ALLOWED_EXT = {"png", "jpg", "jpeg", "webp"}
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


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
                price TEXT NOT NULL,
                image TEXT NOT NULL DEFAULT '',
                images TEXT NOT NULL DEFAULT '[]',
                ownership TEXT NOT NULL DEFAULT 'store',
                cost_price REAL NOT NULL DEFAULT 0,
                seller_name TEXT NOT NULL DEFAULT '',
                seller_phone TEXT NOT NULL DEFAULT '',
                seller_payout REAL NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'available'
            )
        """)
        cols = [r[1] for r in conn.execute("PRAGMA table_info(products)")]
        additions = {
            "image": "TEXT NOT NULL DEFAULT ''",
            "images": "TEXT NOT NULL DEFAULT '[]'",
            "ownership": "TEXT NOT NULL DEFAULT 'store'",
            "cost_price": "REAL NOT NULL DEFAULT 0",
            "seller_name": "TEXT NOT NULL DEFAULT ''",
            "seller_phone": "TEXT NOT NULL DEFAULT ''",
            "seller_payout": "REAL NOT NULL DEFAULT 0",
            "status": "TEXT NOT NULL DEFAULT 'available'",
        }
        for col, definition in additions.items():
            if col not in cols:
                conn.execute(f"ALTER TABLE products ADD COLUMN {col} {definition}")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS knowledge (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                content TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                product_id INTEGER NOT NULL,
                buyer_name TEXT NOT NULL,
                buyer_phone TEXT NOT NULL,
                buyer_note TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.commit()
    finally:
        conn.close()


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXT


def delete_image_file(filename):
    if not filename:
        return
    safe = os.path.basename(filename)
    path = os.path.join(UPLOAD_FOLDER, safe)
    try:
        if os.path.isfile(path):
            os.remove(path)
    except OSError:
        pass


def save_product_image(file_storage):
    if not file_storage or not file_storage.filename:
        return ""
    if not allowed_file(file_storage.filename):
        return None
    ext = file_storage.filename.rsplit(".", 1)[1].lower()
    filename = f"{secrets.token_hex(12)}.{ext}"
    filepath = os.path.join(UPLOAD_FOLDER, filename)
    file_storage.save(filepath)
    try:
        from PIL import Image
        with Image.open(filepath) as img:
            if img.mode not in ("RGB", "RGBA"):
                img = img.convert("RGB")
            img.thumbnail((1000, 1000))
            if ext in ("jpg", "jpeg", "webp"):
                if img.mode == "RGBA":
                    img = img.convert("RGB")
                img.save(filepath, quality=80, optimize=True)
            else:
                img.save(filepath, optimize=True)
    except Exception:
        pass
    return filename


def parse_images(row):
    try:
        imgs = json.loads(row["images"] or "[]")
    except Exception:
        imgs = []
    if not isinstance(imgs, list):
        imgs = []
    if not imgs and row["image"]:
        imgs = [row["image"]]
    return imgs


def parse_number(text):
    if not text:
        return 0.0
    nums = re.findall(r"\d+(?:\.\d+)?", str(text).replace(",", ""))
    return float(nums[0]) if nums else 0.0


def prepare_products(rows):
    result = []
    for row in rows:
        item = dict(row)
        item["img_list"] = parse_images(row)
        result.append(item)
    return result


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


def admin_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if not session.get("admin"):
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapped


_attempts = defaultdict(list)
LOGIN_WINDOW = 300
LOGIN_MAX = 10


def too_many_attempts(ip):
    now = time.time()
    _attempts[ip] = [t for t in _attempts[ip] if now - t < LOGIN_WINDOW]
    return len(_attempts[ip]) >= LOGIN_MAX


def record_attempt(ip):
    _attempts[ip].append(time.time())


STOP = {"في", "من", "على", "عن", "هل", "ما", "هو", "هي", "كم", "سعر", "ال", "و", "او", "ثم", "الى", "الي"}


def normalize(text):
    text = text.lower()
    text = text.translate(str.maketrans({"أ": "ا", "إ": "ا", "آ": "ا", "ة": "ه", "ى": "ي"}))
    return set(re.findall(r"[\w]+", text, flags=re.UNICODE))


def tokens(text):
    return normalize(text) - STOP


def answer_customer(question):
    q = tokens(question)
    if not q:
        return "اكتب سؤالًا أوضح من فضلك."
    conn = get_db()
    candidates = []
    for row in conn.execute("SELECT name, description, price, status FROM products"):
        score = len(q & tokens(f"{row['name']} {row['description']}"))
        if score:
            status_ar = {"available": "متاحة للطلب", "reserved": "محجوزة حالياً", "sold": "تم بيعها"}.get(row["status"], row["status"])
            candidates.append((
                score,
                f"القطعة: {row['name']}\nالوصف: {row['description']}\nالسعر: {row['price']}\nالحالة: {status_ar}\nللشراء أو الحجز يرجى استخدام زر «احجز / اطلب القطعة» داخل المتجر."
            ))
    for row in conn.execute("SELECT title, content FROM knowledge"):
        score = len(q & tokens(f"{row['title']} {row['content']}"))
        if score:
            candidates.append((score, f"{row['title']}\n{row['content']}"))
    if not candidates:
        return "لم أجد هذه المعلومة في بيانات المتجر بعد. الشراء والتعامل يتم حصريًا من خلال المتجر."
    candidates.sort(key=lambda x: x[0], reverse=True)
    best = candidates[0][0]
    top = [c for c in candidates if c[0] == best]
    if len(top) == 1:
        return top[0][1]
    return "وجدت أكثر من احتمال:\n\n" + "\n\n---\n\n".join(c[1] for c in top[:3])


@app.get("/")
def home():
    conn = get_db()
    rows = conn.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
    return render_template("home.html", products=prepare_products(rows), answer="", question="", msg="")


@app.post("/ask")
@csrf_protect
def ask():
    question = (request.form.get("question") or "").strip()[:MAX_FIELD]
    answer = answer_customer(question) if question else ""
    conn = get_db()
    rows = conn.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
    return render_template("home.html", products=prepare_products(rows), answer=answer, question=question, msg="")


@app.post("/order/<int:product_id>")
@csrf_protect
def place_order(product_id):
    conn = get_db()
    product = conn.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if not product:
        abort(404)
    if product["status"] != "available":
        return redirect(url_for("home"))
    buyer_name = (request.form.get("buyer_name") or "").strip()[:150]
    buyer_phone = (request.form.get("buyer_phone") or "").strip()[:50]
    buyer_note = (request.form.get("buyer_note") or "").strip()[:500]
    if buyer_name and buyer_phone:
        conn.execute(
            "INSERT INTO orders (product_id, buyer_name, buyer_phone, buyer_note) VALUES (?, ?, ?, ?)",
            (product_id, buyer_name, buyer_phone, buyer_note),
        )
        conn.execute("UPDATE products SET status = 'reserved' WHERE id = ?", (product_id,))
        conn.commit()
    rows = conn.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
    return render_template(
        "home.html",
        products=prepare_products(rows),
        answer="",
        question="",
        msg="تم إرسال طلب الحجز بنجاح. سيتواصل معك المتجر قريبًا لتأكيد التفاصيل."
    )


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
            ownership = request.form.get("ownership", "store")
            cost_price = request.form.get("cost_price", type=float) or 0.0
            seller_name = (request.form.get("seller_name") or "").strip()[:150]
            seller_phone = (request.form.get("seller_phone") or "").strip()[:50]
            seller_payout = request.form.get("seller_payout", type=float) or 0.0
            if name and description and price:
                files = [f for f in request.files.getlist("images") if f and f.filename]
                saved_files, invalid = [], False
                for f in files:
                    saved = save_product_image(f)
                    if saved is None:
                        invalid = True
                        break
                    if saved:
                        saved_files.append(saved)
                if invalid:
                    for fn in saved_files:
                        delete_image_file(fn)
                    message = "إحدى الصور بصيغة غير مدعومة."
                else:
                    cover = saved_files[0] if saved_files else ""
                    conn.execute(
                        "INSERT INTO products (name, description, price, image, images, ownership, cost_price, seller_name, seller_phone, seller_payout) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (name, description, price, cover, json.dumps(saved_files, ensure_ascii=False), ownership, cost_price, seller_name, seller_phone, seller_payout),
                    )
                    conn.commit()
                    message = "تمت إضافة القطعة بنجاح."
            else:
                message = "يرجى تعبئة الحقول الأساسية."

        elif action == "edit_product":
            pid = request.form.get("product_id", type=int)
            row = conn.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
            if not row:
                message = "القطعة غير موجودة."
            else:
                name = (request.form.get("name") or "").strip()[:200]
                description = (request.form.get("description") or "").strip()[:MAX_FIELD]
                price = (request.form.get("price") or "").strip()[:100]
                ownership = request.form.get("ownership", row["ownership"])
                cost_price = request.form.get("cost_price", type=float) or 0.0
                seller_name = (request.form.get("seller_name") or "").strip()[:150]
                seller_phone = (request.form.get("seller_phone") or "").strip()[:50]
                seller_payout = request.form.get("seller_payout", type=float) or 0.0
                current_images = parse_images(row)
                remove_set = set(request.form.getlist("remove_images"))
                kept = []
                for img in current_images:
                    if img in remove_set:
                        delete_image_file(img)
                    else:
                        kept.append(img)
                files = [f for f in request.files.getlist("images") if f and f.filename]
                invalid, added = False, []
                for f in files:
                    saved = save_product_image(f)
                    if saved is None:
                        invalid = True
                        break
                    if saved:
                        added.append(saved)
                if invalid:
                    for fn in added:
                        delete_image_file(fn)
                    message = "إحدى الصور الجديدة بصيغة غير مدعومة."
                else:
                    final_images = kept + added
                    cover = final_images[0] if final_images else ""
                    conn.execute(
                        "UPDATE products SET name=?, description=?, price=?, image=?, images=?, ownership=?, cost_price=?, seller_name=?, seller_phone=?, seller_payout=? WHERE id=?",
                        (name, description, price, cover, json.dumps(final_images, ensure_ascii=False), ownership, cost_price, seller_name, seller_phone, seller_payout, pid),
                    )
                    conn.commit()
                    message = "تم تحديث القطعة."

        elif action == "delete_product":
            pid = request.form.get("product_id", type=int)
            row = conn.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
            if row:
                for img in parse_images(row):
                    delete_image_file(img)
                conn.execute("DELETE FROM orders WHERE product_id = ?", (pid,))
                conn.execute("DELETE FROM products WHERE id = ?", (pid,))
                conn.commit()
                message = "تم حذف القطعة."

        elif action == "product_status":
            pid = request.form.get("product_id", type=int)
            status = request.form.get("status", "available")
            if status in ("available", "reserved", "sold"):
                conn.execute("UPDATE products SET status = ? WHERE id = ?", (status, pid))
                conn.commit()
                message = "تم تغيير حالة القطعة."

        elif action == "order_status":
            oid = request.form.get("order_id", type=int)
            status = request.form.get("status", "pending")
            if status in ("pending", "confirmed", "cancelled", "completed"):
                conn.execute("UPDATE orders SET status = ? WHERE id = ?", (status, oid))
                if status == "completed":
                    row = conn.execute("SELECT product_id FROM orders WHERE id = ?", (oid,)).fetchone()
                    if row:
                        conn.execute("UPDATE products SET status = 'sold' WHERE id = ?", (row["product_id"],))
                conn.commit()
                message = "تم تحديث حالة الطلب."

        elif action == "knowledge":
            title = (request.form.get("title") or "").strip()[:200]
            content = (request.form.get("content") or "").strip()[:MAX_FIELD]
            if title and content:
                conn.execute("INSERT INTO knowledge (title, content) VALUES (?, ?)", (title, content))
                conn.commit()
                message = "تمت إضافة المعلومة."
            else:
                message = "يرجى تعبئة العنوان والمحتوى."

        elif action == "edit_knowledge":
            nid = request.form.get("note_id", type=int)
            title = (request.form.get("title") or "").strip()[:200]
            content = (request.form.get("content") or "").strip()[:MAX_FIELD]
            if title and content:
                conn.execute("UPDATE knowledge SET title=?, content=? WHERE id=?", (title, content, nid))
                conn.commit()
                message = "تم تحديث المعلومة."

        elif action == "delete_knowledge":
            nid = request.form.get("note_id", type=int)
            conn.execute("DELETE FROM knowledge WHERE id = ?", (nid,))
            conn.commit()
            message = "تم حذف المعلومة."

    edit_product_data = None
    edit_product_id = request.args.get("edit_product", type=int)
    if edit_product_id:
        row = conn.execute("SELECT * FROM products WHERE id = ?", (edit_product_id,)).fetchone()
        if row:
            edit_product_data = dict(row)
            edit_product_data["img_list"] = parse_images(row)

    edit_note_data = None
    edit_note_id = request.args.get("edit_note", type=int)
    if edit_note_id:
        row = conn.execute("SELECT * FROM knowledge WHERE id = ?", (edit_note_id,)).fetchone()
        if row:
            edit_note_data = dict(row)

    rows = conn.execute("SELECT * FROM products ORDER BY id DESC").fetchall()
    products = prepare_products(rows)

    total_profit = 0.0
    for p in products:
        selling = parse_number(p["price"])
        if p["status"] == "sold":
            if p["ownership"] == "consignment":
                total_profit += max(selling - float(p["seller_payout"] or 0), 0)
            else:
                total_profit += max(selling - float(p["cost_price"] or 0), 0)

    orders = conn.execute(
        "SELECT o.*, p.name AS product_name, p.price AS product_price, p.ownership FROM orders o JOIN products p ON p.id = o.product_id ORDER BY o.id DESC"
    ).fetchall()
    notes = conn.execute("SELECT * FROM knowledge ORDER BY id DESC").fetchall()

    return render_template(
        "admin.html",
        products=products,
        notes=notes,
        orders=orders,
        total_profit=total_profit,
        message=message,
        edit_product_data=edit_product_data,
        edit_note_data=edit_note_data,
    )


@app.errorhandler(413)
def too_large(e):
    return "حجم الملفات أكبر من المسموح.", 413


init_db()

if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")
