import os, secrets, sqlite3, uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import (Flask, render_template, request, redirect, url_for, session,
                   flash, g, abort, Response)
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "database.db")          # used only on your laptop
KEY_FILE = os.path.join(BASE, "secret.key")

# Only this account (the owner) can make or remove other admins
OWNER_EMAIL = "admin@example.com"

# If DATABASE_URL is set (Render), use online Postgres. Otherwise use local SQLite.
DATABASE_URL = os.environ.get("DATABASE_URL")
PG = bool(DATABASE_URL)
if PG:
    import psycopg2, psycopg2.extras
    INTEGRITY = (sqlite3.IntegrityError, psycopg2.IntegrityError)
else:
    INTEGRITY = (sqlite3.IntegrityError,)

# Secret key: from SECRET_KEY env variable (Render) or saved in secret.key (laptop)
SECRET = os.environ.get("SECRET_KEY")
if not SECRET:
    if not os.path.exists(KEY_FILE):
        with open(KEY_FILE, "w") as kf:
            kf.write(secrets.token_hex(32))
    with open(KEY_FILE) as kf:
        SECRET = kf.read().strip()

app = Flask(__name__)
app.secret_key = SECRET
app.config["MAX_CONTENT_LENGTH"] = 3 * 1024 * 1024  # 3 MB photo limit
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

CATEGORIES = ["Road", "Garbage", "Water", "Electricity", "Other"]
STATUSES = ["Submitted", "In Progress", "Resolved"]
ALLOWED = {"png", "jpg", "jpeg", "gif", "webp"}
MIME = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg",
        "gif": "image/gif", "webp": "image/webp"}
COLS = ("c.id, c.user_id, c.title, c.category, c.description, c.location, "
        "c.photo, c.status, c.remarks, c.created_at")


def now():
    ist = datetime.now(timezone.utc) + timedelta(hours=5, minutes=30)
    return ist.strftime("%Y-%m-%d %H:%M")


def connect():
    if PG:
        return psycopg2.connect(DATABASE_URL)
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


def conn():
    if "conn" not in g:
        g.conn = connect()
    return g.conn


def query(sql, args=(), one=False, write=False):
    c = conn()
    try:
        if PG:
            cur = c.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
            cur.execute(sql.replace("?", "%s"), args)
        else:
            cur = c.execute(sql, args)
        if write:
            c.commit()
            return None
        return cur.fetchone() if one else cur.fetchall()
    except Exception:
        c.rollback()
        raise


@app.teardown_appcontext
def close_db(_):
    c = g.pop("conn", None)
    if c:
        c.close()


def init_db():
    c = connect()
    cur = c.cursor()
    pk = "SERIAL PRIMARY KEY" if PG else "INTEGER PRIMARY KEY AUTOINCREMENT"
    blob = "BYTEA" if PG else "BLOB"
    ph = "%s" if PG else "?"
    cur.execute(f"""CREATE TABLE IF NOT EXISTS users(
        id {pk}, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL, role TEXT DEFAULT 'citizen')""")
    cur.execute(f"""CREATE TABLE IF NOT EXISTS complaints(
        id {pk}, user_id INTEGER NOT NULL, title TEXT NOT NULL, category TEXT NOT NULL,
        description TEXT NOT NULL, location TEXT NOT NULL, photo TEXT, photo_data {blob},
        status TEXT DEFAULT 'Submitted', remarks TEXT DEFAULT '', created_at TEXT)""")
    if not PG:  # upgrade an older local database
        cols = [r[1] for r in cur.execute("PRAGMA table_info(complaints)").fetchall()]
        if "photo_data" not in cols:
            cur.execute("ALTER TABLE complaints ADD COLUMN photo_data BLOB")
    cur.execute("SELECT 1 FROM users WHERE role='admin'")
    if not cur.fetchone():
        cur.execute(f"INSERT INTO users(name,email,password,role) VALUES({ph},{ph},{ph},'admin')",
                    ("Admin", OWNER_EMAIL, generate_password_hash("admin123")))
    c.commit()
    c.close()


# Runs on startup both on your laptop and under gunicorn (Render)
init_db()


def login_required(f):
    @wraps(f)
    def wrap(*a, **k):
        if "user_id" not in session:
            flash("Log in to continue.")
            return redirect(url_for("login"))
        return f(*a, **k)
    return wrap


def admin_required(f):
    @wraps(f)
    @login_required
    def wrap(*a, **k):
        # Role is always checked in the database, so removing admin access works immediately
        u = query("SELECT role FROM users WHERE id=?", (session["user_id"],), one=True)
        if not u or u["role"] != "admin":
            abort(403)
        session["role"] = "admin"
        return f(*a, **k)
    return wrap


def owner_required(f):
    @wraps(f)
    @admin_required
    def wrap(*a, **k):
        u = query("SELECT email FROM users WHERE id=?", (session["user_id"],), one=True)
        if u["email"] != OWNER_EMAIL:
            abort(403)
        return f(*a, **k)
    return wrap


@app.errorhandler(413)
def too_big(_):
    flash("Photo is too large. Maximum size is 3 MB.")
    return redirect(url_for("submit"))


@app.route("/")
def home():
    if "user_id" not in session:
        return redirect(url_for("login"))
    return redirect(url_for("admin" if session["role"] == "admin" else "my_complaints"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form["name"].strip()
        email = request.form["email"].strip().lower()
        pw = request.form["password"]
        if not (name and email and len(pw) >= 6):
            flash("Fill all fields. Password needs at least 6 characters.")
        else:
            try:
                # New accounts are ALWAYS citizens. The form cannot set a role.
                query("INSERT INTO users(name,email,password,role) VALUES(?,?,?,'citizen')",
                      (name, email, generate_password_hash(pw)), write=True)
                flash("Account created. Log in below.")
                return redirect(url_for("login"))
            except INTEGRITY:
                flash("That email is already registered.")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        u = query("SELECT * FROM users WHERE email=?", (email,), one=True)
        if u and check_password_hash(u["password"], request.form["password"]):
            session.clear()
            session.update(user_id=u["id"], name=u["name"], role=u["role"],
                           owner=(u["email"] == OWNER_EMAIL))
            return redirect(url_for("home"))
        flash("Wrong email or password.")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/password", methods=["GET", "POST"])
@login_required
def password():
    if request.method == "POST":
        u = query("SELECT * FROM users WHERE id=?", (session["user_id"],), one=True)
        new = request.form["new"]
        if not check_password_hash(u["password"], request.form["old"]):
            flash("Current password is wrong.")
        elif len(new) < 6:
            flash("New password needs at least 6 characters.")
        else:
            query("UPDATE users SET password=? WHERE id=?",
                  (generate_password_hash(new), u["id"]), write=True)
            flash("Password changed.")
            return redirect(url_for("home"))
    return render_template("password.html")


@app.route("/submit", methods=["GET", "POST"])
@login_required
def submit():
    if request.method == "POST":
        f = request.form
        photo, blob = None, None
        file = request.files.get("photo")
        if file and file.filename:
            ext = file.filename.rsplit(".", 1)[-1].lower()
            if ext not in ALLOWED:
                flash("Photo must be a PNG, JPG, GIF or WEBP image.")
                return render_template("submit.html", categories=CATEGORIES)
            photo = f"{uuid.uuid4().hex}.{ext}"
            data = file.read()
            blob = psycopg2.Binary(data) if PG else data
        query("INSERT INTO complaints(user_id,title,category,description,location,photo,photo_data,created_at) "
              "VALUES(?,?,?,?,?,?,?,?)",
              (session["user_id"], f["title"].strip(), f["category"], f["description"].strip(),
               f["location"].strip(), photo, blob, now()), write=True)
        flash("Complaint submitted. You can track it below.")
        return redirect(url_for("my_complaints"))
    return render_template("submit.html", categories=CATEGORIES)


# Photos are stored in the database and served here.
# Only the complaint owner or an admin can open a photo.
@app.route("/static/uploads/<name>")
@login_required
def uploaded_photo(name):
    row = query("SELECT user_id, photo_data FROM complaints WHERE photo=?", (name,), one=True)
    if not row or not row["photo_data"]:
        abort(404)
    me = query("SELECT role FROM users WHERE id=?", (session["user_id"],), one=True)
    if row["user_id"] != session["user_id"] and (not me or me["role"] != "admin"):
        abort(403)
    ext = name.rsplit(".", 1)[-1].lower()
    resp = Response(bytes(row["photo_data"]), mimetype=MIME.get(ext, "application/octet-stream"))
    resp.headers["Cache-Control"] = "private, max-age=3600"
    return resp


@app.route("/my")
@login_required
def my_complaints():
    rows = query(f"SELECT {COLS} FROM complaints c WHERE c.user_id=? ORDER BY c.id DESC",
                 (session["user_id"],))
    return render_template("my_complaints.html", complaints=rows)


@app.route("/admin")
@admin_required
def admin():
    cat = request.args.get("category", "")
    st = request.args.get("status", "")
    q = f"SELECT {COLS}, u.name AS user_name FROM complaints c JOIN users u ON u.id=c.user_id WHERE 1=1"
    args = []
    if cat:
        q += " AND c.category=?"; args.append(cat)
    if st:
        q += " AND c.status=?"; args.append(st)
    rows = query(q + " ORDER BY c.id DESC", args)
    stats = {s: query("SELECT COUNT(*) AS n FROM complaints WHERE status=?", (s,), one=True)["n"]
             for s in STATUSES}
    by_cat = query("SELECT category, COUNT(*) AS n FROM complaints GROUP BY category")
    return render_template("admin.html", complaints=rows, stats=stats, by_cat=by_cat,
                           categories=CATEGORIES, statuses=STATUSES, cat=cat, st=st)


@app.route("/admin/update/<int:cid>", methods=["POST"])
@admin_required
def update(cid):
    status = request.form["status"]
    if status in STATUSES:
        query("UPDATE complaints SET status=?, remarks=? WHERE id=?",
              (status, request.form["remarks"].strip(), cid), write=True)
        flash(f"Complaint #{cid} updated.")
    return redirect(url_for("admin", category=request.form.get("cat", ""), status=request.form.get("st", "")))


@app.route("/admin/users")
@owner_required
def users():
    rows = query("SELECT id, name, email, role FROM users ORDER BY role, id")
    return render_template("users.html", users=rows)


@app.route("/admin/role/<int:uid>", methods=["POST"])
@owner_required
def set_role(uid):
    role = request.form["role"]
    # The owner cannot change their own role, so the owner always stays admin
    if role in ("admin", "citizen") and uid != session["user_id"]:
        query("UPDATE users SET role=? WHERE id=?", (role, uid), write=True)
        flash("Role updated.")
    return redirect(url_for("users"))


if __name__ == "__main__":
    app.run(debug=True)