import os, secrets, sqlite3, uuid
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, g, abort
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "database.db")
UPLOADS = os.path.join(BASE, "static", "uploads")
KEY_FILE = os.path.join(BASE, "secret.key")
os.makedirs(UPLOADS, exist_ok=True)

# Only this account (the owner) can make or remove other admins
OWNER_EMAIL = "admin@example.com"

# Online (Render): the key comes from the SECRET_KEY environment variable.
# On your laptop: it is generated once and saved in secret.key.
SECRET = os.environ.get("SECRET_KEY")
if not SECRET:
    if not os.path.exists(KEY_FILE):
        with open(KEY_FILE, "w") as kf:
            kf.write(secrets.token_hex(32))
    with open(KEY_FILE) as kf:
        SECRET = kf.read().strip()

app = Flask(__name__)
app.secret_key = SECRET
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB uploads
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

CATEGORIES = ["Road", "Garbage", "Water", "Electricity", "Other"]
STATUSES = ["Submitted", "In Progress", "Resolved"]
ALLOWED = {"png", "jpg", "jpeg", "gif", "webp"}


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()


def init_db():
    con = sqlite3.connect(DB)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT DEFAULT 'citizen');
    CREATE TABLE IF NOT EXISTS complaints(
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
        title TEXT NOT NULL, category TEXT NOT NULL, description TEXT NOT NULL,
        location TEXT NOT NULL, photo TEXT, status TEXT DEFAULT 'Submitted',
        remarks TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    """)
    if not con.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
        con.execute("INSERT INTO users(name,email,password,role) VALUES(?,?,?,'admin')",
                    ("Admin", OWNER_EMAIL, generate_password_hash("admin123")))
    con.commit()
    con.close()


# Runs on startup both locally and under gunicorn (Render)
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
        u = db().execute("SELECT role FROM users WHERE id=?", (session["user_id"],)).fetchone()
        if not u or u["role"] != "admin":
            abort(403)
        session["role"] = "admin"
        return f(*a, **k)
    return wrap


def owner_required(f):
    @wraps(f)
    @admin_required
    def wrap(*a, **k):
        u = db().execute("SELECT email FROM users WHERE id=?", (session["user_id"],)).fetchone()
        if u["email"] != OWNER_EMAIL:
            abort(403)
        return f(*a, **k)
    return wrap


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
                db().execute("INSERT INTO users(name,email,password,role) VALUES(?,?,?,'citizen')",
                             (name, email, generate_password_hash(pw)))
                db().commit()
                flash("Account created. Log in below.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That email is already registered.")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        u = db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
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
        u = db().execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
        new = request.form["new"]
        if not check_password_hash(u["password"], request.form["old"]):
            flash("Current password is wrong.")
        elif len(new) < 6:
            flash("New password needs at least 6 characters.")
        else:
            db().execute("UPDATE users SET password=? WHERE id=?", (generate_password_hash(new), u["id"]))
            db().commit()
            flash("Password changed.")
            return redirect(url_for("home"))
    return render_template("password.html")


@app.route("/submit", methods=["GET", "POST"])
@login_required
def submit():
    if request.method == "POST":
        f = request.form
        photo = None
        file = request.files.get("photo")
        if file and file.filename:
            ext = file.filename.rsplit(".", 1)[-1].lower()
            if ext not in ALLOWED:
                flash("Photo must be a PNG, JPG, GIF or WEBP image.")
                return render_template("submit.html", categories=CATEGORIES)
            photo = f"{uuid.uuid4().hex}.{ext}"
            file.save(os.path.join(UPLOADS, photo))
        db().execute(
            "INSERT INTO complaints(user_id,title,category,description,location,photo) VALUES(?,?,?,?,?,?)",
            (session["user_id"], f["title"].strip(), f["category"], f["description"].strip(),
             f["location"].strip(), photo))
        db().commit()
        flash("Complaint submitted. You can track it below.")
        return redirect(url_for("my_complaints"))
    return render_template("submit.html", categories=CATEGORIES)


@app.route("/my")
@login_required
def my_complaints():
    rows = db().execute("SELECT * FROM complaints WHERE user_id=? ORDER BY id DESC",
                        (session["user_id"],)).fetchall()
    return render_template("my_complaints.html", complaints=rows)


@app.route("/admin")
@admin_required
def admin():
    cat = request.args.get("category", "")
    st = request.args.get("status", "")
    q, args = "SELECT c.*, u.name AS user_name FROM complaints c JOIN users u ON u.id=c.user_id WHERE 1=1", []
    if cat:
        q += " AND c.category=?"; args.append(cat)
    if st:
        q += " AND c.status=?"; args.append(st)
    rows = db().execute(q + " ORDER BY c.id DESC", args).fetchall()
    stats = {s: db().execute("SELECT COUNT(*) FROM complaints WHERE status=?", (s,)).fetchone()[0]
             for s in STATUSES}
    by_cat = db().execute("SELECT category, COUNT(*) AS n FROM complaints GROUP BY category").fetchall()
    return render_template("admin.html", complaints=rows, stats=stats, by_cat=by_cat,
                           categories=CATEGORIES, statuses=STATUSES, cat=cat, st=st)


@app.route("/admin/update/<int:cid>", methods=["POST"])
@admin_required
def update(cid):
    status = request.form["status"]
    if status in STATUSES:
        db().execute("UPDATE complaints SET status=?, remarks=? WHERE id=?",
                     (status, request.form["remarks"].strip(), cid))
        db().commit()
        flash(f"Complaint #{cid} updated.")
    return redirect(url_for("admin", category=request.form.get("cat", ""), status=request.form.get("st", "")))


@app.route("/admin/users")
@owner_required
def users():
    rows = db().execute("SELECT id, name, email, role FROM users ORDER BY role, id").fetchall()
    return render_template("users.html", users=rows)


@app.route("/admin/role/<int:uid>", methods=["POST"])
@owner_required
def set_role(uid):
    role = request.form["role"]
    # The owner cannot change their own role, so the owner always stays admin
    if role in ("admin", "citizen") and uid != session["user_id"]:
        db().execute("UPDATE users SET role=? WHERE id=?", (role, uid))
        db().commit()
        flash("Role updated.")
    return redirect(url_for("users"))


if __name__ == "__main__":
    app.run(debug=True)