import hmac
import os
import secrets
import sqlite3
from functools import wraps
from pathlib import Path

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-development-secret")
DATABASE_PATH = os.environ.get("DATABASE_PATH", "instance/guild.db")
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "change-me-now")


def get_db():
    if "db" not in g:
        db_path = Path(DATABASE_PATH)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        g.db = sqlite3.connect(str(db_path))
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS guild (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            name TEXT NOT NULL DEFAULT 'My Free Fire Guild',
            uid TEXT NOT NULL DEFAULT '',
            region TEXT NOT NULL DEFAULT 'Pakistan'
        );
        INSERT OR IGNORE INTO guild (id, name, uid, region)
        VALUES (1, 'My Free Fire Guild', '', 'Pakistan');

        CREATE TABLE IF NOT EXISTS members (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            player_name TEXT NOT NULL,
            uid TEXT NOT NULL UNIQUE,
            glory INTEGER NOT NULL DEFAULT 0 CHECK (glory >= 0),
            notes TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
    """)
    db.commit()


@app.before_request
def prepare_request():
    init_db()
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    if request.method == "POST":
        supplied = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not expected or not hmac.compare_digest(supplied, expected):
            abort(400, description="Invalid form token. Refresh the page and try again.")


@app.context_processor
def inject_globals():
    return {"csrf_token": session.get("csrf_token", ""), "logged_in": session.get("logged_in", False)}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


@app.route("/")
def dashboard():
    db = get_db()
    guild = db.execute("SELECT * FROM guild WHERE id = 1").fetchone()
    members = db.execute(
        "SELECT * FROM members ORDER BY glory DESC, player_name COLLATE NOCASE ASC"
    ).fetchall()
    total_glory = sum(row["glory"] for row in members)
    return render_template(
        "dashboard.html", guild=guild, members=members,
        total_glory=total_glory, member_count=len(members)
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("logged_in"):
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if hmac.compare_digest(username, ADMIN_USERNAME) and hmac.compare_digest(password, ADMIN_PASSWORD):
            session.clear()
            session["logged_in"] = True
            session["csrf_token"] = secrets.token_urlsafe(32)
            flash("Welcome back, admin.", "success")
            return redirect(url_for("dashboard"))
        flash("Incorrect username or password.", "error")
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.route("/admin/guild", methods=["GET", "POST"])
@login_required
def edit_guild():
    db = get_db()
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        uid = request.form.get("uid", "").strip()
        region = request.form.get("region", "").strip()
        if not name or len(name) > 80 or len(uid) > 32 or len(region) > 40:
            flash("Enter a guild name (1–80 chars), UID (up to 32), and region (up to 40).", "error")
        else:
            db.execute("UPDATE guild SET name=?, uid=?, region=? WHERE id=1", (name, uid, region))
            db.commit()
            flash("Guild details saved.", "success")
            return redirect(url_for("dashboard"))
    guild = db.execute("SELECT * FROM guild WHERE id=1").fetchone()
    return render_template("guild_form.html", guild=guild)


@app.route("/admin/members/new", methods=["GET", "POST"])
@login_required
def add_member():
    if request.method == "POST":
        name = request.form.get("player_name", "").strip()
        uid = request.form.get("uid", "").strip()
        notes = request.form.get("notes", "").strip()
        try:
            glory = int(request.form.get("glory", "0"))
        except ValueError:
            glory = -1
        if not name or len(name) > 60 or not uid or len(uid) > 32 or glory < 0 or glory > 2_000_000_000:
            flash("Check the name, UID, and non-negative glory value.", "error")
        else:
            try:
                db = get_db()
                db.execute(
                    "INSERT INTO members (player_name, uid, glory, notes, updated_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)",
                    (name, uid, glory, notes[:250])
                )
                db.commit()
                flash("Member added.", "success")
                return redirect(url_for("dashboard"))
            except sqlite3.IntegrityError:
                flash("That player UID is already registered.", "error")
    return render_template("member_form.html", member=None, page_title="Add member")


@app.route("/admin/members/<int:member_id>/edit", methods=["GET", "POST"])
@login_required
def edit_member(member_id):
    db = get_db()
    member = db.execute("SELECT * FROM members WHERE id=?", (member_id,)).fetchone()
    if member is None:
        abort(404)
    if request.method == "POST":
        name = request.form.get("player_name", "").strip()
        uid = request.form.get("uid", "").strip()
        notes = request.form.get("notes", "").strip()
        try:
            glory = int(request.form.get("glory", "0"))
        except ValueError:
            glory = -1
        if not name or len(name) > 60 or not uid or len(uid) > 32 or glory < 0 or glory > 2_000_000_000:
            flash("Check the name, UID, and non-negative glory value.", "error")
        else:
            try:
                db.execute(
                    """UPDATE members SET player_name=?, uid=?, glory=?, notes=?,
                       updated_at=CURRENT_TIMESTAMP WHERE id=?""",
                    (name, uid, glory, notes[:250], member_id)
                )
                db.commit()
                flash("Member updated.", "success")
                return redirect(url_for("dashboard"))
            except sqlite3.IntegrityError:
                flash("That player UID is already registered by another member.", "error")
    return render_template("member_form.html", member=member, page_title="Edit member")


@app.post("/admin/members/<int:member_id>/delete")
@login_required
def delete_member(member_id):
    db = get_db()
    db.execute("DELETE FROM members WHERE id=?", (member_id,))
    db.commit()
    flash("Member removed.", "success")
    return redirect(url_for("dashboard"))


@app.get("/health")
def health():
    return {"status": "ok"}, 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
