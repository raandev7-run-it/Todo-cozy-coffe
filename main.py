import json
import hashlib
import os
import re
import secrets
import sqlite3
from datetime import date, datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

import bcrypt
from flask import Flask, g, jsonify, render_template, request, session


ROOT = Path(__file__).resolve().parent
DATABASE_PATH = Path(os.environ.get("DATABASE_PATH", ROOT / "instance" / "cozy_cafe.sqlite3"))
MAX_STATE_BYTES = 1_000_000
ALLOWED_ACCENTS = {
    "#EE9E8E", "#7A2E2E", "#C8B4F0", "#54285F", "#87C8F2", "#152D5C",
    "#A7BD92", "#254A35", "#F0A3B7", "#873B60", "#F5B47D", "#9F4F23",
    "#B7BEC9", "#434B5B", "#6B6570", "#15131A", "#C39B78", "#563721",
}

DEFAULT_STATE = {
    "daymark.settings.v1": {
        "focus": 25, "short": 5, "long": 20, "sessions": 4,
        "sound": True, "motion": True, "dark": False,
        "preset": "custom", "clockStyle": "digital",
    },
    "daymark.timer.v1": None,
    "daymark.activity.v1": {},
    "daymark.habits.v1": [
        {"id": "starter-water", "name": "Water intake"},
        {"id": "starter-reading", "name": "Reading"},
        {"id": "starter-meditation", "name": "Meditation"},
    ],
    "daymark.habit-completions.v1": {},
    "daymark.show-completed-tasks.v1": False,
    "daymark.tasks.v1": [],
    "daymark.xp.v1": 0,
    "daymark.spotify.v1": {"items": [], "selectedId": ""},
}

app = Flask(__name__)
session_secret = os.environ.get("SESSION_SECRET")
if not session_secret:
    raise RuntimeError("SESSION_SECRET must be configured before starting this app.")
app.secret_key = session_secret
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true",
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(days=14),
    MAX_CONTENT_LENGTH=1_100_000,
)


def connect_db():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH, timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 15000")
    return connection


def initialize_database():
    connection = connect_db()
    try:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash BLOB NOT NULL,
                display_name TEXT NOT NULL,
                bio TEXT NOT NULL DEFAULT '',
                avatar TEXT NOT NULL DEFAULT '',
                accent TEXT NOT NULL DEFAULT '#EE9E8E',
                profile_public INTEGER NOT NULL DEFAULT 0,
                tasks_public INTEGER NOT NULL DEFAULT 0,
                habits_public INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS user_state (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                state_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS auth_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_hash TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS auth_sessions_user_idx ON auth_sessions(user_id);
            CREATE INDEX IF NOT EXISTS users_public_idx
                ON users(tasks_public, habits_public);
            """
        )
        columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(users)").fetchall()
        }
        if "profile_public" not in columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN profile_public INTEGER NOT NULL DEFAULT 0"
            )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS users_profile_public_idx ON users(profile_public, created_at)"
        )
        connection.commit()
    finally:
        connection.close()


initialize_database()


@app.before_request
def open_database():
    g.db = connect_db()


@app.teardown_request
def close_database(_error=None):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


@app.after_request
def add_security_headers(response):
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.path.startswith("/api/"):
        response.headers["Vary"] = "Cookie"
    return response


def current_user():
    token = session.get("session_token")
    if not isinstance(token, str) or len(token) < 40:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return g.db.execute(
        """SELECT u.* FROM users u JOIN auth_sessions s ON s.user_id = u.id
           WHERE s.token_hash = ? AND s.expires_at > ?""",
        (token_hash, datetime.now(timezone.utc).isoformat()),
    ).fetchone()


def establish_session(user_id):
    now = datetime.now(timezone.utc)
    token = secrets.token_urlsafe(48)
    g.db.execute("DELETE FROM auth_sessions WHERE expires_at <= ?", (now.isoformat(),))
    g.db.execute(
        "INSERT INTO auth_sessions(token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
        (
            hashlib.sha256(token.encode("utf-8")).hexdigest(),
            user_id,
            (now + app.permanent_session_lifetime).isoformat(),
            now.isoformat(),
        ),
    )
    g.db.commit()
    session.clear()
    session.permanent = True
    session["session_token"] = token
    session["csrf_token"] = secrets.token_urlsafe(32)


def login_required(handler):
    @wraps(handler)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            return jsonify(error="Please sign in again."), 401
        return handler(*args, **kwargs)
    return wrapped


def csrf_required(handler):
    @wraps(handler)
    def wrapped(*args, **kwargs):
        expected = session.get("csrf_token", "")
        supplied = request.headers.get("X-CSRF-Token", "")
        if not expected or not secrets.compare_digest(expected, supplied):
            return jsonify(error="Your session expired. Refresh and try again."), 400
        return handler(*args, **kwargs)
    return wrapped


def profile_json(row):
    return {
        "id": row["id"],
        "username": row["username"],
        "name": row["display_name"],
        "bio": row["bio"],
        "avatar": row["avatar"],
        "accent": row["accent"],
        "profilePrivacy": "public" if row["profile_public"] else "private",
        "tasksPrivacy": "public" if row["tasks_public"] else "private",
        "habitsPrivacy": "public" if row["habits_public"] else "private",
    }


def read_state(user_id):
    row = g.db.execute(
        "SELECT state_json FROM user_state WHERE user_id = ?", (user_id,)
    ).fetchone()
    if not row:
        return json.loads(json.dumps(DEFAULT_STATE))
    try:
        parsed = json.loads(row["state_json"])
        return parsed if isinstance(parsed, dict) else json.loads(json.dumps(DEFAULT_STATE))
    except (TypeError, json.JSONDecodeError):
        return json.loads(json.dumps(DEFAULT_STATE))


def store_state(user_id, state):
    encoded = json.dumps(state, ensure_ascii=False, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > MAX_STATE_BYTES:
        return False
    g.db.execute(
        """INSERT INTO user_state(user_id, state_json, updated_at)
           VALUES (?, ?, ?)
           ON CONFLICT(user_id) DO UPDATE SET
             state_json = excluded.state_json, updated_at = excluded.updated_at""",
        (user_id, encoded, datetime.now(timezone.utc).isoformat()),
    )
    g.db.commit()
    return True


def valid_username(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{3,24}", value) is not None


def public_community():
    rows = g.db.execute(
        """SELECT u.*, s.state_json FROM users u
           JOIN user_state s ON s.user_id = u.id
           WHERE u.profile_public = 1
           ORDER BY u.created_at DESC LIMIT 100"""
    ).fetchall()
    today = date.today()
    results = []
    for row in rows:
        try:
            state = json.loads(row["state_json"])
        except (TypeError, json.JSONDecodeError):
            state = {}
        activity = state.get("daymark.activity.v1", {})
        completions = state.get("daymark.habit-completions.v1", {})
        focus_minutes = 0
        if isinstance(activity, dict):
            daily = activity.get(today.isoformat(), {})
            if isinstance(daily, dict):
                try:
                    focus_minutes = max(0, int(daily.get("focusMinutes", 0) or 0))
                except (TypeError, ValueError):
                    focus_minutes = 0
        habits = state.get("daymark.habits.v1", [])
        habit_ids = {
            habit.get("id") for habit in habits
            if isinstance(habit, dict) and isinstance(habit.get("id"), str)
        } if isinstance(habits, list) else set()
        streak = 0
        for offset in range(366):
            day = (today - timedelta(days=offset)).isoformat()
            raw_checked = completions.get(day, []) if isinstance(completions, dict) else []
            checked = {value for value in raw_checked if isinstance(value, str)} if isinstance(raw_checked, list) else set()
            if not habit_ids or not habit_ids.issubset(checked):
                if offset == 0:
                    continue
                break
            streak += 1
        profile = profile_json(row)
        item = {
            "id": profile["id"],
            "name": profile["name"],
            "username": profile["username"],
            "bio": profile["bio"],
            "avatar": profile["avatar"],
            "focusHours": round(focus_minutes / 60, 1),
            "fireDays": streak,
            "tasks": [],
            "habits": [],
            "tasksPublic": bool(row["tasks_public"]),
            "habitsPublic": bool(row["habits_public"]),
        }
        if row["tasks_public"]:
            tasks = state.get("daymark.tasks.v1", [])
            item["tasks"] = [
                {"name": task.get("name", "")[:180], "completed": bool(task.get("completed"))}
                for task in tasks
                if isinstance(task, dict) and isinstance(task.get("name", ""), str)
            ][:8] if isinstance(tasks, list) else []
        if row["habits_public"]:
            item["habits"] = [
                {"name": habit.get("name", "")[:60]}
                for habit in habits
                if isinstance(habit, dict) and isinstance(habit.get("name", ""), str)
            ][:8] if isinstance(habits, list) else []
        results.append(item)
    return results


@app.get("/")
def home():
    user = current_user()
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    initial_state = read_state(user["id"]) if user else {}
    xp = initial_state.get("daymark.xp.v1", 0)
    try:
        xp = max(0, int(xp))
    except (TypeError, ValueError):
        xp = 0
    level_xp = xp % 50
    return render_template(
        "index.html",
        authenticated=user is not None,
        profile=profile_json(user) if user else None,
        initial_state=initial_state,
        csrf_token=session["csrf_token"],
        xp=xp,
        level=(xp // 50) + 1,
        level_xp=level_xp,
    )


@app.post("/api/auth/signup")
@csrf_required
def signup():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = data.get("password", "")
    display_name = str(data.get("name", "")).strip()
    if not valid_username(username):
        return jsonify(error="Use 3–24 letters, numbers, dots, dashes, or underscores for your username."), 400
    if not isinstance(password, str) or len(password) < 10 or len(password.encode("utf-8")) > 72:
        return jsonify(error="Use a password between 10 and 72 characters."), 400
    if len(display_name) < 2 or len(display_name) > 40:
        return jsonify(error="Your display name must be 2–40 characters."), 400
    password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))
    try:
        cursor = g.db.execute(
            """INSERT INTO users(username, password_hash, display_name, created_at)
               VALUES (?, ?, ?, ?)""",
            (username.lower(), password_hash, display_name, datetime.now(timezone.utc).isoformat()),
        )
        user_id = cursor.lastrowid
        g.db.commit()
    except sqlite3.IntegrityError:
        return jsonify(error="That username is already in use."), 409
    store_state(user_id, json.loads(json.dumps(DEFAULT_STATE)))
    establish_session(user_id)
    return jsonify(ok=True)


@app.post("/api/auth/login")
@csrf_required
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip().lower()
    password = data.get("password", "")
    row = g.db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    valid = bool(
        row
        and isinstance(password, str)
        and len(password.encode("utf-8")) <= 72
        and bcrypt.checkpw(password.encode("utf-8"), row["password_hash"])
    )
    if not valid:
        return jsonify(error="Username or password is incorrect."), 401
    establish_session(row["id"])
    return jsonify(ok=True)


@app.post("/api/auth/logout")
@csrf_required
def logout():
    token = session.get("session_token")
    if isinstance(token, str):
        g.db.execute(
            "DELETE FROM auth_sessions WHERE token_hash = ?",
            (hashlib.sha256(token.encode("utf-8")).hexdigest(),),
        )
        g.db.commit()
    session.clear()
    return jsonify(ok=True)


@app.get("/api/state")
@login_required
def get_user_state():
    user = current_user()
    return jsonify(state=read_state(user["id"]), profile=profile_json(user))


@app.put("/api/state")
@login_required
@csrf_required
def put_user_state():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("state"), dict):
        return jsonify(error="The saved workspace data was not valid."), 400
    if not store_state(current_user()["id"], data["state"]):
        return jsonify(error="Your workspace is too large to save."), 413
    return jsonify(ok=True)


@app.patch("/api/profile")
@login_required
@csrf_required
def patch_profile():
    data = request.get_json(silent=True) or {}
    user = current_user()
    allowed = {"name", "bio", "avatar", "accent", "profilePrivacy", "tasksPrivacy", "habitsPrivacy"}
    if set(data) - allowed:
        return jsonify(error="The profile update included unsupported fields."), 400
    updates = {}
    if "name" in data:
        name = data["name"]
        if not isinstance(name, str) or not 2 <= len(name.strip()) <= 40:
            return jsonify(error="Your display name must be 2–40 characters."), 400
        updates["display_name"] = name.strip()
    if "bio" in data:
        bio = data["bio"]
        if not isinstance(bio, str) or len(bio) > 280:
            return jsonify(error="Your bio can be up to 280 characters."), 400
        updates["bio"] = bio
    if "avatar" in data:
        avatar = data["avatar"]
        if not isinstance(avatar, str) or len(avatar) > 650_000:
            return jsonify(error="That profile picture is too large."), 400
        if avatar and not re.fullmatch(r"data:image/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+", avatar):
            return jsonify(error="Upload a valid JPEG, PNG, or WebP image."), 400
        updates["avatar"] = avatar
    if "accent" in data:
        accent = data["accent"]
        if accent not in ALLOWED_ACCENTS:
            return jsonify(error="Choose an available accent color."), 400
        updates["accent"] = accent
    for field, column in (
        ("profilePrivacy", "profile_public"),
        ("tasksPrivacy", "tasks_public"),
        ("habitsPrivacy", "habits_public"),
    ):
        if field in data:
            if data[field] not in {"public", "private"}:
                return jsonify(error="Choose Public or Private."), 400
            updates[column] = int(data[field] == "public")
    if updates:
        assignments = ", ".join(f"{column} = ?" for column in updates)
        g.db.execute(
            f"UPDATE users SET {assignments} WHERE id = ?",
            (*updates.values(), user["id"]),
        )
        g.db.commit()
    return jsonify(profile=profile_json(current_user()))


@app.get("/api/community")
@login_required
def community_feed():
    return jsonify(profiles=public_community())


@app.errorhandler(413)
def request_too_large(_error):
    if request.path.startswith("/api/"):
        return jsonify(error="The upload or request is too large."), 413
    return "Request too large", 413


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
