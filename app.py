import os
import sqlite3
import datetime
from functools import wraps

import bcrypt
import jwt
from flask import Flask, request, jsonify, g
from markupsafe import escape

app = Flask(__name__)
SECRET_KEY = os.environ.get("JWT_SECRET", "dev-secret-change-me")
DB = "app.db"


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    db = sqlite3.connect(DB)
    db.execute("CREATE TABLE IF NOT EXISTS users ("
               "id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash BLOB)")
    db.execute("CREATE TABLE IF NOT EXISTS posts ("
               "id INTEGER PRIMARY KEY, author TEXT, content TEXT)")
    # тестовый пользователь: user / Passw0rd!
    pw = bcrypt.hashpw(b"Passw0rd!", bcrypt.gensalt())
    db.execute("INSERT OR IGNORE INTO users (username, password_hash) VALUES (?, ?)",
               ("user", pw))
    db.commit()
    db.close()


def token_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return jsonify(error="Token missing"), 401
        try:
            payload = jwt.decode(header[7:], SECRET_KEY, algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            return jsonify(error="Token expired"), 401
        except jwt.InvalidTokenError:
            return jsonify(error="Invalid token"), 401
        g.user = payload["sub"]
        return f(*args, **kwargs)
    return wrapper


@app.post("/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    username, password = data.get("username"), data.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify(error="username and password required"), 400

    # Параметризованный запрос -> защита от SQLi
    row = get_db().execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()

    if row is None or not bcrypt.checkpw(password.encode(), row["password_hash"]):
        return jsonify(error="Invalid credentials"), 401  # одинаковый ответ

    token = jwt.encode(
        {"sub": row["username"],
         "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)},
        SECRET_KEY, algorithm="HS256")
    return jsonify(token=token)


@app.get("/api/data")
@token_required
def get_data():
    rows = get_db().execute("SELECT id, author, content FROM posts").fetchall()
    # escape() -> защита от XSS
    return jsonify([{"id": r["id"], "author": str(escape(r["author"])),
                     "content": str(escape(r["content"]))} for r in rows])


@app.post("/api/posts")
@token_required
def create_post():
    data = request.get_json(silent=True) or {}
    content = data.get("content")
    if not isinstance(content, str) or not (1 <= len(content) <= 500):
        return jsonify(error="content must be a string of 1-500 chars"), 400
    db = get_db()
    db.execute("INSERT INTO posts (author, content) VALUES (?, ?)", (g.user, content))
    db.commit()
    return jsonify(message="created"), 201


if __name__ == "__main__":
    init_db()
    app.run(debug=False)
