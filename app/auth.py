
import sqlite3
import os
import datetime
import jwt
from werkzeug.security import generate_password_hash, check_password_hash
from flask import g, current_app

DB_PATH = os.getenv('DB_PATH', os.path.join(os.path.dirname(__file__), '../../data/soc.db'))

def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DB_PATH, check_same_thread=False)
        db.row_factory = sqlite3.Row
    return db

def init_db():
    db = sqlite3.connect(DB_PATH)
    cur = db.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password_hash TEXT
    )""")
    cur.execute("""CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        sender TEXT,
        content TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""")
    cur.execute("""CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source TEXT,
        level TEXT,
        message TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""")
    db.commit()
    db.close()

def create_user(username, password):
    db = sqlite3.connect(DB_PATH)
    cur = db.cursor()
    pw = generate_password_hash(password)
    try:
        cur.execute('INSERT INTO users (username, password_hash) VALUES (?, ?)', (username, pw))
        db.commit()
        return True
    except Exception as e:
        return False
    finally:
        db.close()

def verify_user(username, password):
    db = sqlite3.connect(DB_PATH)
    cur = db.cursor()
    cur.execute('SELECT id, password_hash FROM users WHERE username=?', (username,))
    row = cur.fetchone()
    db.close()
    if not row:
        return None
    user_id, pw_hash = row
    if check_password_hash(pw_hash, password):
        return user_id
    return None

def generate_token(user_id, secret=None):
    secret = secret or os.getenv('JWT_SECRET', 'devsecret')
    payload = {
        'sub': user_id,
        'iat': datetime.datetime.utcnow(),
        'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=6)
    }
    return jwt.encode(payload, secret, algorithm='HS256')

def decode_token(token, secret=None):
    secret = secret or os.getenv('JWT_SECRET', 'devsecret')
    try:
        payload = jwt.decode(token, secret, algorithms=['HS256'])
        return payload
    except Exception:
        return None
