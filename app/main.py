
from flask import Flask, jsonify, request, send_from_directory, g
from flask_cors import CORS
import os
from . import auth
from functools import wraps
import sqlite3

app = Flask(__name__, static_folder=os.path.join(os.path.dirname(__file__), '../../frontend/build'), static_url_path='/')
CORS(app)

# Initialize DB on start (safe to call multiple times)
DB_PATH = os.getenv('DB_PATH', os.path.join(os.path.dirname(__file__), '../../data/soc.db'))
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
auth.init_db()

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        if 'Authorization' in request.headers:
            parts = request.headers.get('Authorization').split()
            if len(parts) == 2 and parts[0].lower() == 'bearer':
                token = parts[1]
        if not token:
            return jsonify({'message':'Token is missing'}), 401
        payload = auth.decode_token(token)
        if not payload:
            return jsonify({'message':'Token is invalid or expired'}), 401
        g.user_id = payload.get('sub')
        return f(*args, **kwargs)
    return decorated

# --- preserved original content below ---
# ORIGINAL_CONTENT_START
import os, asyncio
from fastapi import FastAPI, Query
from pydantic import BaseModel
from .storage import database, add_event, list_recent_events, add_anomaly, list_anomalies
from .anomaly import build_features_from_events, train_if, load_model, score_and_build
from .enrich import vt_ip, abuse_ip
from .playbooks import block_ip_iptables
from .chat import ask_openai
from datetime import datetime

app = FastAPI(title="SOC Assistant")

@app.on_event("startup")
async def startup():
    await database.connect()

@app.on_event("shutdown")
async def shutdown():
    await database.disconnect()

class IngestModel(BaseModel):
    ts: datetime
    src_ip: str = None
    dst_ip: str = None
    user: str = None
    event_type: str
    raw: dict = {}

@app.post("/ingest")
async def ingest(evt: IngestModel):
    await add_event(evt)
    return {"status":"ingested"}

@app.post("/anomaly/train")
async def train_background():
    events = await list_recent_events(5000)
    X, ips = build_features_from_events([dict(e) for e in events])
    if X.size==0:
        return {"error":"no data to train"}
    model = train_if(X)
    return {"trained": True, "rows": int(X.shape[0])}

@app.get("/anomaly/top")
async def anomaly_top():
    events = await list_recent_events(2000)
    X, ips = build_features_from_events([dict(e) for e in events])
    model = load_model()
    if model is None:
        return {"error":"Model not trained"}
    recs = score_and_build(model, X, ips)
    for r in recs:
        await add_anomaly(r)
    return {"anomalies": recs[:50]}

@app.get("/enrich/ip")
def enrich_ip(ip: str = Query(...)):
    a = vt_ip(ip)
    b = abuse_ip(ip)
    return {"virustotal": a, "abuseipdb": b}

@app.post("/playbook/block")
def playbook_block(ip: str = Query(...)):
    res = block_ip_iptables(ip)
    return {"result": res}

@app.post("/assistant/query")
def assistant_query(q: str = Query(...)):
    anomalies = asyncio.run(list_anomalies(10))
    context_text = str([dict(a) for a in anomalies])
    resp = ask_openai(q, context_text)
    return {"ai": resp}

# ORIGINAL_CONTENT_END


# Authentication endpoints
@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    username = data.get('username')
    password = data.get('password')
    if not username or not password:
        return jsonify({'error':'username and password required'}), 400
    ok = auth.create_user(username, password)
    if not ok:
        return jsonify({'error':'user creation failed (maybe exists)'}), 400
    return jsonify({'created': True}), 201

@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    username = data.get('username')
    password = data.get('password')
    user_id = auth.verify_user(username, password)
    if not user_id:
        return jsonify({'error':'invalid credentials'}), 401
    token = auth.generate_token(user_id)
    return jsonify({'token': token})

# Messages endpoints (persisted)
@app.route('/api/messages', methods=['GET'])
@token_required
def get_messages():
    db = sqlite3.connect(DB_PATH)
    cur = db.cursor()
    cur.execute('SELECT id, user_id, sender, content, created_at FROM messages WHERE user_id=? ORDER BY created_at DESC LIMIT 200', (g.user_id,))
    rows = cur.fetchall()
    db.close()
    msgs = [{'id':r[0], 'user_id':r[1], 'sender':r[2], 'content':r[3], 'created_at':r[4]} for r in rows]
    return jsonify({'messages': msgs})

@app.route('/api/messages', methods=['POST'])
@token_required
def post_message():
    data = request.get_json() or {}
    sender = data.get('sender', 'user')
    content = data.get('content', '')
    db = sqlite3.connect(DB_PATH)
    cur = db.cursor()
    cur.execute('INSERT INTO messages (user_id, sender, content) VALUES (?,?,?)', (g.user_id, sender, content))
    db.commit()
    db.close()
    return jsonify({'stored': True}), 201

# Log ingestion endpoint
@app.route('/api/logs', methods=['POST'])
@token_required
def ingest_logs():
    data = request.get_json() or {}
    logs = data.get('logs') or []
    db = sqlite3.connect(DB_PATH)
    cur = db.cursor()
    for line in logs:
        cur.execute('INSERT INTO messages (user_id, sender, content) VALUES (?,?,?)', (g.user_id, 'log', line))
    db.commit()
    db.close()
    return jsonify({'ingested': len(logs)}), 201

# Playbook executor (sample/dummy)
@app.route('/api/playbook', methods=['POST'])
@token_required
def run_playbook():
    data = request.get_json() or {}
    name = data.get('name', 'sample')
    db = sqlite3.connect(DB_PATH)
    cur = db.cursor()
    cur.execute('INSERT INTO alerts (source, level, message) VALUES (?,?,?)', ('playbook:'+name, 'info', 'Playbook executed: '+name))
    db.commit()
    db.close()
    return jsonify({'result': 'executed', 'playbook': name})

# Alerts endpoint
@app.route('/api/alerts', methods=['GET'])
@token_required
def get_alerts():
    db = sqlite3.connect(DB_PATH)
    cur = db.cursor()
    cur.execute('SELECT id, source, level, message, created_at FROM alerts ORDER BY created_at DESC LIMIT 100')
    rows = cur.fetchall()
    db.close()
    alerts = [{'id':r[0],'source':r[1],'level':r[2],'message':r[3],'created_at':r[4]} for r in rows]
    return jsonify({'alerts': alerts})


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.getenv('PORT', 5000)), debug=True)
