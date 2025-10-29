import sqlalchemy
import databases
from datetime import datetime
from uuid import uuid4

DATABASE_URL = "sqlite:///./soc.db"
database = databases.Database(DATABASE_URL)
metadata = sqlalchemy.MetaData()

events = sqlalchemy.Table(
    "events",
    metadata,
    sqlalchemy.Column("id", sqlalchemy.String, primary_key=True),
    sqlalchemy.Column("ts", sqlalchemy.DateTime),
    sqlalchemy.Column("src_ip", sqlalchemy.String, nullable=True),
    sqlalchemy.Column("dst_ip", sqlalchemy.String, nullable=True),
    sqlalchemy.Column("user", sqlalchemy.String, nullable=True),
    sqlalchemy.Column("event_type", sqlalchemy.String),
    sqlalchemy.Column("raw", sqlalchemy.JSON),
)

anomalies = sqlalchemy.Table(
    "anomalies",
    metadata,
    sqlalchemy.Column("id", sqlalchemy.String, primary_key=True),
    sqlalchemy.Column("ts", sqlalchemy.DateTime),
    sqlalchemy.Column("src_ip", sqlalchemy.String, nullable=True),
    sqlalchemy.Column("description", sqlalchemy.String),
    sqlalchemy.Column("severity", sqlalchemy.Integer),
    sqlalchemy.Column("score", sqlalchemy.Float),
)

engine = sqlalchemy.create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
metadata.create_all(engine)

async def add_event(evt):
    query = events.insert().values(
        id=str(uuid4()), ts=evt.ts, src_ip=evt.src_ip, dst_ip=evt.dst_ip,
        user=evt.user, event_type=evt.event_type, raw=evt.raw
    )
    await database.execute(query)

async def list_recent_events(limit=500):
    query = events.select().order_by(events.c.ts.desc()).limit(limit)
    return await database.fetch_all(query)

async def add_anomaly(a):
    query = anomalies.insert().values(**a)
    await database.execute(query)

async def list_anomalies(limit=100):
    q = anomalies.select().order_by(anomalies.c.ts.desc()).limit(limit)
    return await database.fetch_all(q)
