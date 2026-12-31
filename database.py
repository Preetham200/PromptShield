"""SQLite persistence for PromptShield scan history."""
import json,os,sqlite3
from datetime import datetime,timezone
BASE_DIR=os.path.dirname(os.path.abspath(__file__))
DB_FOLDER=os.path.join(BASE_DIR,"db_data")
DB_PATH=os.path.join(DB_FOLDER,"promptshield.db")
def _connect():
 os.makedirs(DB_FOLDER,exist_ok=True)
 c=sqlite3.connect(DB_PATH,timeout=10); c.row_factory=sqlite3.Row
 return c
def init_db():
 with _connect() as c:
  c.execute("""CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT,prompt TEXT NOT NULL,risk_score INTEGER NOT NULL DEFAULT 0,status TEXT NOT NULL,threats TEXT NOT NULL DEFAULT '[]',created_at TEXT)""")
  columns={r["name"] for r in c.execute("PRAGMA table_info(scans)")}
  if "created_at" not in columns: c.execute("ALTER TABLE scans ADD COLUMN created_at TEXT")
  c.execute("UPDATE scans SET created_at=COALESCE(created_at,?) WHERE created_at IS NULL",(datetime.now(timezone.utc).isoformat(timespec="seconds"),))
def save_scan(prompt,result):
 with _connect() as c:
  c.execute("INSERT INTO scans (prompt,risk_score,status,threats,created_at) VALUES (?,?,?,?,?)",(prompt,result["risk_score"],result["status"],json.dumps(result["threats"]),datetime.now(timezone.utc).isoformat(timespec="seconds")))
def get_scans():
 with _connect() as c: rows=c.execute("SELECT id,prompt,risk_score,status,threats,created_at FROM scans ORDER BY id DESC").fetchall()
 history=[]
 for row in rows:
  try: threats=json.loads(row["threats"] or "[]")
  except (TypeError,json.JSONDecodeError): threats=[]
  history.append({"id":row["id"],"prompt":row["prompt"],"risk_score":row["risk_score"],"status":row["status"],"threats":threats,"created_at":row["created_at"]})
 return history
def clear_scans():
 with _connect() as c: c.execute("DELETE FROM scans")
