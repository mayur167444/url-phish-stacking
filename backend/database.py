"""Scan history in SQLite. Every query is parameterised."""
import csv
import io
import json
import sqlite3
from contextlib import closing
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    url TEXT NOT NULL,
    registrable_domain TEXT NOT NULL,
    verdict TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    mode_used TEXT NOT NULL,
    dns_status TEXT NOT NULL,
    details TEXT NOT NULL
)
"""
COLUMNS = ["id", "timestamp", "url", "registrable_domain", "verdict", "risk_score",
           "mode_used", "dns_status"]


class ScanStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con, con:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute(SCHEMA)

    def _connect(self):
        con = sqlite3.connect(self.path, timeout=10)
        con.row_factory = sqlite3.Row
        return closing(con)

    def add(self, result):
        values = [result[c] for c in COLUMNS[1:]] + [json.dumps(result)]
        with self._connect() as con, con:
            cur = con.execute(
                "INSERT INTO scans (timestamp, url, registrable_domain, verdict, risk_score, "
                "mode_used, dns_status, details) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", values)
            return cur.lastrowid

    def list(self, limit=25, offset=0, verdict=None, search=None):
        where, args = [], []
        if verdict:
            where.append("verdict = ?")
            args.append(verdict)
        if search:
            term = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            where.append("url LIKE ? ESCAPE '\\'")
            args.append(f"%{term}%")
        clause = " WHERE " + " AND ".join(where) if where else ""
        with self._connect() as con:
            total = con.execute("SELECT COUNT(*) FROM scans" + clause, args).fetchone()[0]
            rows = con.execute(
                f"SELECT {', '.join(COLUMNS)} FROM scans{clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                args + [limit, offset]).fetchall()
        return total, [dict(r) for r in rows]

    def get(self, scan_id):
        with self._connect() as con:
            row = con.execute("SELECT id, details FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return None
        return {**json.loads(row["details"]), "scan_id": row["id"]}

    def delete(self, scan_id):
        with self._connect() as con, con:
            return con.execute("DELETE FROM scans WHERE id = ?", (scan_id,)).rowcount > 0

    def all_rows(self):
        with self._connect() as con:
            rows = con.execute(f"SELECT {', '.join(COLUMNS)} FROM scans ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]


def safe_cell(value):
    """Stop spreadsheet apps from running a cell as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def to_csv(rows, columns):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([safe_cell(row.get(c)) for c in columns])
    return buf.getvalue()
