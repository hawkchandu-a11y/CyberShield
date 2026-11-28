
import sqlite3
import json
import os

from datetime import datetime


DB_PATH = os.path.join(
    os.path.dirname(__file__),
    "database",
    "scan_history.db"
)


def get_connection():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

    return sqlite3.connect(DB_PATH)


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                risk_score INTEGER,
                risk_level TEXT,
                scan_time TEXT NOT NULL,
                results TEXT
            )
        """)


def save_scan(scan_result):
    url_data = scan_result["url_analysis"]

    with get_connection() as connection:
        connection.execute("""
            INSERT INTO scan_history
            (url, risk_score, risk_level, scan_time, results)
            VALUES (?, ?, ?, ?, ?)
        """, (
            url_data["url"],
            url_data["risk_score"],
            url_data["risk_level"],
            datetime.now().isoformat(timespec="seconds"),
            json.dumps(scan_result)
        ))


def get_scan_history(limit=50):
    with get_connection() as connection:
        cursor = connection.execute("""
            SELECT id, url, risk_score, risk_level, scan_time
            FROM scan_history
            ORDER BY id DESC
            LIMIT ?
        """, (limit,))

        return cursor.fetchall()


def get_scan_by_id(scan_id):
    with get_connection() as connection:
        cursor = connection.execute("""
            SELECT results
            FROM scan_history
            WHERE id = ?
        """, (scan_id,))

        row = cursor.fetchone()

        return json.loads(row[0]) if row else None


initialize_database()
