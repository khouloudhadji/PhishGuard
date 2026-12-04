
import sqlite3
import json

from pathlib import Path
from datetime import datetime, timezone


DATABASE_PATH = Path(__file__).resolve().parent.parent / "phishguard.db"


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_database():
    connection = get_connection()

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                target TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                indicators TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        connection.commit()

    finally:
        connection.close()


def save_scan(scan_type, target, result):
    if scan_type not in ("URL", "EMAIL"):
        raise ValueError("Invalid scan type.")

    if scan_type == "URL":
        risk = result.get("risk", {})
        indicators = risk.get("indicators", [])

    else:
        risk = result.get("risk", {})

        header_indicators = (
            result.get("header_analysis", {}).get("indicators", [])
        )

        url_indicators = []

        for item in result.get("url_analysis", []):
            if item.get("status") == "analyzed":
                url_risk = item.get("analysis", {}).get("risk", {})
                url_indicators.extend(url_risk.get("indicators", []))

        indicators = header_indicators + url_indicators

    created_at = datetime.now(timezone.utc).isoformat()

    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            INSERT INTO scan_history (
                scan_type,
                target,
                risk_score,
                risk_level,
                indicators,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                scan_type,
                target,
                risk.get("risk_score", 0),
                risk.get("risk_level", "UNKNOWN"),
                json.dumps(indicators),
                created_at
            )
        )

        connection.commit()
        return cursor.lastrowid

    finally:
        connection.close()


def get_all_scans():
    connection = get_connection()

    try:
        rows = connection.execute(
            """
            SELECT *
            FROM scan_history
            ORDER BY id DESC
            """
        ).fetchall()

        scans = []

        for row in rows:
            scan = dict(row)
            scan["indicators"] = json.loads(scan["indicators"])
            scans.append(scan)

        return scans

    finally:
        connection.close()


def delete_scan(scan_id):
    connection = get_connection()

    try:
        cursor = connection.execute(
            "DELETE FROM scan_history WHERE id = ?",
            (scan_id,)
        )

        connection.commit()
        return cursor.rowcount > 0

    finally:
        connection.close()
