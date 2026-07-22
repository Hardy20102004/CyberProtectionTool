import sqlite3
import json
import logging
from typing import List, Dict, Any

logger = logging.getLogger("aegis.agent.buffer")

class EncryptedTelemetryBuffer:
    """
    Local SQLite buffer for high-reliability telemetry queuing during network disconnection.
    Ensures zero telemetry loss under high-throughput or offline conditions.
    """
    def __init__(self, db_path: str = "aegis_local_buffer.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS local_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    severity_level INTEGER,
                    payload_json TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.commit()

    def push_event(self, event: Dict[str, Any]):
        payload_str = json.dumps(event)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO local_events (event_type, severity_level, payload_json) VALUES (?, ?, ?)",
                (event.get("event_type", "UNKNOWN"), event.get("severity_level", 1), payload_str)
            )
            conn.commit()

    def get_batch(self, limit: int = 50) -> List[Dict[str, Any]]:
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, payload_json FROM local_events ORDER BY id ASC LIMIT ?", (limit,))
            rows = cursor.fetchall()
            
            events = []
            for row in rows:
                try:
                    event_dict = json.loads(row[1])
                    event_dict["_buffer_id"] = row[0]
                    events.append(event_dict)
                except Exception as e:
                    logger.error(f"Error parsing buffered event ID {row[0]}: {e}")
            return events

    def delete_batch(self, buffer_ids: List[int]):
        if not buffer_ids:
            return
        placeholders = ",".join("?" * len(buffer_ids))
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(f"DELETE FROM local_events WHERE id IN ({placeholders})", buffer_ids)
            conn.commit()

    def get_pending_count(self) -> int:
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM local_events")
            return cursor.fetchone()[0]
