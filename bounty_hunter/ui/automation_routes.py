"""
Automation routes for Bounty Hunter UI.

Migrated from agent-builder ui/app.py on 2026-02-09.
These routes provide:
- Queue management for batch audits
- Background processing of audits
- Status tracking and dashboard
- Report generation
"""

import os
import sqlite3
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, HTTPException
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel

router = APIRouter(prefix="/api/automation", tags=["automation"])


# =============================================================================
# Database Helpers
# =============================================================================

def _bounty_db_path() -> Path:
    """Return path to the bounty/audit database."""
    db_dir = Path.home() / ".bounty-hunter" / "db"
    db_dir.mkdir(parents=True, exist_ok=True)
    return db_dir / "dealflow.db"


def _row_to_dict(cursor, row):
    """Convert sqlite3 row to dictionary."""
    return {col[0]: row[idx] for idx, col in enumerate(cursor.description)}


def _automation_pid_path() -> Path:
    return _bounty_db_path().parent / "automation.pid"


# =============================================================================
# Routes
# =============================================================================

@router.get("/status")
async def get_automation_status() -> dict:
    """Get automation pipeline status."""
    from bounty_hunter.db.bounty_db import ensure_dealflow_tables
    
    db_path = _bounty_db_path()
    conn = sqlite3.connect(db_path)
    ensure_dealflow_tables(conn)
    conn.row_factory = _row_to_dict
    
    try:
        queue_stats = conn.execute(
            """
            SELECT status, COUNT(*) as count
            FROM audit_queue
            GROUP BY status
            """
        ).fetchall()

        pid_file = _automation_pid_path()
        daemon_running = pid_file.exists()
        daemon_pid = None
        if daemon_running:
            try:
                daemon_pid = int(pid_file.read_text().strip())
                os.kill(daemon_pid, 0)
            except (ValueError, OSError):
                daemon_running = False
                daemon_pid = None

        return {
            "daemon_running": daemon_running,
            "daemon_pid": daemon_pid,
            "queue_stats": {row["status"]: row["count"] for row in queue_stats},
        }
    finally:
        conn.close()


@router.get("/queue")
async def get_audit_queue(
    status: Optional[str] = None,
    limit: int = 50,
) -> dict:
    """Get audit queue."""
    from bounty_hunter.db.bounty_db import ensure_dealflow_tables
    
    db_path = _bounty_db_path()
    conn = sqlite3.connect(db_path)
    ensure_dealflow_tables(conn)
    conn.row_factory = _row_to_dict
    
    try:
        query = "SELECT * FROM audit_queue"
        params: list = []

        if status:
            query += " WHERE status = ?"
            params.append(status)

        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        rows = conn.execute(query, params).fetchall()
        return {"queue": rows, "total": len(rows)}
    finally:
        conn.close()


@router.post("/queue/{item_id}/retry")
async def retry_audit_queue_item(item_id: int) -> dict:
    """Retry a failed audit."""
    from bounty_hunter.db.bounty_db import ensure_dealflow_tables
    
    db_path = _bounty_db_path()
    conn = sqlite3.connect(db_path)
    ensure_dealflow_tables(conn)
    
    try:
        cursor = conn.execute(
            """
            UPDATE audit_queue
            SET status = 'pending',
                error_message = NULL,
                completed_at = NULL
            WHERE id = ? AND status = 'failed'
            """,
            (item_id,),
        )
        conn.commit()

        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Item not found or not in failed status")

        return {"status": "requeued", "id": item_id}
    finally:
        conn.close()


@router.delete("/queue/{item_id}")
async def delete_audit_queue_item(item_id: int) -> dict:
    """Remove an item from the queue."""
    from bounty_hunter.db.bounty_db import ensure_dealflow_tables
    
    db_path = _bounty_db_path()
    conn = sqlite3.connect(db_path)
    ensure_dealflow_tables(conn)
    
    try:
        cursor = conn.execute(
            "DELETE FROM audit_queue WHERE id = ?",
            (item_id,),
        )
        conn.commit()

        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Item not found")

        return {"status": "deleted", "id": item_id}
    finally:
        conn.close()


@router.get("/dashboard")
async def get_automation_dashboard() -> dict:
    """Get comprehensive automation dashboard data."""
    from bounty_hunter.db.bounty_db import ensure_dealflow_tables
    
    db_path = _bounty_db_path()
    conn = sqlite3.connect(db_path)
    ensure_dealflow_tables(conn)
    conn.row_factory = _row_to_dict
    
    try:
        raw_bounties_count = conn.execute(
            "SELECT COUNT(*) AS count FROM raw_bounties"
        ).fetchone()["count"]
        
        alpha_count = conn.execute(
            "SELECT COUNT(*) AS count FROM alpha_opportunities WHERE status != 'dismissed'"
        ).fetchone()["count"]

        queue_stats = conn.execute(
            """
            SELECT status, COUNT(*) as count
            FROM audit_queue
            GROUP BY status
            """
        ).fetchall()

        return {
            "raw_bounties_count": raw_bounties_count,
            "alpha_opportunities_count": alpha_count,
            "queue_stats": {row["status"]: row["count"] for row in queue_stats},
        }
    finally:
        conn.close()
