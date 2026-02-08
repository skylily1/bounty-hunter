from __future__ import annotations

import sqlite3
from pathlib import Path


def ensure_dealflow_tables(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS raw_bounties (
            id TEXT PRIMARY KEY,
            program_name TEXT NOT NULL,
            platform TEXT NOT NULL,
            url TEXT,
            max_payout REAL,
            scope_json TEXT DEFAULT '{}',
            repo_url TEXT,
            category TEXT,
            audit_type TEXT DEFAULT 'blackbox',
            reward_range TEXT DEFAULT 'unknown',
            domains_json TEXT DEFAULT '[]',
            tags TEXT DEFAULT '[]',
            raw_data_json TEXT DEFAULT '{}',
            first_seen_at TEXT,
            last_fetched_at TEXT,
            status TEXT DEFAULT 'active',
            UNIQUE(platform, program_name)
        )
        """
    )
    for column, definition in (
        ("audit_type", "TEXT DEFAULT 'blackbox'"),
        ("reward_range", "TEXT DEFAULT 'unknown'"),
        ("domains_json", "TEXT DEFAULT '[]'"),
        ("contest_end_date", "TEXT"),  # ISO date for time-limited contests
        ("language", "TEXT"),  # Primary language/stack (solidity, rust, python, etc)
        ("total_paid_out", "REAL DEFAULT 0"),  # Total bounties paid by program
        ("scope_count", "INTEGER DEFAULT 0"),  # Number of assets in scope
    ):
        try:
            conn.execute(f"ALTER TABLE raw_bounties ADD COLUMN {column} {definition}")
        except sqlite3.OperationalError:
            pass
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS raw_defi_protocols (
            id TEXT PRIMARY KEY,
            protocol_name TEXT NOT NULL,
            chain TEXT,
            tvl_usd REAL,
            launch_date TEXT,
            contract_addresses_json TEXT DEFAULT '[]',
            category TEXT,
            has_bounty INTEGER DEFAULT 0,
            bounty_id TEXT,
            raw_data_json TEXT DEFAULT '{}',
            first_seen_at TEXT,
            last_fetched_at TEXT,
            UNIQUE(protocol_name, chain)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS alpha_opportunities (
            id TEXT PRIMARY KEY,
            source_table TEXT NOT NULL,
            source_id TEXT NOT NULL,
            name TEXT NOT NULL,
            type TEXT NOT NULL,
            expected_value_usd REAL NOT NULL,
            probability_score REAL NOT NULL,
            max_payout_usd REAL,
            estimated_cost_usd REAL,
            reasoning TEXT,
            factors_json TEXT DEFAULT '{}',
            priority_rank INTEGER,
            status TEXT DEFAULT 'new',
            created_at TEXT,
            last_scored_at TEXT,
            UNIQUE(source_table, source_id)
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_alpha_ev ON alpha_opportunities(expected_value_usd DESC)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_alpha_rank ON alpha_opportunities(priority_rank ASC)"
    )
    # Add new columns to alpha_opportunities for quick wins
    for column, definition in (
        ("contest_end_date", "TEXT"),
        ("language", "TEXT"),
        ("total_paid_out", "REAL DEFAULT 0"),
        ("scope_count", "INTEGER DEFAULT 0"),
    ):
        try:
            conn.execute(f"ALTER TABLE alpha_opportunities ADD COLUMN {column} {definition}")
        except sqlite3.OperationalError:
            pass
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS collector_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            collector_type TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT,
            records_fetched INTEGER DEFAULT 0,
            records_new INTEGER DEFAULT 0,
            records_updated INTEGER DEFAULT 0,
            error_message TEXT,
            status TEXT DEFAULT 'running'
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_executions (
            id TEXT PRIMARY KEY,
            status TEXT DEFAULT 'pending',
            opportunities_json TEXT,
            current_agent TEXT,
            current_tool TEXT,
            current_action TEXT,
            progress INTEGER DEFAULT 0,
            cost_usd REAL DEFAULT 0.0,
            started_at TEXT,
            completed_at TEXT,
            stuck INTEGER DEFAULT 0,
            stuck_reason TEXT,
            stuck_details TEXT,
            findings_json TEXT DEFAULT '[]',
            error_message TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_queue (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_id TEXT NOT NULL,
            target_type TEXT NOT NULL,
            source TEXT NOT NULL,
            status TEXT DEFAULT 'pending',
            scope_hash TEXT,
            governance_id TEXT NOT NULL,
            execution_id TEXT,
            created_at TEXT NOT NULL,
            started_at TEXT,
            completed_at TEXT,
            error_message TEXT
        )
        """
    )
    for column, definition in (
        ("scope_hash", "TEXT"),
        ("execution_id", "TEXT"),
    ):
        try:
            conn.execute(f"ALTER TABLE audit_queue ADD COLUMN {column} {definition}")
        except sqlite3.OperationalError:
            pass
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_history (
            id TEXT PRIMARY KEY,
            target_id TEXT NOT NULL,
            target_url TEXT,
            audit_type TEXT,
            scope_hash TEXT,
            started_at TEXT,
            completed_at TEXT,
            status TEXT,
            findings_count INTEGER DEFAULT 0,
            execution_id TEXT,
            report_path TEXT
        )
        """
    )
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_history_unique ON audit_history(target_id, scope_hash)"
    )
    # Add extra columns to audit_history for source-code audits
    for column, definition in (
        ("audit_mode", "TEXT DEFAULT 'blackbox'"),
        ("analysis_profile", "TEXT"),
        ("fix_proposals_count", "INTEGER DEFAULT 0"),
    ):
        try:
            conn.execute(f"ALTER TABLE audit_history ADD COLUMN {column} {definition}")
        except sqlite3.OperationalError:
            pass
    # Fix proposals table – stores LLM-generated patches for human review
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS fix_proposals (
            id TEXT PRIMARY KEY,
            finding_id TEXT NOT NULL,
            target_id TEXT NOT NULL,
            file_path TEXT NOT NULL,
            patch_content TEXT NOT NULL,
            status TEXT DEFAULT 'proposed',
            created_at TEXT NOT NULL,
            applied_at TEXT
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_fix_proposals_target ON fix_proposals(target_id)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_fix_proposals_finding ON fix_proposals(finding_id)"
    )


def ensure_bounty_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        ensure_dealflow_tables(conn)
        conn.commit()
    finally:
        conn.close()
