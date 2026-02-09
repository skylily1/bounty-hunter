
    return result


# =============================================================================
# Automation Pipeline Endpoints
# =============================================================================


def _automation_pid_path() -> Path:
    return _bounty_db_path().parent / "automation.pid"


@app.get("/api/automation/status")
async def get_automation_status() -> dict:
    """Get automation pipeline status."""
    from agent_builder.hive.automation_orchestrator import ensure_automation_db
    from agent_builder.hive.activity_tracker import get_activity_tracker

    db_path = _bounty_db_path()
    ensure_automation_db(db_path)

    conn = sqlite3.connect(db_path)
    conn.row_factory = _row_to_dict
    try:
        queue_stats = conn.execute(
            """
            SELECT status, COUNT(*) as count
            FROM auto_audit_queue
            GROUP BY status
            """
        ).fetchall()

        recent_runs = conn.execute(
            """
            SELECT phase, status, records_processed, started_at
            FROM automation_runs
            ORDER BY started_at DESC
            LIMIT 10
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

        tracker = get_activity_tracker()
        return {
            "daemon_running": daemon_running,
            "daemon_pid": daemon_pid,
            "queue_stats": {row["status"]: row["count"] for row in queue_stats},
            "recent_runs": recent_runs,
            "current_activities": tracker.get_current_activities(),
        }
    finally:
        conn.close()


@app.post("/api/automation/start")
async def start_automation(background_tasks: BackgroundTasks) -> dict:
    """Start the automation daemon."""
    from agent_builder.hive.automation_orchestrator import get_orchestrator

    db_path = _bounty_db_path()
    orchestrator = get_orchestrator(db_path)

    if orchestrator._running:
        return {"status": "already_running"}

    background_tasks.add_task(orchestrator.start)

    pid_file = _automation_pid_path()
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    pid_file.write_text(str(os.getpid()))

    return {"status": "started"}


@app.post("/api/automation/stop")
async def stop_automation() -> dict:
    """Stop the automation daemon."""
    from agent_builder.hive.automation_orchestrator import get_orchestrator, reset_orchestrator

    db_path = _bounty_db_path()
    orchestrator = get_orchestrator(db_path)

    if not orchestrator._running:
        return {"status": "not_running"}

    orchestrator.stop()
    reset_orchestrator()

    pid_file = _automation_pid_path()
    if pid_file.exists():
        pid_file.unlink()

    return {"status": "stopped"}


@app.get("/api/automation/queue")
async def get_audit_queue(
    status: Optional[str] = None,
    limit: int = 50,
) -> dict:
    """Get auto-audit queue."""
    from agent_builder.hive.automation_orchestrator import ensure_automation_db

    db_path = _bounty_db_path()
    ensure_automation_db(db_path)

    conn = sqlite3.connect(db_path)
    conn.row_factory = _row_to_dict
    try:
        query = "SELECT * FROM auto_audit_queue"
        params: list = []

        if status:
            query += " WHERE status = ?"
            params.append(status)

        query += " ORDER BY expected_value_usd DESC LIMIT ?"
        params.append(limit)

        rows = conn.execute(query, params).fetchall()
        return {"queue": rows, "total": len(rows)}
    finally:
        conn.close()


@app.post("/api/automation/queue/{item_id}/retry")
async def retry_audit_queue_item(item_id: int) -> dict:
    """Retry a failed audit."""
    from agent_builder.hive.automation_orchestrator import ensure_automation_db

    db_path = _bounty_db_path()
    ensure_automation_db(db_path)

    conn = sqlite3.connect(db_path)
    try:
        cursor = conn.execute(
            """
            UPDATE auto_audit_queue
            SET status = 'queued',
                attempts = 0,
                next_retry_at = NULL,
                last_error_at = NULL,
                error_message = NULL,
                completed_at = NULL,
                started_at = NULL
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


@app.delete("/api/automation/queue/{item_id}")
async def delete_audit_queue_item(item_id: int) -> dict:
    """Remove an item from the queue."""
    from agent_builder.hive.automation_orchestrator import ensure_automation_db

    db_path = _bounty_db_path()
    ensure_automation_db(db_path)

    conn = sqlite3.connect(db_path)
    try:
        cursor = conn.execute(
            "DELETE FROM auto_audit_queue WHERE id = ?",
            (item_id,),
        )
        conn.commit()

        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Item not found")

        return {"status": "deleted", "id": item_id}
    finally:
        conn.close()


def _record_guided_audit_history(
    db_path: Path,
    queue_item: dict,
    target: str,
    findings_count: int,
    report_path: Optional[Path],
    execution_id: Optional[str],
) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO audit_history
            (id, target_id, target_url, audit_type, scope_hash, started_at, completed_at, status, findings_count, execution_id, report_path)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"AUD-{queue_item['id']}",
                queue_item["target_id"],
                target,
                queue_item["target_type"],
                queue_item.get("scope_hash"),
                queue_item.get("started_at"),
                datetime.now().isoformat(),
                "completed",
                findings_count,
                execution_id,
                str(report_path) if report_path else None,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _mark_guided_audit_status(
    db_path: Path,
    queue_id: int,
    status: str,
    error: Optional[str] = None,
) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            UPDATE audit_queue
            SET status = ?, completed_at = ?, error_message = ?
            WHERE id = ?
            """,
            (
                status,
                datetime.now().isoformat(),
                error[:500] if error else None,
                queue_id,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _build_execution_step_summary(execution: dict) -> tuple[list[dict], dict]:
    steps: list[dict] = []
    skipped_reasons: list[str] = []

    for subtask in execution.get("subtasks", []) if execution else []:
        result = subtask.get("result") or {}
        outputs = result.get("outputs") if isinstance(result, dict) else {}
        outputs = outputs if isinstance(outputs, dict) else {}

        status_raw = str(result.get("status") or subtask.get("status") or "").upper()
        skipped = False
        if str(subtask.get("status", "")).lower() == "skipped":
            skipped = True
        if status_raw in {"SKIP", "SKIPPED"}:
            skipped = True
        if outputs.get("skipped") is True:
            skipped = True

        skip_reason = outputs.get("skip_reason") or result.get("skip_reason")
        if skipped and not skip_reason:
            skip_reason = result.get("summary")

        fallback_used = bool(outputs.get("fallback_used"))
        fallback_reason = outputs.get("fallback_reason")

        if skipped and skip_reason:
            skipped_reasons.append(skip_reason)

        steps.append({
            "id": subtask.get("id"),
            "agent": subtask.get("role") or subtask.get("agent_id"),
            "description": subtask.get("description"),
            "status": "SKIP" if skipped else status_raw or "PENDING",
            "summary": result.get("summary") if isinstance(result, dict) else None,
            "skipped": skipped,
            "skip_reason": skip_reason,
            "fallback_used": fallback_used,
            "fallback_reason": fallback_reason,
        })

    summary = {
        "total_steps": len(steps),
        "skipped_steps": sum(1 for step in steps if step.get("skipped")),
        "skipped_reasons": list(dict.fromkeys(skipped_reasons)),
    }
    return steps, summary


async def _run_guided_queue_execution(
    execution_id: str,
    task: str,
    config: dict,
    queue_item: dict,
) -> None:
    await _run_swarm_execution(execution_id, task, config)

    execution = swarm_store.get_execution(execution_id)
    if not execution:
        _mark_guided_audit_status(_bounty_db_path(), queue_item["id"], "failed", "Execution missing")
        return

    status = str(_execution_field(execution, "status", "") or "").lower()
    if status != ExecutionStatus.COMPLETED.value:
        _mark_guided_audit_status(
            _bounty_db_path(),
            queue_item["id"],
            "failed",
            _execution_field(execution, "error") or "Execution failed",
        )
        return

    result = _execution_field(execution, "result") or {}
    findings_count = len(result.get("findings") or [])
    execution_detail = swarm_store.get_execution_with_subtasks(execution_id)
    if execution_detail:
        steps, summary = _build_execution_step_summary(execution_detail)
        result["steps"] = steps
        result["steps_summary"] = summary
    report_path = None
    try:
        from agent_builder.hive.report_generator import BountyReportGenerator

        generator = BountyReportGenerator(Path("reports"))
        report_path = await generator.generate(
            queue_item.get("name") or "Guided Audit",
            queue_item["target_id"],
            result,
        )
    except Exception as exc:
        logger.exception("Failed to generate audit report: %s", exc)

    _record_guided_audit_history(
        _bounty_db_path(),
        queue_item,
        queue_item.get("target") or "",
        findings_count,
        report_path,
        execution_id,
    )
    _mark_guided_audit_status(_bounty_db_path(), queue_item["id"], "completed")


@app.post("/api/audit/queue")
async def enqueue_guided_audit(request: AuditQueueRequest, background_tasks: BackgroundTasks) -> dict:
    """Queue a guided audit request for orchestration."""
    conn = _ensure_bounty_db()
    conn.row_factory = _row_to_dict
    try:
        target_url = ""
        scope_rules = ""
        if request.source == "alpha":
            opp = conn.execute(
                "SELECT * FROM alpha_opportunities WHERE id = ?",
                (request.target_id,),
            ).fetchone()
            if opp:
                source_row = conn.execute(
                    f"SELECT * FROM {opp['source_table']} WHERE id = ?",
                    (opp["source_id"],),
                ).fetchone()
                if source_row:
                    target_url = source_row.get("url") or source_row.get("repo_url") or ""
        else:
            target_row = conn.execute(
                "SELECT * FROM targets WHERE id = ?",
                (request.target_id,),
            ).fetchone()
            if target_row:
                if request.target_type == "code":
                    target_url = target_row.get("local_path") or target_row.get("repo_url") or ""
                else:
                    target_url = target_row.get("target_url") or target_row.get("program_url") or ""
                scope_rules = target_row.get("scope_rules") or ""

        scope_hash = _hash_audit_scope(request.target_type, target_url, scope_rules)
        recent = conn.execute(
            """
            SELECT * FROM audit_history
            WHERE target_id = ?
            AND scope_hash = ?
            AND completed_at >= ?
            AND status = 'completed'
            ORDER BY completed_at DESC
            LIMIT 1
            """,
            (
                request.target_id,
                scope_hash,
                (datetime.now() - timedelta(days=7)).isoformat(),
            ),
        ).fetchone()
        if recent and not request.force:
            return {
                "status": "recent",
                "message": "Recent audit already completed for this scope",
                "last_audit": dict(recent),
            }

        governance_id = f"GOV-AQ-{uuid.uuid4().hex[:8]}"
        cursor = conn.execute(
            """
            INSERT INTO audit_queue
            (target_id, target_type, source, status, scope_hash, governance_id, created_at)
            VALUES (?, ?, ?, 'pending', ?, ?, ?)
            """,
            (
                request.target_id,
                request.target_type,
                request.source,
                scope_hash,
                governance_id,
                datetime.now().isoformat(),
            ),
        )
        if request.source == "alpha":
            conn.execute(
                "UPDATE alpha_opportunities SET status = 'queued' WHERE id = ?",
                (request.target_id,),
            )
        conn.commit()
        queue_id = cursor.lastrowid
        if not request.auto_start or not hive_runtime:
            return {
                "queue_id": queue_id,
                "governance_id": governance_id,
                "status": "queued",
                "auto_started": False,
            }

        from agent_builder.hive.automation_orchestrator import _resolve_guided_target

        queue_item = {
            "id": queue_id,
            "target_id": request.target_id,
            "target_type": request.target_type,
            "source": request.source,
            "scope_hash": scope_hash,
            "governance_id": governance_id,
        }
        name, target = _resolve_guided_target(_bounty_db_path(), queue_item)
        if not target:
            return {
                "queue_id": queue_id,
                "governance_id": governance_id,
                "status": "queued",
                "auto_started": False,
                "message": "Target not found for auto-start",
            }

        started_at = datetime.now().isoformat()
        execution_id = f"audit-{uuid.uuid4().hex[:8]}"
        queue_item.update({"name": name, "target": target, "started_at": started_at})

        conn.execute(
            """
            UPDATE audit_queue
            SET status = 'running', started_at = ?, execution_id = ?
            WHERE id = ?
            """,
            (started_at, execution_id, queue_id),
        )
        conn.commit()

        if request.target_type == "blackbox":
            task = (
                f"Run a black-box web audit for {name} ({target}). "
                "Focus on recon, parameter mining, SQLi, XSS, aggregation, and validation."
            )
        else:
            task = (
                f"Run a guided code security audit for {name} ({target}). "
                "Focus on high-impact vulnerabilities and fresh attack surface."
            )
        config = {
            "intent": "audit",
            "source": request.source,
            "target_id": request.target_id,
            "triage": True,
            "audit_queue_id": queue_id,
            "audit_target_type": request.target_type,
            "audit_scope_hash": scope_hash,
            "audit_target": target,
            "audit_target_name": name,
            "governance_id": governance_id,
        }

        swarm_store.create_execution(
            execution_id=execution_id,
            task=task,
            config=config,
        )

        await manager.broadcast({
            "type": "swarm_execution",
            "event": "started",
            "execution_id": execution_id,
            "task": task,
            "timestamp": datetime.now().isoformat(),
        })

        background_tasks.add_task(
            _run_guided_queue_execution,
            execution_id,
            task,
            config,
            queue_item,
        )

        return {
            "queue_id": queue_id,
            "governance_id": governance_id,
            "status": "running",
            "execution_id": execution_id,
            "auto_started": True,
        }
    finally:
        conn.close()


@app.get("/api/audit/history/{target_id}/report")
async def get_latest_audit_report(target_id: str):
    """Get the latest audit report for a target."""
    conn = _ensure_bounty_db()
    conn.row_factory = _row_to_dict
    try:
        row = conn.execute(
            """
            SELECT report_path
            FROM audit_history
            WHERE target_id = ? AND report_path IS NOT NULL
            ORDER BY completed_at DESC
            LIMIT 1
            """,
            (target_id,),
        ).fetchone()
    finally:
        conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Report not found")

    report_path = Path(row["report_path"])
    if not report_path.is_absolute():
        report_path = (PROJECT_ROOT / report_path).resolve()
    if not report_path.exists():
        raise HTTPException(status_code=404, detail="Report not found")

    return FileResponse(report_path, media_type="text/markdown", filename=report_path.name)


@app.get("/api/audit/queue/running")
async def get_running_guided_audits() -> dict:
    """List guided audits currently marked as running."""
    conn = _ensure_bounty_db()
    conn.row_factory = _row_to_dict
    try:
        rows = conn.execute(
            """
            SELECT id, target_id, target_type, source, status, execution_id, started_at
            FROM audit_queue
            WHERE status = 'running'
            ORDER BY started_at DESC
            """,
        ).fetchall()
        return {"running": rows}
    finally:
        conn.close()


@app.post("/api/automation/queue/add")
async def add_to_audit_queue(opportunity_id: str) -> dict:
    """Manually add an opportunity to the audit queue."""
    from agent_builder.hive.automation_orchestrator import ensure_automation_db

    db_path = _bounty_db_path()
    ensure_automation_db(db_path)

    conn = sqlite3.connect(db_path)
    conn.row_factory = _row_to_dict
    try:
        opp = conn.execute(
            """
            SELECT id, name, expected_value_usd, probability_score
            FROM alpha_opportunities
            WHERE id = ?
            """,
            (opportunity_id,),
        ).fetchone()

        if not opp:
            raise HTTPException(status_code=404, detail="Opportunity not found")

        conn.execute(
            """
            INSERT OR IGNORE INTO auto_audit_queue
            (opportunity_id, name, expected_value_usd, probability_score, queued_at, status)
            VALUES (?, ?, ?, ?, ?, 'queued')
            """,
            (
                opp["id"],
                opp["name"],
                opp["expected_value_usd"],
                opp["probability_score"],
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        conn.commit()

        return {"status": "queued", "opportunity_id": opportunity_id}
    finally:
        conn.close()


@app.get("/api/reports")
async def list_reports(output_dir: Optional[str] = None) -> dict:
    """List generated bounty reports."""
    from agent_builder.hive.report_generator import BountyReportGenerator

    generator = BountyReportGenerator(Path(output_dir) if output_dir else None)
    reports = generator.list_reports()
    return {"reports": reports, "total": len(reports)}


@app.get("/api/reports/{report_name}")
async def get_report(report_name: str) -> dict:
    """Get a specific report content."""
    from agent_builder.hive.report_generator import BountyReportGenerator

    generator = BountyReportGenerator()
    reports = generator.list_reports()
    report = next((r for r in reports if r["name"] == report_name), None)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    content = generator.get_report_content(report["path"])
    return {
        "name": report_name,
        "path": report["path"],
        "content": content,
        "created_at": report["created_at"],
        "size_bytes": report["size_bytes"],
    }


@app.get("/api/reports/{report_name}/download")
async def download_report(report_name: str):
    """Download a report as a file."""
    from agent_builder.hive.report_generator import BountyReportGenerator

    generator = BountyReportGenerator()
    reports = generator.list_reports()
    report = next((r for r in reports if r["name"] == report_name), None)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    return FileResponse(
        report["path"],
        media_type="text/markdown",
        filename=f"{report_name}.md",
    )


@app.delete("/api/reports/{report_name}")
async def delete_report(report_name: str) -> dict:
    """Delete a report."""
    from agent_builder.hive.report_generator import BountyReportGenerator

    generator = BountyReportGenerator()
    reports = generator.list_reports()
    report = next((r for r in reports if r["name"] == report_name), None)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    Path(report["path"]).unlink()
    return {"status": "deleted", "name": report_name}


@app.get("/api/report/{target_id}/pdf")
async def generate_report_pdf(target_id: str):
    """Generate PDF report for a completed audit."""
    from agent_builder.hive.report_generator import BountyReportGenerator

    conn = _ensure_bounty_db()
    conn.row_factory = _row_to_dict
    try:
        audit = conn.execute(
            """
            SELECT report_path
            FROM auto_audit_queue
            WHERE opportunity_id = ? AND status = 'completed'
            ORDER BY completed_at DESC
            LIMIT 1
            """,
            (target_id,),
        ).fetchone()
        target = conn.execute("SELECT * FROM targets WHERE id = ?", (target_id,)).fetchone()
        findings = conn.execute(
            "SELECT * FROM findings WHERE target_id = ? ORDER BY created_at DESC",
            (target_id,),
        ).fetchall()
    finally:
        conn.close()

    report_path = Path(audit.get("report_path")) if audit and audit.get("report_path") else None
    if report_path and not report_path.is_absolute():
        report_path = (PROJECT_ROOT / report_path).resolve()
    if not report_path or not report_path.exists():
        generator = BountyReportGenerator()
        target_name = (target or {}).get("name") or target_id
        findings_payload = []
        for row in findings or []:
            detail = row.get("detail") or ""
            payload = {}
            if detail:
                try:
                    payload = json.loads(detail)
                except json.JSONDecodeError:
                    payload = {"evidence": detail}
            payload.setdefault("id", row.get("id"))
            payload.setdefault("title", row.get("title"))
            payload.setdefault("severity", row.get("severity"))
            payload.setdefault("description", payload.get("description") or "")
            payload.setdefault("recommendation", payload.get("recommendation") or "")
            findings_payload.append(payload)
        result_payload = {"target": (target or {}).get("target_url") or target_name, "findings": findings_payload}
        report_path = await generator.generate(target_name, target_id, result_payload)

    if not report_path or not report_path.exists():
        raise HTTPException(status_code=404, detail="Report not found")

    markdown_content = report_path.read_text()
    pdf_bytes = markdown_to_pdf(markdown_content)
    if pdf_bytes is None:
        raise HTTPException(status_code=501, detail="PDF generation not available")

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=report_{target_id}.pdf"},
    )


def markdown_to_pdf(markdown_content: str) -> Optional[bytes]:
    """Convert markdown to PDF bytes."""
    try:
        import markdown
        from weasyprint import HTML
    except ImportError:
        return None

    html_content = markdown.markdown(
        markdown_content,
        extensions=['tables', 'fenced_code', 'codehilite'],
    )
    full_html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <style>
            body {{
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
                line-height: 1.6;
                max-width: 800px;
                margin: 0 auto;
                padding: 40px;
                color: #1a1a1a;
            }}
            h1 {{ color: #0066cc; border-bottom: 2px solid #0066cc; padding-bottom: 10px; }}
            h2 {{ color: #333; margin-top: 30px; }}
            h3 {{ color: #555; }}
            code {{ background: #f4f4f4; padding: 2px 6px; border-radius: 3px; }}
            pre {{ background: #1e1e1e; color: #d4d4d4; padding: 16px; border-radius: 6px; overflow-x: auto; }}
            table {{ border-collapse: collapse; width: 100%; margin: 20px 0; }}
            th, td {{ border: 1px solid #ddd; padding: 12px; text-align: left; }}
            th {{ background: #f8f8f8; }}
            .severity-critical {{ color: #dc2626; font-weight: bold; }}
            .severity-high {{ color: #ea580c; font-weight: bold; }}
            .severity-medium {{ color: #ca8a04; font-weight: bold; }}
            .severity-low {{ color: #16a34a; font-weight: bold; }}
        </style>
    </head>
    <body>
        {html_content}
    </body>
    </html>
    """
    html = HTML(string=full_html)
    return html.write_pdf()


@app.get("/api/automation/dashboard")
async def get_automation_dashboard() -> dict:
    """Get comprehensive automation dashboard data."""
    from agent_builder.hive.automation_orchestrator import ensure_automation_db
    from agent_builder.hive.report_generator import BountyReportGenerator
    from agent_builder.hive.activity_tracker import get_activity_tracker

    db_path = _bounty_db_path()
    ensure_automation_db(db_path)

    conn = sqlite3.connect(db_path)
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
            FROM auto_audit_queue
            GROUP BY status
            """
        ).fetchall()

        collector_stats = conn.execute(
            """
            SELECT collector_type,
                   COUNT(*) as runs,
                   SUM(records_new) as total_new,
                   MAX(started_at) as last_run
            FROM collector_runs
            WHERE status = 'success'
            GROUP BY collector_type
            """
        ).fetchall()

        recent_completions = conn.execute(
            """
            SELECT name, expected_value_usd, completed_at, report_path,
                   findings_count, critical_count, high_count
            FROM auto_audit_queue
            WHERE status = 'completed'
            ORDER BY completed_at DESC
            LIMIT 10
            """
        ).fetchall()
    finally:
        conn.close()

    generator = BountyReportGenerator()
    reports = generator.list_reports()

    pid_file = _automation_pid_path()
    daemon_running = pid_file.exists()

    tracker = get_activity_tracker()

    return {
        "daemon_running": daemon_running,
        "pipeline": {
            "raw_bounties": raw_bounties_count,
            "alpha_opportunities": alpha_count,
            "reports_generated": len(reports),
        },
        "queue": {row["status"]: row["count"] for row in queue_stats},
        "collectors": collector_stats,
        "recent_completions": recent_completions,
        "current_activities": tracker.get_current_activities(),
    }

async def _run_full_hunt_pipeline(target_id: str, target_url: str):
    """
    Background task: runs recon, then audit with REAL-TIME streaming output.
    Every line of tool output is broadcast immediately as it's produced.
    """
    import shutil
    from urllib.parse import urlparse as _urlparse, parse_qs

    def update_status(status: str, message: str = ""):
        conn = _ensure_bounty_db()
        try:
            conn.execute("UPDATE targets SET status = ?, notes = ? WHERE id = ?", (status, message, target_id))
            conn.commit()
        finally:
            conn.close()

    async def stream_tool(tool_name: str, args: list, timeout: int = 30, max_lines: int = 200) -> list[str]:
        """Run a tool and stream its output line by line in real-time."""
        tool_path = shutil.which(tool_name)
        if not tool_path:
            await _broadcast_activity({
                "type": "agent_tool",
                "target_id": target_id,
                "agent": tool_name,
                "status": "error",
                "message": f"{tool_name} not installed",
            })
            return []

        cmd_str = f"{tool_name} {' '.join(args)}"
        await _broadcast_activity({
