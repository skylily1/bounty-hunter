#!/usr/bin/env python3
"""
Submission Pipeline - End-to-End Bounty Submission System

The complete pipeline from discovery to submission-ready packet:
1. PoC Generation - Terminal recording of exploit demonstration
2. Gold Report - VRT-compliant professional report
3. AST Patch - Remediation diff from RefactorAgent
4. Packet Assembly - ZIP with all components
5. Human-in-the-Loop Gate - Mandatory review before submission

CRITICAL: This system requires human review before any submission.
Automated submissions without review violate platform ToS and will
result in account bans.

Usage:
    from bounty_hunter.core.submission_pipeline import SubmissionPipeline

    pipeline = SubmissionPipeline(project_root=Path("."))

    # Create submission packet (requires human review)
    packet = pipeline.create_packet(finding, program)

    # Human reviews packet
    pipeline.display_triage_view(packet)

    # Human approves and submits
    if human_approved:
        pipeline.prepare_submission(packet)
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Optional, Any


class SubmissionStatus(Enum):
    """Status of a submission packet."""
    DRAFT = "draft"
    PENDING_REVIEW = "pending_review"
    APPROVED = "approved"
    REJECTED = "rejected"
    SUBMITTED = "submitted"
    ACCEPTED = "accepted"
    DUPLICATE = "duplicate"


class VRTSeverity(Enum):
    """Bugcrowd VRT Severity Levels."""
    P1_CRITICAL = ("P1", "Critical", 9.0, 10.0)
    P2_HIGH = ("P2", "High", 7.0, 8.9)
    P3_MEDIUM = ("P3", "Medium", 4.0, 6.9)
    P4_LOW = ("P4", "Low", 0.1, 3.9)
    P5_INFO = ("P5", "Informational", 0.0, 0.0)

    def __init__(self, code: str, name: str, cvss_min: float, cvss_max: float):
        self.code = code
        self._name = name
        self.cvss_min = cvss_min
        self.cvss_max = cvss_max

    @classmethod
    def from_cvss(cls, score: float) -> "VRTSeverity":
        """Get severity from CVSS score."""
        if score >= 9.0:
            return cls.P1_CRITICAL
        elif score >= 7.0:
            return cls.P2_HIGH
        elif score >= 4.0:
            return cls.P3_MEDIUM
        elif score > 0:
            return cls.P4_LOW
        return cls.P5_INFO


@dataclass
class PoCRecording:
    """Proof of Concept recording."""
    recording_path: Path
    format: str  # "cast" (asciinema), "mp4", "gif"
    duration_seconds: float
    timestamp: str
    checksum: str  # SHA256 for integrity
    description: str
    sanitized: bool = False  # True if PII was removed

    def to_dict(self) -> dict:
        return {
            "recording_path": str(self.recording_path),
            "format": self.format,
            "duration_seconds": self.duration_seconds,
            "timestamp": self.timestamp,
            "checksum": self.checksum,
            "description": self.description,
            "sanitized": self.sanitized,
        }


@dataclass
class RemediationPatch:
    """AST-generated remediation patch."""
    diff_content: str
    target_file: str
    patch_type: str  # "ast_refactor", "manual", "suggested"
    verified: bool = False  # True if patch was tested
    performance_impact: str = "none"  # "none", "minimal", "significant"

    def to_dict(self) -> dict:
        return {
            "target_file": self.target_file,
            "patch_type": self.patch_type,
            "verified": self.verified,
            "performance_impact": self.performance_impact,
            "diff_lines": len(self.diff_content.split("\n")),
        }


@dataclass
class GoldReport:
    """VRT-compliant Gold Standard report."""
    title: str
    severity: VRTSeverity
    cvss_score: Optional[float]
    vrt_category: str
    summary: str
    impact: str
    steps_to_reproduce: list[str]
    affected_asset: str
    remediation: str
    references: list[str] = field(default_factory=list)
    cwe_id: Optional[str] = None
    cve_id: Optional[str] = None

    def to_markdown(self) -> str:
        """Generate VRT-compliant markdown report."""
        steps = "\n".join([f"{i+1}. {step}" for i, step in enumerate(self.steps_to_reproduce)])
        refs = "\n".join([f"- {ref}" for ref in self.references]) if self.references else "_None_"

        cvss_section = f"**CVSS Score:** {self.cvss_score}" if self.cvss_score else ""
        cwe_section = f"**CWE:** {self.cwe_id}" if self.cwe_id else ""
        cve_section = f"**CVE:** {self.cve_id}" if self.cve_id else ""

        return f"""# [{self.severity.code}] {self.title}

> **Generated:** {datetime.now().isoformat()}
> **Status:** PENDING HUMAN REVIEW

---

## Classification

**Severity:** {self.severity.code} - {self.severity._name}
{cvss_section}
**VRT Category:** {self.vrt_category}
{cwe_section}
{cve_section}

---

## Summary

{self.summary}

---

## Affected Asset

`{self.affected_asset}`

---

## Impact

{self.impact}

---

## Steps to Reproduce

{steps}

---

## Remediation

{self.remediation}

---

## References

{refs}

---

## Disclosure Timeline

| Date | Event |
|------|-------|
| {datetime.now().strftime('%Y-%m-%d')} | Vulnerability discovered |
| _TBD_ | Report submitted |
| _TBD_ | Vendor acknowledgment |
| _TBD_ | Fix deployed |

---

*Generated by Sentinel Factory - Submission Pipeline*
*This report requires human review before submission*
"""


@dataclass
class SubmissionPacket:
    """Complete submission packet ready for review."""
    packet_id: str
    program_name: str
    platform: str
    report: GoldReport
    poc_recording: Optional[PoCRecording]
    remediation_patch: Optional[RemediationPatch]
    status: SubmissionStatus
    created_at: str
    reviewed_at: Optional[str] = None
    submitted_at: Optional[str] = None
    reviewer_notes: str = ""
    packet_path: Optional[Path] = None

    def to_dict(self) -> dict:
        return {
            "packet_id": self.packet_id,
            "program_name": self.program_name,
            "platform": self.platform,
            "severity": self.report.severity.code,
            "title": self.report.title,
            "status": self.status.value,
            "created_at": self.created_at,
            "reviewed_at": self.reviewed_at,
            "submitted_at": self.submitted_at,
            "has_poc": self.poc_recording is not None,
            "has_patch": self.remediation_patch is not None,
            "packet_path": str(self.packet_path) if self.packet_path else None,
        }


class PoCGenerator:
    """
    Proof of Concept Generator

    Creates terminal recordings and browser captures to demonstrate
    vulnerabilities. All recordings are sandboxed in /quarantine/.
    """

    def __init__(self, quarantine_dir: Path):
        self.quarantine_dir = quarantine_dir
        self.recordings_dir = quarantine_dir / "poc_recordings"
        self.recordings_dir.mkdir(parents=True, exist_ok=True)

    def record_terminal_session(
        self,
        commands: list[str],
        description: str,
        output_name: str,
    ) -> Optional[PoCRecording]:
        """
        Record a terminal session demonstrating the vulnerability.

        Uses asciinema if available, otherwise creates a log file.
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_name = f"{output_name}_{timestamp}"

        # Try asciinema first
        cast_path = self.recordings_dir / f"{base_name}.cast"
        script_path = self.recordings_dir / f"{base_name}_script.sh"

        # Create script file
        script_content = "#!/bin/bash\n"
        script_content += f"# PoC Recording: {description}\n"
        script_content += f"# Generated: {datetime.now().isoformat()}\n\n"
        script_content += "echo '=== SENTINEL FACTORY PoC RECORDING ==='\n"
        script_content += f"echo 'Timestamp: {timestamp}'\n"
        script_content += "echo ''\n\n"

        for cmd in commands:
            script_content += f"echo '$ {cmd}'\n"
            script_content += f"{cmd}\n"
            script_content += "echo ''\n"

        script_content += "\necho '=== END OF RECORDING ==='\n"
        script_path.write_text(script_content)
        script_path.chmod(0o755)

        # Check if asciinema is available
        try:
            result = subprocess.run(
                ["which", "asciinema"],
                capture_output=True,
                text=True,
            )
            has_asciinema = result.returncode == 0
        except Exception:
            has_asciinema = False

        if has_asciinema:
            try:
                result = subprocess.run(
                    ["asciinema", "rec", "-c", str(script_path), str(cast_path)],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    cwd=str(self.quarantine_dir),
                )

                if cast_path.exists():
                    checksum = self._calculate_checksum(cast_path)
                    return PoCRecording(
                        recording_path=cast_path,
                        format="cast",
                        duration_seconds=self._get_cast_duration(cast_path),
                        timestamp=timestamp,
                        checksum=checksum,
                        description=description,
                        sanitized=False,
                    )
            except Exception as e:
                pass

        # Fallback: Create log file
        log_path = self.recordings_dir / f"{base_name}.log"
        log_content = f"# PoC Recording: {description}\n"
        log_content += f"# Generated: {datetime.now().isoformat()}\n"
        log_content += f"# Note: asciinema not available, using log format\n\n"
        log_content += script_content

        log_path.write_text(log_content)
        checksum = self._calculate_checksum(log_path)

        return PoCRecording(
            recording_path=log_path,
            format="log",
            duration_seconds=0.0,
            timestamp=timestamp,
            checksum=checksum,
            description=description,
            sanitized=False,
        )

    def _calculate_checksum(self, file_path: Path) -> str:
        """Calculate SHA256 checksum of a file."""
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    def _get_cast_duration(self, cast_path: Path) -> float:
        """Get duration from asciinema cast file."""
        try:
            content = cast_path.read_text()
            # First line is header JSON, subsequent lines are events
            lines = content.strip().split("\n")
            if len(lines) > 1:
                last_event = json.loads(lines[-1])
                return float(last_event[0])
        except Exception:
            pass
        return 0.0

    def sanitize_recording(self, recording: PoCRecording) -> PoCRecording:
        """
        Remove PII from a recording.

        Replaces sensitive patterns like emails, API keys, tokens.
        """
        content = recording.recording_path.read_text()

        # Patterns to sanitize
        patterns = [
            (r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", "[EMAIL_REDACTED]"),
            (r"(api[_-]?key|token|secret)['\"]?\s*[:=]\s*['\"]?[a-zA-Z0-9_-]{20,}", "[API_KEY_REDACTED]"),
            (r"Bearer\s+[a-zA-Z0-9_.-]+", "Bearer [TOKEN_REDACTED]"),
            (r"/home/[a-zA-Z0-9_-]+/", "/home/[USER]/"),
            (r"password['\"]?\s*[:=]\s*['\"]?[^'\"\s]+", "password=[REDACTED]"),
        ]

        for pattern, replacement in patterns:
            content = re.sub(pattern, replacement, content, flags=re.IGNORECASE)

        # Write sanitized version
        sanitized_path = recording.recording_path.with_suffix(
            f".sanitized{recording.recording_path.suffix}"
        )
        sanitized_path.write_text(content)

        return PoCRecording(
            recording_path=sanitized_path,
            format=recording.format,
            duration_seconds=recording.duration_seconds,
            timestamp=recording.timestamp,
            checksum=self._calculate_checksum(sanitized_path),
            description=recording.description,
            sanitized=True,
        )


class SubmissionPipeline:
    """
    End-to-End Submission Pipeline

    Coordinates all components to create submission-ready packets
    with mandatory human review gates.
    """

    def __init__(
        self,
        project_root: Path,
        packets_dir: Optional[Path] = None,
    ):
        self.project_root = project_root
        self.packets_dir = packets_dir or (project_root / "reports" / "submission_packets")
        self.packets_dir.mkdir(parents=True, exist_ok=True)

        self.poc_generator = PoCGenerator(project_root / "quarantine")
        self._packets: dict[str, SubmissionPacket] = {}

        # Load existing packets
        self._load_packets()

    def _load_packets(self) -> None:
        """Load existing packet metadata."""
        index_path = self.packets_dir / "packets_index.json"
        if index_path.exists():
            try:
                data = json.loads(index_path.read_text())
                # Just load metadata, not full packets
                for packet_data in data.get("packets", []):
                    self._packets[packet_data["packet_id"]] = None  # Lazy load
            except Exception:
                pass

    def _save_packets_index(self) -> None:
        """Save packets index."""
        index_path = self.packets_dir / "packets_index.json"
        data = {
            "last_updated": datetime.now().isoformat(),
            "packets": [p.to_dict() for p in self._packets.values() if p],
        }
        index_path.write_text(json.dumps(data, indent=2))

    def generate_packet_id(self) -> str:
        """Generate unique packet ID."""
        timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
        random_suffix = hashlib.sha256(os.urandom(8)).hexdigest()[:6]
        return f"SF-{timestamp}-{random_suffix}"

    def create_report(
        self,
        title: str,
        severity: str,
        vrt_category: str,
        summary: str,
        impact: str,
        steps: list[str],
        asset: str,
        remediation: str,
        cvss_score: Optional[float] = None,
        cwe_id: Optional[str] = None,
        references: Optional[list[str]] = None,
    ) -> GoldReport:
        """Create a Gold Standard report."""
        # Determine severity
        if cvss_score:
            vrt_severity = VRTSeverity.from_cvss(cvss_score)
        else:
            severity_map = {
                "critical": VRTSeverity.P1_CRITICAL,
                "high": VRTSeverity.P2_HIGH,
                "medium": VRTSeverity.P3_MEDIUM,
                "low": VRTSeverity.P4_LOW,
                "info": VRTSeverity.P5_INFO,
            }
            vrt_severity = severity_map.get(severity.lower(), VRTSeverity.P3_MEDIUM)

        return GoldReport(
            title=title,
            severity=vrt_severity,
            cvss_score=cvss_score,
            vrt_category=vrt_category,
            summary=summary,
            impact=impact,
            steps_to_reproduce=steps,
            affected_asset=asset,
            remediation=remediation,
            references=references or [],
            cwe_id=cwe_id,
        )

    def create_patch(
        self,
        target_file: str,
        original_content: str,
        patched_content: str,
        patch_type: str = "ast_refactor",
    ) -> RemediationPatch:
        """Create a remediation patch."""
        # Generate unified diff
        import difflib

        original_lines = original_content.splitlines(keepends=True)
        patched_lines = patched_content.splitlines(keepends=True)

        diff = difflib.unified_diff(
            original_lines,
            patched_lines,
            fromfile=f"a/{target_file}",
            tofile=f"b/{target_file}",
        )

        diff_content = "".join(diff)

        return RemediationPatch(
            diff_content=diff_content,
            target_file=target_file,
            patch_type=patch_type,
        )

    def create_packet(
        self,
        program_name: str,
        platform: str,
        report: GoldReport,
        poc_commands: Optional[list[str]] = None,
        poc_description: Optional[str] = None,
        patch: Optional[RemediationPatch] = None,
    ) -> SubmissionPacket:
        """
        Create a complete submission packet.

        This creates all components and assembles them into a ZIP file
        ready for human review.
        """
        packet_id = self.generate_packet_id()

        # Generate PoC if commands provided
        poc_recording = None
        if poc_commands:
            poc_recording = self.poc_generator.record_terminal_session(
                commands=poc_commands,
                description=poc_description or f"PoC for {report.title}",
                output_name=f"poc_{packet_id}",
            )

            # Sanitize automatically
            if poc_recording:
                poc_recording = self.poc_generator.sanitize_recording(poc_recording)

        # Create packet
        packet = SubmissionPacket(
            packet_id=packet_id,
            program_name=program_name,
            platform=platform,
            report=report,
            poc_recording=poc_recording,
            remediation_patch=patch,
            status=SubmissionStatus.PENDING_REVIEW,
            created_at=datetime.now().isoformat(),
        )

        # Assemble packet directory
        packet_dir = self.packets_dir / packet_id
        packet_dir.mkdir(parents=True, exist_ok=True)

        # Write report
        report_path = packet_dir / "REPORT.md"
        report_path.write_text(report.to_markdown())

        # Copy PoC if exists
        if poc_recording and poc_recording.recording_path.exists():
            poc_dest = packet_dir / f"poc{poc_recording.recording_path.suffix}"
            shutil.copy(poc_recording.recording_path, poc_dest)

        # Write patch if exists
        if patch:
            patch_path = packet_dir / "remediation.diff"
            patch_path.write_text(patch.diff_content)

        # Write metadata
        metadata_path = packet_dir / "metadata.json"
        metadata_path.write_text(json.dumps(packet.to_dict(), indent=2))

        # Create ZIP
        zip_path = self.packets_dir / f"{packet_id}.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for file_path in packet_dir.rglob("*"):
                if file_path.is_file():
                    arcname = file_path.relative_to(packet_dir)
                    zf.write(file_path, arcname)

        packet.packet_path = zip_path

        # Store and save
        self._packets[packet_id] = packet
        self._save_packets_index()

        return packet

    def display_triage_view(self, packet: SubmissionPacket) -> str:
        """
        Generate triage view for human review.

        Returns formatted string for terminal display.
        """
        # ANSI colors
        RED = "\033[91m"
        GREEN = "\033[92m"
        YELLOW = "\033[93m"
        CYAN = "\033[96m"
        BOLD = "\033[1m"
        RESET = "\033[0m"

        severity_colors = {
            "P1": RED,
            "P2": RED,
            "P3": YELLOW,
            "P4": GREEN,
            "P5": CYAN,
        }
        severity_color = severity_colors.get(packet.report.severity.code, RESET)

        poc_status = f"{GREEN}YES{RESET}" if packet.poc_recording else f"{RED}NO{RESET}"
        patch_status = f"{GREEN}YES{RESET}" if packet.remediation_patch else f"{YELLOW}NO{RESET}"

        output = f"""
{CYAN}{BOLD}╔══════════════════════════════════════════════════════════════╗
║              SUBMISSION PACKET - TRIAGE VIEW                  ║
╚══════════════════════════════════════════════════════════════╝{RESET}

{BOLD}PACKET ID:{RESET} {packet.packet_id}
{BOLD}STATUS:{RESET} {YELLOW}{packet.status.value.upper()}{RESET}
{BOLD}CREATED:{RESET} {packet.created_at}

{BOLD}═══ TARGET ═══{RESET}
{BOLD}Platform:{RESET} {packet.platform}
{BOLD}Program:{RESET} {packet.program_name}

{BOLD}═══ VULNERABILITY ═══{RESET}
{BOLD}Title:{RESET} {packet.report.title}
{BOLD}Severity:{RESET} {severity_color}{packet.report.severity.code} - {packet.report.severity._name}{RESET}
{BOLD}CVSS:{RESET} {packet.report.cvss_score or 'N/A'}
{BOLD}VRT Category:{RESET} {packet.report.vrt_category}
{BOLD}CWE:{RESET} {packet.report.cwe_id or 'N/A'}

{BOLD}═══ COMPONENTS ═══{RESET}
{BOLD}Video PoC:{RESET} {poc_status}
{BOLD}AST Patch:{RESET} {patch_status}
{BOLD}Packet ZIP:{RESET} {packet.packet_path or 'Not created'}

{BOLD}═══ SUMMARY ═══{RESET}
{packet.report.summary[:300]}...

{BOLD}═══ IMPACT ═══{RESET}
{packet.report.impact[:300]}...

{BOLD}═══ HUMAN REVIEW CHECKLIST ═══{RESET}
[ ] Scope Verification - Is the asset in-scope for this program?
[ ] Impact Clarity - Is the business impact clearly stated?
[ ] Non-Intrusiveness - Does PoC avoid damaging production?
[ ] Remediation Value - Is the patch implementable?
[ ] PII Check - No personal data in recordings?

{CYAN}{BOLD}═══ ACTIONS ═══{RESET}
{GREEN}[A]{RESET} Approve and prepare for submission
{RED}[R]{RESET} Reject with notes
{YELLOW}[E]{RESET} Edit report
{CYAN}[V]{RESET} View full report

{RED}{BOLD}⚠️  HUMAN APPROVAL REQUIRED BEFORE SUBMISSION ⚠️{RESET}
"""
        return output

    def approve_packet(self, packet_id: str, reviewer_notes: str = "") -> bool:
        """
        Approve a packet for submission.

        This is the human-in-the-loop gate. Without approval,
        packets cannot be submitted.
        """
        if packet_id not in self._packets or not self._packets[packet_id]:
            return False

        packet = self._packets[packet_id]
        packet.status = SubmissionStatus.APPROVED
        packet.reviewed_at = datetime.now().isoformat()
        packet.reviewer_notes = reviewer_notes

        self._save_packets_index()
        return True

    def reject_packet(self, packet_id: str, reason: str) -> bool:
        """Reject a packet."""
        if packet_id not in self._packets or not self._packets[packet_id]:
            return False

        packet = self._packets[packet_id]
        packet.status = SubmissionStatus.REJECTED
        packet.reviewed_at = datetime.now().isoformat()
        packet.reviewer_notes = reason

        self._save_packets_index()
        return True

    def prepare_submission(self, packet_id: str) -> dict:
        """
        Prepare API payload for submission.

        ONLY works for approved packets.
        Returns the payload but does NOT submit automatically.
        """
        if packet_id not in self._packets or not self._packets[packet_id]:
            return {"error": "Packet not found"}

        packet = self._packets[packet_id]

        if packet.status != SubmissionStatus.APPROVED:
            return {
                "error": f"Packet not approved. Status: {packet.status.value}",
                "message": "Human approval required before submission",
            }

        # Prepare payload (platform-specific)
        if packet.platform.lower() == "hackerone":
            payload = {
                "data": {
                    "type": "report",
                    "attributes": {
                        "title": packet.report.title,
                        "vulnerability_information": packet.report.summary,
                        "impact": packet.report.impact,
                        "severity_rating": packet.report.severity.code.lower().replace("p", ""),
                    },
                }
            }
        elif packet.platform.lower() == "bugcrowd":
            payload = {
                "title": packet.report.title,
                "description": packet.report.to_markdown(),
                "vrt": packet.report.vrt_category,
                "severity": int(packet.report.severity.code.replace("P", "")),
            }
        else:
            payload = {
                "title": packet.report.title,
                "description": packet.report.to_markdown(),
                "severity": packet.report.severity.code,
            }

        return {
            "status": "ready",
            "packet_id": packet_id,
            "platform": packet.platform,
            "payload": payload,
            "packet_zip": str(packet.packet_path),
            "message": "MANUAL SUBMISSION REQUIRED - Use platform web interface or API",
        }

    def get_pending_packets(self) -> list[SubmissionPacket]:
        """Get all packets pending review."""
        return [
            p for p in self._packets.values()
            if p and p.status == SubmissionStatus.PENDING_REVIEW
        ]

    def get_approved_packets(self) -> list[SubmissionPacket]:
        """Get all approved packets ready for submission."""
        return [
            p for p in self._packets.values()
            if p and p.status == SubmissionStatus.APPROVED
        ]

    def get_status(self) -> dict:
        """Get pipeline status."""
        packets = [p for p in self._packets.values() if p]

        return {
            "total_packets": len(packets),
            "pending_review": len([p for p in packets if p.status == SubmissionStatus.PENDING_REVIEW]),
            "approved": len([p for p in packets if p.status == SubmissionStatus.APPROVED]),
            "submitted": len([p for p in packets if p.status == SubmissionStatus.SUBMITTED]),
            "rejected": len([p for p in packets if p.status == SubmissionStatus.REJECTED]),
            "packets_dir": str(self.packets_dir),
        }


# CLI interface
def main():
    """Run submission pipeline CLI."""
    import sys

    project_root = Path.cwd()

    print("=" * 60)
    print("SUBMISSION PIPELINE - Human-in-the-Loop Bounty System")
    print("=" * 60)

    pipeline = SubmissionPipeline(project_root)

    status = pipeline.get_status()
    print(f"\n[*] Total Packets: {status['total_packets']}")
    print(f"    Pending Review: {status['pending_review']}")
    print(f"    Approved: {status['approved']}")
    print(f"    Submitted: {status['submitted']}")

    pending = pipeline.get_pending_packets()
    if pending:
        print(f"\n[!] {len(pending)} packet(s) awaiting human review:")
        for packet in pending:
            print(f"    - {packet.packet_id}: {packet.report.title}")

    print("\n" + "=" * 60)
    print("REMINDER: All submissions require human approval")
    print("=" * 60)


if __name__ == "__main__":
    main()
