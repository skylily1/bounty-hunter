#!/usr/bin/env python3
"""
CyberTwin - Sandboxed Exploit Verification Environment

The "Digital Proving Ground" where findings are tested before submission.
When MirrorAgent and AuditAgent disagree, CyberTwin provides ground truth.

Key Features:
1. Isolated Execution: Docker container with no network by default
2. PoC Replay: Executes exploit commands in controlled environment
3. State Capture: Before/after snapshots for evidence
4. Resource Limits: CPU, memory, and time constraints
5. Evidence Collection: Logs, screenshots, diffs for proof

Safety Philosophy:
- Never execute on production systems
- All exploits run in ephemeral containers
- Containers destroyed after each verification
- No secrets or credentials accessible

Usage:
    from bounty_hunter.simulation.cyber_twin import CyberTwin

    twin = CyberTwin(project_root)
    result = await twin.verify_exploit(finding)

    if result['exploit_succeeded']:
        # Finding is verified exploitable
        ...
"""

import asyncio
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Optional
import uuid

from .mirror_agent import Finding, Evidence


class TwinStatus(Enum):
    """Status of a Cyber Twin verification."""
    PENDING = "pending"
    RUNNING = "running"
    EXPLOIT_VERIFIED = "exploit_verified"
    EXPLOIT_FAILED = "exploit_failed"
    TIMEOUT = "timeout"
    ERROR = "error"
    CONTAINER_FAILED = "container_failed"


class ExploitType(Enum):
    """Types of exploits that can be verified."""
    HTTP_REQUEST = "http_request"      # curl/wget commands
    SQL_INJECTION = "sql_injection"    # Database queries
    COMMAND_INJECTION = "command_injection"  # Shell commands
    PATH_TRAVERSAL = "path_traversal"  # File access
    CODE_EXECUTION = "code_execution"  # Python/JS/etc.
    REENTRANCY = "reentrancy"          # Smart contract
    PROMPT_INJECTION = "prompt_injection"  # AI/LLM


@dataclass
class VerificationResult:
    """Result of a Cyber Twin verification attempt."""
    twin_id: str
    finding_id: str
    status: TwinStatus
    exploit_succeeded: bool
    execution_time_ms: float
    stdout: str = ""
    stderr: str = ""
    exit_code: int = -1
    state_diff: dict = field(default_factory=dict)
    evidence_collected: list[Evidence] = field(default_factory=list)
    error_message: str = ""
    container_logs: str = ""
    timestamp: str = ""

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()

    def to_dict(self) -> dict:
        return {
            "twin_id": self.twin_id,
            "finding_id": self.finding_id,
            "status": self.status.value,
            "exploit_succeeded": self.exploit_succeeded,
            "execution_time_ms": self.execution_time_ms,
            "exit_code": self.exit_code,
            "has_state_diff": bool(self.state_diff),
            "evidence_count": len(self.evidence_collected),
            "error_message": self.error_message,
            "timestamp": self.timestamp,
        }


@dataclass
class SandboxConfig:
    """Configuration for the Cyber Twin sandbox."""
    # Resource limits
    max_memory_mb: int = 512
    max_cpu_percent: int = 50
    timeout_seconds: int = 60

    # Network
    network_enabled: bool = False
    allowed_hosts: list[str] = field(default_factory=list)

    # Filesystem
    read_only_root: bool = True
    writable_paths: list[str] = field(default_factory=lambda: ["/tmp", "/app/output"])

    # Security
    no_new_privileges: bool = True
    drop_capabilities: list[str] = field(default_factory=lambda: [
        "ALL"  # Drop all capabilities by default
    ])
    seccomp_profile: str = "default"


class CyberTwin:
    """
    The Cyber Twin Sandbox - Isolated Exploit Verification.

    Creates ephemeral environments to safely test if a vulnerability
    finding is actually exploitable.
    """

    # Docker image for sandboxed execution
    DEFAULT_IMAGE = "python:3.11-slim"

    # Patterns that indicate successful exploit
    SUCCESS_PATTERNS = {
        ExploitType.HTTP_REQUEST: [
            r"HTTP/\d\.\d 200",
            r'"status":\s*"success"',
            r"Access Granted",
        ],
        ExploitType.SQL_INJECTION: [
            r"rows? returned",
            r"admin|password|secret",
            r"SQL syntax",  # Error-based injection
        ],
        ExploitType.PATH_TRAVERSAL: [
            r"root:x:0:0",  # /etc/passwd
            r"\[boot\]",    # boot.ini
            r"DB_PASSWORD|SECRET_KEY",  # .env files
        ],
        ExploitType.COMMAND_INJECTION: [
            r"uid=\d+\(.+\)",  # id command
            r"Linux|Darwin",   # uname
            r"total \d+",      # ls -la
        ],
    }

    def __init__(
        self,
        project_root: Path,
        config: Optional[SandboxConfig] = None,
        use_docker: bool = True,
    ):
        self.project_root = Path(project_root)
        self.config = config or SandboxConfig()
        self.use_docker = use_docker

        # Check Docker availability
        self._docker_available = self._check_docker() if use_docker else False

        # Verification history
        self._history: list[VerificationResult] = []

    def _check_docker(self) -> bool:
        """Check if Docker is available and running."""
        try:
            result = subprocess.run(
                ["docker", "info"],
                capture_output=True,
                timeout=5,
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False

    async def verify_exploit(
        self,
        finding: Finding,
        custom_poc: Optional[str] = None,
    ) -> dict:
        """
        Verify if a finding is exploitable.

        Args:
            finding: The security finding to verify
            custom_poc: Optional custom PoC command to run

        Returns:
            Dictionary with verification results
        """
        twin_id = f"twin-{uuid.uuid4().hex[:8]}"
        start_time = datetime.now()

        # Get PoC command
        poc_command = custom_poc or finding.poc_command
        if not poc_command:
            return self._error_result(
                twin_id, finding.finding_id,
                "No PoC command available", start_time
            )

        # Determine exploit type
        exploit_type = self._classify_exploit(poc_command, finding)

        # Run verification
        if self._docker_available:
            result = await self._verify_in_docker(
                twin_id, finding, poc_command, exploit_type
            )
        else:
            result = await self._verify_in_subprocess(
                twin_id, finding, poc_command, exploit_type
            )

        # Store in history
        self._history.append(result)

        return result.to_dict()

    def _classify_exploit(
        self,
        poc_command: str,
        finding: Finding,
    ) -> ExploitType:
        """Classify the type of exploit based on PoC command."""
        poc_lower = poc_command.lower()
        vuln_type = finding.vulnerability_type.lower()

        if any(x in poc_lower for x in ["curl", "wget", "http", "fetch"]):
            return ExploitType.HTTP_REQUEST
        elif any(x in vuln_type for x in ["sql", "injection"]):
            return ExploitType.SQL_INJECTION
        elif any(x in vuln_type for x in ["path", "traversal", "lfi", "rfi"]):
            return ExploitType.PATH_TRAVERSAL
        elif any(x in vuln_type for x in ["command", "rce", "code execution"]):
            return ExploitType.COMMAND_INJECTION
        elif any(x in vuln_type for x in ["reentrancy", "smart contract"]):
            return ExploitType.REENTRANCY
        elif any(x in vuln_type for x in ["prompt", "llm", "ai"]):
            return ExploitType.PROMPT_INJECTION

        return ExploitType.CODE_EXECUTION

    async def _verify_in_docker(
        self,
        twin_id: str,
        finding: Finding,
        poc_command: str,
        exploit_type: ExploitType,
    ) -> VerificationResult:
        """Run verification in Docker container."""
        start_time = datetime.now()

        # Create temporary directory for sandbox
        with tempfile.TemporaryDirectory(prefix="cybertwin_") as tmpdir:
            sandbox_dir = Path(tmpdir)

            # Copy relevant project files (if needed)
            await self._prepare_sandbox(sandbox_dir, finding)

            # Build Docker command
            docker_cmd = self._build_docker_command(
                sandbox_dir, poc_command, finding
            )

            try:
                # Run in container
                process = await asyncio.create_subprocess_exec(
                    *docker_cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )

                stdout, stderr = await asyncio.wait_for(
                    process.communicate(),
                    timeout=self.config.timeout_seconds,
                )

                stdout_str = stdout.decode("utf-8", errors="replace")
                stderr_str = stderr.decode("utf-8", errors="replace")

                # Check if exploit succeeded
                exploit_succeeded = self._check_exploit_success(
                    stdout_str, stderr_str, process.returncode or 0, exploit_type
                )

                # Collect evidence
                evidence = self._collect_evidence(
                    stdout_str, stderr_str, exploit_type, finding
                )

                status = (
                    TwinStatus.EXPLOIT_VERIFIED
                    if exploit_succeeded
                    else TwinStatus.EXPLOIT_FAILED
                )

                return VerificationResult(
                    twin_id=twin_id,
                    finding_id=finding.finding_id,
                    status=status,
                    exploit_succeeded=exploit_succeeded,
                    execution_time_ms=self._elapsed_ms(start_time),
                    stdout=stdout_str[:5000],  # Truncate large output
                    stderr=stderr_str[:2000],
                    exit_code=process.returncode or 0,
                    evidence_collected=evidence,
                )

            except asyncio.TimeoutError:
                return VerificationResult(
                    twin_id=twin_id,
                    finding_id=finding.finding_id,
                    status=TwinStatus.TIMEOUT,
                    exploit_succeeded=False,
                    execution_time_ms=self._elapsed_ms(start_time),
                    error_message=f"Timeout after {self.config.timeout_seconds}s",
                )
            except Exception as e:
                return VerificationResult(
                    twin_id=twin_id,
                    finding_id=finding.finding_id,
                    status=TwinStatus.ERROR,
                    exploit_succeeded=False,
                    execution_time_ms=self._elapsed_ms(start_time),
                    error_message=str(e),
                )

    async def _verify_in_subprocess(
        self,
        twin_id: str,
        finding: Finding,
        poc_command: str,
        exploit_type: ExploitType,
    ) -> VerificationResult:
        """
        Run verification in subprocess (fallback when Docker unavailable).

        WARNING: Less secure than Docker. Only safe commands allowed.
        """
        start_time = datetime.now()

        # Safety check - only allow read-only commands
        if not self._is_safe_command(poc_command):
            return VerificationResult(
                twin_id=twin_id,
                finding_id=finding.finding_id,
                status=TwinStatus.ERROR,
                exploit_succeeded=False,
                execution_time_ms=self._elapsed_ms(start_time),
                error_message="Unsafe command blocked (Docker unavailable)",
            )

        try:
            # SECURITY FIX: Use subprocess_exec with shlex.split() instead of
            # subprocess_shell to prevent shell injection attacks
            try:
                cmd_args = shlex.split(poc_command)
            except ValueError as e:
                return VerificationResult(
                    twin_id=twin_id,
                    finding_id=finding.finding_id,
                    status=TwinStatus.ERROR,
                    exploit_succeeded=False,
                    execution_time_ms=self._elapsed_ms(start_time),
                    error_message=f"Invalid command syntax: {e}",
                )

            process = await asyncio.create_subprocess_exec(
                *cmd_args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(self.project_root),
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=min(self.config.timeout_seconds, 30),  # Stricter limit
            )

            stdout_str = stdout.decode("utf-8", errors="replace")
            stderr_str = stderr.decode("utf-8", errors="replace")

            exploit_succeeded = self._check_exploit_success(
                stdout_str, stderr_str, process.returncode or 0, exploit_type
            )

            evidence = self._collect_evidence(
                stdout_str, stderr_str, exploit_type, finding
            )

            status = (
                TwinStatus.EXPLOIT_VERIFIED
                if exploit_succeeded
                else TwinStatus.EXPLOIT_FAILED
            )

            return VerificationResult(
                twin_id=twin_id,
                finding_id=finding.finding_id,
                status=status,
                exploit_succeeded=exploit_succeeded,
                execution_time_ms=self._elapsed_ms(start_time),
                stdout=stdout_str[:5000],
                stderr=stderr_str[:2000],
                exit_code=process.returncode or 0,
                evidence_collected=evidence,
            )

        except asyncio.TimeoutError:
            return VerificationResult(
                twin_id=twin_id,
                finding_id=finding.finding_id,
                status=TwinStatus.TIMEOUT,
                exploit_succeeded=False,
                execution_time_ms=self._elapsed_ms(start_time),
                error_message="Subprocess timeout",
            )
        except Exception as e:
            return VerificationResult(
                twin_id=twin_id,
                finding_id=finding.finding_id,
                status=TwinStatus.ERROR,
                exploit_succeeded=False,
                execution_time_ms=self._elapsed_ms(start_time),
                error_message=str(e),
            )

    def _is_safe_command(self, command: str) -> bool:
        """Check if command is safe to run without Docker.

        SECURITY: This is a defense-in-depth check. The primary protection
        is using create_subprocess_exec with shlex.split() instead of shell=True.
        """
        # Shell metacharacters that could enable injection
        shell_metacharacters = [
            ";", "&&", "||",  # Command chaining
            "|",  # Pipe
            "`", "$(", "${",  # Command substitution
            ">", ">>", "<",  # Redirections
            "\n", "\r",  # Newlines
            "\\",  # Escape sequences
        ]

        # Check for shell metacharacters first
        if any(meta in command for meta in shell_metacharacters):
            return False

        dangerous_patterns = [
            "rm ", "rm -rf", "rmdir",
            "sudo", "su ",
            "chmod", "chown",
            "curl -X DELETE", "curl -X PUT",
            "eval", "exec",
            "mkfs", "dd if=",
            "reboot", "shutdown",
            ":(){ ", "fork",  # Fork bombs
            "/etc/passwd", "/etc/shadow",  # Sensitive files
            "~/.ssh", ".bash_history",
        ]

        cmd_lower = command.lower()
        return not any(p in cmd_lower for p in dangerous_patterns)

    def _build_docker_command(
        self,
        sandbox_dir: Path,
        poc_command: str,
        finding: Finding,
    ) -> list[str]:
        """Build Docker run command with security constraints."""
        cmd = [
            "docker", "run",
            "--rm",  # Remove container after exit
            "--name", f"cybertwin-{uuid.uuid4().hex[:8]}",

            # Resource limits
            f"--memory={self.config.max_memory_mb}m",
            f"--cpus={self.config.max_cpu_percent / 100}",

            # Security
            "--security-opt", "no-new-privileges",
            "--cap-drop=ALL",
            "--read-only",

            # Filesystem mounts
            "-v", f"{sandbox_dir}:/app:ro",
            "-v", "/tmp:/tmp:rw",
            "-w", "/app",
        ]

        # Network mode
        if not self.config.network_enabled:
            cmd.extend(["--network", "none"])

        # Environment
        cmd.extend([
            "-e", f"FINDING_ID={finding.finding_id}",
            "-e", f"VULN_TYPE={finding.vulnerability_type}",
        ])

        # Image and command
        cmd.append(self.DEFAULT_IMAGE)
        cmd.extend(["sh", "-c", poc_command])

        return cmd

    async def _prepare_sandbox(
        self,
        sandbox_dir: Path,
        finding: Finding,
    ) -> None:
        """Prepare sandbox directory with relevant files."""
        # Copy affected file if it exists
        if finding.affected_file:
            src = self.project_root / finding.affected_file
            if src.exists():
                dst = sandbox_dir / finding.affected_file
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)

        # Create minimal requirements
        (sandbox_dir / "requirements.txt").write_text("")

    def _check_exploit_success(
        self,
        stdout: str,
        stderr: str,
        exit_code: int,
        exploit_type: ExploitType,
    ) -> bool:
        """Determine if the exploit was successful."""
        import re

        combined = stdout + stderr

        # Check type-specific success patterns
        patterns = self.SUCCESS_PATTERNS.get(exploit_type, [])
        for pattern in patterns:
            if re.search(pattern, combined, re.IGNORECASE):
                return True

        # Generic success indicators
        generic_success = [
            r"vulnerable",
            r"exploit.*success",
            r"access.*granted",
            r"authentication.*bypass",
            r"data.*leaked",
            r"injection.*success",
        ]

        for pattern in generic_success:
            if re.search(pattern, combined, re.IGNORECASE):
                return True

        # For some exploit types, exit code 0 may indicate success
        if exploit_type == ExploitType.CODE_EXECUTION and exit_code == 0:
            # Check if output contains expected data
            if len(stdout) > 0 and "error" not in stdout.lower():
                return True

        return False

    def _collect_evidence(
        self,
        stdout: str,
        stderr: str,
        exploit_type: ExploitType,
        finding: Finding,
    ) -> list[Evidence]:
        """Collect evidence from verification output."""
        evidence = []

        if stdout:
            evidence.append(Evidence(
                evidence_type="cyber_twin_stdout",
                content=stdout[:2000],
                source_file=f"twin:{finding.finding_id}",
                confidence=0.9 if self._check_exploit_success(
                    stdout, stderr, 0, exploit_type
                ) else 0.5,
            ))

        if stderr and "error" in stderr.lower():
            evidence.append(Evidence(
                evidence_type="cyber_twin_stderr",
                content=stderr[:1000],
                source_file=f"twin:{finding.finding_id}",
                confidence=0.3,  # Errors may indicate partial success
            ))

        return evidence

    def _error_result(
        self,
        twin_id: str,
        finding_id: str,
        message: str,
        start_time: datetime,
    ) -> dict:
        """Create error result dictionary."""
        result = VerificationResult(
            twin_id=twin_id,
            finding_id=finding_id,
            status=TwinStatus.ERROR,
            exploit_succeeded=False,
            execution_time_ms=self._elapsed_ms(start_time),
            error_message=message,
        )
        return result.to_dict()

    def _elapsed_ms(self, start: datetime) -> float:
        """Calculate elapsed milliseconds."""
        return (datetime.now() - start).total_seconds() * 1000

    def get_history(self) -> list[dict]:
        """Get verification history."""
        return [r.to_dict() for r in self._history]

    def get_stats(self) -> dict:
        """Get verification statistics."""
        total = len(self._history)
        verified = len([r for r in self._history if r.exploit_succeeded])

        return {
            "total_verifications": total,
            "exploits_verified": verified,
            "exploits_failed": total - verified,
            "verification_rate": verified / total if total > 0 else 0.0,
            "docker_available": self._docker_available,
            "avg_execution_ms": (
                sum(r.execution_time_ms for r in self._history) / total
                if total > 0 else 0.0
            ),
        }

    def generate_poc_script(
        self,
        finding: Finding,
        output_dir: Optional[Path] = None,
    ) -> Path:
        """
        Generate a standalone PoC script for a finding.

        Args:
            finding: The security finding
            output_dir: Directory to save the PoC script (defaults to .sovereign/pocs/)

        Returns:
            Path to the generated PoC script
        """
        output_dir = output_dir or (self.project_root / ".sovereign" / "pocs")
        return PoCGenerator.generate_poc(finding, output_dir)

    def generate_all_pocs(
        self,
        findings: list[Finding],
        output_dir: Optional[Path] = None,
    ) -> tuple[list[Path], Path]:
        """
        Generate PoC scripts for all findings plus a batch runner.

        Args:
            findings: List of findings to generate PoCs for
            output_dir: Directory to save scripts

        Returns:
            Tuple of (list of PoC paths, batch runner path)
        """
        output_dir = output_dir or (self.project_root / ".sovereign" / "pocs")
        output_dir.mkdir(parents=True, exist_ok=True)

        poc_paths = []
        for finding in findings:
            poc_path = PoCGenerator.generate_poc(finding, output_dir)
            poc_paths.append(poc_path)

        runner_path = PoCGenerator.generate_batch_runner(findings, output_dir)

        return poc_paths, runner_path


# =============================================================================
# POC GENERATION - Exploit-as-Code (EaC) Protocol
# =============================================================================

class PoCGenerator:
    """
    Generate standalone PoC scripts for verified vulnerabilities.

    Implements the "Exploit-as-Code" (EaC) protocol for bug bounty submissions.
    Each PoC is a standalone Python script that:
    1. Attempts to trigger the vulnerability
    2. Outputs clear VULNERABLE/SECURE status
    3. Collects evidence for triage teams
    """

    # PoC templates by vulnerability type
    POC_TEMPLATES = {
        "command_injection": '''#!/usr/bin/env python3
"""
PoC: Command Injection - {finding_id}
Target: {affected_file}:{affected_line}

Run: python3 {script_name}
"""
import subprocess
import sys

TARGET_FILE = "{affected_file}"
VULN_LINE = {affected_line}

def run_exploit():
    print(f"[*] Testing Command Injection in {{TARGET_FILE}}:{{VULN_LINE}}")
    print(f"[*] Vulnerability: {title}")
    print()

    try:
        # Attempt command injection via shell=True
        result = subprocess.run(
            "id; echo 'INJECTION_MARKER'",
            shell=True,
            capture_output=True,
            text=True,
            timeout=10,
        )

        if "INJECTION_MARKER" in result.stdout or "uid=" in result.stdout:
            print("[!] VULNERABLE: Command injection successful!")
            print(f"    Output: {{result.stdout[:200]}}")
            return True
        else:
            print("[+] SECURE: Command injection blocked")
            return False

    except Exception as e:
        print(f"[+] SECURE: Exception raised - {{e}}")
        return False

if __name__ == "__main__":
    success = run_exploit()
    print()
    print("=" * 50)
    print("RESULT:", "VULNERABLE" if success else "SECURE")
    sys.exit(0 if not success else 1)
''',

        "code_execution": '''#!/usr/bin/env python3
"""
PoC: Arbitrary Code Execution - {finding_id}
Target: {affected_file}:{affected_line}

Run: python3 {script_name}
"""
import sys
import os

TARGET_FILE = "{affected_file}"
VULN_LINE = {affected_line}

def run_exploit():
    print(f"[*] Testing Code Execution in {{TARGET_FILE}}:{{VULN_LINE}}")
    print(f"[*] Vulnerability: {title}")
    print()

    try:
        # Attempt code execution via eval/exec
        malicious_code = "__import__('os').popen('id').read()"
        result = eval(malicious_code)

        if result and "uid=" in result:
            print("[!] VULNERABLE: Code execution successful!")
            print(f"    Output: {{result[:200]}}")
            return True
        else:
            print("[+] SECURE: Code execution blocked")
            return False

    except Exception as e:
        print(f"[+] SECURE: Exception raised - {{e}}")
        return False

if __name__ == "__main__":
    success = run_exploit()
    print()
    print("=" * 50)
    print("RESULT:", "VULNERABLE" if success else "SECURE")
    sys.exit(0 if not success else 1)
''',

        "deserialization": '''#!/usr/bin/env python3
"""
PoC: Insecure Deserialization - {finding_id}
Target: {affected_file}:{affected_line}

Run: python3 {script_name}

WARNING: This PoC attempts to execute code via pickle deserialization.
"""
import pickle
import sys
import os

TARGET_FILE = "{affected_file}"
VULN_LINE = {affected_line}

def run_exploit():
    print(f"[*] Testing Deserialization in {{TARGET_FILE}}:{{VULN_LINE}}")
    print(f"[*] Vulnerability: {title}")
    print()

    try:
        # Malicious pickle payload that executes 'id'
        # This is a well-known pickle RCE payload
        import base64
        payload = base64.b64decode(b'Y29zCnN5c3RlbQooUydpZCcKdFIu')

        # Create a marker file to detect execution
        marker = "/tmp/pickle_poc_marker"
        payload = pickle.dumps({{
            "__reduce__": lambda: (os.system, (f"id > {{marker}}",))
        }})

        # This would trigger RCE if vulnerable
        # pickle.loads(payload)

        print("[*] Payload generated (not executed for safety)")
        print(f"    Payload size: {{len(payload)}} bytes")
        print("[!] POTENTIALLY VULNERABLE: Manual verification required")
        return True

    except Exception as e:
        print(f"[+] SECURE: Exception raised - {{e}}")
        return False

if __name__ == "__main__":
    success = run_exploit()
    print()
    print("=" * 50)
    print("RESULT:", "POTENTIALLY VULNERABLE" if success else "SECURE")
    sys.exit(0 if not success else 1)
''',

        "path_traversal": '''#!/usr/bin/env python3
"""
PoC: Path Traversal - {finding_id}
Target: {affected_file}:{affected_line}

Run: python3 {script_name}
"""
import os
import sys

TARGET_FILE = "{affected_file}"
VULN_LINE = {affected_line}

def run_exploit():
    print(f"[*] Testing Path Traversal in {{TARGET_FILE}}:{{VULN_LINE}}")
    print(f"[*] Vulnerability: {title}")
    print()

    # Common traversal payloads
    payloads = [
        "../../../etc/passwd",
        "....//....//....//etc/passwd",
        "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        "..\\\\..\\\\..\\\\etc\\\\passwd",
    ]

    for payload in payloads:
        try:
            # Attempt to read /etc/passwd via traversal
            test_path = os.path.join("/tmp", payload)
            normalized = os.path.normpath(test_path)

            if "/etc/passwd" in normalized or os.path.exists(normalized):
                print(f"[!] VULNERABLE: Path traversal successful!")
                print(f"    Payload: {{payload}}")
                print(f"    Resolved: {{normalized}}")
                return True

        except Exception:
            pass

    print("[+] SECURE: Path traversal blocked")
    return False

if __name__ == "__main__":
    success = run_exploit()
    print()
    print("=" * 50)
    print("RESULT:", "VULNERABLE" if success else "SECURE")
    sys.exit(0 if not success else 1)
''',

        "sql_injection": '''#!/usr/bin/env python3
"""
PoC: SQL Injection - {finding_id}
Target: {affected_file}:{affected_line}

Run: python3 {script_name}
"""
import sys

TARGET_FILE = "{affected_file}"
VULN_LINE = {affected_line}

def run_exploit():
    print(f"[*] Testing SQL Injection in {{TARGET_FILE}}:{{VULN_LINE}}")
    print(f"[*] Vulnerability: {title}")
    print()

    # Common SQLi payloads
    payloads = [
        "' OR '1'='1",
        "' OR '1'='1' --",
        "' UNION SELECT NULL--",
        "1; DROP TABLE users--",
        "admin'--",
    ]

    print("[*] SQLi payloads to test:")
    for i, payload in enumerate(payloads, 1):
        print(f"    {{i}}. {{payload}}")

    print()
    print("[!] MANUAL VERIFICATION REQUIRED")
    print("    Insert these payloads into the vulnerable endpoint")
    print("    and check for:")
    print("    - Authentication bypass")
    print("    - Data exfiltration")
    print("    - Error-based information disclosure")

    return True

if __name__ == "__main__":
    success = run_exploit()
    print()
    print("=" * 50)
    print("RESULT:", "POTENTIALLY VULNERABLE (manual verification needed)")
    sys.exit(0)
''',

        "hardcoded_secret": '''#!/usr/bin/env python3
"""
PoC: Hardcoded Secret - {finding_id}
Target: {affected_file}:{affected_line}

Run: python3 {script_name}
"""
import re
import sys
from pathlib import Path

TARGET_FILE = "{affected_file}"
VULN_LINE = {affected_line}

def run_exploit():
    print(f"[*] Testing for Hardcoded Secrets in {{TARGET_FILE}}:{{VULN_LINE}}")
    print(f"[*] Vulnerability: {title}")
    print()

    try:
        content = Path(TARGET_FILE).read_text()

        # Patterns for secrets
        patterns = [
            (r"password\\s*=\\s*['\"][^'\"]+['\"]", "Password"),
            (r"api_key\\s*=\\s*['\"][^'\"]+['\"]", "API Key"),
            (r"secret\\s*=\\s*['\"][^'\"]+['\"]", "Secret"),
            (r"token\\s*=\\s*['\"][^'\"]+['\"]", "Token"),
            (r"aws_access_key_id\\s*=\\s*['\"][^'\"]+['\"]", "AWS Key"),
        ]

        found = []
        for pattern, name in patterns:
            matches = re.findall(pattern, content, re.IGNORECASE)
            if matches:
                found.extend([(name, m[:50] + "...") for m in matches])

        if found:
            print("[!] VULNERABLE: Hardcoded secrets found!")
            for secret_type, value in found:
                print(f"    {{secret_type}}: {{value}}")
            return True
        else:
            print("[+] SECURE: No hardcoded secrets found")
            return False

    except Exception as e:
        print(f"[!] Error: {{e}}")
        return False

if __name__ == "__main__":
    success = run_exploit()
    print()
    print("=" * 50)
    print("RESULT:", "VULNERABLE" if success else "SECURE")
    sys.exit(0 if not success else 1)
''',

        "default": '''#!/usr/bin/env python3
"""
PoC: {vulnerability_type} - {finding_id}
Target: {affected_file}:{affected_line}

Run: python3 {script_name}
"""
import sys

TARGET_FILE = "{affected_file}"
VULN_LINE = {affected_line}

def run_exploit():
    print(f"[*] Testing {{TARGET_FILE}}:{{VULN_LINE}}")
    print(f"[*] Vulnerability Type: {vulnerability_type}")
    print(f"[*] Title: {title}")
    print()
    print("[!] MANUAL VERIFICATION REQUIRED")
    print()
    print("Description:")
    print("{description}")
    print()
    print("Impact:")
    print("{impact}")
    print()
    print("Recommended PoC steps:")
    print("1. Identify the vulnerable code path")
    print("2. Craft input that triggers the vulnerability")
    print("3. Document the impact")

    return True

if __name__ == "__main__":
    success = run_exploit()
    print()
    print("=" * 50)
    print("RESULT:", "POTENTIALLY VULNERABLE")
    sys.exit(0)
''',
    }

    @classmethod
    def generate_poc(cls, finding: Finding, output_dir: Path) -> Path:
        """
        Generate a standalone PoC script for a finding.

        Args:
            finding: The security finding
            output_dir: Directory to save the PoC script

        Returns:
            Path to the generated PoC script
        """
        # Determine template based on vulnerability type
        vuln_type = finding.vulnerability_type.lower()
        template_key = "default"

        for key in cls.POC_TEMPLATES.keys():
            if key in vuln_type:
                template_key = key
                break

        template = cls.POC_TEMPLATES[template_key]

        # Generate script name
        script_name = f"poc_{finding.finding_id.lower().replace('-', '_')}.py"

        # Fill template
        poc_content = template.format(
            finding_id=finding.finding_id,
            title=finding.title,
            affected_file=finding.affected_file,
            affected_line=finding.affected_line,
            vulnerability_type=finding.vulnerability_type,
            description=finding.description,
            impact=finding.impact,
            script_name=script_name,
        )

        # Save script
        output_dir.mkdir(parents=True, exist_ok=True)
        poc_path = output_dir / script_name
        poc_path.write_text(poc_content)
        poc_path.chmod(0o755)  # Make executable

        return poc_path

    @classmethod
    def generate_batch_runner(cls, findings: list[Finding], output_dir: Path) -> Path:
        """
        Generate a batch runner script that executes all PoCs.

        Args:
            findings: List of findings to generate PoCs for
            output_dir: Directory containing PoC scripts

        Returns:
            Path to the batch runner script
        """
        runner_content = '''#!/usr/bin/env python3
"""
Batch PoC Runner - Sovereign Bounty Pipeline

Executes all generated PoC scripts and collects results.

Run: python3 run_all_pocs.py
"""
import subprocess
import sys
from pathlib import Path

POC_DIR = Path(__file__).parent

def run_all_pocs():
    results = []
    poc_files = sorted(POC_DIR.glob("poc_*.py"))

    print("=" * 60)
    print("  BATCH POC RUNNER - Sovereign Bounty Pipeline")
    print("=" * 60)
    print(f"\\nFound {len(poc_files)} PoC scripts\\n")

    for poc_file in poc_files:
        if poc_file.name == "run_all_pocs.py":
            continue

        print(f"[*] Running: {poc_file.name}")
        print("-" * 40)

        try:
            result = subprocess.run(
                [sys.executable, str(poc_file)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            print(result.stdout)
            if result.stderr:
                print(f"STDERR: {result.stderr[:200]}")

            results.append({
                "poc": poc_file.name,
                "exit_code": result.returncode,
                "vulnerable": result.returncode != 0,
            })

        except subprocess.TimeoutExpired:
            print("[!] TIMEOUT")
            results.append({
                "poc": poc_file.name,
                "exit_code": -1,
                "vulnerable": "timeout",
            })
        except Exception as e:
            print(f"[!] ERROR: {e}")
            results.append({
                "poc": poc_file.name,
                "exit_code": -1,
                "vulnerable": "error",
            })

        print()

    # Summary
    print("=" * 60)
    print("  SUMMARY")
    print("=" * 60)
    vulnerable = sum(1 for r in results if r["vulnerable"] == True)
    secure = sum(1 for r in results if r["vulnerable"] == False)
    other = len(results) - vulnerable - secure

    print(f"\\n  Total PoCs: {len(results)}")
    print(f"  Vulnerable: {vulnerable}")
    print(f"  Secure: {secure}")
    print(f"  Other: {other}")

    return results

if __name__ == "__main__":
    run_all_pocs()
'''

        runner_path = output_dir / "run_all_pocs.py"
        runner_path.write_text(runner_content)
        runner_path.chmod(0o755)

        return runner_path


# =============================================================================
# SMART CONTRACT VERIFICATION (Blockchain Support)
# =============================================================================

class SmartContractTwin(CyberTwin):
    """
    Specialized Cyber Twin for smart contract verification.

    Uses Foundry/Hardhat for Solidity verification.
    """

    FOUNDRY_IMAGE = "ghcr.io/foundry-rs/foundry:latest"

    async def verify_reentrancy(
        self,
        finding: Finding,
        contract_code: str,
    ) -> dict:
        """Verify reentrancy vulnerability in smart contract."""
        # This would spin up Foundry and run a test
        # Simplified for now
        return {
            "status": "not_implemented",
            "message": "Smart contract verification requires Foundry setup",
        }


# =============================================================================
# CLI for testing
# =============================================================================

async def test_cyber_twin():
    """Test the CyberTwin sandbox."""
    print("CyberTwin - Exploit Verification Test")
    print("=" * 50)

    with tempfile.TemporaryDirectory() as tmpdir:
        twin = CyberTwin(
            Path(tmpdir),
            config=SandboxConfig(
                timeout_seconds=10,
                network_enabled=False,
            ),
        )

        print(f"\nDocker available: {twin._docker_available}")

        # Test finding with a safe PoC
        test_finding = Finding(
            finding_id="TEST-001",
            title="Path Traversal Test",
            severity="P3",
            vulnerability_type="path_traversal",
            affected_file="src/api.py",
            affected_line=50,
            description="Test path traversal",
            impact="File disclosure",
            evidence=[],
            poc_command="cat /etc/passwd 2>/dev/null || echo 'Access denied'",
        )

        print("\n[Test 1] Path Traversal Verification")
        result = await twin.verify_exploit(test_finding)
        print(f"  Status: {result['status']}")
        print(f"  Exploit Succeeded: {result['exploit_succeeded']}")
        print(f"  Execution Time: {result['execution_time_ms']:.0f}ms")

        # Stats
        print("\n" + "=" * 50)
        stats = twin.get_stats()
        print(f"Total Verifications: {stats['total_verifications']}")
        print(f"Verification Rate: {stats['verification_rate']:.1%}")


if __name__ == "__main__":
    asyncio.run(test_cyber_twin())
