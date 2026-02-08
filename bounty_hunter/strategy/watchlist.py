"""
Watchlist - User-curated list of programs to monitor.

Allows users to track specific bug bounty programs and get
alerts when there's new activity (commits, scope changes).

Key features:
- Max 20 programs (rate limit friendly)
- Persistent storage in JSON
- Tracks last-checked timestamps
- Supports both program IDs and names
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from bounty_hunter.strategy.hunt_types import ProgramSignal, BountyPlatform

logger = logging.getLogger(__name__)

MAX_WATCHLIST_SIZE = 20


@dataclass
class WatchedProgram:
    """A program on the watchlist."""

    program_id: str
    name: str
    platform: BountyPlatform
    url: str
    github_repos: list[str] = field(default_factory=list)

    # Tracking
    added_at: datetime = field(default_factory=datetime.now)
    last_checked: Optional[datetime] = None
    last_commit_sha: Optional[str] = None
    last_commit_at: Optional[datetime] = None

    # Alert state
    has_new_activity: bool = False
    new_commits_count: int = 0
    alert_message: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "program_id": self.program_id,
            "name": self.name,
            "platform": self.platform.value,
            "url": self.url,
            "github_repos": self.github_repos,
            "added_at": self.added_at.isoformat(),
            "last_checked": self.last_checked.isoformat() if self.last_checked else None,
            "last_commit_sha": self.last_commit_sha,
            "last_commit_at": self.last_commit_at.isoformat() if self.last_commit_at else None,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WatchedProgram:
        return cls(
            program_id=data["program_id"],
            name=data["name"],
            platform=BountyPlatform(data["platform"]),
            url=data["url"],
            github_repos=data.get("github_repos", []),
            added_at=datetime.fromisoformat(data["added_at"]) if data.get("added_at") else datetime.now(),
            last_checked=datetime.fromisoformat(data["last_checked"]) if data.get("last_checked") else None,
            last_commit_sha=data.get("last_commit_sha"),
            last_commit_at=datetime.fromisoformat(data["last_commit_at"]) if data.get("last_commit_at") else None,
        )

    @classmethod
    def from_program_signal(cls, program: ProgramSignal) -> WatchedProgram:
        """Create a WatchedProgram from a ProgramSignal."""
        return cls(
            program_id=program.program_id,
            name=program.name,
            platform=program.platform,
            url=program.url,
            github_repos=program.github_repos,
        )


class Watchlist:
    """
    Manages the user's program watchlist.

    Stores watched programs and their activity state.
    Limited to MAX_WATCHLIST_SIZE programs for rate limit friendliness.
    """

    def __init__(self, data_dir: Optional[Path] = None):
        self.data_dir = data_dir or Path(".agent-builder/hunt")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.watchlist_file = self.data_dir / "watchlist.json"
        self._programs: dict[str, WatchedProgram] = {}
        self._load()

    def _load(self) -> None:
        """Load watchlist from disk."""
        if self.watchlist_file.exists():
            try:
                data = json.loads(self.watchlist_file.read_text())
                for item in data.get("programs", []):
                    program = WatchedProgram.from_dict(item)
                    self._programs[program.program_id] = program
                logger.debug(f"Loaded {len(self._programs)} watched programs")
            except Exception as e:
                logger.warning(f"Failed to load watchlist: {e}")
                self._programs = {}

    def _save(self) -> None:
        """Save watchlist to disk."""
        data = {
            "version": 1,
            "updated_at": datetime.now().isoformat(),
            "programs": [p.to_dict() for p in self._programs.values()],
        }
        self.watchlist_file.write_text(json.dumps(data, indent=2))

    def add(self, program: ProgramSignal) -> tuple[bool, str]:
        """
        Add a program to the watchlist.

        Returns:
            Tuple of (success, message)
        """
        if program.program_id in self._programs:
            return False, f"'{program.name}' is already on your watchlist"

        if len(self._programs) >= MAX_WATCHLIST_SIZE:
            return False, f"Watchlist is full (max {MAX_WATCHLIST_SIZE} programs)"

        if not program.github_repos:
            return False, f"'{program.name}' has no GitHub repos to monitor"

        watched = WatchedProgram.from_program_signal(program)
        self._programs[program.program_id] = watched
        self._save()

        logger.info(f"Added '{program.name}' to watchlist")
        return True, f"Added '{program.name}' to watchlist"

    def remove(self, program_id: str) -> tuple[bool, str]:
        """
        Remove a program from the watchlist.

        Args:
            program_id: Program ID or name to remove

        Returns:
            Tuple of (success, message)
        """
        # Try exact match first
        if program_id in self._programs:
            name = self._programs[program_id].name
            del self._programs[program_id]
            self._save()
            return True, f"Removed '{name}' from watchlist"

        # Try name match
        for pid, prog in list(self._programs.items()):
            if prog.name.lower() == program_id.lower():
                del self._programs[pid]
                self._save()
                return True, f"Removed '{prog.name}' from watchlist"

        return False, f"'{program_id}' not found on watchlist"

    def get(self, program_id: str) -> Optional[WatchedProgram]:
        """Get a watched program by ID or name."""
        if program_id in self._programs:
            return self._programs[program_id]

        # Try name match
        for prog in self._programs.values():
            if prog.name.lower() == program_id.lower():
                return prog

        return None

    def list_all(self) -> list[WatchedProgram]:
        """Get all watched programs."""
        return list(self._programs.values())

    def update_check_time(self, program_id: str) -> None:
        """Update the last-checked timestamp for a program."""
        if program_id in self._programs:
            self._programs[program_id].last_checked = datetime.now()
            self._save()

    def update_last_commit(
        self,
        program_id: str,
        commit_sha: str,
        commit_at: datetime,
    ) -> None:
        """Update the last known commit for a program."""
        if program_id in self._programs:
            self._programs[program_id].last_commit_sha = commit_sha
            self._programs[program_id].last_commit_at = commit_at
            self._save()

    def mark_activity(
        self,
        program_id: str,
        new_commits: int,
        message: str,
    ) -> None:
        """Mark a program as having new activity."""
        if program_id in self._programs:
            self._programs[program_id].has_new_activity = True
            self._programs[program_id].new_commits_count = new_commits
            self._programs[program_id].alert_message = message

    def clear_activity(self, program_id: str) -> None:
        """Clear the activity flag for a program."""
        if program_id in self._programs:
            self._programs[program_id].has_new_activity = False
            self._programs[program_id].new_commits_count = 0
            self._programs[program_id].alert_message = None
            self._save()

    def get_programs_with_activity(self) -> list[WatchedProgram]:
        """Get all programs with new activity."""
        return [p for p in self._programs.values() if p.has_new_activity]

    def count(self) -> int:
        """Get the number of watched programs."""
        return len(self._programs)

    def is_full(self) -> bool:
        """Check if the watchlist is at capacity."""
        return len(self._programs) >= MAX_WATCHLIST_SIZE


# =============================================================================
# Program Lookup
# =============================================================================

class ProgramLookup:
    """
    Looks up programs by name or ID.

    Used to resolve user input to actual ProgramSignal objects.
    """

    def __init__(self):
        from bounty_hunter.strategy.hunt_scouts import (
            BountyProgramScout,
            Web3BountyScout,
        )
        self._traditional_scout = BountyProgramScout()
        self._web3_scout = Web3BountyScout()
        self._cache: dict[str, ProgramSignal] = {}

    async def lookup(self, query: str) -> Optional[ProgramSignal]:
        """
        Look up a program by name or ID.

        Args:
            query: Program name, ID, or partial match

        Returns:
            ProgramSignal if found, None otherwise
        """
        # Check cache first
        query_lower = query.lower()
        if query_lower in self._cache:
            return self._cache[query_lower]

        # Load all programs
        await self._load_programs()

        # Try exact match
        if query_lower in self._cache:
            return self._cache[query_lower]

        # Try partial match
        for key, program in self._cache.items():
            if query_lower in key or query_lower in program.name.lower():
                return program

        return None

    async def _load_programs(self) -> None:
        """Load all programs into cache."""
        if self._cache:
            return  # Already loaded

        # Fetch from scouts
        traditional = await self._traditional_scout.fetch(limit=50)
        web3 = await self._web3_scout.fetch(limit=50)

        for program in traditional + web3:
            self._cache[program.program_id.lower()] = program
            self._cache[program.name.lower()] = program

    def get_all_programs(self) -> list[ProgramSignal]:
        """Get all known programs."""
        # Deduplicate by program_id
        seen = set()
        programs = []
        for program in self._cache.values():
            if program.program_id not in seen:
                seen.add(program.program_id)
                programs.append(program)
        return programs
