"""
Notification Service - Deliver alerts to external channels.

Supports Slack and Discord webhooks for real-time alerting.
Configuration stored in .agent-builder/hunt/config.yaml

Key features:
- Formatted messages for each platform
- Rate limiting to avoid spam
- Configurable minimum risk level for notifications
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Any, Optional

import yaml

from bounty_hunter.strategy.commit_classifier import RiskLevel

logger = logging.getLogger(__name__)


# =============================================================================
# Notification Channels
# =============================================================================

class NotificationChannel(Enum):
    """Supported notification channels."""
    SLACK = "slack"
    DISCORD = "discord"
    EMAIL = "email"  # Future
    CONSOLE = "console"  # For testing


# =============================================================================
# Configuration
# =============================================================================

@dataclass
class NotificationConfig:
    """Configuration for notification channels."""

    # Webhook URLs
    slack_webhook: Optional[str] = None
    discord_webhook: Optional[str] = None

    # Email settings (future)
    email_to: Optional[str] = None
    email_from: Optional[str] = None
    smtp_host: Optional[str] = None

    # Behavior settings
    min_risk_level: RiskLevel = RiskLevel.HIGH
    rate_limit_minutes: int = 5  # Min time between notifications per program
    batch_alerts: bool = False   # Batch multiple alerts into one message
    include_recommendation: bool = True

    # State
    _last_notification: dict[str, datetime] = field(default_factory=dict)

    @classmethod
    def load(cls, config_path: Optional[Path] = None) -> "NotificationConfig":
        """Load configuration from YAML file."""
        config_path = config_path or Path(".agent-builder/hunt/config.yaml")

        if not config_path.exists():
            return cls()

        try:
            with open(config_path) as f:
                data = yaml.safe_load(f) or {}

            notifications = data.get("notifications", {})

            min_level = notifications.get("min_risk_level", "high")
            try:
                min_risk_level = RiskLevel(min_level.lower())
            except ValueError:
                min_risk_level = RiskLevel.HIGH

            return cls(
                slack_webhook=notifications.get("slack_webhook"),
                discord_webhook=notifications.get("discord_webhook"),
                email_to=notifications.get("email_to"),
                email_from=notifications.get("email_from"),
                smtp_host=notifications.get("smtp_host"),
                min_risk_level=min_risk_level,
                rate_limit_minutes=notifications.get("rate_limit_minutes", 5),
                batch_alerts=notifications.get("batch_alerts", False),
                include_recommendation=notifications.get("include_recommendation", True),
            )
        except Exception as e:
            logger.warning(f"Failed to load notification config: {e}")
            return cls()

    def save(self, config_path: Optional[Path] = None) -> None:
        """Save configuration to YAML file."""
        config_path = config_path or Path(".agent-builder/hunt/config.yaml")
        config_path.parent.mkdir(parents=True, exist_ok=True)

        # Load existing config to preserve other settings
        existing = {}
        if config_path.exists():
            try:
                with open(config_path) as f:
                    existing = yaml.safe_load(f) or {}
            except Exception:
                pass

        existing["notifications"] = {
            "slack_webhook": self.slack_webhook,
            "discord_webhook": self.discord_webhook,
            "email_to": self.email_to,
            "email_from": self.email_from,
            "smtp_host": self.smtp_host,
            "min_risk_level": self.min_risk_level.value,
            "rate_limit_minutes": self.rate_limit_minutes,
            "batch_alerts": self.batch_alerts,
            "include_recommendation": self.include_recommendation,
        }

        with open(config_path, "w") as f:
            yaml.safe_dump(existing, f, default_flow_style=False)

    def is_configured(self, channel: NotificationChannel) -> bool:
        """Check if a channel is configured."""
        if channel == NotificationChannel.SLACK:
            return bool(self.slack_webhook)
        elif channel == NotificationChannel.DISCORD:
            return bool(self.discord_webhook)
        elif channel == NotificationChannel.EMAIL:
            return bool(self.email_to and self.smtp_host)
        elif channel == NotificationChannel.CONSOLE:
            return True
        return False

    def should_notify(self, program_id: str) -> bool:
        """Check if enough time has passed since last notification."""
        last = self._last_notification.get(program_id)
        if not last:
            return True

        elapsed = datetime.now() - last
        return elapsed >= timedelta(minutes=self.rate_limit_minutes)

    def mark_notified(self, program_id: str) -> None:
        """Mark that a notification was sent for a program."""
        self._last_notification[program_id] = datetime.now()


# =============================================================================
# Message Formatting
# =============================================================================

def format_slack_message(alert: Any) -> dict:
    """
    Format an ActivityAlert as a Slack message.

    Returns a Slack Block Kit message structure.
    """
    # Risk level emoji and color
    level_config = {
        "CRITICAL": {"emoji": "🚨", "color": "#dc3545"},
        "HIGH": {"emoji": "🔥", "color": "#fd7e14"},
        "MEDIUM": {"emoji": "⚠️", "color": "#ffc107"},
        "LOW": {"emoji": "ℹ️", "color": "#17a2b8"},
    }
    config = level_config.get(alert.priority, level_config["MEDIUM"])

    # Build blocks
    blocks = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"{config['emoji']} {alert.priority} RISK: {alert.program_name}",
                "emoji": True,
            },
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Commits:* {alert.new_commits}"},
                {"type": "mrkdwn", "text": f"*Confidence:* {alert.confidence:.0%}"},
                {"type": "mrkdwn", "text": f"*Platform:* {alert.platform}"},
                {"type": "mrkdwn", "text": f"*Score:* {alert.risk_score:.2f}"},
            ],
        },
    ]

    # Latest commit
    if alert.most_recent_commit:
        blocks.append({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Latest Commit:*\n`{alert.most_recent_commit.sha[:8]}` {alert.most_recent_commit.summary[:80]}",
            },
        })

    # Pattern matches
    if alert.pattern_hits:
        patterns = ", ".join(f"`{p}`" for p in alert.pattern_hits[:5])
        blocks.append({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Pattern Matches:* {patterns}",
            },
        })

    # Sensitive files
    if alert.security_sensitive_files:
        files = ", ".join(f"`{f}`" for f in alert.security_sensitive_files[:3])
        blocks.append({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Sensitive Files:* {files}",
            },
        })

    # Recommendation
    if alert.recommendation:
        blocks.append({
            "type": "context",
            "elements": [
                {"type": "mrkdwn", "text": f"💡 {alert.recommendation}"},
            ],
        })

    # Action button
    blocks.append({
        "type": "actions",
        "elements": [
            {
                "type": "button",
                "text": {"type": "plain_text", "text": "Run Audit"},
                "style": "primary",
                "url": f"https://github.com/{alert.program_name}",  # Placeholder
            },
        ],
    })

    return {
        "blocks": blocks,
        "attachments": [
            {"color": config["color"], "blocks": []},
        ],
    }


def format_discord_message(alert: Any) -> dict:
    """
    Format an ActivityAlert as a Discord webhook message.

    Returns a Discord embed structure.
    """
    # Risk level config
    level_config = {
        "CRITICAL": {"emoji": "🚨", "color": 0xdc3545},
        "HIGH": {"emoji": "🔥", "color": 0xfd7e14},
        "MEDIUM": {"emoji": "⚠️", "color": 0xffc107},
        "LOW": {"emoji": "ℹ️", "color": 0x17a2b8},
    }
    config = level_config.get(alert.priority, level_config["MEDIUM"])

    # Build embed
    embed = {
        "title": f"{config['emoji']} {alert.priority} RISK: {alert.program_name}",
        "color": config["color"],
        "fields": [
            {"name": "Commits", "value": str(alert.new_commits), "inline": True},
            {"name": "Confidence", "value": f"{alert.confidence:.0%}", "inline": True},
            {"name": "Platform", "value": alert.platform.upper(), "inline": True},
        ],
        "timestamp": datetime.now().isoformat(),
    }

    # Latest commit
    if alert.most_recent_commit:
        embed["fields"].append({
            "name": "Latest Commit",
            "value": f"`{alert.most_recent_commit.sha[:8]}` {alert.most_recent_commit.summary[:60]}...",
            "inline": False,
        })

    # Pattern matches
    if alert.pattern_hits:
        patterns = ", ".join(f"`{p}`" for p in alert.pattern_hits[:5])
        embed["fields"].append({
            "name": "Pattern Matches",
            "value": patterns,
            "inline": False,
        })

    # Sensitive files
    if alert.security_sensitive_files:
        files = ", ".join(f"`{f}`" for f in alert.security_sensitive_files[:3])
        embed["fields"].append({
            "name": "Sensitive Files",
            "value": files,
            "inline": False,
        })

    # Recommendation as footer
    if alert.recommendation:
        embed["footer"] = {"text": f"💡 {alert.recommendation}"}

    return {"embeds": [embed]}


def format_console_message(alert: Any) -> str:
    """Format an ActivityAlert for console output."""
    lines = [
        f"{'=' * 60}",
        f"{alert.priority} RISK: {alert.program_name}",
        f"{'=' * 60}",
        f"Commits: {alert.new_commits} | Confidence: {alert.confidence:.0%}",
    ]

    if alert.most_recent_commit:
        lines.append(f"Latest: {alert.most_recent_commit.sha[:8]} - {alert.most_recent_commit.summary[:50]}")

    if alert.pattern_hits:
        lines.append(f"Patterns: {', '.join(alert.pattern_hits[:3])}")

    if alert.security_sensitive_files:
        lines.append(f"Sensitive: {', '.join(alert.security_sensitive_files[:3])}")

    if alert.recommendation:
        lines.append(f"Recommendation: {alert.recommendation}")

    lines.append("=" * 60)
    return "\n".join(lines)


# =============================================================================
# Notification Senders
# =============================================================================

async def send_slack(webhook_url: str, alert: Any) -> bool:
    """
    Send an alert to Slack via webhook.

    Args:
        webhook_url: Slack incoming webhook URL
        alert: ActivityAlert to send

    Returns:
        True if sent successfully
    """
    try:
        import aiohttp
    except ImportError:
        logger.error("aiohttp not installed, cannot send Slack notification")
        return False

    message = format_slack_message(alert)

    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(
                webhook_url,
                json=message,
                headers={"Content-Type": "application/json"},
            ) as resp:
                if resp.status == 200:
                    logger.info(f"Sent Slack notification for {alert.program_name}")
                    return True
                else:
                    text = await resp.text()
                    logger.warning(f"Slack webhook error {resp.status}: {text}")
                    return False
    except Exception as e:
        logger.error(f"Failed to send Slack notification: {e}")
        return False


async def send_discord(webhook_url: str, alert: Any) -> bool:
    """
    Send an alert to Discord via webhook.

    Args:
        webhook_url: Discord webhook URL
        alert: ActivityAlert to send

    Returns:
        True if sent successfully
    """
    try:
        import aiohttp
    except ImportError:
        logger.error("aiohttp not installed, cannot send Discord notification")
        return False

    message = format_discord_message(alert)

    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(
                webhook_url,
                json=message,
                headers={"Content-Type": "application/json"},
            ) as resp:
                if resp.status in (200, 204):
                    logger.info(f"Sent Discord notification for {alert.program_name}")
                    return True
                else:
                    text = await resp.text()
                    logger.warning(f"Discord webhook error {resp.status}: {text}")
                    return False
    except Exception as e:
        logger.error(f"Failed to send Discord notification: {e}")
        return False


def send_console(alert: Any) -> bool:
    """
    Print an alert to console (for testing).

    Args:
        alert: ActivityAlert to display

    Returns:
        True always
    """
    print(format_console_message(alert))
    return True


# =============================================================================
# Notification Service
# =============================================================================

class NotificationService:
    """
    Manages sending notifications across configured channels.

    Handles rate limiting, filtering by risk level, and channel routing.
    """

    def __init__(self, config: Optional[NotificationConfig] = None):
        """
        Initialize the notification service.

        Args:
            config: Optional configuration. Loads from file if not provided.
        """
        self.config = config or NotificationConfig.load()

    async def notify(
        self,
        alert: Any,
        channels: Optional[list[NotificationChannel]] = None,
        force: bool = False,
    ) -> dict[str, bool]:
        """
        Send notification for an alert.

        Args:
            alert: ActivityAlert to notify about
            channels: Channels to use (uses configured channels if None)
            force: Skip rate limiting and risk level checks

        Returns:
            Dict mapping channel name to success status
        """
        results = {}

        # Check risk level threshold
        if not force:
            alert_level = RiskLevel(alert.risk_level.lower()) if isinstance(alert.risk_level, str) else alert.risk_level
            if alert_level < self.config.min_risk_level:
                logger.debug(f"Skipping notification for {alert.program_name}: {alert.risk_level} < {self.config.min_risk_level.value}")
                return results

            # Check rate limit
            if not self.config.should_notify(alert.program_id):
                logger.debug(f"Rate limited: {alert.program_name}")
                return results

        # Determine channels
        if channels is None:
            channels = []
            if self.config.is_configured(NotificationChannel.SLACK):
                channels.append(NotificationChannel.SLACK)
            if self.config.is_configured(NotificationChannel.DISCORD):
                channels.append(NotificationChannel.DISCORD)

        # Send to each channel
        for channel in channels:
            try:
                if channel == NotificationChannel.SLACK and self.config.slack_webhook:
                    success = await send_slack(self.config.slack_webhook, alert)
                    results["slack"] = success

                elif channel == NotificationChannel.DISCORD and self.config.discord_webhook:
                    success = await send_discord(self.config.discord_webhook, alert)
                    results["discord"] = success

                elif channel == NotificationChannel.CONSOLE:
                    success = send_console(alert)
                    results["console"] = success

            except Exception as e:
                logger.error(f"Error sending to {channel.value}: {e}")
                results[channel.value] = False

        # Mark as notified if any succeeded
        if any(results.values()):
            self.config.mark_notified(alert.program_id)

        return results

    async def notify_batch(
        self,
        alerts: list[Any],
        channels: Optional[list[NotificationChannel]] = None,
    ) -> dict[str, int]:
        """
        Send notifications for multiple alerts.

        Args:
            alerts: List of ActivityAlerts
            channels: Channels to use

        Returns:
            Dict mapping channel name to count of successful sends
        """
        totals = {}

        for alert in alerts:
            results = await self.notify(alert, channels)
            for channel, success in results.items():
                if success:
                    totals[channel] = totals.get(channel, 0) + 1

        return totals

    def get_configured_channels(self) -> list[NotificationChannel]:
        """Get list of configured channels."""
        channels = []
        for channel in NotificationChannel:
            if self.config.is_configured(channel):
                channels.append(channel)
        return channels
