"""
Notification System - Alerts for security audit events.

Supports:
- Slack webhooks
- Discord webhooks
- Generic webhooks (JSON payload)
- Email (via SMTP)
"""

import json
import logging
import os
import smtplib
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional
from urllib.request import Request, urlopen
from urllib.error import URLError

logger = logging.getLogger(__name__)


@dataclass
class AlertPayload:
    """Payload for an alert notification."""
    title: str
    message: str
    severity: str = "info"  # info, warning, critical
    project_id: str = ""
    findings_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    regression: bool = False
    timestamp: str = ""
    details: dict = field(default_factory=dict)

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()


class NotificationChannel:
    """Base class for notification channels."""

    def send(self, payload: AlertPayload) -> bool:
        """Send a notification. Returns True on success."""
        raise NotImplementedError


class SlackWebhook(NotificationChannel):
    """Slack webhook notification channel."""

    def __init__(self, webhook_url: str):
        self.webhook_url = webhook_url

    def send(self, payload: AlertPayload) -> bool:
        """Send notification to Slack."""
        # Map severity to color
        color_map = {
            "critical": "#dc2626",  # Red
            "warning": "#f59e0b",   # Orange
            "info": "#3b82f6",      # Blue
        }
        color = color_map.get(payload.severity, "#6b7280")

        # Build Slack message
        slack_payload = {
            "attachments": [{
                "color": color,
                "title": payload.title,
                "text": payload.message,
                "fields": [
                    {"title": "Project", "value": payload.project_id, "short": True},
                    {"title": "Severity", "value": payload.severity.upper(), "short": True},
                    {"title": "Total Findings", "value": str(payload.findings_count), "short": True},
                    {"title": "Critical", "value": str(payload.critical_count), "short": True},
                    {"title": "High", "value": str(payload.high_count), "short": True},
                    {"title": "Regression", "value": "Yes" if payload.regression else "No", "short": True},
                ],
                "footer": "Agent Builder Security Audit",
                "ts": int(datetime.fromisoformat(payload.timestamp.replace("Z", "+00:00")).timestamp()),
            }]
        }

        return self._send_json(slack_payload)

    def _send_json(self, data: dict) -> bool:
        """Send JSON payload to webhook."""
        try:
            req = Request(
                self.webhook_url,
                data=json.dumps(data).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            with urlopen(req, timeout=30) as response:
                return response.status == 200
        except URLError as e:
            logger.error(f"Slack webhook failed: {e}")
            return False
        except Exception as e:
            logger.exception(f"Slack notification error: {e}")
            return False


class DiscordWebhook(NotificationChannel):
    """Discord webhook notification channel."""

    def __init__(self, webhook_url: str):
        self.webhook_url = webhook_url

    def send(self, payload: AlertPayload) -> bool:
        """Send notification to Discord."""
        # Map severity to color (Discord uses decimal color values)
        color_map = {
            "critical": 14423100,  # Red
            "warning": 16098851,   # Orange
            "info": 3447003,       # Blue
        }
        color = color_map.get(payload.severity, 7040371)

        # Build Discord embed
        discord_payload = {
            "embeds": [{
                "title": payload.title,
                "description": payload.message,
                "color": color,
                "fields": [
                    {"name": "Project", "value": payload.project_id, "inline": True},
                    {"name": "Severity", "value": payload.severity.upper(), "inline": True},
                    {"name": "Total Findings", "value": str(payload.findings_count), "inline": True},
                    {"name": "Critical", "value": str(payload.critical_count), "inline": True},
                    {"name": "High", "value": str(payload.high_count), "inline": True},
                    {"name": "Regression", "value": "Yes" if payload.regression else "No", "inline": True},
                ],
                "timestamp": payload.timestamp,
                "footer": {"text": "Agent Builder Security Audit"},
            }]
        }

        return self._send_json(discord_payload)

    def _send_json(self, data: dict) -> bool:
        """Send JSON payload to webhook."""
        try:
            req = Request(
                self.webhook_url,
                data=json.dumps(data).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            with urlopen(req, timeout=30) as response:
                return response.status in (200, 204)
        except URLError as e:
            logger.error(f"Discord webhook failed: {e}")
            return False
        except Exception as e:
            logger.exception(f"Discord notification error: {e}")
            return False


class GenericWebhook(NotificationChannel):
    """Generic JSON webhook notification channel."""

    def __init__(self, webhook_url: str, headers: Optional[dict] = None):
        self.webhook_url = webhook_url
        self.headers = headers or {}

    def send(self, payload: AlertPayload) -> bool:
        """Send notification as JSON to webhook."""
        data = {
            "title": payload.title,
            "message": payload.message,
            "severity": payload.severity,
            "project_id": payload.project_id,
            "findings_count": payload.findings_count,
            "critical_count": payload.critical_count,
            "high_count": payload.high_count,
            "regression": payload.regression,
            "timestamp": payload.timestamp,
            "details": payload.details,
        }

        try:
            headers = {"Content-Type": "application/json", **self.headers}
            req = Request(
                self.webhook_url,
                data=json.dumps(data).encode("utf-8"),
                headers=headers,
            )
            with urlopen(req, timeout=30) as response:
                return response.status in (200, 201, 202, 204)
        except URLError as e:
            logger.error(f"Webhook failed: {e}")
            return False
        except Exception as e:
            logger.exception(f"Webhook notification error: {e}")
            return False


class EmailNotification(NotificationChannel):
    """Email notification channel via SMTP."""

    def __init__(
        self,
        smtp_host: str,
        smtp_port: int = 587,
        smtp_user: str = "",
        smtp_password: str = "",
        from_email: str = "",
        to_emails: Optional[list[str]] = None,
        use_tls: bool = True,
    ):
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self.smtp_user = smtp_user
        self.smtp_password = smtp_password
        self.from_email = from_email or smtp_user
        self.to_emails = to_emails or []
        self.use_tls = use_tls

    def send(self, payload: AlertPayload) -> bool:
        """Send notification via email."""
        if not self.to_emails:
            logger.warning("No recipients configured for email notification")
            return False

        # Build email
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[{payload.severity.upper()}] {payload.title}"
        msg["From"] = self.from_email
        msg["To"] = ", ".join(self.to_emails)

        # Plain text version
        text = f"""
Security Audit Alert

{payload.title}

{payload.message}

Project: {payload.project_id}
Severity: {payload.severity.upper()}
Total Findings: {payload.findings_count}
Critical: {payload.critical_count}
High: {payload.high_count}
Regression: {'Yes' if payload.regression else 'No'}

Timestamp: {payload.timestamp}

--
Agent Builder Security Audit
"""

        # HTML version
        severity_colors = {
            "critical": "#dc2626",
            "warning": "#f59e0b",
            "info": "#3b82f6",
        }
        color = severity_colors.get(payload.severity, "#6b7280")

        html = f"""
<!DOCTYPE html>
<html>
<head>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; }}
        .header {{ background: {color}; color: white; padding: 16px; border-radius: 8px 8px 0 0; }}
        .content {{ background: #f9fafb; padding: 16px; border-radius: 0 0 8px 8px; }}
        .stats {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-top: 16px; }}
        .stat {{ background: white; padding: 12px; border-radius: 4px; text-align: center; }}
        .stat-value {{ font-size: 24px; font-weight: bold; }}
        .stat-label {{ color: #6b7280; font-size: 12px; }}
    </style>
</head>
<body>
    <div class="header">
        <h2 style="margin: 0;">{payload.title}</h2>
    </div>
    <div class="content">
        <p>{payload.message}</p>
        <p><strong>Project:</strong> {payload.project_id}</p>
        <div class="stats">
            <div class="stat">
                <div class="stat-value">{payload.findings_count}</div>
                <div class="stat-label">Total Findings</div>
            </div>
            <div class="stat">
                <div class="stat-value" style="color: #dc2626;">{payload.critical_count}</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat">
                <div class="stat-value" style="color: #f59e0b;">{payload.high_count}</div>
                <div class="stat-label">High</div>
            </div>
        </div>
        <p style="margin-top: 16px; color: #6b7280; font-size: 12px;">
            Regression: {'Yes' if payload.regression else 'No'} | {payload.timestamp}
        </p>
    </div>
</body>
</html>
"""

        msg.attach(MIMEText(text, "plain"))
        msg.attach(MIMEText(html, "html"))

        try:
            context = ssl.create_default_context()

            if self.use_tls:
                with smtplib.SMTP(self.smtp_host, self.smtp_port) as server:
                    server.starttls(context=context)
                    if self.smtp_user:
                        server.login(self.smtp_user, self.smtp_password)
                    server.sendmail(self.from_email, self.to_emails, msg.as_string())
            else:
                with smtplib.SMTP_SSL(self.smtp_host, self.smtp_port, context=context) as server:
                    if self.smtp_user:
                        server.login(self.smtp_user, self.smtp_password)
                    server.sendmail(self.from_email, self.to_emails, msg.as_string())

            return True
        except Exception as e:
            logger.exception(f"Email notification error: {e}")
            return False


class NotificationManager:
    """Manages multiple notification channels."""

    def __init__(self):
        self.channels: list[NotificationChannel] = []

    def add_channel(self, channel: NotificationChannel) -> None:
        """Add a notification channel."""
        self.channels.append(channel)

    def add_slack(self, webhook_url: str) -> None:
        """Add Slack webhook channel."""
        self.channels.append(SlackWebhook(webhook_url))

    def add_discord(self, webhook_url: str) -> None:
        """Add Discord webhook channel."""
        self.channels.append(DiscordWebhook(webhook_url))

    def add_webhook(self, webhook_url: str, headers: Optional[dict] = None) -> None:
        """Add generic webhook channel."""
        self.channels.append(GenericWebhook(webhook_url, headers))

    def add_email(
        self,
        smtp_host: str,
        to_emails: list[str],
        smtp_port: int = 587,
        smtp_user: str = "",
        smtp_password: str = "",
        from_email: str = "",
        use_tls: bool = True,
    ) -> None:
        """Add email notification channel."""
        self.channels.append(EmailNotification(
            smtp_host=smtp_host,
            smtp_port=smtp_port,
            smtp_user=smtp_user,
            smtp_password=smtp_password,
            from_email=from_email,
            to_emails=to_emails,
            use_tls=use_tls,
        ))

    def configure_from_env(self) -> None:
        """Configure channels from environment variables."""
        # Slack
        slack_url = os.environ.get("SLACK_WEBHOOK_URL")
        if slack_url:
            self.add_slack(slack_url)
            logger.info("Configured Slack notification channel")

        # Discord
        discord_url = os.environ.get("DISCORD_WEBHOOK_URL")
        if discord_url:
            self.add_discord(discord_url)
            logger.info("Configured Discord notification channel")

        # Generic webhook (legacy ALERT_WEBHOOK_URL)
        webhook_url = os.environ.get("ALERT_WEBHOOK_URL")
        if webhook_url and webhook_url not in (slack_url, discord_url):
            self.add_webhook(webhook_url)
            logger.info("Configured generic webhook notification channel")

        # Email
        smtp_host = os.environ.get("SMTP_HOST")
        to_emails = os.environ.get("ALERT_EMAILS", "").split(",")
        to_emails = [e.strip() for e in to_emails if e.strip()]

        if smtp_host and to_emails:
            self.add_email(
                smtp_host=smtp_host,
                smtp_port=int(os.environ.get("SMTP_PORT", "587")),
                smtp_user=os.environ.get("SMTP_USER", ""),
                smtp_password=os.environ.get("SMTP_PASSWORD", ""),
                from_email=os.environ.get("SMTP_FROM", ""),
                to_emails=to_emails,
                use_tls=os.environ.get("SMTP_TLS", "true").lower() == "true",
            )
            logger.info("Configured email notification channel")

    def send(self, payload: AlertPayload) -> dict[str, bool]:
        """
        Send notification to all channels.

        Returns dict mapping channel type to success status.
        """
        results = {}

        for channel in self.channels:
            channel_name = type(channel).__name__
            try:
                success = channel.send(payload)
                results[channel_name] = success
                if success:
                    logger.info(f"Sent notification via {channel_name}")
                else:
                    logger.warning(f"Failed to send notification via {channel_name}")
            except Exception as e:
                logger.exception(f"Error sending via {channel_name}: {e}")
                results[channel_name] = False

        return results

    def send_regression_alert(
        self,
        project_id: str,
        critical_delta: int,
        high_delta: int,
        findings_count: int = 0,
        critical_count: int = 0,
        high_count: int = 0,
    ) -> dict[str, bool]:
        """Send a regression alert."""
        payload = AlertPayload(
            title="Security Regression Detected",
            message=(
                f"Security audit found new vulnerabilities in {project_id}.\n"
                f"Critical: +{critical_delta}, High: +{high_delta}"
            ),
            severity="critical" if critical_delta > 0 else "warning",
            project_id=project_id,
            findings_count=findings_count,
            critical_count=critical_count,
            high_count=high_count,
            regression=True,
        )
        return self.send(payload)

    def send_audit_complete(
        self,
        project_id: str,
        findings_count: int = 0,
        critical_count: int = 0,
        high_count: int = 0,
    ) -> dict[str, bool]:
        """Send an audit completion notification."""
        if critical_count > 0:
            severity = "critical"
            title = "Audit Complete - Critical Issues Found"
        elif high_count > 0:
            severity = "warning"
            title = "Audit Complete - High Severity Issues Found"
        else:
            severity = "info"
            title = "Audit Complete"

        payload = AlertPayload(
            title=title,
            message=f"Security audit of {project_id} completed.",
            severity=severity,
            project_id=project_id,
            findings_count=findings_count,
            critical_count=critical_count,
            high_count=high_count,
        )
        return self.send(payload)


# Singleton instance
_notification_manager: Optional[NotificationManager] = None


def get_notification_manager() -> NotificationManager:
    """Get or create the singleton notification manager."""
    global _notification_manager

    if _notification_manager is None:
        _notification_manager = NotificationManager()
        _notification_manager.configure_from_env()

    return _notification_manager


def reset_notification_manager() -> None:
    """Reset the singleton notification manager."""
    global _notification_manager
    _notification_manager = None
