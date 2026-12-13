import html
from datetime import timedelta

from . import gmail_client
from .config import PORT
from .db import Action, Email, SessionLocal, utcnow

CATEGORY_LABELS = {
    "scam": "Scam", "phishing": "Phishing", "newsletter": "Newsletter",
    "recruiter": "Recruiter", "transactional": "Transactional",
    "personal": "Personal", "unknown": "Unknown",
}


def build_digest_html() -> str:
    session = SessionLocal()
    try:
        since = utcnow() - timedelta(hours=24)
        emails = (
            session.query(Email)
            .filter(Email.scanned_at >= since)
            .order_by(Email.scanned_at.desc())
            .limit(100)
            .all()
        )
        pending = session.query(Action).filter(Action.status == "pending").count()
        pending_actions = (
            session.query(Action)
            .filter(Action.status == "pending")
            .order_by(Action.created_at.desc())
            .limit(100)
            .all()
        )
        blocked = session.query(Action).filter(
            Action.type == "BLOCK_SENDER", Action.status == "done"
        ).count()
        pending_email_ids = [action.email_id for action in pending_actions]
        pending_emails = {
            email.id: email
            for email in session.query(Email).filter(Email.id.in_(pending_email_ids)).all()
        } if pending_email_ids else {}
        action_by_email: dict[str, list[Action]] = {}
        for action in session.query(Action).filter(Action.email_id.in_([email.id for email in emails])).all():
            action_by_email.setdefault(action.email_id, []).append(action)

        pending_rows = []
        for action in pending_actions:
            email = pending_emails.get(action.email_id)
            sender = (email.sender_name or email.sender_email) if email else "Unknown sender"
            subject = email.subject if email else "Email unavailable"
            action_url = f"http://127.0.0.1:{PORT}/#pending-action-{action.id}"
            pending_rows.append(
                "<tr>"
                f"<td>{html.escape(action.type.replace('_', ' ').title())}</td>"
                f"<td>{html.escape(sender)}</td>"
                f"<td>{html.escape(subject)}</td>"
                f"<td><a href=\"{html.escape(action_url, quote=True)}\">Review in dashboard</a></td>"
                "</tr>"
            )

        rows = []
        for email in emails:
            actions = action_by_email.get(email.id, [])
            action_text = ", ".join(
                f"{html.escape(action.type.replace('_', ' ').title())} ({html.escape(action.status)})"
                for action in actions
            ) or "No action"
            rows.append(
                "<tr>"
                f"<td>{html.escape(CATEGORY_LABELS.get(email.category, 'Unknown'))}</td>"
                f"<td>{html.escape(email.sender_name or email.sender_email)}</td>"
                f"<td>{html.escape(email.subject)}</td>"
                f"<td>{action_text}</td>"
                "</tr>"
            )
    finally:
        session.close()

    content = "".join(rows) or "<tr><td colspan='4'>Nothing scanned in the last 24 hours.</td></tr>"
    pending_content = "".join(pending_rows) or "<tr><td colspan='4'>Nothing is waiting for approval.</td></tr>"
    return f"""<!doctype html><html><body style="font-family:Arial,sans-serif;max-width:760px;margin:auto">
      <h2 style="color:#4f46e5">The Bouncer — daily digest</h2>
      <p>Scanned <b>{len(emails)}</b> messages in the last 24 hours ·
      <b>{blocked}</b> approved sender filters ·
      <b>{pending}</b> actions awaiting your approval.</p>
      <h3>Actions waiting for your approval</h3>
      <table style="border-collapse:collapse;width:100%;font-size:13px">
      <thead><tr><th align="left">Action</th><th align="left">Sender</th>
      <th align="left">Subject</th><th align="left">Review</th></tr></thead>
      <tbody>{pending_content}</tbody></table>
      <p>Review links open the matching item in the local dashboard. Approve or reject it there.</p>
      <table style="border-collapse:collapse;width:100%;font-size:13px">
      <thead><tr><th align="left">Classification</th><th align="left">Sender</th>
      <th align="left">Subject</th><th align="left">Action history</th></tr></thead>
      <tbody>{content}</tbody></table>
    </body></html>"""


def send_digest() -> str:
    service = gmail_client.get_service()
    address = gmail_client.get_own_address(service)
    gmail_client.send_email(service, address, "The Bouncer — daily digest", build_digest_html())
    return "Daily digest sent to the authorized Gmail account."
