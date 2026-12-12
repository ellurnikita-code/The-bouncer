import html
from datetime import timedelta

from . import gmail_client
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
        blocked = session.query(Action).filter(
            Action.type == "BLOCK_SENDER", Action.status == "done"
        ).count()
        action_by_email: dict[str, list[Action]] = {}
        for action in session.query(Action).filter(Action.email_id.in_([email.id for email in emails])).all():
            action_by_email.setdefault(action.email_id, []).append(action)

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
    return f"""<!doctype html><html><body style="font-family:Arial,sans-serif;max-width:760px;margin:auto">
      <h2 style="color:#4f46e5">The Bouncer — daily digest</h2>
      <p>Scanned <b>{len(emails)}</b> messages in the last 24 hours ·
      <b>{blocked}</b> approved sender filters ·
      <b>{pending}</b> actions awaiting your approval.</p>
      <table style="border-collapse:collapse;width:100%;font-size:13px">
      <thead><tr><th align="left">Classification</th><th align="left">Sender</th>
      <th align="left">Subject</th><th align="left">Action history</th></tr></thead>
      <tbody>{content}</tbody></table>
      <p>Open the local dashboard to review pending actions.</p>
    </body></html>"""


def send_digest() -> str:
    service = gmail_client.get_service()
    address = gmail_client.get_own_address(service)
    gmail_client.send_email(service, address, "The Bouncer — daily digest", build_digest_html())
    return "Daily digest sent to the authorized Gmail account."
