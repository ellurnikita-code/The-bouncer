import logging
from typing import Any

from . import classifier, gmail_client
from .actions import execute_action
from .config import AUTO_ARCHIVE_THREATS, EMAIL_REPLY_TRIGGER, GAME_UNLOCK_TRIGGER, OWNER_NAME
from .db import Action, Email, GameUnlock, SessionLocal, utcnow

log = logging.getLogger("bouncer.agent")

REPLY_TEMPLATES = {
    "recruiter": (
        "Hi {name},\n\nThanks for reaching out. I'm not looking for new "
        "opportunities right now, but I appreciate you thinking of me.\n\n"
        "Best regards,\n{owner}"
    ),
}


def decide_actions(email: dict[str, Any], classification: dict[str, Any]) -> list[dict[str, Any]]:
    actions = []
    category = classification["category"]
    if category in {"scam", "phishing"}:
        actions.append({
            "type": "ARCHIVE",
            "payload": {"message_id": email["id"], "subject": email["subject"]},
            "risk": "low",
            "reason": f"{category.title()} detected; archive this message (not delete).",
        })
        actions.append({
            "type": "BLOCK_SENDER",
            "payload": {"sender_email": email["sender_email"]},
            "risk": "high",
            "reason": f"{category.title()} detected: {classification['reason']}",
        })
    elif category == "newsletter" and email.get("list_unsubscribe"):
        actions.append({
            "type": "UNSUBSCRIBE",
            "payload": {"list_unsubscribe": email["list_unsubscribe"]},
            "risk": "medium",
            "reason": "A one-click unsubscribe header was found; approval is required before use.",
        })
    elif category == "recruiter":
        reply = REPLY_TEMPLATES["recruiter"].format(
            name=email.get("sender_name") or "there", owner=OWNER_NAME
        )
        subject = email.get("subject", "")
        reply_subject = subject if subject.lower().startswith("re:") else f"Re: {subject}"
        actions.append({
            "type": "SEND_REPLY",
            "payload": {
                "thread_id": email["thread_id"],
                "to": email["sender_email"],
                "reply_subject": reply_subject,
                "reply_body": reply,
                "in_reply_to": email.get("message_id_header", ""),
            },
            "risk": "medium",
            "reason": "A reply draft is ready; nothing will be sent without your approval.",
        })
    body = str(email.get("body", ""))
    sender_email = str(email.get("sender_email", ""))
    if (
        EMAIL_REPLY_TRIGGER
        and EMAIL_REPLY_TRIGGER.casefold() in body.casefold()
        and category not in {"scam", "phishing"}
        and classification["risk"] != "high"
        and not any(action["type"] == "SEND_REPLY" for action in actions)
        and email.get("thread_id")
        and "@" in sender_email
    ):
        subject = email.get("subject", "")
        reply_subject = subject if subject.lower().startswith("re:") else f"Re: {subject}"
        actions.append({
            "type": "SEND_REPLY",
            "payload": {
                "thread_id": email["thread_id"],
                "to": sender_email,
                "reply_subject": reply_subject,
                "reply_body": "Hi",
                "in_reply_to": email.get("message_id_header", ""),
            },
            "risk": "medium",
            "reason": "The configured email trigger matched; approval is required before sending this Hi reply.",
        })
    return actions


def scan_inbox() -> dict[str, int]:
    service = gmail_client.get_service()
    messages = gmail_client.fetch_recent_messages(service)
    stats = {
        "seen": len(messages),
        "new": 0,
        "actions_created": 0,
        "auto_archived": 0,
        "pending_approval": 0,
    }
    session = SessionLocal()
    try:
        for message in messages:
            if session.get(Email, message["id"]):
                continue
            stats["new"] += 1
            classification = classifier.classify(message)
            email = Email(
                id=message["id"],
                thread_id=message["thread_id"],
                sender_name=message["sender_name"],
                sender_email=message["sender_email"],
                subject=message["subject"],
                snippet=message["snippet"],
                received_at=message["date"],
                category=classification["category"],
                risk=classification["risk"],
                confidence=classification["confidence"],
                reason=classification["reason"],
                decided_by=classification["decided_by"],
                has_unsubscribe=bool(message.get("list_unsubscribe")),
            )
            session.add(email)
            body = str(message.get("body", ""))
            if GAME_UNLOCK_TRIGGER and GAME_UNLOCK_TRIGGER.casefold() in body.casefold():
                session.add(GameUnlock(email_id=message["id"]))
            for action_data in decide_actions(message, classification):
                action = Action(
                    email_id=message["id"],
                    type=action_data["type"],
                    payload=action_data["payload"],
                    risk=action_data["risk"],
                    reason=action_data["reason"],
                    status="pending",
                )
                session.add(action)
                stats["actions_created"] += 1
                if action_data["type"] == "ARCHIVE" and AUTO_ARCHIVE_THREATS:
                    session.flush()
                    try:
                        action.result_note = execute_action(action)
                        action.status = "done"
                        action.executed_at = utcnow()
                        stats["auto_archived"] += 1
                    except Exception as exc:
                        action.status = "failed"
                        action.result_note = "Archiving failed. Check the server logs."
                        log.warning("Automatic archive failed (%s).", type(exc).__name__)
                else:
                    stats["pending_approval"] += 1
        session.commit()
        return stats
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
