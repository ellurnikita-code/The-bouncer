from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from .config import DB_PATH

engine = create_engine(
    f"sqlite:///{DB_PATH.as_posix()}",
    connect_args={"check_same_thread": False},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class Email(Base):
    __tablename__ = "emails"

    id: Mapped[str] = mapped_column(String(255), primary_key=True)
    thread_id: Mapped[str] = mapped_column(String(255), default="")
    sender_name: Mapped[str] = mapped_column(String(512), default="")
    sender_email: Mapped[str] = mapped_column(String(512), default="")
    subject: Mapped[str] = mapped_column(String(998), default="")
    snippet: Mapped[str] = mapped_column(Text, default="")
    received_at: Mapped[str] = mapped_column(String(128), default="")
    category: Mapped[str] = mapped_column(String(32), default="unknown")
    risk: Mapped[str] = mapped_column(String(16), default="low")
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    reason: Mapped[str] = mapped_column(Text, default="")
    decided_by: Mapped[str] = mapped_column(String(16), default="rules")
    has_unsubscribe: Mapped[bool] = mapped_column(Boolean, default=False)
    scanned_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Action(Base):
    __tablename__ = "actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email_id: Mapped[str] = mapped_column(ForeignKey("emails.id"), index=True)
    type: Mapped[str] = mapped_column(String(32))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    risk: Mapped[str] = mapped_column(String(16), default="low")
    reason: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    result_note: Mapped[str] = mapped_column(Text, default="")


class GameUnlock(Base):
    __tablename__ = "game_unlocks"

    email_id: Mapped[str] = mapped_column(ForeignKey("emails.id"), primary_key=True)
    unlocked_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(255))


def init_db() -> None:
    Base.metadata.create_all(engine)


def email_to_dict(email: Email) -> dict[str, Any]:
    return {
        "id": email.id,
        "sender_name": email.sender_name,
        "sender_email": email.sender_email,
        "subject": email.subject,
        "snippet": email.snippet[:180],
        "received_at": email.received_at,
        "category": email.category,
        "risk": email.risk,
        "confidence": round(email.confidence, 2),
        "reason": email.reason,
        "decided_by": email.decided_by,
    }


def action_to_dict(action: Action) -> dict[str, Any]:
    payload = action.payload or {}
    preview_text = {
        "BLOCK_SENDER": f"Create a Gmail filter for {payload.get('sender_email', 'this sender')}.",
        "UNSUBSCRIBE": "Submit the email's one-click unsubscribe request.",
        "SEND_REPLY": (
            f"Send to {payload.get('to', 'the sender')} with subject "
            f"“{payload.get('reply_subject', '(no subject)')}”."
        ),
        "ARCHIVE": f"Move “{payload.get('subject', 'this message')}” out of the inbox.",
    }.get(action.type, "Review this action.")
    preview = {action.type: preview_text}
    if action.type == "SEND_REPLY":
        preview["reply_body"] = str(payload.get("reply_body", ""))
    return {
        "id": action.id,
        "email_id": action.email_id,
        "type": action.type,
        "risk": action.risk,
        "reason": action.reason,
        "status": action.status,
        "result_note": action.result_note,
        "created_at": action.created_at.isoformat(timespec="seconds"),
        "preview": preview,
    }
