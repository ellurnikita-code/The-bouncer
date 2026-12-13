import logging
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, update

from . import agent, digest
from .actions import execute_action
from .config import AUTO_ARCHIVE_THREATS, BASE_DIR
from .db import (
    Action,
    Email,
    GameUnlock,
    SessionLocal,
    action_to_dict,
    email_to_dict,
    init_db,
    utcnow,
)
from .scheduler import get_digest_schedule, start_scheduler, stop_scheduler, update_digest_schedule

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
)
log = logging.getLogger("bouncer.api")
FRONTEND = BASE_DIR / "frontend" / "index.html"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    start_scheduler()
    try:
        yield
    finally:
        stop_scheduler()


app = FastAPI(title="The Bouncer — AI Email Gatekeeper", lifespan=lifespan)


class DigestScheduleRequest(BaseModel):
    time: str = Field(pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")


@app.get("/", response_class=HTMLResponse)
def dashboard():
    try:
        return FRONTEND.read_text(encoding="utf-8")
    except OSError as exc:
        log.error("Dashboard file unavailable (%s).", type(exc).__name__)
        raise HTTPException(status_code=500, detail="Dashboard is unavailable.") from exc


@app.get("/api/settings/digest")
def digest_schedule():
    return get_digest_schedule()


@app.put("/api/settings/digest")
def update_digest_settings(settings: DigestScheduleRequest):
    try:
        return update_digest_schedule(settings.time)
    except Exception as exc:
        log.error("Digest schedule update failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=500, detail="Could not update the daily digest schedule."
        ) from exc


@app.post("/api/scan")
def scan():
    try:
        return agent.scan_inbox()
    except Exception as exc:
        log.error("Inbox scan failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=502,
            detail="Inbox scan failed. Check Gmail authorization and server availability.",
        ) from exc


@app.get("/api/emails")
def emails(limit: int = Query(default=50, ge=1, le=200)):
    session = SessionLocal()
    try:
        rows = session.query(Email).order_by(Email.scanned_at.desc()).limit(limit).all()
        return [email_to_dict(email) for email in rows]
    finally:
        session.close()


@app.get("/api/secret-game")
def secret_game_status():
    session = SessionLocal()
    try:
        return {"unlocked": session.query(GameUnlock.email_id).first() is not None}
    finally:
        session.close()


@app.get("/api/actions")
def actions(status: Literal["pending", "approved", "rejected", "done", "failed", "all"] = "pending"):
    session = SessionLocal()
    try:
        query = session.query(Action)
        if status != "all":
            query = query.filter(Action.status == status)
        rows = query.order_by(Action.created_at.desc()).limit(100).all()
        return [action_to_dict(action) for action in rows]
    finally:
        session.close()


@app.get("/api/actions/{action_id}")
def action_detail(action_id: int):
    session = SessionLocal()
    try:
        action = session.get(Action, action_id)
        if not action:
            raise HTTPException(status_code=404, detail="Action not found.")
        return action_to_dict(action)
    finally:
        session.close()


@app.post("/api/actions/{action_id}/approve")
def approve(action_id: int):
    session = SessionLocal()
    try:
        result = session.execute(
            update(Action)
            .where(Action.id == action_id, Action.status == "pending")
            .values(status="approved")
        )
        if result.rowcount != 1:
            exists = session.get(Action, action_id)
            if not exists:
                raise HTTPException(status_code=404, detail="Action not found.")
            raise HTTPException(status_code=409, detail=f"Action is already {exists.status}.")
        session.commit()

        action = session.get(Action, action_id)
        email = session.get(Email, action.email_id) if action else None
        if action is None:
            raise HTTPException(status_code=404, detail="Action not found.")
        try:
            action.result_note = execute_action(action)
            action.status = "done"
            action.executed_at = utcnow()
        except Exception as exc:
            action.status = "failed"
            action.result_note = "The action failed. Check Gmail authorization and try again."
            log.error("Approved action %s failed (%s).", action.type, type(exc).__name__)
        session.commit()
        return {
            "ok": action.status == "done",
            "status": action.status,
            "result": action.result_note,
            "email": email_to_dict(email) if email else None,
        }
    except HTTPException:
        session.rollback()
        raise
    except Exception as exc:
        session.rollback()
        log.error("Approval handling failed (%s).", type(exc).__name__)
        raise HTTPException(status_code=500, detail="Could not process the approved action.") from exc
    finally:
        session.close()


@app.post("/api/actions/{action_id}/reject")
def reject(action_id: int):
    session = SessionLocal()
    try:
        result = session.execute(
            update(Action)
            .where(Action.id == action_id, Action.status == "pending")
            .values(status="rejected", result_note="Rejected by owner.")
        )
        if result.rowcount != 1:
            exists = session.get(Action, action_id)
            if not exists:
                raise HTTPException(status_code=404, detail="Action not found.")
            raise HTTPException(status_code=409, detail=f"Action is already {exists.status}.")
        session.commit()
        return {"ok": True, "status": "rejected"}
    except HTTPException:
        session.rollback()
        raise
    finally:
        session.close()


@app.get("/api/stats")
def stats():
    session = SessionLocal()
    try:
        categories = dict(
            session.query(Email.category, func.count(Email.id)).group_by(Email.category).all()
        )
        statuses = dict(
            session.query(Action.status, func.count(Action.id)).group_by(Action.status).all()
        )
        blocked = session.query(Action).filter(
            Action.type == "BLOCK_SENDER", Action.status == "done"
        ).count()
        return {
            "emails_scanned": session.query(Email).count(),
            "categories": categories,
            "statuses": statuses,
            "senders_blocked": blocked,
            "pending": statuses.get("pending", 0),
            "auto_archive_threats": AUTO_ARCHIVE_THREATS,
        }
    finally:
        session.close()


@app.post("/api/digest")
def digest_now():
    try:
        return {"result": digest.send_digest()}
    except Exception as exc:
        log.error("Manual digest failed (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=502, detail="Could not send the digest. Check Gmail authorization."
        ) from exc
