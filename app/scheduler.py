import logging
from datetime import datetime, timedelta

from apscheduler.schedulers.background import BackgroundScheduler

from . import agent, digest
from .config import DIGEST_HOUR, POLL_MINUTES, TIMEZONE
from .db import AppSetting, SessionLocal

log = logging.getLogger("bouncer.scheduler")
_scheduler: BackgroundScheduler | None = None


def get_digest_schedule() -> dict[str, str]:
    session = SessionLocal()
    try:
        setting = session.get(AppSetting, "digest_time")
        return {
            "time": setting.value if setting else f"{DIGEST_HOUR:02d}:00",
            "timezone": TIMEZONE,
        }
    finally:
        session.close()


def update_digest_schedule(time_value: str) -> dict[str, str]:
    try:
        hour_text, minute_text = time_value.split(":")
        hour, minute = int(hour_text), int(minute_text)
    except (ValueError, TypeError) as exc:
        raise ValueError("Time must use 24-hour HH:MM format.") from exc
    if not 0 <= hour <= 23 or not 0 <= minute <= 59 or len(time_value) != 5:
        raise ValueError("Time must use 24-hour HH:MM format.")

    session = SessionLocal()
    job = None
    old_time = get_digest_schedule()["time"]
    job_updated = False
    try:
        if _scheduler and _scheduler.running:
            job = _scheduler.get_job("daily-digest")
            if job is None:
                raise RuntimeError("The daily digest job is not registered.")
            job.reschedule(trigger="cron", hour=hour, minute=minute)
            job_updated = True

        setting = session.get(AppSetting, "digest_time")
        if setting is None:
            session.add(AppSetting(key="digest_time", value=time_value))
        else:
            setting.value = time_value
        session.commit()
    except Exception:
        session.rollback()
        if job_updated and job is not None:
            old_hour, old_minute = map(int, old_time.split(":"))
            try:
                job.reschedule(trigger="cron", hour=old_hour, minute=old_minute)
            except Exception as exc:
                log.error("Could not restore the previous digest schedule (%s).", type(exc).__name__)
        raise
    finally:
        session.close()

    log.info("Daily digest rescheduled to %s %s.", time_value, TIMEZONE)
    return {"time": time_value, "timezone": TIMEZONE}


def _safe_job(function, name: str):
    def run() -> None:
        try:
            function()
        except Exception as exc:
            log.error("Scheduled %s job failed (%s).", name, type(exc).__name__)
    return run


def start_scheduler() -> BackgroundScheduler:
    global _scheduler
    if _scheduler and _scheduler.running:
        return _scheduler
    _scheduler = BackgroundScheduler(timezone=TIMEZONE)
    digest_schedule = get_digest_schedule()
    digest_hour, digest_minute = map(int, digest_schedule["time"].split(":"))
    _scheduler.add_job(
        _safe_job(agent.scan_inbox, "inbox scan"),
        "interval",
        minutes=POLL_MINUTES,
        id="inbox-scan",
        next_run_time=datetime.now() + timedelta(seconds=10),
        max_instances=1,
        coalesce=True,
    )
    _scheduler.add_job(
        _safe_job(digest.send_digest, "daily digest"),
        "cron",
        hour=digest_hour,
        minute=digest_minute,
        id="daily-digest",
        max_instances=1,
    )
    _scheduler.start()
    log.info("Scheduler started: scans every %s minutes; digest at %s %s.",
             POLL_MINUTES, digest_schedule["time"], TIMEZONE)
    return _scheduler


def stop_scheduler() -> None:
    global _scheduler
    if _scheduler and _scheduler.running:
        _scheduler.shutdown(wait=False)
    _scheduler = None
