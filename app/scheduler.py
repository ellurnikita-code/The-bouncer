import logging
from datetime import datetime, timedelta

from apscheduler.schedulers.background import BackgroundScheduler

from . import agent, digest
from .config import DIGEST_HOUR, POLL_MINUTES, TIMEZONE

log = logging.getLogger("bouncer.scheduler")
_scheduler: BackgroundScheduler | None = None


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
        hour=DIGEST_HOUR,
        minute=0,
        id="daily-digest",
        max_instances=1,
    )
    _scheduler.start()
    log.info("Scheduler started: scans every %s minutes; digest at %02d:00 %s.",
             POLL_MINUTES, DIGEST_HOUR, TIMEZONE)
    return _scheduler


def stop_scheduler() -> None:
    global _scheduler
    if _scheduler and _scheduler.running:
        _scheduler.shutdown(wait=False)
    _scheduler = None
