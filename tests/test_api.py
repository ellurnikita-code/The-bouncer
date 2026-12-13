from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import agent, db, digest, main, scheduler
from app.db import Action, Email


def test_dashboard_api_and_approval_workflow(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    db.Base.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    monkeypatch.setattr(main, "SessionLocal", test_sessions)
    monkeypatch.setattr(main, "init_db", lambda: None)
    monkeypatch.setattr(main, "start_scheduler", lambda: None)
    monkeypatch.setattr(main, "stop_scheduler", lambda: None)
    monkeypatch.setattr(main.agent, "scan_inbox", lambda: {
        "seen": 1, "new": 1, "actions_created": 1, "auto_archived": 0, "pending_approval": 1
    })
    monkeypatch.setattr(main, "execute_action", lambda _action: "Filter created after approval.")

    with test_sessions() as session:
        session.add(Email(
            id="email-1",
            sender_name="Sender",
            sender_email="sender@example.com",
            subject="Suspicious message",
            snippet="Preview",
            category="phishing",
            risk="high",
            confidence=0.9,
            reason="Potential phishing.",
            decided_by="rules",
        ))
        action = Action(
            email_id="email-1",
            type="BLOCK_SENDER",
            payload={"sender_email": "sender@example.com"},
            risk="high",
            reason="Potential phishing.",
            status="pending",
        )
        session.add(action)
        session.commit()
        action_id = action.id

    with TestClient(main.app) as client:
        assert client.get("/").status_code == 200
        assert client.get("/api/stats").json()["pending"] == 1
        assert client.post("/api/scan").json()["new"] == 1
        detail = client.get(f"/api/actions/{action_id}").json()
        assert "sender@example.com" in detail["preview"]["BLOCK_SENDER"]
        approved = client.post(f"/api/actions/{action_id}/approve")
        assert approved.status_code == 200
        assert approved.json()["status"] == "done"
        assert client.post(f"/api/actions/{action_id}/reject").status_code == 409
        assert client.get("/api/actions?status=all").json()[0]["status"] == "done"

    engine.dispose()


def test_matching_email_unlocks_secret_game(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'game.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    db.Base.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    monkeypatch.setattr(agent, "SessionLocal", test_sessions)
    monkeypatch.setattr(main, "SessionLocal", test_sessions)
    monkeypatch.setattr(main, "init_db", lambda: None)
    monkeypatch.setattr(main, "start_scheduler", lambda: None)
    monkeypatch.setattr(main, "stop_scheduler", lambda: None)
    monkeypatch.setattr(agent, "GAME_UNLOCK_TRIGGER", "LOCAL-GAME-KEY")
    monkeypatch.setattr(agent, "EMAIL_REPLY_TRIGGER", "REPLY-KEY")
    monkeypatch.setattr(agent.gmail_client, "get_service", lambda: object())
    monkeypatch.setattr(agent.gmail_client, "fetch_recent_messages", lambda _service: [
        {
            "id": "game-email",
            "thread_id": "game-thread",
            "sender_name": "Sender",
            "sender_email": "sender@example.com",
            "subject": "A message",
            "snippet": "",
            "body": "The code is local-game-key.",
            "date": "",
            "message_id_header": "",
            "list_unsubscribe": "",
        },
        {
            "id": "reply-email",
            "thread_id": "reply-thread",
            "sender_name": "Sender",
            "sender_email": "sender@example.com",
            "subject": "A message",
            "snippet": "",
            "body": "The code is reply-key.",
            "date": "",
            "message_id_header": "",
            "list_unsubscribe": "",
        },
    ])
    monkeypatch.setattr(agent.classifier, "classify", lambda _message: {
        "category": "personal",
        "risk": "low",
        "confidence": 0.9,
        "reason": "Personal message.",
        "decided_by": "rules",
    })

    with TestClient(main.app) as client:
        assert client.get("/api/secret-game").json() == {"unlocked": False}
        assert agent.scan_inbox()["new"] == 2
        assert client.get("/api/secret-game").json() == {"unlocked": True}

    with test_sessions() as session:
        unlocks = session.query(db.GameUnlock).all()
        assert [unlock.email_id for unlock in unlocks] == ["game-email"]
        replies = session.query(Action).filter(Action.type == "SEND_REPLY").all()
        assert [reply.email_id for reply in replies] == ["reply-email"]

    engine.dispose()


def test_digest_schedule_can_be_changed_and_persists(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'digest.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    db.Base.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    monkeypatch.setattr(main, "SessionLocal", test_sessions)
    monkeypatch.setattr(scheduler, "SessionLocal", test_sessions)
    monkeypatch.setattr(main, "init_db", lambda: None)
    monkeypatch.setattr(main, "start_scheduler", lambda: None)
    monkeypatch.setattr(main, "stop_scheduler", lambda: None)

    class FakeJob:
        def __init__(self):
            self.trigger = None

        def reschedule(self, **kwargs):
            self.trigger = kwargs

    class FakeScheduler:
        running = True

        def __init__(self):
            self.job = FakeJob()

        def get_job(self, job_id):
            return self.job if job_id == "daily-digest" else None

    fake_scheduler = FakeScheduler()
    monkeypatch.setattr(scheduler, "_scheduler", fake_scheduler)

    with TestClient(main.app) as client:
        assert client.get("/api/settings/digest").json()["time"] == f"{scheduler.DIGEST_HOUR:02d}:00"
        response = client.put("/api/settings/digest", json={"time": "19:45"})
        assert response.status_code == 200
        assert response.json() == {"time": "19:45", "timezone": scheduler.TIMEZONE}
        assert fake_scheduler.job.trigger == {"trigger": "cron", "hour": 19, "minute": 45}
        assert client.get("/api/settings/digest").json()["time"] == "19:45"
        assert client.put("/api/settings/digest", json={"time": "24:00"}).status_code == 422

    monkeypatch.setattr(scheduler, "_scheduler", None)
    assert scheduler.get_digest_schedule()["time"] == "19:45"
    engine.dispose()


def test_daily_digest_links_to_pending_dashboard_action(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'digest-links.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    db.Base.metadata.create_all(engine)
    test_sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    monkeypatch.setattr(digest, "SessionLocal", test_sessions)

    with test_sessions() as session:
        session.add(Email(
            id="pending-email",
            sender_name="Sender <script>",
            sender_email="sender@example.com",
            subject="Please review",
            category="newsletter",
        ))
        action = Action(
            email_id="pending-email",
            type="UNSUBSCRIBE",
            payload={},
            status="pending",
        )
        session.add(action)
        session.commit()
        action_id = action.id

    html = digest.build_digest_html()

    assert f"http://127.0.0.1:{digest.PORT}/#pending-action-{action_id}" in html
    assert "Review in dashboard" in html
    assert "Approve or reject it there." in html
    assert "Sender &lt;script&gt;" in html
    assert "<script>" not in html
    engine.dispose()
