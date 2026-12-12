from app import agent
from app.agent import decide_actions
from app.classifier import classify, rule_classify


def email(**updates):
    value = {
        "id": "message-1",
        "thread_id": "thread-1",
        "sender_name": "Example Sender",
        "sender_email": "sender@example.com",
        "subject": "Hello",
        "snippet": "",
        "body": "",
        "date": "",
        "message_id_header": "<message@example.com>",
        "list_unsubscribe": "",
    }
    value.update(updates)
    return value


def test_rule_classifier_detects_urgent_credential_phishing():
    verdict = rule_classify(email(
        subject="URGENT final notice",
        body="Your account is suspended. Verify your account immediately.",
    ))
    assert verdict["category"] == "phishing"
    assert verdict["risk"] == "high"
    assert verdict["decided_by"] == "rules"


def test_unsubscribe_header_classifies_bulk_mail():
    verdict = classify(email(list_unsubscribe="<https://newsletter.example/unsubscribe>"))
    assert verdict["category"] == "newsletter"
    assert verdict["confidence"] > 0.9


def test_sensitive_actions_are_proposed_but_not_executed_by_decision_layer():
    phishing = email()
    actions = decide_actions(phishing, {
        "category": "phishing",
        "risk": "high",
        "reason": "Suspicious message.",
    })
    assert {item["type"] for item in actions} == {"ARCHIVE", "BLOCK_SENDER"}
    assert all(item.get("status", "pending") == "pending" for item in actions)

    newsletter = decide_actions(
        email(list_unsubscribe="<https://news.example/unsubscribe>"),
        {"category": "newsletter", "risk": "low", "reason": "Bulk mail."},
    )
    assert len(newsletter) == 1
    assert newsletter[0]["type"] == "UNSUBSCRIBE"
    assert newsletter[0]["risk"] == "medium"

    recruiter = decide_actions(
        email(subject="Hiring opportunity"),
        {"category": "recruiter", "risk": "medium", "reason": "Recruiting message."},
    )
    assert recruiter[0]["type"] == "SEND_REPLY"
    assert "reply_body" in recruiter[0]["payload"]


def test_configured_email_trigger_queues_approved_hi_reply(monkeypatch):
    monkeypatch.setattr(agent, "EMAIL_REPLY_TRIGGER", "MATCH-42")
    matched = agent.decide_actions(
        email(body="Your requested reference is match-42."),
        {"category": "transactional", "risk": "low", "reason": "A notification."},
    )
    reply = next(action for action in matched if action["type"] == "SEND_REPLY")
    assert reply["payload"]["reply_body"] == "Hi"
    assert reply["payload"]["to"] == "sender@example.com"
    assert "approval" in reply["reason"]

    suspicious = agent.decide_actions(
        email(body="MATCH-42"),
        {"category": "phishing", "risk": "high", "reason": "Suspicious message."},
    )
    assert all(action["type"] != "SEND_REPLY" for action in suspicious)
