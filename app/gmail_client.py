import base64
import html
import logging
import re
from email.message import EmailMessage
from email.utils import parseaddr
from typing import Any

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

from .config import GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, TOKEN_PATH

log = logging.getLogger("bouncer.gmail")
SCOPES = [
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.settings.basic",
]
BOUNCED_LABEL = "BOUNCED (AI)"

def get_service():
    credentials = None
    if TOKEN_PATH.exists():
        credentials = Credentials.from_authorized_user_file(str(TOKEN_PATH), SCOPES)
    if credentials and credentials.expired and credentials.refresh_token:
        credentials.refresh(Request())
    elif not credentials or not credentials.valid:
        if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
            raise RuntimeError(
                "Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in .env before authorizing Gmail."
            )
        client_config = {
            "installed": {
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
                "redirect_uris": ["http://localhost"],
            }
        }
        flow = InstalledAppFlow.from_client_config(client_config, SCOPES)
        credentials = flow.run_local_server(port=0, access_type="offline", prompt="consent")
    TOKEN_PATH.parent.mkdir(parents=True, exist_ok=True)
    TOKEN_PATH.write_text(credentials.to_json(), encoding="utf-8")
    return build("gmail", "v1", credentials=credentials, cache_discovery=False)


def _b64decode(data: str) -> str:
    padded = data + ("=" * (-len(data) % 4))
    return base64.urlsafe_b64decode(padded).decode("utf-8", errors="replace")


def _strip_html(value: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]*>", " ", value))).strip()


def _extract_body(payload: dict[str, Any]) -> str:
    mime_type = payload.get("mimeType", "")
    data = payload.get("body", {}).get("data")
    if data and mime_type == "text/plain":
        return _b64decode(data)
    if data and mime_type == "text/html":
        return _strip_html(_b64decode(data))
    for part in payload.get("parts", []):
        body = _extract_body(part)
        if body:
            return body
    return ""


def _header(message: dict[str, Any], name: str) -> str:
    for item in message.get("payload", {}).get("headers", []):
        if item.get("name", "").lower() == name.lower():
            return str(item.get("value", ""))
    return ""


def parse_message(message: dict[str, Any]) -> dict[str, str]:
    from_header = _header(message, "From")
    sender_name, sender_email = parseaddr(from_header)
    return {
        "id": str(message["id"]),
        "thread_id": str(message.get("threadId", "")),
        "sender_email": sender_email,
        "sender_name": sender_name or sender_email,
        "subject": _header(message, "Subject") or "(no subject)",
        "date": _header(message, "Date"),
        "message_id_header": _header(message, "Message-ID"),
        "list_unsubscribe": _header(message, "List-Unsubscribe"),
        "snippet": str(message.get("snippet", "")),
        "body": _extract_body(message.get("payload", {}))[:6000],
    }


def fetch_recent_messages(service, query: str = "(is:unread newer_than:1d) OR (in:spam newer_than:1d)", max_results: int = 40):
    response = service.users().messages().list(
        userId="me", q=query, maxResults=max_results
    ).execute()
    messages = []
    for item in response.get("messages", []):
        full = service.users().messages().get(
            userId="me", id=item["id"], format="full"
        ).execute()
        messages.append(parse_message(full))
    return messages


def get_own_address(service) -> str:
    return service.users().getProfile(userId="me").execute()["emailAddress"]


def get_or_create_label(service, name: str) -> str:
    labels = service.users().labels().list(userId="me").execute().get("labels", [])
    for label in labels:
        if label["name"].lower() == name.lower():
            return label["id"]
    body = {"name": name, "labelListVisibility": "labelShow", "messageListVisibility": "show"}
    return service.users().labels().create(userId="me", body=body).execute()["id"]


def block_sender(service, sender_email: str) -> str:
    if not sender_email or "@" not in sender_email:
        raise ValueError("A valid sender email is required to create a filter.")
    label_id = get_or_create_label(service, BOUNCED_LABEL)
    body = {
        "criteria": {"from": sender_email},
        "action": {"addLabelIds": [label_id], "removeLabelIds": ["INBOX"]},
    }
    service.users().settings().filters().create(userId="me", body=body).execute()
    return f"Gmail filter created for {sender_email}; future messages will be labelled and skip Inbox."


def archive_message(service, message_id: str) -> str:
    service.users().messages().modify(
        userId="me", id=message_id, body={"removeLabelIds": ["INBOX"]}
    ).execute()
    return "Message archived; it was not deleted."


def send_reply(
    service, thread_id: str, to_email: str, subject: str, body_text: str, in_reply_to: str = ""
) -> str:
    if not thread_id or not to_email or "@" not in to_email:
        raise ValueError("A thread and valid recipient are required to send a reply.")
    message = EmailMessage()
    message["To"] = to_email
    message["Subject"] = subject if subject.lower().startswith("re:") else f"Re: {subject}"
    message.set_content(body_text)
    if in_reply_to:
        message["In-Reply-To"] = in_reply_to
        message["References"] = in_reply_to
    raw = base64.urlsafe_b64encode(message.as_bytes()).decode("ascii")
    service.users().messages().send(
        userId="me", body={"raw": raw, "threadId": thread_id}
    ).execute()
    return "Reply sent after approval."


def send_email(service, to_email: str, subject: str, html_body: str) -> str:
    message = EmailMessage()
    message["To"] = to_email
    message["Subject"] = subject
    message.set_content("Open in an HTML-capable email client to view this digest.")
    message.add_alternative(html_body, subtype="html")
    raw = base64.urlsafe_b64encode(message.as_bytes()).decode("ascii")
    service.users().messages().send(userId="me", body={"raw": raw}).execute()
    return "Daily digest sent."
