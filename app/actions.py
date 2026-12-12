import ipaddress
import logging
import re
import socket
from email.utils import parseaddr
from urllib.parse import urlparse

import requests

from . import gmail_client

log = logging.getLogger("bouncer.actions")


def execute_action(action) -> str:
    """Execute only after the caller has recorded explicit owner approval."""
    allowed = {"BLOCK_SENDER", "ARCHIVE", "SEND_REPLY", "UNSUBSCRIBE"}
    if action.type not in allowed:
        raise ValueError("Unknown action type.")
    service = gmail_client.get_service()
    payload = action.payload or {}
    if action.type == "BLOCK_SENDER":
        return gmail_client.block_sender(service, payload["sender_email"])
    if action.type == "ARCHIVE":
        return gmail_client.archive_message(service, payload["message_id"])
    if action.type == "SEND_REPLY":
        return gmail_client.send_reply(
            service,
            payload["thread_id"],
            payload["to"],
            payload.get("reply_subject", ""),
            payload["reply_body"],
            payload.get("in_reply_to", ""),
        )
    if action.type == "UNSUBSCRIBE":
        return one_click_unsubscribe(service, payload["list_unsubscribe"])
    raise ValueError("Unknown action type.")


def _is_public_https_url(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return False
    hostname = parsed.hostname.rstrip(".").lower()
    if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(".local"):
        return False
    try:
        addresses = {ipaddress.ip_address(hostname)}
    except ValueError:
        try:
            addresses = {
                ipaddress.ip_address(info[4][0])
                for info in socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
            }
        except (OSError, ValueError):
            return False
    return bool(addresses) and all(address.is_global for address in addresses)


def one_click_unsubscribe(service, list_unsubscribe_header: str) -> str:
    urls = re.findall(r"<([^>]+)>", list_unsubscribe_header or "")
    https_urls = [url for url in urls if _is_public_https_url(url)]
    for url in https_urls:
        try:
            response = requests.post(
                url,
                data={"List-Unsubscribe": "One-Click"},
                timeout=15,
                allow_redirects=False,
            )
            if response.status_code < 400:
                return "One-click unsubscribe request submitted."
            log.warning("Unsubscribe endpoint returned HTTP %s.", response.status_code)
        except requests.RequestException as exc:
            log.warning("Unsubscribe endpoint failed (%s).", type(exc).__name__)

    for value in urls:
        if not value.lower().startswith("mailto:"):
            continue
        address = parseaddr(value[7:].split("?", 1)[0])[1]
        if not address or "@" not in address:
            continue
        return gmail_client.send_email(
            service, address, "unsubscribe", "Please unsubscribe me from this mailing list."
        )
    raise RuntimeError("No safe, usable unsubscribe endpoint was available.")
