# The Bouncer — AI Email Gatekeeper

The Bouncer scans recent unread Gmail messages, classifies them with transparent rules and an optional OpenAI/Ollama fallback, then presents proposed actions in a local web dashboard.

## Safety defaults

- Messages are **never deleted**. Threat archiving is disabled by default and can be enabled separately.
- Blocking senders, unsubscribing, and sending replies always require an explicit dashboard approval.
- Each pending card previews the proposed change; reply drafts are shown before sending.
- Gmail OAuth credentials, tokens, the database, and LLM API keys stay in local `.env`/`data` files excluded from Git.
- The server binds to `127.0.0.1` by default. Do not expose it to a public network without adding authentication.

## Requirements

- Windows 10/11 and Python 3.11 or newer
- A Gmail account
- Optional: an OpenAI API key or a local Ollama installation

## 1. Set up Gmail OAuth

1. Open [Google Cloud Console](https://console.cloud.google.com/), create/select a project, and enable the **Gmail API**.
2. Configure the OAuth consent screen. For an External testing app, add your Gmail address as a test user.
3. Create an OAuth client ID for a **Desktop app**.
4. Copy the client ID and client secret into the `.env` file in the next section. Do not put them in frontend code, source files, or a committed file.
5. The first authorization will open Google's consent page in your browser. The granted token is saved locally in `data\token.json`.

Google may require the OAuth consent screen to be configured and the Gmail scopes reviewed for apps distributed beyond your own account. The application requests `gmail.modify` (read and modify messages and send approved replies/digests) and `gmail.settings.basic` (create the sender filter only after approval).

## 2. Install and configure

Open PowerShell in the `the-bouncer` project folder and run:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` and set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`. The app works with `LLM_PROVIDER=none`; this uses rules only.

To enable OpenAI classification for rule-uncertain messages:

```dotenv
LLM_PROVIDER=openai
OPENAI_API_KEY=your-private-key
OPENAI_MODEL=gpt-4o-mini
```

Or install Ollama, download a model with `ollama pull llama3.1`, and set:

```dotenv
LLM_PROVIDER=ollama
OLLAMA_MODEL=llama3.1
```

The email content for uncertain classifications is sent to OpenAI only when that provider is selected. Ollama runs on the configured local endpoint.

## 3. Authorize and run

From the activated PowerShell virtual environment:

```powershell
python scripts\authorize.py
uvicorn app.main:app --reload
```

Open <http://127.0.0.1:8000>. Use **Scan inbox** to scan now. The inbox is scanned automatically every 15 minutes by default. Set the daily digest time in the dashboard's **Daily digest schedule** panel; the selected time uses the `TIMEZONE` from `.env` and is saved across restarts.

To change polling or timezone settings, edit `.env` and restart the server:

```dotenv
POLL_MINUTES=15
DIGEST_HOUR=6
TIMEZONE=America/Los_Angeles
OWNER_NAME=Your Name
```

`DIGEST_HOUR` provides the initial dashboard time (minute `00`) until a time is saved from the dashboard. The dashboard accepts 24-hour `HH:MM` times and updates the running scheduler immediately.

Optional: set `AUTO_ARCHIVE_THREATS=true` to archive detected scams/phishing automatically. This only removes the message from Inbox; it does not delete it. It is `false` by default. Newsletter unsubscribes, sender filters, and replies are never auto-run.

To unlock the dashboard's hidden Tic-Tac-Toe game when a configured phrase or code appears in an email body, set `GAME_UNLOCK_TRIGGER` in `.env`. It defaults to `GAME-ON-42` and is separate from `EMAIL_REPLY_TRIGGER`, which controls reply drafts.

```dotenv
GAME_UNLOCK_TRIGGER=YOUR_GAME_CODE
EMAIL_REPLY_TRIGGER=YOUR_REPLY_CODE
```

Matching is case-insensitive and literal. The hidden game unlock is local to the dashboard. The reply trigger only queues a “Hi” draft for messages not classified as scam/phishing or high risk, and still requires your explicit dashboard approval. Leave `EMAIL_REPLY_TRIGGER` empty to disable reply drafts.

## Dashboard features

- Recent message list with rule/LLM classification, risk, and reasons
- Pending action cards with previews, approval/rejection controls, and reply draft preview
- Daily digest schedule control with timezone display
- Daily digest review links for pending actions; approvals and rejections still happen in the dashboard
- Action history and classification/action statistics
- Manual inbox scan and manual digest buttons

## API

- `GET /api/stats`
- `GET /api/settings/digest`
- `PUT /api/settings/digest` (body: `{"time":"08:30"}`)
- `GET /api/emails?limit=50`
- `GET /api/actions?status=pending` (`status=all` shows history)
- `GET /api/actions/{id}` (preview for one action)
- `POST /api/scan`
- `POST /api/actions/{id}/approve`
- `POST /api/actions/{id}/reject`
- `POST /api/digest`

## Tests

```powershell
pytest
```

The test suite uses a temporary SQLite database and mocked Gmail calls; it does not require OAuth credentials or contact Gmail.

## Local data and troubleshooting

- `data\bouncer.db`: scan and action history
- `data\token.json`: OAuth access/refresh token
- `.env`: OAuth and optional LLM settings

If authorization fails, verify Gmail API is enabled, the OAuth client is a Desktop app, and the account is listed as a consent-screen test user. If a scan fails, check the server response and confirm that the local token is available; errors are intentionally logged without message content or secrets.
