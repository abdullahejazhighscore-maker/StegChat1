# Secure E2EE Messenger

A client-server end-to-end encrypted web messaging app for an information-security project, implemented through Steps 1–15. Supports encrypted text chat, Image (PNG), Audio (16-bit PCM WAV), and Text (zero-width) steganography, encrypted image/audio chat attachments, a WhatsApp-style two-pane per-contact `/chat` interface, interactive stego carrier previews with **Extract & Reveal Message**, on-demand safety-number popovers, and in-chat 3-mode stego popup with a smart recommender, live voice notes, a 5-minute post-view encrypted local IndexedDB cache for every message type (wiped on logout or panic wipe), panic wipe (`Ctrl+Shift+X`) and an optional Privacy Shield.

## Run the App

### 1. Prerequisites & Virtual Environment
Ensure Python 3.10+ is installed. Create and activate a virtual environment, then install dependencies:
```bash
python -m venv venv
# Windows (PowerShell):
.\venv\Scripts\Activate.ps1
# Linux / macOS:
source venv/bin/activate

pip install -r requirements.txt
```

### 2. TLS Certificates (mkcert)
The application runs strictly over HTTPS. Install [mkcert](https://github.com/FiloSottile/mkcert) and generate locally trusted certificates:
```bash
# 1. Install mkcert local CA (run once)
mkcert -install

# 2. Generate certificates in certs/
mkcert -cert-file certs/localhost.pem -key-file certs/localhost-key.pem localhost 127.0.0.1 ::1
```

### 3. Environment Configuration
Copy `.env.example` to `.env` and configure a strong `SECRET_KEY`:
```bash
cp .env.example .env
```
Generate a random secret key and set it in `.env`:
```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

### 4. Start the Server
Run the Flask server:
```bash
python app.py
```

Open your browser and navigate to:
```
https://localhost:5000
```

If the browser reports `ERR_CERT_AUTHORITY_INVALID`, install the existing local mkcert CA with `mkcert -install`, then restart the browser. This changes the computer's certificate trust store; do it only on your development computer with authorization. Certificate verification must stay enabled.

## Vercel deployment

Set the Vercel project root to this `sourceCode` directory. The `pyproject.toml`
entrypoint exports `wsgi:app`, and its build script copies `static/` into
Vercel's `public/static/` directory. Set these environment variables in Vercel:

- `SECRET_KEY`: a random value of at least 32 characters, shared by all instances.
- `DATABASE_URL`: a persistent PostgreSQL URL beginning with
  `postgresql+psycopg://`. The local SQLite default is unsuitable for a
  Vercel Function.
- `APP_ORIGIN`: the exact public HTTPS origin, such as
  `https://chat.example.com`. If omitted, `https://$VERCEL_URL` is used.

The local mkcert files are not needed on Vercel because HTTPS terminates before
the Python function. The Vercel entrypoint disables the hourly in-process
cleanup task; expired queued messages are still removed when an instance starts.
This entrypoint resolves Flask app detection. Live Socket.IO delivery across
multiple function instances still needs a shared message broker and deployment
testing; do not rely on this configuration for production chat until that work
is complete.

## Chat and delivery behavior

- The website opens the login page directly, with a **Create an account** link.
  Once signed in, the minimal sidebar holds **Chats**, **Wipe**, **Settings** and
  **Log out**. On small screens it starts collapsed; Escape closes the drawer.
- **Composer:** in a chat, the **Attach** (paperclip) button opens a menu with
  **Attach image** and **Attach audio**; the **microphone** button records a live
  voice message (timer, Stop/Cancel, preview, then Send, up to 2 minutes). Voice
  notes and uploaded audio are converted on-device to canonical 16 kHz mono
  16-bit PCM WAV (no MediaRecorder codecs), so every browser's receiver accepts
  them. Every microphone track stops on Stop, Cancel, chat switch, popup close,
  panic wipe or leaving the page.
- **In-chat Stego:** the **layers** button opens a popup with **Image** (opaque PNG
  RGB LSBs), **Audio** (16-bit PCM WAV LSBs: record a clip or choose a WAV) and
  **Text** (zero-width cover/secret framing). The recipient is always the open
  conversation; the button is disabled with no chat selected, for a removed
  contact, or while a key-change warning is unresolved. A smart recommender
  checks the secret against the chosen carrier (PNG/WAV capacity, short
  recordings, missing or unnatural text covers, conflicting emoji) and suggests
  the next step, including switching mode; the secret is kept while switching
  tabs. Close, Cancel or Escape stops recording, revokes previews and clears the
  draft. The standalone `/stego/*` pages remain under **Settings → Local stego
  tools** (including audio Local Extract).
- Received stego bubbles show the carrier with a download button and keep the
  secret behind **Extract & Reveal Message**.
- Use **Phonebook** (inside the **Add / Requests** drawer in `/chat`, or the
  phonebook panel on stego pages) to send a request by exact username. The
  recipient must choose **Accept**; then both users become approved contacts.
  Pending requests do not permit messaging. You can decline incoming requests,
  cancel outgoing requests, or remove approved contacts. Removal blocks further
  sends and queued delivery in both directions, including attempts that bypass
  the browser UI. Fingerprint verification still applies.
- Open a normal and a private browser session, register different usernames,
  send and accept a contact request, then choose the approved contact to chat.
  Once a recipient has published keys, messages can be sent while they are
  offline; ciphertext waits until their browser reconnects.
- Click the **Identity key · Verified** or **End-to-end encrypted · Verify key**
  status pills to open the on-demand **Verify safety number** popover and compare
  fingerprints through a separate trusted channel. A changed contact key or
  missing local identity automatically surfaces the prominent `#security-alert`
  banner and blocks messaging until **Trust new key** or **Reset keys** is
  clicked. Ask the sender to resend a message rejected while a replacement key
  was untrusted.
- **Disappearing local cache:** the server remains 100% zero-history (`PendingMessage`
  rows are deleted upon recipient `ack_message`). To survive reloads, tab switches
  and navigation, **every** message type (text, image and audio attachments
  including voice notes, PNG/WAV/text stego) is cached locally in IndexedDB
  (`e2ee-chat` v3) as AES-256-GCM ciphertext under a non-extractable per-account
  key, with random record ids and no plaintext type, MIME or media markers, for a
  fixed **5-minute post-view timer** (starting on send for outgoing messages, on
  view for visible normal messages, and on first reveal for stego messages).
  Cached attachments are re-scanned with the receiver validation gate before any
  `blob:` URL is created after a reload. The cache is capped at 200 records and
  64 MiB of ciphertext per account. Expired entries are purged and their URLs
  revoked; **Clear chat** clears the active thread; logout and panic wipe erase
  the entire cache and its key.
  *Threat-model note:* decrypted media now sits on disk (encrypted) for up to five
  minutes after viewing instead of only in memory. Someone who can run script in
  this browser profile during that window can still use the non-extractable key
  to decrypt it; panic wipe removes it immediately.
- **Reliable delivery:** live relay only reaches sockets on the same server
  process. On multi-instance hosting (e.g. Vercel functions) the browser also
  pulls its own queue with the `sync_pending` socket event on connect, when the
  tab becomes visible, and every 15 seconds while visible (rate-limited to 12 per
  minute; the request lists already-handled ids). Queued rows are still deleted
  only by the recipient's acknowledgement, and the anti-replay store prevents a
  message from rendering twice.
- **Panic wipe:** press `Ctrl+Shift+X` (works inside text fields and dialogs) or
  tap **Wipe** twice in the sidebar. Every chat, draft, attachment preview, open
  Stego popup and recording is cleared at once, all `blob:` URLs are revoked, and
  the encrypted cache and its key are erased. You stay signed in; identity keys,
  trusted contacts and the anti-replay store are kept. Deliveries still queued on
  the server (not yet received) arrive normally afterwards.
- **Privacy Shield:** turn on **Settings → Privacy Shield (auto-blur)** to blur the
  whole workspace when you switch tabs or leave the window, with a click-to-show
  overlay. Native file pickers and microphone prompts do not trigger it. Only the
  boolean `stegchat.prefs` preference is stored. It guards against people nearby
  seeing the screen; it does not stop screenshots or anyone who can inspect the page.
- Private keys remain nonextractable in this browser's IndexedDB. If browser data is lost, resetting keys allows new messages; it cannot recover messages encrypted to lost keys.
- Offline deliveries encrypted before a recipient key reset still need the old
  private key. Ask the sender to send the message again using the current
  verified fingerprint; image messages need a fresh cover PNG. Each rejected
  delivery now shows its cause and recovery advice beside the dismiss button.
  Temporary lookup failures can be retried by refreshing after the limit or
  connection problem clears. Rejected deliveries are retained until explicitly
  dismissed or expired.
- Existing IndexedDB data upgrades automatically. Close other chat tabs if an upgrade is blocked. Older contacts without an account owner require an explicit trust review.
- Logging out closes all current chat sockets for that account, including other tabs and devices. They must reconnect after signing in.
- The sender sees **Message sent** after the server stores the envelope. The recipient acknowledges it after verification, decryption and rendering; only then is the queued row deleted. Reconnection delivers the oldest pending messages first, up to 200 per connection, without rendering accepted duplicates twice.
- Rejected messages remain pending. **Dismiss rejected message** explicitly deletes a rejected delivery; no rejected content is displayed. Reconnect to retry after resolving a key-trust issue.
- The queue allows 100 pending messages per sender/recipient pair by default; further sends return `queue_full`. Undelivered messages expire after `MESSAGE_TTL_DAYS` (default 7 days). Cleanup runs at startup and hourly. Fractional days such as `0.0007` can be used for expiry testing.

The phonebook adds only request/approval metadata in `phonebook_contacts`.
Starting the app adds this table without recreating the existing database.
Existing accounts are not automatically approved. Previously queued ciphertext
is withheld until the users approve a contact request and reconnect; removed
contacts' queued rows remain encrypted until expiry or explicit recipient
dismissal, and become eligible again if a new request is accepted.

The authenticated API is `GET/POST /api/contacts`,
`POST /api/contacts/<username>/accept`, and `DELETE /api/contacts/<username>`.
Changes require CSRF protection and share a 30/hour limit. The phonebook list
is private to the signed-in account. Contact changes notify only the affected
accounts to refresh their lists. Encryption parameters and envelope fields are
unchanged.

## Run the checks

Activate the virtual environment, then run:

```powershell
python -m pip install -r requirements-analysis.txt
python -m pytest -q
python -m bandit app.py api.py auth.py config.py events.py extensions.py models.py cleanup.py audit.py -q
python -m pip check
```

Pillow and NumPy are used by the offline Step 11 analysis tool and its tests;
they are pinned separately from the application dependencies.

For the Step 6-10 HTTPS/WSS browser acceptance checks, install Node 22+ and Google Chrome and authorize the local mkcert CA installation above. Run from the project root on Windows:

```powershell
node tests/browser_step6.mjs
```

Position-stream algorithm and capacity checks:

```powershell
node --test tests/test_stego.mjs
```

The browser suite launches an isolated in-memory app on port 5443 and separate temporary Chrome sessions. It uses test accounts, preserves the application's real database, and stops its own process trees afterward. Set `CHROME_BIN` if Chrome is installed elsewhere, `CAROOT` if mkcert uses a custom CA directory, or `STEP6_TEST_PORT` if port 5443 is busy. The regular application still uses port 5000.

The same browser command now covers Step 9 with the lab enabled only in its temporary server, including real PNG download/extraction, eleven self-tests, PNG validation, capacity limits, and checks that lab inputs stay off the network.

Browser console crypto self-test:

```javascript
console.table(await e2ee.selfTest());
```

The local Socket.IO 4.8.1 client retains its upstream license and has a documented local adjustment to use Web Crypto randomness for identifiers and reconnect jitter.

See [Step 6 acceptance results](docs/STEP_06_encryption.checks.md).
See [Step 7 acceptance results](docs/STEP_07_pending_queue.checks.md).

See [Step 8 acceptance results](docs/STEP_08_hardening.checks.md).

## Step 11 analysis

Install the analysis dependencies before running the full test suite:

```powershell
python -m pip install -r requirements-analysis.txt
python tools/stego_analysis.py original.png stego.png
```

The tool writes `diff.png`, black-and-white RGB LSB planes and `report.json`
under `evidence/`; use `--output-dir` to keep experiments separate. The saved
low-fill and high-fill experiments use real browser encryption with synthetic
messages. See [evidence and reproduction commands](evidence/README.md) and
[Step 11 results](docs/STEP_11_tests_and_analysis.checks.md). Parts A and D are
implemented; the team's Part B scans and Part C captures remain pending.

## Security hardening

The app forces HTTPS and sends a strict Content Security Policy (`default-src 'self'`, no `'unsafe-inline'`, no `'unsafe-eval'`, no wildcards), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` with `frame-ancestors 'none'`, `Cross-Origin-Opener-Policy: same-origin`, `Permissions-Policy: camera=(), geolocation=(), payment=(), microphone=(self), browsing-topics=()`, `Cache-Control: no-store` on `/api/*`, auth forms, and authenticated HTML pages, a one-hour development HSTS policy, and `Referrer-Policy: strict-origin`. Scripts and styles are served locally; inline scripts, inline styles, and `innerHTML` DOM sinks are avoided (`textContent` / DOM APIs only). Session cookies use `Secure`, `HttpOnly`, and `SameSite=Lax`, and all state-changing HTTP routes enforce CSRF (`CSRFProtect`).

HTTP limits are keyed by the connection IP: login submissions 5/minute, registration submissions 10/hour, public-key lookups 30/minute across usernames, key upload/reset 10/hour combined, `/api/me` 60/minute, and `/api/contacts` 60/minute read / 30/hour write. Message sends are limited to 30/minute per user across tabs and reconnects (with a shared 5/minute cap for `stego`, `audio_stego`, `attach_image`, and `attach_audio`), and `MAX_PENDING_BYTES_PER_PAIR` (20 MiB) bounds queued heavy payloads across all four carrier/attachment kinds. Passwords are capped at 12–256 characters on registration and bounded to 256 characters before Argon2id verification on login. HTTP limits return 429; excess socket sends return `rate_limited`.

Five wrong passwords for a username within 15 minutes start a full 15-minute lock from the fifth failure. Blocked requests keep the generic login error (`"Invalid username or password."`) and do not extend the lock. Login-attempt metadata is stored in SQLite, so the account lock survives server restarts. The in-memory HTTP/socket counters reset on restart, as intended for the single-process development server.

All database access goes through SQLAlchemy ORM parameterised queries (never string-built SQL), verified by the AST/text guard (`tests/test_sql_safety.py`) and payload suite (`tests/test_sql_injection.py`). SQLite enforces `PRAGMA secure_delete = ON` and `PRAGMA foreign_keys = ON` on every connection (`extensions.py`), and the database file lives untracked under `instance/`.

Security events rotate in `logs/audit.log` (1 MiB per file, three backups). Events include account/key activity, lockouts, rate-limit hits, and rejection reasons. Passwords, hashes, key values, ciphertext and message text are excluded. Error pages and socket errors return generic messages.

### What this does not protect against

- **Unknown malware inside well-formed files:** the scanner is a strict structural content-validation gate, not an antivirus; it cannot detect unknown exploits or malware inside valid `IDAT` pixels, JPEG scans, or 16-bit PCM samples, nor inspect encrypted stego payloads.
- **Compromised endpoints:** malware, keyloggers, or malicious browser extensions on a user's machine can read decrypted plaintext or capture screen/audio output.
- **A malicious server serving altered JavaScript:** browsers fetch client scripts from the server on each load; a compromised or malicious server could serve modified JS to capture keys or plaintext (though the app's honest server design holds no keys).
- **Traffic metadata:** the server and network observers can still see who connects, when messages are sent/acknowledged, and approximate ciphertext/carrier sizes.
- **In-memory rate limits resetting on restart:** `Flask-Limiter` (`memory://`) and socket rate-limit counters live in single-process memory and reset whenever the server restarts (unlike the SQLite-backed 5-failure login lockout).

## Standalone steganography lab (Step 9)

The lab is disabled by default. To enable it locally, set this existing flag in `.env`, restart the app, and sign in:

```dotenv
STEGO_LAB=1
```

Open `https://localhost:5000/stego-lab` or use the **Local lab** sidebar link. Without the flag, this URL returns 404; when enabled it still requires login. The implementation does not change your `.env` automatically.

Choose a fully opaque PNG between 256 and 4096 pixels per side, enter text and a 64-character hexadecimal secret key (or generate a random key), and select replacement or matching mode. Embed, download the PNG, then choose that downloaded file under Extract and use the same key. The page shows capacity use and the number of changed RGB channels, with original/stego previews for comparison. Run the self-test button to check the library in your browser.

Only RGB least significant bits carry the frame; alpha is preserved. Usage includes a four-byte length header: above 10% shows a warning, and above 50% is refused. A wrong key can fail or produce garbage because this standalone raw-byte frame is not authenticated. Steganography here hides bytes without encrypting them; PNG conversion to JPEG is unsupported and extraction is rejected. Images, text and keys stay local to the page, with no server upload or chat integration.

See [Step 9 acceptance results](docs/STEP_09_stego_core.checks.md).

## Encrypted PNG messages in chat (Step 10)

In Chat, choose **Send with stego**, then **Image**. On the image page, enter the recipient, choose a cover PNG, write your message, and choose **Encrypt & send image**. The PNG must be fully opaque and 256–4096 pixels per side. The preview and capacity information stay local to the browser. **Remove image** clears the attachment; the image page requires a valid cover before sending again. Use **Chat** in the sidebar to send normal encrypted text. This feature works independently of the opt-in lab flag.

Use each cover image once. The page blocks an identical file already transmitted during the current page session, including unsuccessful/uncertain delivery attempts, and clears attachments after successful sends. Across reloads or devices, choose a genuinely fresh cover yourself. Usage above 10% shows a warning; above 50% is refused, counting the length header, IV and authentication tag. The final exported PNG is limited to `MAX_STEGO_BYTES` (default 3 MiB). Stego sends are limited to 5/minute per account within the existing 30/minute overall send limit.

The browser encrypts the text before embedding it, using independent HKDF keys for AES-GCM and stego positions. A signature covers the PNG hash and message metadata. The recipient verifies the signature before extraction/decryption and rendering. The server stores/relays the PNG bytes unchanged, including while the recipient is offline, and deletes the row on the recipient's acknowledgment. Rejected images remain pending until explicitly dismissed or expired. Re-saving or converting a carrier invalidates its signature; JPEG is unsupported.

See [Step 10 acceptance results](docs/STEP_10_stego_integration.checks.md).

Tests for earlier steps explicitly disable rate counters when exercising large queues; `tests/test_step8.py` checks the actual enabled HTTP/socket limits. The browser suite keeps CSP and other headers active and verifies inline-script blocking in a temporary test-only page.

### Transport recommender

The Stego selection page includes a browser-only transport comparison form.
Enter UTF-8 message bytes and UTF-16 code units, optionally describing PNG,
PCM WAV and visible text covers. The selector checks format and estimated
capacity, including framing overhead, then prefers a compatible available
carrier (honouring the user's preferred carrier when possible). Encrypted
chat is the fallback; unsupported video and document carriers are listed
without claiming support. Audio and text are marked available only when
their corresponding composer templates are present following integration
of the transport branches. No uploads, plaintext, carrier metadata requests,
or persistent records are introduced by the recommender.

The estimates do not replace the actual encoder's validation, upload limits,
or encryption checks. Run its unit tests with
`node --test tests/test_recommender.mjs`.
## Hidden secrets in text covers

Choose **Send with stego → Text**, select an approved contact, and enter a cover
and secret. The live UTF-8 byte counter reflects the existing 2,000-character
message limit; a 40-character cover permits 141 secret bytes. Covers containing
U+200C/U+200D (including joined emoji) are rejected without altering them.
The recipient's normal Chat page automatically shows the cover and a labelled
hidden secret after verification and decryption. Both layers use the existing
per-message encryption; the cover is encrypted in transport too.

See [Text steganography](docs/TEXT_STEGANOGRAPHY.md) for framing, public functions,
integration hooks, design decisions and merge guidance. Run the new core tests
alongside the existing Node checks with:

```sh
node --test tests/test_stego.mjs tests/test_text_stego.mjs
```

The full `python -m pytest -q` suite includes route and offline relay coverage;
the real Web Crypto relay check requires Node 22+ and skips if Node is absent.

## Upload scanner (Step 13)

StegChat runs a strict, read-only content-validation gate on PNG/WAV stego carriers
and chat text across three points:

- **Sender browser (`static/js/scanner.js`):** Scans raw PNG covers before pixel
  decoding, rebuilds WAV covers into a canonical 44-byte header + `data` layout
  (`sanitizeWav`) before embedding, runs post-embed self-checks, warns on suspicious
  text indicators or advisory LSB statistics (`cover_lsb_suspicious`), and blocks
  structurally unsafe files.
- **Server gate (`scanner.py`, `events.py`):** Runs read-only PNG/WAV structural checks
  on `stego` and `audio_stego` envelopes after size/magic-byte checks. The server
  only accepts or rejects (`unsafe image` / `unsafe audio`); it never decodes or edits
  carrier bytes because the sender's ECDSA signature covers the exact SHA-256 digest.
- **Receiver browser (`chat.js`, `audio_chat.js`):** Re-scans carrier bytes after
  signature verification and before any decode, extraction, `blob:` URL, or media
  element is created, and flags suspicious decrypted text without auto-linking.

This is a **content-validation gate, not an antivirus**: it cannot inspect encrypted
secrets or ciphertext and cannot detect unknown malware inside a structurally valid
carrier. See [docs/SCANNER.md](docs/SCANNER.md) for the full rule tables, architecture
boundaries, and limits, and run the scanner parity tests with:

```powershell
python -m pytest tests/test_scanner.py tests/test_step13.py -q
node --test tests/test_scanner.mjs
```
