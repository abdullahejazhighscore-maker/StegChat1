# Step 12: Documentation, Threat Model and Viva Preparation

**Goal:** a README anyone can follow, a threat model that matches what was really built, a demo script, and answers for the viva.
**Depends on:** Step 11.
**Read first:** [PROJECT_MAIN.md](./PROJECT_MAIN.md) (all sections), then read the actual code.

## Rule for this step

Document **only what is really implemented.** Read the code before writing each claim. Anything not built goes under "Future work", never into the description of the system.

## Create

`README.md`, `THREAT_MODEL.md`, `DEMO_SCRIPT.md`, `VIVA_QA.md` (in the project root or `docs/`).

## Tasks

1. **`README.md`**: what the app is; requirements; setup (virtual environment, `pip install`, mkcert commands, `.env` from `.env.example`); how to run; how to run the tests; folder overview; a screenshot or two. A teammate must be able to run the project on a fresh computer using only this file.
2. **`THREAT_MODEL.md`**:
   - Assets: message content, private keys, passwords, metadata.
   - Attackers: network eavesdropper, curious or compromised server, another user, someone who steals the database file, a malicious page script (XSS).
   - A table using the six STRIDE categories: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege, each with the threat in this app, the defence that is actually implemented, and where in the code it lives.
   - Trust assumptions (for example: the browser and operating system are not compromised; users compare fingerprints).
   - **Limitations**, stated honestly: the server could substitute public keys unless users compare fingerprints; partial forward secrecy only (the recipient's long-term private key can decrypt any captured message sent to it); the server sees metadata (who, when, size); a user who clears browser data loses their keys; an XSS bug would expose decrypted messages; steganography can be detected by statistical analysis and is destroyed by image recompression; no group chat; no message history.
   - Future work: Double Ratchet style forward secrecy, one-time prekeys, key backup protected by a passphrase, safety-number verification by QR code.
3. **`DEMO_SCRIPT.md`**: a numbered script for a live demonstration with expected result at each step: register two users; show hashed passwords in the DB; exchange fingerprints; send a message while the recipient is offline; show ciphertext in the database and in DevTools frames; recipient logs in, reads it, row disappears; show Wireshark TLS capture; attempt XSS, SQL injection and brute force; tamper with a ciphertext; show stego before and after, difference image and analysis output; show failed extraction with a wrong key and after JPEG conversion.
4. **`VIVA_QA.md`**: at least 25 likely questions with short answers drawn from this project, covering: what E2EE is and the alternatives (no encryption, TLS only, server-side encryption); why ephemeral keys; why HKDF and labels; why AES-GCM and what the tag does; why a signature is needed and what it prevents; why Argon2 instead of SHA-256; what TOFU is and the key substitution attack; what the CSP, CSRF token and rate limiter each stop; why the server deletes only on acknowledgement; how WhatsApp and email encryption differ from this design; how the stego positions are derived without sending a seed and why a timestamp would be unsafe; how stego is detected; what you would improve.
5. Add a short "Where each security feature lives" table (feature, file, function) so the team can find any answer quickly.

## Must not do

- Do not claim features that are not in the code.
- Do not copy the manual's text blindly; verify each statement against the project.

## Acceptance checks

- [ ] A teammate runs the project from the README on a clean setup without help.
- [ ] Every defence listed in the threat model can be found in the code at the stated location.
- [ ] The demo script runs from start to finish without improvisation.
- [ ] Each team member can answer at least ten questions from `VIVA_QA.md` without reading.

## Commit

`step 12: documentation and threat model`

## Prompt for the AI tool

```
Read docs/PROJECT_MAIN.md completely, then read docs/STEP_12_report_and_viva.md.
Read the actual project code before writing any claim. Implement ONLY Step 12.
First reply with a short plan listing the files you will create. Wait for my approval
before editing. When done, list every statement you could not verify in the code.
```

---

## Threat Model (Updated through Step 15)

### Assets, Attackers & Defences Verified in Code

- **Assets:** plaintext messages and media attachments (in browser memory, plus a 5-minute post-view AES-256-GCM encrypted local cache for every message type, attachments and voice notes included, in IndexedDB `e2ee-chat` v3), private ECDH/ECDSA keys and the per-account cache key (non-extractable `CryptoKey` objects in IndexedDB `e2ee-chat`), user passwords (Argon2id hashes in `users.password_hash`), contact approval & delivery metadata (`phonebook_contacts`, `pending_messages`, `login_attempts`).
- **Attackers covered:** passive/active network eavesdropper, curious or untrusted relay server (for E2EE content and fingerprint-verified peers), malicious authenticated peer bypassing the browser UI, stolen SQLite database file (`instance/chat.db`), XSS/injection attempts.
- **Implemented defences:**
  - **Transport & headers (`app.py`, `config.py`):** HTTPS-only with `Strict-Transport-Security`, strict `Content-Security-Policy` (`default-src 'self'`, no `'unsafe-inline'`/`'unsafe-eval'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` + `frame-ancestors 'none'`, `Referrer-Policy: strict-origin`, `Cross-Origin-Opener-Policy: same-origin`, `Permissions-Policy: camera=(), geolocation=(), payment=(), microphone=(self), browsing-topics=()`, `Cache-Control: no-store` on API/auth/authenticated HTML, `Secure`/`HttpOnly`/`SameSite=Lax` cookies, and `CSRFProtect`.
  - **Authentication & brute-force resistance (`auth.py`, `api.py`):** Argon2id (`_ph`), constant-path dummy verification (`_DUMMY_HASH`) and identical `"Invalid username or password."` error for missing/invalid/locked/wrong-password logins, 256-character password length bound (`_MAX_PASSWORD_LEN`), 5-failure/15-minute SQLite lockout (`account_locked`), IP rate limits (`Flask-Limiter`), and rotating secret-free `logs/audit.log` (`audit.py`).
  - **E2EE, key trust & disappearing local cache (`static/js/crypto.js`, `static/js/keystore.js`, `static/js/chat.js`, `static/js/audio_chat.js`, `static/js/navigation.js`):** ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM + ECDSA P-256 signature verification *before* decryption, TOFU fingerprint pinning with explicit `"Trust new key"` block on change, 7-day / +5-minute timestamp window, IndexedDB `seen` replay protection, DOM rendering via `textContent` / `createElement` (zero `innerHTML` sinks). The server stays zero-history (`PendingMessage` deleted on `ack_message`); client-side disappearing messages (5 minutes after viewing/revealing) are stored in IndexedDB v3 encrypted with a non-extractable per-account AES-256-GCM key and AAD binding `owner`, `peer`, `recordKey`, and `expiresAt`, and are cryptographically erased on logout (`clearAllCachedMessages`). Decrypted `attach_image`/`attach_audio` bytes are never written to IndexedDB.
  - **Content-validation gates & quotas (`scanner.py`, `static/js/scanner.js`, `static/js/attachments.js`, `events.py`):** three-point read-only structural PNG/WAV validation for stego carriers; sender-side re-encoding + authoritative receiver-side strict `scanAttachment` for `attach_image` and `attach_audio`; per-pair `MAX_PENDING_PER_PAIR` (100) and `MAX_PENDING_BYTES_PER_PAIR` (20 MiB across `stego`, `audio_stego`, `attach_image`, `attach_audio`); per-user socket rate limits (`30/min` overall, `5/min` heavy kinds).
  - **SQL injection & database hardening (`extensions.py`, `models.py`, `cleanup.py`, `tests/test_sql_safety.py`, `tests/test_sql_injection.py`):** parameterised SQLAlchemy ORM queries prevent SQL injection by construction (the tests demonstrate this property and guard against raw SQL regressions); `PRAGMA secure_delete = ON` and `PRAGMA foreign_keys = ON` execute as constant statements on every SQLite connection.

### What This Does Not Protect Against

- **Unknown malware inside well-formed files:** the scanner is a strict structural content-validation gate, not an antivirus; it cannot detect unknown zero-day payloads inside valid `IDAT` pixels, JPEG scans, or 16-bit PCM samples, nor inspect encrypted stego payloads.
- **Compromised endpoints:** malware, keyloggers, or malicious browser extensions on either user's device can read plaintext, media, or screen output.
- **A malicious server serving altered JavaScript:** browsers load `static/js/*.js` from the server; a compromised or malicious server could serve altered client code to capture plaintext or bypass client checks.
- **Traffic metadata:** the server and network observers still learn sender/recipient usernames, message/connection timestamps, and approximate ciphertext or carrier sizes.
- **In-memory rate limits resetting on restart:** `Flask-Limiter` (`memory://`) and socket rate-limit counters live in process memory and reset on server restart (only the SQLite-backed 5-failure login lockout persists across restarts).
- **Partial forward secrecy & key loss:** recipient long-term ECDH keys are not rotated per message (Double Ratchet is out of scope), and clearing browser IndexedDB permanently loses access to keys.
- **Same-origin XSS & cached history window:** the 5-minute post-view IndexedDB cache shares the browser same-origin threat model—an attacker who achieves same-origin script execution (mitigated by strict CSP and zero `innerHTML`) or gains physical access to an unlocked browser profile before the 5-minute expiry/logout could read unexpired messages through the live origin.
