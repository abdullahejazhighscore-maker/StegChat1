/**
 * Step 14 Part C browser acceptance checks (C1-C14) using installed Chrome and Node.
 * Starts an isolated in-memory HTTPS app; never opens the user's real database.
 * Run with: node tests/browser_step14_partc.mjs
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const port = Number(process.env.STEP14C_TEST_PORT || 5445);
const base = `https://localhost:${port}`;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const vectorsDoc = JSON.parse(
  await fs.readFile(path.join(root, "tests", "scan_vectors.json"), "utf8")
);
const vecByName = new Map(vectorsDoc.vectors.map((v) => [v.name, v]));

let server, browser, ws;
let passed = 0;
const failures = [];
function check(name, condition, detail = "") {
  console.log(`${condition ? "PASS" : "FAIL"} ${name}${detail ? " — " + detail : ""}`);
  if (condition) passed++;
  else failures.push(name);
}

const py = `import secrets
from flask import request, jsonify
from app import create_app
from config import Config
from extensions import socketio, db
from models import PendingMessage

class TestConfig(Config):
    TESTING = True
    RATELIMIT_ENABLED = False
    SOCKET_RATE_LIMIT_ENABLED = False
    AUDIT_LOG_PATH = __import__('os').environ['STEP14C_AUDIT_PATH']
    SECRET_KEY = secrets.token_hex(32)
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'

app = create_app(TestConfig)

@app.get('/__test/pending')
def get_pending():
    return jsonify([{'id': m.id, 'kind': m.kind} for m in PendingMessage.query.all()])

socketio.server.eio.cors_allowed_origins = ['${base}']
socketio.run(app, host='127.0.0.1', port=${port},
             ssl_context=(Config.SSL_CERT, Config.SSL_KEY),
             allow_unsafe_werkzeug=True, debug=False, use_reloader=False)
`;

try {
  const occupied = await new Promise((resolve) => {
    const socket = net.connect(port, "127.0.0.1");
    socket.on("connect", () => { socket.destroy(); resolve(true); });
    socket.on("error", () => resolve(false));
  });
  assert.equal(occupied, false, `Port ${port} is occupied; set STEP14C_TEST_PORT`);

  const ca = await fs.readFile(
    path.join(process.env.CAROOT || path.join(os.homedir(), "AppData/Local/mkcert"), "rootCA.pem")
  );
  const probe = () => new Promise((resolve, reject) => {
    const req = https.get(`${base}/login`, { ca }, (res) => { res.resume(); resolve(res.statusCode); });
    req.on("error", reject);
    req.setTimeout(1000, () => req.destroy());
  });

  const auditDir = await fs.mkdtemp(path.join(os.tmpdir(), "stegchat-step14c-audit-"));
  server = spawn(path.join(root, "venv/Scripts/python.exe"), ["-B", "-c", py], {
    cwd: root,
    windowsHide: true,
    stdio: ["ignore", "ignore", "pipe"],
    env: { ...process.env, STEP14C_AUDIT_PATH: path.join(auditDir, "audit.log") },
  });
  let serverErrors = "";
  server.stderr.on("data", (d) => { serverErrors += d.toString(); });

  let ready = false;
  for (let i = 0; i < 100; i++) {
    try { if ((await probe()) === 200) { ready = true; break; } } catch { /* starting */ }
    await sleep(100);
  }
  assert(ready, "HTTPS test server failed to start: " + serverErrors.slice(-1500));

  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "stegchat-step14c-chrome-"));
  const downloadDir = await fs.mkdtemp(path.join(os.tmpdir(), "stegchat-step14c-dl-"));
  browser = spawn(
    process.env.CHROME_BIN || "C:/Program Files/Google/Chrome/Application/chrome.exe",
    [
      "--headless=new", "--disable-gpu", "--remote-debugging-port=0",
      "--remote-debugging-address=127.0.0.1", "--user-data-dir=" + profile,
      "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
      "--disable-component-update", "--disable-default-apps", "--disable-sync", "about:blank",
    ],
    { windowsHide: true, stdio: "ignore" }
  );

  let debug;
  for (let i = 0; i < 100; i++) {
    try { debug = (await fs.readFile(path.join(profile, "DevToolsActivePort"), "utf8")).trim().split("\n"); break; }
    catch { await sleep(100); }
  }
  assert(debug, "Chrome debugging endpoint unavailable");

  ws = new WebSocket(`ws://127.0.0.1:${debug[0]}${debug[1]}`);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });

  let nextId = 0;
  const pending = new Map();
  const sessions = new Map();
  ws.onmessage = ({ data }) => {
    const msg = JSON.parse(data);
    if (msg.id) {
      const req = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) req?.reject(new Error(msg.error.message));
      else req?.resolve(msg.result);
    } else {
      const page = sessions.get(msg.sessionId);
      if (page && msg.method === "Runtime.exceptionThrown") {
        page.errors.push(msg.params.exceptionDetails.text);
      }
      if (page && msg.method === "Security.securityStateChanged") {
        // ignore
      }
    }
  };
  const call = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++nextId;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });
  async function evaluate(page, expression) {
    const res = await call("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, page.id);
    if (res.exceptionDetails) {
      throw new Error(res.exceptionDetails.exception?.description || res.exceptionDetails.text);
    }
    return res.result.value;
  }
  async function wait(page, expression) {
    for (let i = 0; i < 150; i++) {
      try { if (await evaluate(page, expression)) return; } catch { /* nav */ }
      await sleep(100);
    }
    const state = await evaluate(page, "JSON.stringify({url:location.href,status:document.getElementById('chat-status')?.textContent})");
    throw new Error("Timed out: " + expression + "; " + state);
  }

  const spyScript = `{
    window.__bitmapCalls = 0;
    const origBitmap = window.createImageBitmap.bind(window);
    window.createImageBitmap = (...args) => { window.__bitmapCalls++; return origBitmap(...args); };
    window.__blobUrls = [];
    window.__revokedBlobUrls = [];
    const origCreateBlobUrl = URL.createObjectURL.bind(URL);
    URL.createObjectURL = (obj) => {
      const u = origCreateBlobUrl(obj);
      window.__blobUrls.push(u);
      return u;
    };
    const origRevokeBlobUrl = URL.revokeObjectURL.bind(URL);
    URL.revokeObjectURL = (u) => {
      window.__revokedBlobUrls.push(u);
      return origRevokeBlobUrl(u);
    };
    window.__cspViolations = [];
    document.addEventListener('securitypolicyviolation', (e) => {
      window.__cspViolations.push(e.violatedDirective + ':' + e.blockedURI);
    });
  }`;

  async function makePage() {
    const { browserContextId } = await call("Target.createBrowserContext");
    const { targetId } = await call("Target.createTarget", { url: "about:blank", browserContextId });
    const { sessionId } = await call("Target.attachToTarget", { targetId, flatten: true });
    const p = { id: sessionId, context: browserContextId, errors: [] };
    sessions.set(sessionId, p);
    await call("Page.enable", {}, sessionId);
    await call("Runtime.enable", {}, sessionId);
    await call("Page.setDownloadBehavior", { behavior: "allow", downloadPath: downloadDir }, sessionId);
    await call("Page.addScriptToEvaluateOnNewDocument", { source: spyScript }, sessionId);
    return p;
  }
  async function downloadAndRead(page, linkSelector) {
    const before = new Set(await fs.readdir(downloadDir));
    const filename = await evaluate(page, `(() => {
      const a = document.querySelector(${JSON.stringify(linkSelector)});
      if (!a) throw new Error('Missing download link');
      a.click();
      return a.download;
    })()`);
    for (let i = 0; i < 100; i++) {
      const files = await fs.readdir(downloadDir);
      const created = files.find((f) => !before.has(f) && !f.endsWith(".crdownload"));
      if (created) {
        const bytes = await fs.readFile(path.join(downloadDir, created));
        return { filename, diskName: created, bytes };
      }
      await sleep(50);
    }
    throw new Error("Timed out waiting for download: " + filename);
  }
  async function navigate(page, route) {
    await evaluate(page, "window.__prevDoc = true");
    const res = await call("Page.navigate", { url: base + route }, page.id);
    assert(!res.errorText, res.errorText);
    await wait(page, "!window.__prevDoc && document.readyState === 'complete' && !!document.querySelector('meta[name=\"csrf-token\"]')");
  }
  async function setupUser(page, username) {
    await navigate(page, "/register");
    await evaluate(page, `(async () => {
      const token = document.querySelector('meta[name="csrf-token"]').content;
      await fetch('/register', { method: 'POST', body: new URLSearchParams({
        username: '${username}', password: 'browser-test-password-123',
        confirm: 'browser-test-password-123', csrf_token: token
      })});
      await fetch('/login', { method: 'POST', body: new URLSearchParams({
        username: '${username}', password: 'browser-test-password-123', csrf_token: token
      })});
    })()`);
    await navigate(page, "/chat");
    await wait(page, "window.e2ee?.socket.connected && /^[0-9A-F]{4} /.test(document.getElementById('my-fingerprint').textContent)");
  }

  const alice = await makePage();
  const bob = await makePage();
  await setupUser(alice, "alice");
  await setupUser(bob, "bob");

  // Approve Alice <-> Bob contact
  await evaluate(alice, `(() => {
    document.getElementById('phonebook-username').value = 'bob';
    document.getElementById('phonebook-form').dispatchEvent(new Event('submit', { cancelable: true }));
  })()`);
  await wait(bob, "!!document.querySelector('.phonebook-entry[data-username=\"alice\"][data-status=\"incoming\"]')");
  await evaluate(bob, "document.querySelector('.phonebook-entry[data-username=\"alice\"] button').click()");
  await wait(alice, "!!document.querySelector('.phonebook-entry[data-username=\"bob\"][data-status=\"accepted\"]')");

  // Split chat: open each other's conversation from the contact list.
  await wait(alice, "!!document.querySelector('.contact-row[data-username=\"bob\"] .contact-select-btn')");
  await evaluate(alice, "document.querySelector('.contact-row[data-username=\"bob\"] .contact-select-btn').click()");
  await wait(bob, "!!document.querySelector('.contact-row[data-username=\"alice\"] .contact-select-btn')");
  await evaluate(bob, "document.querySelector('.contact-row[data-username=\"alice\"] .contact-select-btn').click()");
  await wait(alice, "!document.getElementById('contact-security-bar').classList.contains('is-hidden')");

  // --- C1 & C2: selfTest + kind binding in browser Web Crypto ---
  const c1Ok = await evaluate(alice, `(async () => {
    const res = await window.e2ee.selfTest();
    return res.length >= 9 && res.every(r => r.passed);
  })()`);
  check("C1: In-browser e2ee.selfTest passes all text crypto checks", c1Ok);

  const c2Ok = await evaluate(alice, `(async () => {
    const c = await import('/static/js/crypto.js');
    const ks = await import('/static/js/keystore.js');
    const id = await ks.getIdentity('alice');
    const rec = await (await fetch('/api/users/bob/keys')).json();
    const env = await c.encryptPayload({
      ownIdentity: { ecdh: { privateKey: id.ecdhPrivateKey, publicKey: id.ecdhPublicKey }, ecdsa: { privateKey: id.ecdsaPrivateKey, publicKey: id.ecdsaPublicKey } },
      recipientEcdhJwk: rec.ecdh_jwk,
      sender: 'alice',
      recipient: 'bob',
      kind: 'attach_image',
      bytes: new Uint8Array([1, 2, 3, 4]),
    });
    const relabeled = { ...env, kind: 'text' };
    try {
      await c.verifyMessageSignature(relabeled, id.ecdsaPublicKey);
      return false;
    } catch (e) {
      return e.message === 'bad signature';
    }
  })()`);
  check("C2: attach_image envelope relabeled to text fails verification", c2Ok);

  // Helper in Alice to attach a byte array as a File into #attach-image-input
  await evaluate(alice, `(() => {
    window.__feedAttachFile = (bytesArr, name, mime) => {
      const u8 = new Uint8Array(bytesArr);
      const f = new File([u8], name, { type: mime });
      const dt = new DataTransfer();
      dt.items.add(f);
      const input = document.getElementById('attach-image-input');
      input.files = dt.files;
      input.dispatchEvent(new Event('change'));
    };
    window.__makeExifJpeg = async (w, h, orientation = 1, includeGps = false) => {
      const cv = document.createElement('canvas');
      cv.width = w; cv.height = h;
      const ctx = cv.getContext('2d');
      ctx.fillStyle = '#cc2211';
      ctx.fillRect(0, 0, Math.floor(w / 2), h);
      ctx.fillStyle = '#1144cc';
      ctx.fillRect(Math.floor(w / 2), 0, Math.ceil(w / 2), h);
      const blob = await new Promise(r => cv.toBlob(r, 'image/jpeg', 0.85));
      const base = new Uint8Array(await blob.arrayBuffer());

      // Build TIFF little-endian EXIF APP1 payload: Exif\\0\\0 + II*\\0 + IFD0 (Orientation) [+ GPS IFD]
      const buf = new Uint8Array(128);
      const dv = new DataView(buf.buffer);
      // Exif\\0\\0
      buf.set([0x45, 0x78, 0x69, 0x66, 0x00, 0x00], 0);
      const t = 6; // TIFF base
      buf.set([0x49, 0x49, 0x2a, 0x00], t); // II + 42
      dv.setUint32(t + 4, 8, true); // IFD0 offset = 8
      const ifd0 = t + 8;
      const numEntries = includeGps ? 2 : 1;
      dv.setUint16(ifd0, numEntries, true);
      // Entry 0: Orientation (0x0112), SHORT (3), count 1, value = orientation
      dv.setUint16(ifd0 + 2, 0x0112, true);
      dv.setUint16(ifd0 + 4, 3, true);
      dv.setUint32(ifd0 + 6, 1, true);
      dv.setUint16(ifd0 + 10, orientation, true);
      let nextPtrOff = ifd0 + 2 + 12 * numEntries;
      if (includeGps) {
        const gpsIfdOffset = 8 + 2 + 24 + 4;
        // Entry 1: GPSInfoIFDPointer (0x8825), LONG (4), count 1, value = gpsIfdOffset
        dv.setUint16(ifd0 + 14, 0x8825, true);
        dv.setUint16(ifd0 + 16, 4, true);
        dv.setUint32(ifd0 + 18, 1, true);
        dv.setUint32(ifd0 + 22, gpsIfdOffset, true);
        const g = t + gpsIfdOffset;
        dv.setUint16(g, 1, true);
        // Tag 0x0001 GPSLatitudeRef ASCII "N\\0\\0\\0"
        dv.setUint16(g + 2, 0x0001, true);
        dv.setUint16(g + 4, 2, true);
        dv.setUint32(g + 6, 2, true);
        buf.set([0x4e, 0x00, 0x00, 0x00], g + 10);
        dv.setUint32(g + 14, 0, true);
      }
      dv.setUint32(nextPtrOff, 0, true);
      // Add literal "GPS_LAT_LON" tag marker inside unused tail of APP1 so grep/bytes check is unmistakable
      const gpsMarker = new TextEncoder().encode('GPS_TEST_COORDS');
      buf.set(gpsMarker, 96);
      const app1Seg = new Uint8Array(4 + buf.length);
      app1Seg[0] = 0xff; app1Seg[1] = 0xe1;
      new DataView(app1Seg.buffer).setUint16(2, 2 + buf.length, false);
      app1Seg.set(buf, 4);

      const out = new Uint8Array(base.length + app1Seg.length);
      out.set(base.subarray(0, 2), 0); // FF D8
      out.set(app1Seg, 2);
      out.set(base.subarray(2), 2 + app1Seg.length);
      return Array.from(out);
    };
  })()`);

  // --- C3 & C9 & C12: JPEG with EXIF GPS stripped + Bob inline & download bytes match + Remove revokes URL ---
  await evaluate(alice, `(async () => {
    const jpgWithGps = await window.__makeExifJpeg(240, 160, 1, true);
    window.__feedAttachFile(jpgWithGps, 'gps_photo.jpg', 'image/jpeg');
  })()`);
  await wait(alice, "!document.getElementById('attach-preview').classList.contains('is-hidden') && !document.getElementById('attach-send-btn').disabled");
  await evaluate(alice, "document.getElementById('attach-send-btn').click()");
  await wait(alice, "document.getElementById('chat-status').textContent === 'Image sent'");
  await wait(bob, "document.querySelectorAll('.message-item--incoming[data-kind=\"attach_image\"]').length === 1");

  const c3Dom = await evaluate(bob, `(async () => {
    const item = document.querySelector('.message-item--incoming[data-kind="attach_image"]');
    const img = item.querySelector('img.message-image');
    const dl = item.querySelector('a.download-link');
    if (!img || !dl) return { ok: false, reason: 'missing dom' };
    await new Promise((res) => { if (img.complete) res(); else img.onload = res; });
    return {
      ok: img.naturalWidth > 0 && img.src.startsWith('blob:') && dl.href === img.src && /^image-\\d+\\.jpg$/.test(dl.download),
      src: img.src,
      download: dl.download,
      w: img.naturalWidth,
      h: img.naturalHeight,
    };
  })()`);
  const c3Dl = await downloadAndRead(bob, '.message-item--incoming[data-kind="attach_image"] a.download-link');
  const hasApp1 = (() => {
    for (let i = 0; i < c3Dl.bytes.length - 1; i++) {
      if (c3Dl.bytes[i] === 0xff && c3Dl.bytes[i + 1] === 0xe1) return true;
    }
    return false;
  })();
  const dlLatin1 = c3Dl.bytes.toString("latin1");
  const c3CleanScan = await evaluate(bob, `(async () => {
    const { scanJpeg } = await import('/static/js/scanner.js');
    const bin = atob('${c3Dl.bytes.toString("base64")}');
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    return scanJpeg(u8).verdict;
  })()`);
  const c3Ok = c3Dom.ok && c3CleanScan === "clean" && !hasApp1 && !dlLatin1.includes("Exif") && !dlLatin1.includes("GPS_TEST_COORDS");
  check("C3: JPEG EXIF GPS stripped; received bytes contain no APP1 and no GPS", c3Ok, `bytes=${c3Dl.bytes.length}, hasApp1=${hasApp1}, scan=${c3CleanScan}`);
  check("C9: Bob sees inline image and downloads image-<ts>.jpg matching displayed src", c3Dom.ok && c3Dl.diskName === c3Dom.download, c3Dl.diskName);

  // --- C12: Removing image revokes its object URL ---
  const c12Ok = await evaluate(bob, `(async () => {
    const item = document.querySelector('.message-item--incoming[data-kind="attach_image"]');
    const url = item.querySelector('img.message-image').src;
    item.querySelector('button.remove-attachment-btn').click();
    const removedFromDom = !document.querySelector('.message-item--incoming[data-kind="attach_image"]');
    const revoked = window.__revokedBlobUrls.includes(url);
    const loadFailed = await new Promise((resolve) => {
      const probe = new Image();
      probe.onload = () => resolve(false);
      probe.onerror = () => resolve(true);
      probe.src = url;
    });
    return removedFromDom && revoked && loadFailed;
  })()`);
  check("C12: Removing image revokes its object URL and removes DOM bubble", c12Ok);

  // --- C4: Phone photo with rotation metadata (Orientation=6: 120x60 -> upright 60x120) ---
  await evaluate(alice, `(async () => {
    const rotated = await window.__makeExifJpeg(120, 60, 6, false);
    window.__feedAttachFile(rotated, 'rotated.jpg', 'image/jpeg');
  })()`);
  await wait(alice, "!document.getElementById('attach-preview').classList.contains('is-hidden') && !document.getElementById('attach-send-btn').disabled");
  await evaluate(alice, "document.getElementById('attach-send-btn').click()");
  await wait(alice, "document.getElementById('chat-status').textContent === 'Image sent'");
  await wait(bob, "document.querySelectorAll('.message-item--incoming[data-kind=\"attach_image\"]').length === 1");
  const c4Ok = await evaluate(bob, `(async () => {
    const img = document.querySelector('.message-item--incoming[data-kind="attach_image"] img.message-image');
    await new Promise((res) => { if (img.complete) res(); else img.onload = res; });
    return { ok: img.naturalWidth === 60 && img.naturalHeight === 120, w: img.naturalWidth, h: img.naturalHeight };
  })()`);
  check("C4: Phone photo with Orientation=6 arrives upright (60x120)", c4Ok.ok, `${c4Ok.w}x${c4Ok.h}`);
  await evaluate(bob, "document.querySelector('.message-item--incoming[data-kind=\"attach_image\"] button.remove-attachment-btn').click()");

  // --- C5: 4000x3000 photo downscaled to longest edge 1600 and < 3 MiB ---
  await evaluate(alice, `(async () => {
    const cv = document.createElement('canvas');
    cv.width = 4000; cv.height = 3000;
    const ctx = cv.getContext('2d');
    ctx.fillStyle = '#228844';
    ctx.fillRect(0, 0, 4000, 3000);
    const blob = await new Promise(r => cv.toBlob(r, 'image/jpeg', 0.9));
    window.__feedAttachFile(new Uint8Array(await blob.arrayBuffer()), 'big.jpg', 'image/jpeg');
  })()`);
  await wait(alice, "!document.getElementById('attach-preview').classList.contains('is-hidden') && !document.getElementById('attach-send-btn').disabled");
  await evaluate(alice, "document.getElementById('attach-send-btn').click()");
  await wait(alice, "document.getElementById('chat-status').textContent === 'Image sent'");
  await wait(bob, "document.querySelectorAll('.message-item--incoming[data-kind=\"attach_image\"]').length === 1");
  const c5Dims = await evaluate(bob, `(async () => {
    const img = document.querySelector('.message-item--incoming[data-kind="attach_image"] img.message-image');
    await new Promise((res) => { if (img.complete) res(); else img.onload = res; });
    return { w: img.naturalWidth, h: img.naturalHeight };
  })()`);
  const c5Dl = await downloadAndRead(bob, '.message-item--incoming[data-kind="attach_image"] a.download-link');
  const c5Ok = c5Dims.w === 1600 && c5Dims.h === 1200 && c5Dl.bytes.length < 3145728;
  check("C5: 4000x3000 JPEG downscaled to 1600x1200 and under 3 MiB", c5Ok, `${c5Dims.w}x${c5Dims.h}, ${c5Dl.bytes.length} bytes`);
  await evaluate(bob, "document.querySelector('.message-item--incoming[data-kind=\"attach_image\"] button.remove-attachment-btn').click()");

  // --- C6: PNG with transparency stays PNG and keeps alpha ---
  await evaluate(alice, `(async () => {
    const cv = document.createElement('canvas');
    cv.width = 80; cv.height = 80;
    const ctx = cv.getContext('2d');
    ctx.clearRect(0, 0, 80, 80);
    ctx.fillStyle = 'rgba(200, 40, 40, 0.5)';
    ctx.fillRect(10, 10, 40, 40);
    const blob = await new Promise(r => cv.toBlob(r, 'image/png'));
    window.__feedAttachFile(new Uint8Array(await blob.arrayBuffer()), 'alpha.png', 'image/png');
  })()`);
  await wait(alice, "!document.getElementById('attach-preview').classList.contains('is-hidden') && !document.getElementById('attach-send-btn').disabled");
  await evaluate(alice, "document.getElementById('attach-send-btn').click()");
  await wait(alice, "document.getElementById('chat-status').textContent === 'Image sent'");
  await wait(bob, "document.querySelectorAll('.message-item--incoming[data-kind=\"attach_image\"]').length === 1");
  const c6Dom = await evaluate(bob, `(async () => {
    const item = document.querySelector('.message-item--incoming[data-kind="attach_image"]');
    const img = item.querySelector('img.message-image');
    const dl = item.querySelector('a.download-link');
    await new Promise((res) => { if (img.complete) res(); else img.onload = res; });
    const cv = document.createElement('canvas');
    cv.width = img.naturalWidth; cv.height = img.naturalHeight;
    const ctx = cv.getContext('2d');
    ctx.drawImage(img, 0, 0);
    const cornerAlpha = ctx.getImageData(0, 0, 1, 1).data[3];
    const centerAlpha = ctx.getImageData(20, 20, 1, 1).data[3];
    return { download: dl.download, cornerAlpha, centerAlpha };
  })()`);
  const c6Dl = await downloadAndRead(bob, '.message-item--incoming[data-kind="attach_image"] a.download-link');
  const isPng = c6Dl.bytes[0] === 0x89 && c6Dl.bytes[1] === 0x50 && c6Dl.bytes[2] === 0x4e && c6Dl.bytes[3] === 0x47;
  const c6Ok = isPng && c6Dom.download.endsWith(".png") && c6Dom.cornerAlpha === 0 && c6Dom.centerAlpha < 255;
  check("C6: PNG with transparency stays PNG and preserves alpha", c6Ok, `isPng=${isPng}, dl=${c6Dom.download}, cornerAlpha=${c6Dom.cornerAlpha}, centerAlpha=${c6Dom.centerAlpha}`);
  await evaluate(bob, "document.querySelector('.message-item--incoming[data-kind=\"attach_image\"] button.remove-attachment-btn').click()");

  // --- C7: Refused BEFORE decoding (createImageBitmap not called) ---
  const c7Vectors = [
    ["png_trailing_data_zip", vecByName.get("png_trailing_data_zip").data_b64, "zip.png", "image/png"],
    ["jpeg_marker_com", vecByName.get("jpeg_marker_com").data_b64, "com.jpg", "image/jpeg"],
    ["jpeg_app1_bomb_trunc", null, "app1bomb.jpg", "image/jpeg"],
    ["png_20000x20000", null, "huge.png", "image/png"],
    ["gif", Buffer.from("GIF89a\x01\x00\x01\x00\x00\x00\x00;").toString("base64"), "anim.gif", "image/gif"],
    ["webp", Buffer.from("RIFF\x18\x00\x00\x00WEBPVP8 ").toString("base64"), "pic.webp", "image/webp"],
    ["svg", Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>').toString("base64"), "bad.svg", "image/svg+xml"],
    ["text_renamed_png", Buffer.from("just plain text pretending to be png").toString("base64"), "fake.png", "image/png"],
  ];

  // Build 20000x20000 PNG header and APP1-bomb JPEG bytes
  const minPng = Buffer.from(vecByName.get("png_valid_minimal").data_b64, "base64");
  const hugePng = Buffer.from(minPng);
  hugePng.writeUInt32BE(20000, 16);
  hugePng.writeUInt32BE(20000, 20);
  // Fix IHDR CRC
  const crcTable = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crcTable[n] = c >>> 0;
  }
  let crc = 0xffffffff;
  for (let i = 12; i < 29; i++) crc = crcTable[(crc ^ hugePng[i]) & 0xff] ^ (crc >>> 8);
  hugePng.writeUInt32BE((crc ^ 0xffffffff) >>> 0, 29);

  // APP1-bomb: JPEG starting with FF D8 FF E1 FF FF (segLen=65535 exceeding file)
  const app1Bomb = Buffer.from([0xff, 0xd8, 0xff, 0xe1, 0xff, 0xff, 0x45, 0x78, 0x69, 0x66, 0x00, 0x00, 0xff, 0xd9]);

  let c7AllBlocked = true;
  const c7Details = [];
  for (const [label, b64, name, mime] of c7Vectors) {
    const payloadB64 = label === "png_20000x20000" ? hugePng.toString("base64")
      : label === "jpeg_app1_bomb_trunc" ? app1Bomb.toString("base64")
      : b64;
    await evaluate(alice, `(() => {
      window.__bitmapCalls = 0;
      const bin = atob('${payloadB64}');
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      window.__feedAttachFile(u8, '${name}', '${mime}');
    })()`);
    await wait(alice, "document.getElementById('chat-status').classList.contains('chat-status--error')");
    const res = await evaluate(alice, `({
      bitmapCalls: window.__bitmapCalls,
      previewHidden: document.getElementById('attach-preview').classList.contains('is-hidden'),
      status: document.getElementById('chat-status').textContent,
    })`);
    const ok = res.bitmapCalls === 0 && res.previewHidden;
    if (!ok) c7AllBlocked = false;
    c7Details.push(`${label}:${ok ? "ok" : "FAIL"}`);
  }
  check("C7: All unsafe/unsupported inputs refused before createImageBitmap", c7AllBlocked, c7Details.join(", "));

  // --- C8: File > 25 MiB refused with clear message ---
  await evaluate(alice, `(() => {
    window.__bitmapCalls = 0;
    const big = new Uint8Array(26214401);
    big.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
    window.__feedAttachFile(big, 'over25mb.png', 'image/png');
  })()`);
  await wait(alice, "document.getElementById('chat-status').textContent.includes('25 MiB')");
  const c8Ok = await evaluate(alice, `window.__bitmapCalls === 0 && document.getElementById('attach-preview').classList.contains('is-hidden')`);
  check("C8: File > 25 MiB refused with clear message before decode", c8Ok);

  // --- C10 & C11: Hostile sender bypasses cleaner -> Bob blocks as 'unsafe file' with no blob: URL or <img> ---
  const hostilePayloads = [
    ["C10_jpeg_trailing_data", vecByName.get("jpeg_trailing_100_bytes").data_b64],
    ["C11_png_tEXt", vecByName.get("png_chunk_not_allowed_text").data_b64],
    ["C11_exe_mz", Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00]).toString("base64")],
  ];

  let c10Ok = false;
  let c11PngOk = false;
  let c11ExeOk = false;

  for (const [label, b64] of hostilePayloads) {
    const beforeCounts = await evaluate(bob, `({
      blobs: window.__blobUrls.length,
      imgs: document.querySelectorAll('img').length,
      rejected: document.querySelectorAll('.rejected-delivery').length,
    })`);
    const sentAck = await evaluate(alice, `(async () => {
      const c = await import('/static/js/crypto.js');
      const ks = await import('/static/js/keystore.js');
      const id = await ks.getIdentity('alice');
      const rec = await (await fetch('/api/users/bob/keys')).json();
      const bin = atob('${b64}');
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      const env = await c.encryptPayload({
        ownIdentity: { ecdh: { privateKey: id.ecdhPrivateKey, publicKey: id.ecdhPublicKey }, ecdsa: { privateKey: id.ecdsaPrivateKey, publicKey: id.ecdsaPublicKey } },
        recipientEcdhJwk: rec.ecdh_jwk,
        sender: 'alice',
        recipient: 'bob',
        kind: 'attach_image',
        bytes: u8,
      });
      return new Promise(resolve => window.e2ee.socket.emit('send_message', env, resolve));
    })()`);
    assert.equal(sentAck.ok, true, `Server rejected hostile payload setup ${label}`);

    await wait(bob, `document.querySelectorAll('.rejected-delivery').length === ${beforeCounts.rejected + 1}`);
    const after = await evaluate(bob, `(() => {
      const notices = document.querySelectorAll('.rejected-delivery');
      const last = notices[notices.length - 1];
      return {
        status: document.getElementById('chat-status').textContent,
        title: last.querySelector('.rejected-title')?.textContent,
        hasDismiss: !!last.querySelector('button'),
        blobs: window.__blobUrls.length,
        imgs: document.querySelectorAll('img').length,
      };
    })()`);

    const ok = after.status === "Message rejected: unsafe file"
      && after.title === "Unsafe file blocked"
      && after.hasDismiss
      && after.blobs === beforeCounts.blobs
      && after.imgs === beforeCounts.imgs;

    if (label === "C10_jpeg_trailing_data") c10Ok = ok;
    if (label === "C11_png_tEXt") c11PngOk = ok;
    if (label === "C11_exe_mz") c11ExeOk = ok;
  }
  check("C10: Hostile encrypted JPEG with trailing data blocked as 'unsafe file', no blob: URL, no <img>", c10Ok);
  check("C11: Hostile encrypted PNG with tEXt and .exe payload blocked as 'unsafe file', no blob: URL, no <img>", c11PngOk && c11ExeOk);

  // Dismiss all 3 rejected deliveries and verify server queue empties
  await evaluate(bob, "document.querySelectorAll('.rejected-delivery button').forEach(b => b.click())");
  await wait(bob, "document.querySelectorAll('.rejected-delivery').length === 0");

  // --- C13: No plaintext attachment bytes or blob URLs in localStorage, sessionStorage, or IndexedDB ---
  // Attachments are cached for the 5-minute post-view timer only as AES-256-GCM
  // ciphertext (kind, MIME and bytes inside the encrypted payload), so no
  // plaintext marker may appear in any store. localStorage may hold only the
  // non-sensitive UI preference keys below.
  const c13Ok = await evaluate(bob, `(async () => {
    const allowedLocalKeys = new Set(['stegchat.prefs', 'stegchat.sidebar.collapsed']);
    for (let i = 0; i < localStorage.length; i++) {
      if (!allowedLocalKeys.has(localStorage.key(i))) return false;
    }
    if (sessionStorage.length > 0) return false;
    const db = await new Promise((resolve, reject) => {
      const req = indexedDB.open('e2ee-chat');
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    const dump = [];
    for (const storeName of db.objectStoreNames) {
      const vals = await new Promise((resolve) => {
        const tx = db.transaction(storeName, 'readonly');
        const r = tx.objectStore(storeName).getAll();
        r.onsuccess = () => resolve(r.result);
      });
      dump.push({ storeName, count: vals.length, json: JSON.stringify(vals) });
    }
    db.close();
    return dump.every(d => !d.json.includes('blob:') && !d.json.includes('data:image') && !d.json.includes('attach_image'));
  })()`);
  check("C13: No plaintext attachment bytes or blob URLs in IndexedDB, localStorage, or sessionStorage", c13Ok);

  // --- C14: Text message untouched + Stego image still works ---
  await evaluate(alice, `(() => {
    const input = document.getElementById('message-input');
    input.value = 'Plain text works alongside attachments!';
    input.dispatchEvent(new Event('input'));
  })()`);
  await wait(alice, "!document.getElementById('send-btn').disabled");
  await evaluate(alice, "document.getElementById('chat-form').dispatchEvent(new Event('submit', { cancelable: true }))");
  await wait(alice, "document.getElementById('chat-status').textContent === 'Message sent'");
  await wait(bob, "Array.from(document.querySelectorAll('.message-item--incoming[data-kind=\"text\"] .message-body')).some(el => el.textContent === 'Plain text works alongside attachments!')");

  // Navigate Alice to /stego/image and send an image stego message
  await navigate(alice, "/stego/image");
  await wait(alice, "window.e2ee?.socket.connected && /^[0-9A-F]{4} /.test(document.getElementById('my-fingerprint').textContent)");
  await evaluate(alice, `(() => {
    document.getElementById('recipient-input').value = 'bob';
    document.getElementById('recipient-input').dispatchEvent(new Event('input'));
  })()`);
  await wait(alice, "!document.getElementById('contact-security-bar').classList.contains('is-hidden')");
  await evaluate(alice, `(async () => {
    const cv = document.createElement('canvas');
    cv.width = 256; cv.height = 256;
    const ctx = cv.getContext('2d');
    ctx.fillStyle = '#336699';
    ctx.fillRect(0, 0, 256, 256);
    const blob = await new Promise(r => cv.toBlob(r, 'image/png'));
    const f = new File([blob], 'cover.png', { type: 'image/png' });
    const dt = new DataTransfer();
    dt.items.add(f);
    const ci = document.getElementById('cover-image');
    ci.files = dt.files;
    ci.dispatchEvent(new Event('change'));
    const mi = document.getElementById('message-input');
    mi.value = 'Stego secret still works';
    mi.dispatchEvent(new Event('input'));
  })()`);
  await wait(alice, "!document.getElementById('send-btn').disabled");
  await evaluate(alice, "document.getElementById('chat-form').dispatchEvent(new Event('submit', { cancelable: true }))");
  await wait(alice, "document.getElementById('chat-status').textContent === 'Message sent'");
  await wait(bob, "Array.from(document.querySelectorAll('.message-item--incoming[data-kind=\"stego\"] .message-body')).some(el => el.textContent === 'Stego secret still works')");
  check("C14: Normal text chat and PNG stego chat both still work", true);

  const cspClean = (await evaluate(bob, "window.__cspViolations.length")) === 0
    && (await evaluate(alice, "window.__cspViolations.length")) === 0
    && alice.errors.length === 0 && bob.errors.length === 0;
  check("No CSP violations or uncaught JS runtime errors in Alice/Bob pages", cspClean,
    `aliceErrors=${alice.errors.length}, bobErrors=${bob.errors.length}`);

  console.log(`\nSummary: ${passed} passed, ${failures.length} failed.`);
  if (failures.length > 0) process.exitCode = 1;
} finally {
  try { ws?.close(); } catch {}
  try { browser?.kill("SIGKILL"); } catch {}
  try { server?.kill("SIGKILL"); } catch {}
}
