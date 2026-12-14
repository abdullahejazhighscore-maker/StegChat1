/** Encrypted text and PNG chat: browser-only keys and explicit contact trust. */
import {
  generateIdentity, exportPublicJwk, fingerprint, fingerprintFromJwks,
  encryptText, encryptPayload, encryptStego, encryptAudioStego, assertMessageEnvelope, verifyMessageSignature, assertTimestamp,
  signatureHash, decryptText, decryptBytes, decryptStego, decryptAudioStego, importPeerEcdsa, selfTest, sha256Hex, fromB64,
} from "./crypto.js";
// ATTACH HOOK: image & audio attachment sender/receiver pipelines and DOM helpers.
import {
  createAttachmentComposer, validateReceivedAttachment, createAttachmentMediaElement,
} from "./attachments.js";
import { loadImage, usage } from "./stego.js";
import { getIdentity, saveIdentity, getContact, saveContact, hasSeenSignature, markSignatureSeen } from "./keystore.js";
import { createPhonebook } from "./phonebook.js";
import { createConversations } from "./conversations.js";
// TEXT-STEGO HOOK: optional composer and post-decryption extraction.
import { createTextStegoComposer } from "./text_stego_chat.js";
import { extractText, assertEnvelopeSize } from "./text_stego.js";
// SCAN HOOK: carrier and text safety scanner.
import {
  scanPng, scanWav, scanText, lsbAdvisory,
  formatBidiText, mergeScanCodes, createScanBanner, createSendConfirmation,
} from "./scanner.js";

if (typeof io !== "function") throw new Error("Socket.IO client not loaded");
const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";
const element = (id) => document.getElementById(id);
// SCAN HOOK: shared composer warning/confirmation banner and scan state.
let coverBlocked = false;
let coverAdvisoryCodes = [];
let textScanCodes = [];
const scanConfirm = createSendConfirmation(() => updateSendButton());
// TEXT-STEGO HOOK: mount before retaining the message control reference.
const textStego = createTextStegoComposer(() => syncComposerScan({ resetText: true }));
// ATTACH HOOK: initialized after recipient/send helpers exist.
let attachmentComposer = null;
const currentUsername = element("current-username").textContent.trim().toLowerCase();
const recipientInput = element("recipient-input");
const messageInput = element("message-input");
const sendButton = element("send-btn");
const coverInput = element("cover-image");
const chatPanel = document.querySelector(".chat-panel");
element("chat-status").before(scanConfirm.element);
const maxStegoBytes = Number(chatPanel.dataset.maxStegoBytes);
const maxAudioBytes = Number(chatPanel.dataset.maxAudioBytes || 10485760);
const maxAttachImageBytes = Number(chatPanel.dataset.maxAttachImageBytes || 3145728);
const maxAttachAudioBytes = Number(chatPanel.dataset.maxAttachAudioBytes || 4194304);
const scanMaxImageDim = Number(chatPanel.dataset.scanMaxImageDim || 4096);
const scanMaxImagePixels = Number(chatPanel.dataset.scanMaxImagePixels || 16777216);
const requiresCover = chatPanel.dataset.requireCover === "true";
const usedCovers = new Set();
let selectedCover = null, coverSize = null, coverLoading = false, coverTooLarge = false;
let coverRequest = 0;
let coverPreviewUrl = null;

function previewCover(file = null) {
  if (coverPreviewUrl) URL.revokeObjectURL(coverPreviewUrl);
  coverPreviewUrl = null;
  const preview = element("selected-cover-preview");
  if (preview) {
    preview.removeAttribute("src");
    preview.classList.toggle("is-hidden", !file);
    element("cover-preview-empty").classList.toggle("is-hidden", !!file);
    if (file) {
      coverPreviewUrl = URL.createObjectURL(file);
      preview.src = coverPreviewUrl;
    }
  }
  // SECURITY: display a filename as text; never parse it as HTML.
  element("cover-filename").textContent = file ? file.name : "No image selected";
}
window.addEventListener("pagehide", (event) => {
  if (!event.persisted && coverPreviewUrl) URL.revokeObjectURL(coverPreviewUrl);
});

function updateCoverUsage() {
  coverTooLarge = false;
  element("cover-warning").textContent = "";
  if (coverSize) {
    try {
      // Frame usage includes the 12-byte IV, 16-byte GCM tag and 4-byte length.
      const metrics = usage(new TextEncoder().encode(messageInput.value).length + 28, coverSize.width, coverSize.height);
      element("cover-usage").textContent = `${(metrics.usedFraction * 100).toFixed(2)}% of image bit capacity will be used.`;
      if (metrics.warning) element("cover-warning").textContent = "Above 10% capacity: changes may be easier to detect.";
    } catch {
      coverTooLarge = true;
      element("cover-warning").textContent = "Payload exceeds 50% capacity. Choose a larger PNG or shorter text.";
    }
  }
  updateSendButton();
}

function syncComposerScan({ resetText = false, resetCover = false } = {}) {
  const nextTextCodes = textStego
    ? textStego.scanCodes()
    : scanText(messageInput.value, { stegoCarriersExpected: false }).codes;
  if (resetCover || (resetText && (nextTextCodes.length > 0 || textScanCodes.length > 0))) {
    scanConfirm.reset();
  }
  textScanCodes = nextTextCodes;
  scanConfirm.setCodes(mergeScanCodes(coverAdvisoryCodes, textScanCodes));
  updateSendButton();
}

function removeCover() {
  ++coverRequest;
  selectedCover = null; coverSize = null; coverLoading = false; coverTooLarge = false;
  coverBlocked = false; coverAdvisoryCodes = [];
  coverInput.value = "";
  previewCover();
  element("cover-usage").textContent = "";
  element("cover-warning").textContent = "";
  syncComposerScan({ resetCover: true });
}

coverInput.addEventListener("change", async () => {
  const request = ++coverRequest;
  selectedCover = null; coverSize = null; coverTooLarge = false;
  coverBlocked = false; coverAdvisoryCodes = [];
  previewCover();
  element("cover-usage").textContent = "";
  element("cover-warning").textContent = "";
  syncComposerScan({ resetCover: true });
  coverLoading = true;
  updateSendButton();
  const file = coverInput.files[0];
  if (!file) { removeCover(); return; }
  try {
    // SCAN HOOK: scan raw PNG bytes before createImageBitmap/loadImage decodes pixels.
    const rawBytes = new Uint8Array(await file.arrayBuffer());
    if (request !== coverRequest) return;
    let scan;
    try { scan = scanPng(rawBytes); }
    catch { scan = { verdict: "blocked", codes: ["png_truncated"] }; }
    if (scan.verdict !== "clean") {
      // SECURITY: blocked PNGs never reach createImageBitmap or preview blob URLs.
      coverBlocked = true;
      element("cover-warning").textContent = `Blocked unsafe PNG (${scan.codes.join(", ")}).`;
      setStatus(`Unsafe PNG blocked (${scan.codes.join(", ")})`, "error");
      return;
    }
    const image = await loadImage(file);
    if (request !== coverRequest) return;
    // SCAN HOOK: advisory LSB check on cover RGBA pixels (never blocks, requires confirmation).
    const advisory = lsbAdvisory(image.imageData.data, { kind: "png" });
    coverAdvisoryCodes = advisory.verdict === "suspicious" ? advisory.codes : [];
    selectedCover = file;
    previewCover(file);
    coverSize = { width: image.width, height: image.height };
    updateCoverUsage();
    syncComposerScan({ resetCover: true });
  } catch {
    if (request === coverRequest) {
      coverBlocked = true;
      element("cover-warning").textContent = "Choose an opaque PNG, 256–4096 pixels per side.";
    }
  } finally {
    if (request === coverRequest) coverLoading = false;
    updateSendButton();
  }
});
element("remove-cover").addEventListener("click", removeCover);
messageInput.addEventListener("input", () => {
  updateCoverUsage();
  // SCAN HOOK: scan ordinary and PNG-stego message text on edit.
  if (!textStego) syncComposerScan({ resetText: true });
});
const selectedRecipient = () => recipientInput.value.trim().toLowerCase();
// Each contact gets a separate message area; only the selected contact's thread is visible.
const conversations = createConversations({
  list: element("messages-list"), recipientInput, selectedRecipient,
});
// SECURITY: stay offline until private identity initialization has completed.
const socket = io({ transports: ["websocket"], autoConnect: false });
const changedContacts = new Map();
let localIdentity = null;
let currentRecipientKeyData = null;
let contactRequest = 0;
let checkingContact = false;
let sending = false;
let settingUpIdentity = false;
let recipientTimer;
let incomingQueue = Promise.resolve();
const rejectedDeliveries = new Map();
const phonebook = createPhonebook({ socket, onChange: () => {
  clearTimeout(recipientTimer);
  if (!phonebook.isAccepted(selectedRecipient())) {
    ++contactRequest;
    currentRecipientKeyData = null;
    element("contact-security-bar").classList.add("is-hidden");
  } else if (localIdentity) {
    recipientTimer = setTimeout(() => checkContactKeys(selectedRecipient()), 300);
  }
  updateSendButton();
} });

async function acknowledge(id) {
  return new Promise((resolve) => {
    socket.timeout(10000).emit("ack_message", { id }, (error, result) => {
      resolve(!error && result?.ok === true);
    });
  });
}

function deliveryFailure(error) {
  // SECURITY: fixed explanations only; never display a payload or raw error.
  const failures = {
    decryption_failed: ["could not decrypt with this browser's keys", "Message could not be decrypted",
      "This browser could not open the message with its current keys. If your keys were reset after it was sent, ask the sender to send it again. For an image message, they must use a fresh cover PNG."],
    lookup_limited: ["public-key lookup temporarily limited", "Public-key lookup temporarily limited",
      "Wait a minute, then refresh this page to retry the delivery."],
    session_expired: ["session expired", "Sign in again to receive this message",
      "Your session has expired. Sign in again in this browser, then reopen Chat."],
    keys_missing: ["sender keys unavailable", "Sender's public keys are unavailable",
      "Ask the sender to open Chat and finish setting up their keys, then refresh this page."],
    "contact not approved": ["contact not approved", "Sender is not an approved contact",
      "Add the sender through your phonebook and accept the contact request before receiving their messages."],
    "sender key requires explicit trust": ["sender key requires explicit trust", "Sender's key needs your approval",
      "Compare fingerprints with the sender through a separate trusted channel. If the change is expected, use Trust new key above, then refresh this page to retry."],
    "bad signature": ["bad signature", "Sender's signature could not be verified",
      "The message may have changed or been signed with an older sender key. Compare fingerprints and ask the sender to send it again."],
    "message too old": ["message too old", "Message is too old to accept",
      "This message is outside the seven-day acceptance window. Ask the sender to send it again."],
    "timestamp in the future": ["timestamp in the future", "Message timestamp is in the future",
      "Check the clocks on both devices. Refresh to retry once the timestamp is valid, or ask the sender to send it again."],
    "not for this user": ["not for this user", "Message is addressed to another account",
      "This account cannot open this delivery."],
    unsafe_file: ["unsafe file", "Unsafe file blocked",
      "The received carrier failed safety validation and was not decoded. Dismiss to permanently remove this delivery."],
  };
  const known = Object.hasOwn(failures, error.code) ? failures[error.code]
    : Object.hasOwn(failures, error.message) ? failures[error.message] : null;
  const [reason, title, detail] = known || [
    "validation or decryption failed", "Message delivery could not be completed",
    "Check your connection and browser storage, then refresh this page to retry. If the problem continues, ask the sender to send it again.",
  ];
  return { reason, title, detail };
}

function showRejectedDelivery(id, failure) {
  if (!Number.isSafeInteger(id) || id <= 0) return;
  const existing = rejectedDeliveries.get(id);
  if (existing) {
    existing.querySelector(".rejected-title").textContent = failure.title;
    existing.querySelector(".rejected-detail").textContent = failure.detail;
    return;
  }
  const notice = document.createElement("div");
  notice.className = "rejected-delivery";
  notice.dataset.deliveryId = String(id);
  const title = document.createElement("strong");
  title.className = "rejected-title";
  title.textContent = failure.title;
  const detail = document.createElement("p");
  detail.className = "rejected-detail";
  detail.textContent = failure.detail;
  const label = document.createElement("p");
  label.className = "rejected-retention";
  label.textContent = "The encrypted delivery remains pending. Dismissing permanently removes this delivery.";
  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn btn--ghost btn--small";
  button.textContent = "Dismiss rejected message";
  button.addEventListener("click", async () => {
    button.disabled = true;
    // SECURITY: rejected content is removed only by this explicit user action.
    if (await acknowledge(id)) {
      notice.remove();
      rejectedDeliveries.delete(id);
    } else {
      button.disabled = false;
      setStatus("Could not confirm dismissal. Reconnect to check pending messages.", "error");
    }
  });
  notice.append(title, detail, label, button);
  element("messages-list").appendChild(notice);
  rejectedDeliveries.set(id, notice);
}

function setStatus(text, type = "info") {
  element("chat-status").textContent = text;
  element("chat-status").className = `chat-status chat-status--${type}`;
}
function canSendToCurrentRecipient() {
  return Boolean(
    localIdentity && socket.connected && !checkingContact && !sending
    && phonebook.isAccepted(selectedRecipient())
    && currentRecipientKeyData && currentRecipientKeyData.username === selectedRecipient()
    && !changedContacts.has(selectedRecipient())
  );
}
function updateSendButton() {
  const ready = canSendToCurrentRecipient();
  sendButton.disabled = !ready
    || (requiresCover && !selectedCover)
    || coverLoading || coverTooLarge || coverBlocked || (coverInput.files.length > 0 && !selectedCover)
    // SCAN HOOK: unconfirmed suspicious warnings keep Send disabled.
    || !scanConfirm.confirmed()
    // TEXT-STEGO HOOK: invalid cover/secret never enables sending.
    || (textStego && !textStego.valid());
  // ATTACH HOOK: keep attachment Send button aligned with recipient/connection state.
  attachmentComposer?.syncReady(ready);
}
function showAlert(title, message, actions = []) {
  element("alert-title").textContent = title;
  element("alert-message").textContent = message;
  element("alert-actions").replaceChildren();
  for (const action of actions) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn btn--primary btn--small";
    button.textContent = action.label;
    button.addEventListener("click", async () => {
      button.disabled = true;
      try { await action.onClick(); }
      catch { setStatus("Could not complete key setup or trust update. Retry or reload.", "error"); }
      finally { button.disabled = false; }
    });
    element("alert-actions").appendChild(button);
  }
  element("security-alert").classList.remove("is-hidden");
}
function hideAlert() {
  element("security-alert").classList.add("is-hidden");
  element("alert-actions").replaceChildren();
}
function appendMessage(peer, sender, text, isSelf = false, kind = "text", hiddenSecret = null, audioBlob = null, scanWarnings = [], attachment = null) {
  const item = document.createElement("div");
  item.className = `message-item message-item--${isSelf ? "outgoing" : "incoming"}`;
  item.dataset.kind = kind;
  const header = document.createElement("div");
  header.className = "message-header";
  const name = document.createElement("span");
  name.className = "message-sender";
  name.textContent = isSelf ? "You" : sender;
  header.appendChild(name);
  if (kind === "stego") {
    const label = document.createElement("span");
    label.className = "muted";
    label.textContent = "Hidden in PNG";
    header.appendChild(label);
  } else if (kind === "audio_stego") {
    const label = document.createElement("span");
    label.className = "muted";
    label.textContent = "Hidden in Audio WAV";
    header.appendChild(label);
  } else if (kind === "attach_image") {
    const label = document.createElement("span");
    label.className = "muted";
    label.textContent = "Image attachment";
    header.appendChild(label);
  } else if (kind === "attach_audio") {
    const label = document.createElement("span");
    label.className = "muted";
    label.textContent = "Audio attachment";
    header.appendChild(label);
  }
  item.appendChild(header);
  // SCAN HOOK: show warning banner for suspicious text indicators; never auto-link or apply bidi controls.
  if (scanWarnings.length > 0) {
    item.appendChild(createScanBanner(scanWarnings));
  }
  if (text && text.length > 0) {
    const body = document.createElement("div");
    body.className = "message-body";
    // SECURITY: user-supplied text is never parsed as markup and bidi controls are made visible.
    body.textContent = formatBidiText(text);
    item.appendChild(body);
  }
  // TEXT-STEGO HOOK: recovered plaintext exists only in the rendered DOM.
  if (hiddenSecret !== null) {
    const label = document.createElement("strong");
    label.textContent = "Hidden secret";
    const secret = document.createElement("div");
    secret.className = "message-body text-stego-secret";
    secret.textContent = formatBidiText(hiddenSecret);
    item.append(label, secret);
  }

  // ATTACH HOOK: render verified image or audio attachment via DOM APIs only.
  if ((kind === "attach_image" || kind === "attach_audio") && attachment?.blob) {
    const { element: mediaEl } = createAttachmentMediaElement({
      kind,
      blob: attachment.blob,
      mime: attachment.mime,
      ts: attachment.ts,
      onRemove: () => item.remove(),
    });
    item.appendChild(mediaEl);
  }

  if (kind === "audio_stego" && audioBlob) {
    const mediaContainer = document.createElement("div");
    mediaContainer.className = "message-media";

    const audioEl = document.createElement("audio");
    audioEl.controls = true;
    const audioUrl = URL.createObjectURL(audioBlob);
    audioEl.src = audioUrl;

    const downloadLink = document.createElement("a");
    downloadLink.className = "btn btn--ghost btn--small download-link";
    downloadLink.href = audioUrl;
    downloadLink.download = `stego_${Date.now()}.wav`;
    downloadLink.textContent = "Download WAV";

    mediaContainer.append(audioEl, downloadLink);
    item.appendChild(mediaContainer);
  }
  // Route the message into the conversation with `peer` (the other person).
  conversations.add(peer, item, { incoming: !isSelf });
}
function identityKeyPairs(identity) {
  return {
    ecdh: { privateKey: identity.ecdhPrivateKey, publicKey: identity.ecdhPublicKey },
    ecdsa: { privateKey: identity.ecdsaPrivateKey, publicKey: identity.ecdsaPublicKey },
  };
}
async function fetchKeys(username) {
  const response = await fetch(`/api/users/${encodeURIComponent(username)}/keys`);
  if (!response.ok) {
    let code = "lookup_failed";
    if (response.status === 401) code = "session_expired";
    else if (response.status === 429) code = "lookup_limited";
    else if (response.status === 404) {
      const body = await response.json().catch(() => ({}));
      code = body.error === "user has no public keys" ? "keys_missing" : "user_missing";
    }
    const error = new Error("public keys unavailable");
    error.code = code;
    throw error;
  }
  const keys = await response.json();
  if (keys.username !== username) throw new Error("key directory username mismatch");
  return { ...keys, fingerprint: await fingerprintFromJwks(keys.ecdh_jwk, keys.ecdsa_jwk) };
}
async function publishIdentity(identity, reset = false) {
  const response = await fetch("/api/keys", {
    method: reset ? "PUT" : "POST",
    headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
    body: JSON.stringify({ ecdh_jwk: identity.ecdhJwk, ecdsa_jwk: identity.ecdsaJwk }),
  });
  // SECURITY: reconcile a competing POST only if the public identity matches.
  if (!response.ok && (response.status !== 409
    || (await fetchKeys(currentUsername)).fingerprint !== identity.fingerprint)) {
    throw new Error("Public key upload failed; reload to retry safely");
  }
}
function activateIdentity(identity) {
  localIdentity = identity;
  element("my-fingerprint").textContent = identity.fingerprint;
  hideAlert();
  if (!socket.connected) socket.connect();
  updateSendButton();
}
async function createAndUploadIdentity(reset = false) {
  localIdentity = null;
  socket.disconnect();
  updateSendButton();
  setStatus("Generating identity keys...");
  const { ecdh, ecdsa } = await generateIdentity();
  const identity = {
    username: currentUsername,
    ecdhPrivateKey: ecdh.privateKey, ecdhPublicKey: ecdh.publicKey,
    ecdsaPrivateKey: ecdsa.privateKey, ecdsaPublicKey: ecdsa.publicKey,
    ecdhJwk: await exportPublicJwk(ecdh.publicKey), ecdsaJwk: await exportPublicJwk(ecdsa.publicKey),
    fingerprint: await fingerprint(ecdh.publicKey, ecdsa.publicKey),
  };
  // SECURITY: commit private keys before publishing their public halves.
  await saveIdentity(identity);
  await publishIdentity(identity, reset);
  activateIdentity(identity);
}
function showIdentityWarning(title, message) {
  localIdentity = null;
  socket.disconnect();
  element("my-fingerprint").textContent = "KEYS MISSING";
  updateSendButton();
  showAlert(title, message, [{ label: "Reset keys", onClick: async () => {
    try { await createAndUploadIdentity(true); }
    catch {
      showAlert("Key setup incomplete", "Your saved keys have been retained. Reload to check the server and retry safely.", [
        { label: "Retry key setup", onClick: initIdentity },
      ]);
    }
  } }]);
}
async function initIdentity() {
  if (settingUpIdentity) return;
  settingUpIdentity = true;
  const initialize = async () => {
    const response = await fetch("/api/me");
    if (!response.ok) throw new Error("Sign in again to initialize your keys");
    const me = await response.json();
    if (me.username !== currentUsername) throw new Error("Your account changed; reload this page");
    const identity = await getIdentity(currentUsername);
    if (identity) {
      if (!me.has_keys) await publishIdentity(identity);
      else if ((await fetchKeys(currentUsername)).fingerprint !== identity.fingerprint) {
        showIdentityWarning("Identity Keys Changed", "This browser's keys differ from your published keys. Use the browser holding the current keys, or explicitly reset them. Resetting cannot recover older messages.");
        return;
      }
      activateIdentity(identity);
    } else if (!me.has_keys) await createAndUploadIdentity();
    else showIdentityWarning("Identity Keys Missing", "The private keys on this browser are missing. Old or queued messages encrypted to the lost keys cannot be recovered. Reset keys explicitly to receive new messages.");
  };
  try {
    // SECURITY: serialize first-time generation across tabs on this origin.
    if (navigator.locks) await navigator.locks.request(`identity:${currentUsername}`, initialize);
    else await initialize();
  } catch (error) {
    localIdentity = null;
    socket.disconnect();
    setStatus(error.message, "error");
    showAlert("Key setup incomplete", "Keys already saved on this browser are retained. Retry after checking your connection.", [
      { label: "Retry key setup", onClick: initIdentity },
    ]);
  } finally { settingUpIdentity = false; updateSendButton(); }
}
function showKeyChange(username, stored, live) {
  const change = { stored, live };
  changedContacts.set(username, change);
  updateSendButton();
  showAlert("SECURITY WARNING: Key Changed!",
    `Review ${username}'s key before continuing. Stored: ${stored.fingerprint}. Received: ${live.fingerprint}. Compare fingerprints through a separate trusted channel.`, [{
      label: "Trust new key", onClick: async () => {
        // SECURITY: an old warning cannot approve a newer replacement key.
        const latest = await fetchKeys(username);
        if (latest.fingerprint !== live.fingerprint) { showKeyChange(username, stored, latest); return; }
        await saveContact({ owner: currentUsername, username, ecdhJwk: live.ecdh_jwk,
          ecdsaJwk: live.ecdsa_jwk, fingerprint: live.fingerprint });
        // Concurrent receive/send checks may recreate this same warning. The
        // explicit click approves this fingerprint, regardless of warning object.
        if (changedContacts.get(username)?.live.fingerprint === live.fingerprint) {
          changedContacts.delete(username);
        }
        hideAlert();
        if (selectedRecipient() === username) await checkContactKeys(username);
        setStatus("New key trusted. Ask the sender to resend any rejected message.", "success");
        updateSendButton();
      },
    }]);
}
async function trustContact(username, live) {
  const stored = await getContact(username, currentUsername);
  if (stored && (stored.needsReview || stored.fingerprint !== live.fingerprint)) {
    showKeyChange(username, stored, live);
    return false;
  }
  if (!stored) await saveContact({ owner: currentUsername, username,
    ecdhJwk: live.ecdh_jwk, ecdsaJwk: live.ecdsa_jwk, fingerprint: live.fingerprint });
  return !changedContacts.has(username);
}
async function checkContactKeys(username) {
  const request = ++contactRequest;
  currentRecipientKeyData = null;
  checkingContact = true;
  updateSendButton();
  try {
    if (!/^[a-z0-9_]{3,32}$/.test(username)) return null;
    if (!phonebook.isAccepted(username)) {
      setStatus("Choose an approved phonebook contact. Send a request and wait for acceptance first.", "error");
      return null;
    }
    const live = await fetchKeys(username);
    // SECURITY: discard responses for obsolete selections before trusting them.
    if (request !== contactRequest || selectedRecipient() !== username) return null;
    if (!(await trustContact(username, live))) return null;
    if (request !== contactRequest || selectedRecipient() !== username) return null;
    currentRecipientKeyData = live;
    if (element("alert-title").textContent === "Contact keys unavailable") hideAlert();
    element("contact-fingerprint").textContent = live.fingerprint;
    element("contact-security-bar").classList.remove("is-hidden");
    return live;
  } catch (error) {
    if (request === contactRequest && selectedRecipient() === username) {
      // SECURITY: use fixed explanations, never reflect arbitrary error bodies.
      const messages = {
        keys_missing: "This contact has not set up their encryption keys. Ask them to sign in and open Chat, then retry here.",
        user_missing: "No account has that username. Check the exact recipient username.",
        session_expired: "Your session has expired. Sign in again to look up contact keys.",
        lookup_limited: "Too many public-key lookups. Wait a minute, then retry.",
      };
      const message = messages[error.code] || "Could not verify this contact's public keys. Check your connection and retry.";
      setStatus(message, "error");
      showAlert("Contact keys unavailable", message, [{
        label: "Retry contact lookup",
        onClick: async () => {
          if (await checkContactKeys(selectedRecipient())) hideAlert();
        },
      }]);
    }
    return null;
  } finally {
    if (request === contactRequest) checkingContact = false;
    updateSendButton();
  }
}
recipientInput.addEventListener("input", () => {
  clearTimeout(recipientTimer);
  ++contactRequest;
  checkingContact = false;
  currentRecipientKeyData = null;
  element("contact-security-bar").classList.add("is-hidden");
  updateSendButton();
  if (localIdentity) recipientTimer = setTimeout(() => checkContactKeys(selectedRecipient()), 300);
});
socket.on("connect", () => { setStatus("Connected to chat server", "success"); updateSendButton(); });
socket.on("disconnect", () => { setStatus("Disconnected from chat server", "error"); updateSendButton(); });
socket.on("connect_error", () => { setStatus("Connection failed. Check HTTPS and sign in again.", "error"); updateSendButton(); });
async function handleIncoming(payload) {
  if (!localIdentity) throw new Error("local identity unavailable");
  if (!Number.isSafeInteger(payload?.id) || payload.id <= 0) throw new Error("invalid delivery id");
  if (payload?.kind === "stego" && (typeof payload.img !== "string"
    || payload.img.length > 4 * Math.ceil(maxStegoBytes / 3))) throw new Error("image too large");
  if (payload?.kind === "audio_stego" && (typeof payload.audio !== "string"
    || payload.audio.length > 4 * Math.ceil(maxAudioBytes / 3))) throw new Error("audio too large");
  if (payload?.kind === "attach_image" && (typeof payload.ct !== "string"
    || payload.ct.length > 4 * Math.ceil((maxAttachImageBytes + 16) / 3))) throw new Error("attachment too large");
  if (payload?.kind === "attach_audio" && (typeof payload.ct !== "string"
    || payload.ct.length > 4 * Math.ceil((maxAttachAudioBytes + 16) / 3))) throw new Error("attachment too large");
  const env = assertMessageEnvelope(payload);
  if (env.recipient !== currentUsername) throw new Error("not for this user");
  if (!phonebook.isAccepted(env.sender)) await phonebook.refresh();
  if (!phonebook.isAccepted(env.sender)) throw new Error("contact not approved");
  // SECURITY: TOFU, signature, timestamp, replay, decrypt, render, record seen.
  const keys = await fetchKeys(env.sender);
  if (!(await trustContact(env.sender, keys))) throw new Error("sender key requires explicit trust");
  await verifyMessageSignature(env, await importPeerEcdsa(keys.ecdsa_jwk));
  assertTimestamp(env.ts);
  const hash = `${currentUsername}:${await signatureHash(env.sig)}`;
  if (await hasSeenSignature(hash)) {
    // SECURITY: an already rendered delivery can be acknowledged again after
    // a lost acknowledgment, without decrypting or rendering it twice.
    await acknowledge(payload.id);
    setStatus("Duplicate skipped: replayed message");
    return;
  }
  // SCAN HOOK: scan received carrier bytes after signature verification and before any decode or extraction.
  if (env.kind === "stego" || env.kind === "audio_stego") {
    let carrierScan;
    try {
      carrierScan = env.kind === "stego"
        ? scanPng(fromB64(env.img))
        : scanWav(fromB64(env.audio));
    } catch {
      // SECURITY: fail closed on any scanner error.
      carrierScan = { verdict: "blocked", codes: ["scan_error"] };
    }
    if (carrierScan.verdict !== "clean") {
      const error = new Error("unsafe file");
      error.code = "unsafe_file";
      throw error;
    }
  }
  let text = "", audioBlob = null, attachment = null;
  try {
    if (env.kind === "stego") {
      text = await decryptStego({ ownEcdhPrivateKey: localIdentity.ecdhPrivateKey, env });
    } else if (env.kind === "audio_stego") {
      const decrypted = await decryptAudioStego({ ownEcdhPrivateKey: localIdentity.ecdhPrivateKey, env });
      text = decrypted.plaintext;
      audioBlob = new Blob([decrypted.wavBytes], { type: "audio/wav" });
    } else if (env.kind === "attach_image" || env.kind === "attach_audio") {
      // ATTACH HOOK: decrypt raw attachment bytes in memory before receiver scan.
      const plainBytes = await decryptBytes({ ownEcdhPrivateKey: localIdentity.ecdhPrivateKey, env });
      attachment = { plainBytes, ts: env.ts };
    } else {
      text = await decryptText({ ownEcdhPrivateKey: localIdentity.ecdhPrivateKey, env });
    }
  } catch {
    // SECURITY: a verified signature does not imply our current key can decrypt
    // an older delivery. Retain the row; never reset keys or acknowledge it here.
    const error = new Error("decryption failed");
    error.code = "decryption_failed";
    throw error;
  }
  // ATTACH HOOK: validate decrypted attachment bytes BEFORE creating any Blob, URL, <img>, or <audio>.
  if (env.kind === "attach_image" || env.kind === "attach_audio") {
    const validated = validateReceivedAttachment(attachment.plainBytes, env.kind, {
      maxDim: scanMaxImageDim,
      maxPixels: scanMaxImagePixels,
    });
    attachment = { blob: validated.blob, mime: validated.mime, ts: env.ts };
  }
  // TEXT-STEGO HOOK: outer trust/signature/timestamp/replay/decrypt already passed.
  const hidden = env.kind === "text" ? await extractText({ text, outerEnv: env,
    ownEcdhPrivateKey: localIdentity.ecdhPrivateKey }) : null;
  // SCAN HOOK: scan decrypted text; ignore U+200C/U+200D only in the outer string of verified text stego.
  const outerScan = (env.kind === "attach_image" || env.kind === "attach_audio")
    ? { codes: [] }
    : hidden?.hidden
      ? scanText(text, { stegoCarriersExpected: true })
      : scanText(text, { stegoCarriersExpected: false });
  const secretScan = hidden?.hidden && hidden.secret !== null
    ? scanText(hidden.secret, { stegoCarriersExpected: false })
    : { codes: [] };
  const textWarnings = mergeScanCodes(outerScan.codes, secretScan.codes);
  appendMessage(env.sender, env.sender, hidden?.cover ?? text, false, env.kind, hidden?.secret ?? null, audioBlob, textWarnings, attachment);
  await markSignatureSeen(hash);
  rejectedDeliveries.get(payload.id)?.remove();
  rejectedDeliveries.delete(payload.id);
  await acknowledge(payload.id);
}
socket.on("message", (payload) => {
  // SECURITY: serialize deliveries so duplicates cannot race within this tab.
  incomingQueue = incomingQueue.then(async () => {
    try { await handleIncoming(payload); }
    catch (error) {
      const failure = deliveryFailure(error);
      setStatus(`Message rejected: ${failure.reason}`, "error");
      showRejectedDelivery(payload?.id, failure);
    }
  });
});
element("chat-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (sending) return;
  // SECURITY: image sends require a cover, preventing an accidental text send.
  if ((requiresCover && !selectedCover) || coverLoading || coverTooLarge || coverBlocked
    || (coverInput.files.length && !selectedCover)) {
    setStatus("Choose a valid cover image and keep usage at or below 50%.", "error");
    return;
  }
  // SCAN HOOK: require explicit confirmation for suspicious warnings before encrypting/sending.
  if (!scanConfirm.confirmed()) {
    setStatus("Confirm the security warning before sending.", "error");
    return;
  }
  const recipient = selectedRecipient();
  if (!phonebook.isAccepted(recipient)) {
    setStatus("Choose an approved phonebook contact. Send a request and wait for acceptance first.", "error");
    return;
  }
  const text = messageInput.value;
  const cover = selectedCover, attachment = coverRequest;
  if (!/^[a-z0-9_]{3,32}$/.test(recipient) || !text.trim() || text.length > 2000) {
    setStatus("Enter a valid recipient and a message of 1–2000 characters.", "error");
    return;
  }
  if (!localIdentity || !socket.connected) {
    setStatus("Wait for identity setup and a connection before sending.", "error");
    return;
  }
  sending = true;
  updateSendButton();
  try {
    // TEXT-STEGO HOOK: snapshot both inputs before asynchronous contact lookup.
    const hiddenDraft = textStego?.capture();
    clearTimeout(recipientTimer);
    // SECURITY: recheck the contact on each send to catch resets without typing.
    const keys = await checkContactKeys(recipient);
    if (!keys || selectedRecipient() !== recipient || changedContacts.has(recipient)) return;
    const identity = localIdentity;
    setStatus("Encrypting...");
    let coverHash;
    if (cover) {
      coverHash = await sha256Hex(await cover.arrayBuffer());
      if (usedCovers.has(coverHash)) {
        element("cover-warning").textContent = "This cover was already used. Choose a fresh image.";
        return;
      }
    }
    const params = { ownIdentity: identityKeyPairs(identity), recipientEcdhJwk: keys.ecdh_jwk,
      sender: currentUsername, recipient, text };
    const result = cover ? await encryptStego({ ...params, coverBlob: cover, maxStegoBytes }) : null;
    // SCAN HOOK: self-test the generated stego PNG before emitting over the socket.
    if (result) {
      let outScan;
      try { outScan = scanPng(fromB64(result.envelope.img)); }
      catch { outScan = { verdict: "blocked", codes: ["png_truncated"] }; }
      if (outScan.verdict !== "clean") {
        // SECURITY: fail closed if generated stego PNG fails carrier validation.
        setStatus(`Generated PNG failed safety check (${outScan.codes.join(", ")}).`, "error");
        return;
      }
    }
    // TEXT-STEGO HOOK: inner encryption precedes the unchanged outer encryptText call.
    const hidden = textStego ? await textStego.prepare(params, hiddenDraft) : null;
    const envelope = result ? result.envelope : await encryptText(hidden ? { ...params, text: hidden.text } : params);
    if (hidden) assertEnvelopeSize(envelope, Number(chatPanel.dataset.maxTextBytes));
    if (selectedRecipient() !== recipient || localIdentity !== identity
      || currentRecipientKeyData !== keys || changedContacts.has(recipient)
      || !phonebook.isAccepted(recipient) || attachment !== coverRequest) return;
    // SECURITY: reserve a cover before emitting, including uncertain delivery.
    if (coverHash) usedCovers.add(coverHash);
    const ack = await new Promise((resolve, reject) => {
      socket.timeout(10000).emit("send_message", envelope, (error, response) => {
        if (error) reject(new Error("send timed out")); else resolve(response);
      });
    });
    if (!ack?.ok) {
      // Even a rejected envelope transmitted a carrier; keep it reserved.
      if (coverHash) element("cover-warning").textContent = "This cover was transmitted. Choose a fresh image for another attempt.";
      const reasons = new Set(["queue_full", "rate_limited", "recipient not found", "message too large", "image too large", "unauthorized", "contact not approved"]);
      setStatus(`Message not sent: ${reasons.has(ack?.error) ? ack.error : "server rejected the envelope"}`, "error");
      return;
    }
    const sentWarnings = scanText(text, { stegoCarriersExpected: false }).codes;
    appendMessage(recipient, currentUsername, text, true, envelope.kind, null, null, sentWarnings);
    if (cover && selectedCover === cover) removeCover();
    setStatus("Message sent", "success");
    if (messageInput.value === text) messageInput.value = "";
    // TEXT-STEGO HOOK: clear the secret and refresh capacity after acceptance.
    hidden?.clear();
    syncComposerScan({ resetText: true, resetCover: true });
    messageInput.focus();
  } catch (error) {
    // TEXT-STEGO HOOK: only module validation messages reach the sender.
    if (textStego && /^(Enter a non-empty|Secret is too large|This cover contains|Hidden message exceeds)/.test(error.message)) {
      setStatus(error.message, "error");
      return;
    }
    setStatus(error.message === "image too large"
      ? `Stego PNG exceeds the ${(maxStegoBytes / 1048576).toFixed(2)} MiB image limit. Choose a smaller cover.`
      : "Could not confirm sending. Check the image and connection before retrying.", "error");
  }
  finally { sending = false; updateSendButton(); }
});
// ATTACH HOOK: encrypt and emit a cleaned image or audio attachment independently of the text field.
async function sendAttachment(staged) {
  if (sending) return false;
  const kind = staged?.kind === "attach_audio" ? "attach_audio" : "attach_image";
  const label = kind === "attach_audio" ? "Audio" : "Image";
  const recipient = selectedRecipient();
  if (!/^[a-z0-9_]{3,32}$/.test(recipient) || !phonebook.isAccepted(recipient)) {
    setStatus("Choose an approved phonebook contact before sending.", "error");
    return false;
  }
  if (!localIdentity || !socket.connected) {
    setStatus("Wait for identity setup and a connection before sending.", "error");
    return false;
  }
  sending = true;
  updateSendButton();
  try {
    clearTimeout(recipientTimer);
    const keys = await checkContactKeys(recipient);
    if (!keys || selectedRecipient() !== recipient || changedContacts.has(recipient)) return false;
    const identity = localIdentity;
    setStatus(`Encrypting ${label.toLowerCase()}...`);
    const envelope = await encryptPayload({
      ownIdentity: identityKeyPairs(identity),
      recipientEcdhJwk: keys.ecdh_jwk,
      sender: currentUsername,
      recipient,
      kind,
      bytes: staged.bytes,
    });
    if (selectedRecipient() !== recipient || localIdentity !== identity
      || currentRecipientKeyData !== keys || changedContacts.has(recipient)
      || !phonebook.isAccepted(recipient)) return false;
    const ack = await new Promise((resolve, reject) => {
      socket.timeout(10000).emit("send_message", envelope, (error, response) => {
        if (error) reject(new Error("send timed out")); else resolve(response);
      });
    });
    if (!ack?.ok) {
      const reasons = new Set(["queue_full", "rate_limited", "recipient not found", "attachment too large", "unauthorized", "contact not approved"]);
      setStatus(`${label} not sent: ${reasons.has(ack?.error) ? ack.error : "server rejected the envelope"}`, "error");
      return false;
    }
    appendMessage(recipient, currentUsername, "", true, kind, null, null, [], {
      blob: new Blob([staged.bytes], { type: staged.mime }),
      mime: staged.mime,
      ts: envelope.ts,
    });
    setStatus(`${label} sent`, "success");
    return true;
  } catch {
    setStatus(`Could not confirm sending ${label.toLowerCase()}. Check your connection before retrying.`, "error");
    return false;
  } finally {
    sending = false;
    updateSendButton();
  }
}

attachmentComposer = !requiresCover ? createAttachmentComposer({
  chatPanel,
  onSendAttachment: sendAttachment,
  onStateChange: () => updateSendButton(),
  setStatus,
}) : null;

// Browser console acceptance check: console.table(await e2ee.selfTest()).
window.e2ee = { socket, selfTest: async (options = {}) => {
  const identity = localIdentity || (await getIdentity(currentUsername));
  return selfTest({ identity: identity ? identityKeyPairs(identity) : undefined, ...options });
} };
updateSendButton();
// TEXT-STEGO HOOK: initialize the live counter after client state exists.
textStego?.update();
void phonebook.refresh();
initIdentity();
