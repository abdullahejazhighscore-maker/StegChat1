/** Encrypted text and PNG chat: browser-only keys and explicit contact trust. */
import {
  generateIdentity, exportPublicJwk, fingerprint, fingerprintFromJwks,
  encryptText, encryptPayload, encryptStego, encryptAudioStego, assertMessageEnvelope, verifyMessageSignature, assertTimestamp,
  signatureHash, decryptText, decryptBytes, decryptStego, decryptAudioStego, importPeerEcdsa, selfTest, sha256Hex, fromB64,
} from "./crypto.js";
// ATTACH HOOK: image & audio attachment sender/receiver pipelines and DOM helpers.
import {
  createAttachmentComposer, validateReceivedAttachment, createAttachmentMediaElement, trackObjectUrl, revokeTrackedUrl,
  prepareRecordedAudio, revokeAllAttachmentUrls,
} from "./attachments.js";
import { startRecording, formatDuration, RecorderError, cancelAllRecordings } from "./recorder.js";
import { createStegoDialog } from "./stego_dialog.js";
import { loadImage, usage } from "./stego.js";
import {
  getIdentity, saveIdentity, getContact, saveContact, hasSeenSignature, markSignatureSeen,
  POST_VIEW_TTL_MS, saveCachedMessage, markCachedMessageViewed, loadCachedMessages,
  purgeExpiredCachedMessages, clearCachedThread, deleteCachedMessage,
} from "./keystore.js";
import { createPhonebook } from "./phonebook.js";
import { createConversations } from "./conversations.js";
// TEXT-STEGO HOOK: optional composer and post-decryption extraction.
import { createTextStegoComposer } from "./text_stego_chat.js";
import { extractText, assertEnvelopeSize, embedText } from "./text_stego.js";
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
// In-chat Stego popup and live voice-note recorder (split chat only).
let stegoDialog = null;
let voiceRecorder = null;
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
const isSplitChat = chatPanel.dataset.splitChat === "true";
const messagesList = element("messages-list");
const splitChatShell = element("split-chat-shell");
const clearChatBtn = element("clear-chat-btn");
const mobileBackBtn = element("mobile-back-contacts");
const selectedRecipient = () => (isSplitChat ? activePeer : recipientInput.value.trim().toLowerCase());
// Each contact gets a separate message area; only the selected contact's thread is visible.
const conversations = !isSplitChat ? createConversations({
  list: messagesList, recipientInput, selectedRecipient,
}) : null;
// SECURITY: stay offline until private identity initialization has completed.
const socket = io({ transports: ["websocket"], autoConnect: false });
const changedContacts = new Map();
const threads = new Map();
const liveMessages = [];
const unreadCounts = new Map();
const rejectedByPeer = new Map();
let activePeer = "";
let cacheRestored = false;
let localIdentity = null;

function bytesToB64(bytes) {
  if (!(bytes instanceof Uint8Array)) return "";
  let binary = "";
  const chunkSize = 32768;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function formatCountdown(expiresAt, isStego) {
  if (expiresAt === null || expiresAt === undefined) {
    return isStego ? "Timer starts on reveal" : "Unviewed";
  }
  const rem = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
  if (rem >= 60) {
    const mins = Math.floor(rem / 60);
    const secs = String(rem % 60).padStart(2, "0");
    return `Disappears in ${mins}m ${secs}s`;
  }
  return `Disappears in ${rem}s`;
}

function stampRecordViewed(record) {
  if (!record || record.viewedAt !== null) return;
  const now = Date.now();
  record.viewedAt = now;
  record.expiresAt = now + POST_VIEW_TTL_MS;
  if (record.timerEl) {
    record.timerEl.textContent = formatCountdown(record.expiresAt, record.isStego);
  }
  if (record.recordKey) {
    void markCachedMessageViewed(currentUsername, record.recordKey, now, record.expiresAt).catch(() => {});
  }
}

function markActiveThreadViewed() {
  if (!isSplitChat || !activePeer || document.visibilityState !== "visible") return;
  for (const record of threads.get(activePeer) || []) {
    if (!record.isSelf && !record.isStego && record.viewedAt === null) {
      stampRecordViewed(record);
    }
  }
}

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") markActiveThreadViewed();
});

async function cacheMessageRecord({
  peer, sender, text, isSelf, kind, hiddenSecret, scanWarnings, secretScanWarnings,
  carrierBytes, mediaBytes = null, ts, viewedAt, expiresAt,
}) {
  // Every kind, including image/voice attachments, is cached for its 5-minute
  // post-view timer. Media bytes are encrypted with the rest of the payload under
  // the non-extractable per-account AES-256-GCM key (no plaintext in storage).
  try {
    const saved = await saveCachedMessage(currentUsername, peer, {
      sender,
      text,
      isSelf,
      kind,
      hiddenSecret,
      scanWarnings,
      secretScanWarnings,
      ts,
      carrierB64: carrierBytes ? bytesToB64(carrierBytes) : null,
      mediaB64: mediaBytes ? bytesToB64(mediaBytes) : null,
    }, {
      createdAt: ts || Date.now(),
      viewedAt,
      expiresAt,
    });
    return saved?.recordKey || null;
  } catch {
    return null;
  }
}

function sweepExpiredMessages() {
  const now = Date.now();
  let activeChanged = false;
  for (let i = liveMessages.length - 1; i >= 0; i--) {
    const record = liveMessages[i];
    if (record.expiresAt !== null && record.expiresAt <= now) {
      for (const revoke of record.revokers) revoke();
      record.element.remove();
      liveMessages.splice(i, 1);
      if (isSplitChat && record.peerKey) {
        const list = threads.get(record.peerKey);
        if (list) {
          const idx = list.indexOf(record);
          if (idx !== -1) list.splice(idx, 1);
        }
        if (record.peerKey === activePeer) activeChanged = true;
        syncPreview(record.peerKey);
      }
    } else if (record.timerEl) {
      record.timerEl.textContent = formatCountdown(record.expiresAt, record.isStego);
    }
  }
  if (activeChanged) renderActiveThread();
  if (localIdentity) {
    void purgeExpiredCachedMessages(currentUsername).catch(() => {});
  }
}
setInterval(sweepExpiredMessages, 5000);
let currentRecipientKeyData = null;
let contactRequest = 0;
let checkingContact = false;
let sending = false;
let settingUpIdentity = false;
let recipientTimer;
let incomingQueue = Promise.resolve();
const rejectedDeliveries = new Map();

function createEmptyStateNode() {
  const empty = document.createElement("div");
  empty.className = "messages-empty";
  const title = document.createElement("h2");
  title.textContent = activePeer ? `No messages with ${activePeer} yet` : "Select a chat";
  const detail = document.createElement("p");
  detail.textContent = activePeer
    ? "Send a message or attachment below. Everything is end-to-end encrypted."
    : "Pick a contact on the left, or use New contact to add someone.";
  if (!activePeer && chatPanel?.dataset.logoSrc) {
    const logo = document.createElement("img");
    logo.className = "messages-empty-logo";
    logo.src = chatPanel.dataset.logoSrc;
    logo.alt = "StegChat";
    logo.width = 616;
    logo.height = 126;
    empty.append(logo);
  }
  empty.append(title, detail);
  return empty;
}

function syncPeerBadge(peer) {
  if (!isSplitChat || !peer || peer === "_general") return;
  phonebook.setBadge(peer, {
    unread: unreadCounts.get(peer) || 0,
    rejected: rejectedByPeer.get(peer)?.size || 0,
  });
}

const clockTime = (ts) => new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

/** Refresh the last-message line in the chat list. Stego contents are never previewed. */
function syncPreview(peer) {
  if (!isSplitChat || !peer || peer === "_general") return;
  const last = (threads.get(peer) || []).at(-1);
  phonebook.setPreview(peer, last?.preview || "", last ? clockTime(last.ts) : "");
}

function renderActiveThread() {
  if (!isSplitChat || !messagesList) return;
  const nodes = [];
  if (activePeer) {
    for (const record of threads.get(activePeer) || []) nodes.push(record.element);
    for (const notice of rejectedByPeer.get(activePeer)?.values() || []) nodes.push(notice);
  }
  for (const notice of rejectedByPeer.get("_general")?.values() || []) nodes.push(notice);

  if (nodes.length === 0) {
    messagesList.replaceChildren(createEmptyStateNode());
  } else {
    messagesList.replaceChildren(...nodes);
    messagesList.scrollTop = messagesList.scrollHeight;
  }
  if (clearChatBtn) {
    clearChatBtn.disabled = !activePeer || !(threads.get(activePeer)?.length);
  }
}

function selectPeer(peer) {
  const normalized = (peer || "").trim().toLowerCase();
  if (normalized !== activePeer) {
    cancelVoiceRecording();
    stegoDialog?.close();
  }
  activePeer = normalized;
  recipientInput.value = normalized;
  if (normalized) unreadCounts.set(normalized, 0);
  phonebook.setActive(normalized);
  syncPeerBadge(normalized);

  const peerTitle = element("active-peer-name");
  if (peerTitle) peerTitle.textContent = normalized || "Select a contact";
  const peerAvatar = element("active-peer-avatar");
  if (peerAvatar) peerAvatar.textContent = normalized.slice(0, 1).toUpperCase();
  if (splitChatShell) splitChatShell.dataset.mobileView = normalized ? "chat" : "contacts";

  clearTimeout(recipientTimer);
  ++contactRequest;
  checkingContact = false;
  currentRecipientKeyData = null;
  element("contact-security-bar").classList.add("is-hidden");
  safetyPopovers.closeContactPopover();
  renderActiveThread();
  markActiveThreadViewed();
  updateSendButton();

  if (normalized && localIdentity && phonebook.isAccepted(normalized)) {
    void checkContactKeys(normalized);
  }
}

if (isSplitChat && clearChatBtn) {
  clearChatBtn.addEventListener("click", () => {
    if (!activePeer) return;
    const records = threads.get(activePeer) || [];
    for (const record of records) {
      for (const revoke of record.revokers) revoke();
      const liveIdx = liveMessages.indexOf(record);
      if (liveIdx !== -1) liveMessages.splice(liveIdx, 1);
    }
    threads.delete(activePeer);
    syncPreview(activePeer);
    void clearCachedThread(currentUsername, activePeer).catch(() => {});
    renderActiveThread();
    setStatus(`Cleared local chat view with ${activePeer}.`);
  });
}

if (isSplitChat && mobileBackBtn && splitChatShell) {
  mobileBackBtn.addEventListener("click", () => {
    splitChatShell.dataset.mobileView = "contacts";
  });
}

const phonebook = createPhonebook({
  socket,
  onSelectContact: isSplitChat ? selectPeer : null,
  onChange: () => {
    clearTimeout(recipientTimer);
    if (!phonebook.isAccepted(selectedRecipient())) {
      ++contactRequest;
      currentRecipientKeyData = null;
      element("contact-security-bar").classList.add("is-hidden");
      safetyPopovers.closeContactPopover();
      if (isSplitChat && activePeer) {
        setStatus(`${activePeer} is no longer an approved contact. Messaging is disabled.`, "error");
      }
    } else if (localIdentity) {
      recipientTimer = setTimeout(() => checkContactKeys(selectedRecipient()), 300);
    }
    updateSendButton();
  },
});

function initSafetyPopovers() {
  const pairs = [
    ["my-fingerprint-box", "my-key-pill", "my-key-popover"],
    ["contact-security-bar", "contact-key-pill", "contact-key-popover"],
  ].map(([wrapId, btnId, popId]) => ({
    wrap: element(wrapId),
    button: element(btnId),
    popover: element(popId),
  })).filter((p) => p.wrap && p.button && p.popover);

  const setOpen = (pair, open) => {
    pair.popover.hidden = !open;
    pair.popover.classList.toggle("is-hidden", !open);
    pair.button.setAttribute("aria-expanded", String(open));
  };

  for (const pair of pairs) {
    pair.button.addEventListener("click", (event) => {
      event.stopPropagation();
      const willOpen = pair.popover.hidden;
      for (const other of pairs) {
        if (other !== pair) setOpen(other, false);
      }
      setOpen(pair, willOpen);
    });
  }

  document.addEventListener("click", (event) => {
    for (const pair of pairs) {
      if (!pair.popover.hidden && !pair.wrap.contains(event.target)) {
        setOpen(pair, false);
      }
    }
  });

  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    for (const pair of pairs) {
      if (!pair.popover.hidden) setOpen(pair, false);
    }
  });

  const wireCopy = (btnId, sourceId) => {
    const btn = element(btnId);
    const source = element(sourceId);
    if (!btn || !source) return;
    let resetTimer = null;
    btn.addEventListener("click", async () => {
      const value = source.textContent.trim();
      if (!value || value === "Loading..." || value === "KEYS MISSING") {
        setStatus("Safety number is not available yet.", "error");
        return;
      }
      try {
        if (!navigator.clipboard?.writeText) throw new Error("clipboard unavailable");
        await navigator.clipboard.writeText(value);
        btn.textContent = "Copied";
        clearTimeout(resetTimer);
        resetTimer = setTimeout(() => { btn.textContent = "Copy"; }, 1500);
        setStatus("Safety number copied.", "success");
      } catch {
        setStatus("Could not copy automatically. Select and copy the safety number above.", "error");
      }
    });
  };
  wireCopy("copy-my-fingerprint", "my-fingerprint");
  wireCopy("copy-contact-fingerprint", "contact-fingerprint");

  return {
    closeContactPopover: () => {
      const contactPair = pairs.find((p) => p.wrap.id === "contact-security-bar");
      if (contactPair) setOpen(contactPair, false);
    },
  };
}
const safetyPopovers = initSafetyPopovers();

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

function clearRejectedNotice(id) {
  rejectedDeliveries.get(id)?.remove();
  rejectedDeliveries.delete(id);
  for (const [peerKey, map] of rejectedByPeer.entries()) {
    if (map.delete(id)) {
      if (map.size === 0) rejectedByPeer.delete(peerKey);
      syncPeerBadge(peerKey);
    }
  }
}

function showRejectedDelivery(id, failure, sender = "") {
  if (!Number.isSafeInteger(id) || id <= 0) return;
  const peerKey = typeof sender === "string" && /^[a-z0-9_]{3,32}$/.test(sender.trim().toLowerCase())
    ? sender.trim().toLowerCase()
    : "_general";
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
      clearRejectedNotice(id);
      if (isSplitChat) renderActiveThread();
    } else {
      button.disabled = false;
      setStatus("Could not confirm dismissal. Reconnect to check pending messages.", "error");
    }
  });
  notice.append(title, detail, label, button);
  rejectedDeliveries.set(id, notice);
  if (isSplitChat) {
    if (!rejectedByPeer.has(peerKey)) rejectedByPeer.set(peerKey, new Map());
    rejectedByPeer.get(peerKey).set(id, notice);
    if (peerKey === activePeer || peerKey === "_general") renderActiveThread();
    else syncPeerBadge(peerKey);
  } else {
    element("messages-list").appendChild(notice);
  }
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
  // Stego opens only for a selected, approved contact with a trusted key (no
  // unresolved TOFU warning) and a live connection.
  const stegoBtn = element("stego-open-btn");
  if (stegoBtn) stegoBtn.disabled = !ready;
  const recordBtn = element("voice-record-btn");
  if (recordBtn) recordBtn.disabled = !voiceRecorder && (!activePeer || !phonebook?.isAccepted(activePeer));
  // Close the popup only for real reasons (not transient key re-checks or
  // reconnects): different chat, contact removed, key-change warning, keys lost.
  if (stegoDialog?.isOpen() && !sending) {
    const peer = stegoDialog.peer();
    if (peer !== selectedRecipient() || !phonebook.isAccepted(peer) || changedContacts.has(peer) || !localIdentity) {
      stegoDialog.close();
      setStatus("Stego popup closed: the conversation changed or needs your attention.", "error");
    }
  }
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
function createStegoRevealBlock({
  plaintext,
  metaText = null,
  labelText = null,
  warnings = [],
  buttonLabel = "Extract & Reveal Message",
  hideLabel = "Hide Message",
  buttonClass = "btn btn--primary btn--small stego-reveal-btn",
  secretClass = "message-body stego-secret-text",
  onFirstReveal = null,
}) {
  const box = document.createElement("div");
  box.className = "stego-secret-box is-hidden";
  box.hidden = true;

  if (labelText) {
    const label = document.createElement("strong");
    label.className = "stego-secret-label";
    label.textContent = labelText;
    box.appendChild(label);
  }
  if (metaText) {
    const meta = document.createElement("div");
    meta.className = "stego-secret-meta";
    meta.textContent = metaText;
    box.appendChild(meta);
  }
  if (warnings.length > 0) {
    box.appendChild(createScanBanner(warnings));
  }
  const secretEl = document.createElement("div");
  secretEl.className = secretClass;
  // SECURITY: user-supplied text is never parsed as markup and bidi controls are made visible.
  secretEl.textContent = formatBidiText(plaintext);
  box.appendChild(secretEl);

  let hasRevealed = false;
  const button = document.createElement("button");
  button.type = "button";
  button.className = buttonClass;
  button.setAttribute("aria-expanded", "false");
  button.textContent = buttonLabel;
  button.addEventListener("click", () => {
    const reveal = box.hidden;
    box.hidden = !reveal;
    box.classList.toggle("is-hidden", !reveal);
    button.setAttribute("aria-expanded", String(reveal));
    button.textContent = reveal ? hideLabel : buttonLabel;
    if (reveal && !hasRevealed) {
      hasRevealed = true;
      if (typeof onFirstReveal === "function") onFirstReveal();
    }
  });

  const warningBadge = warnings.length > 0 ? document.createElement("span") : null;
  if (warningBadge) {
    warningBadge.className = "stego-warning-badge";
    warningBadge.textContent = "Safety notice";
  }

  return { button, warningBadge, box };
}

function appendMessage(
  peer, sender, text, isSelf = false, kind = "text", hiddenSecret = null, audioBlob = null, scanWarnings = [], attachment = null,
  { stegoBlob = null, ts = null, secretScanWarnings = [], recordKey = null, viewedAt = null, expiresAt = null, countUnread = true } = {},
) {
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
    label.className = "muted message-carrier-badge";
    label.textContent = "Hidden in PNG";
    header.appendChild(label);
  } else if (kind === "audio_stego") {
    const label = document.createElement("span");
    label.className = "muted message-carrier-badge";
    label.textContent = "Hidden in Audio WAV";
    header.appendChild(label);
  } else if (kind === "attach_image") {
    const label = document.createElement("span");
    label.className = "muted message-carrier-badge";
    label.textContent = "Image attachment";
    header.appendChild(label);
  } else if (kind === "attach_audio") {
    const label = document.createElement("span");
    label.className = "muted message-carrier-badge";
    label.textContent = "Audio attachment";
    header.appendChild(label);
  }
  const isStego = kind === "stego" || kind === "audio_stego" || hiddenSecret !== null;
  const timerEl = document.createElement("span");
  timerEl.className = "message-timer";
  timerEl.textContent = formatCountdown(expiresAt, isStego);
  header.appendChild(timerEl);
  item.appendChild(header);

  const safeTs = Number.isSafeInteger(ts) && ts > 0 ? ts : Date.now();
  const timeEl = document.createElement("time");
  timeEl.className = "message-time";
  timeEl.textContent = clockTime(safeTs);
  header.appendChild(timeEl);
  const preview = (isSelf ? "You: " : "") + ({
    stego: "Image with hidden message", audio_stego: "Audio with hidden message",
    attach_image: "Photo", attach_audio: "Audio",
  }[kind] || formatBidiText(text || ""));
  const revokers = [];
  const peerKey = (peer || "").trim().toLowerCase();
  let messageRecord = null;

  if (kind === "stego" && stegoBlob) {
    const mediaContainer = document.createElement("div");
    mediaContainer.className = "message-media";

    const pngUrl = trackObjectUrl(stegoBlob);
    revokers.push(() => revokeTrackedUrl(pngUrl));
    const imgEl = document.createElement("img");
    imgEl.className = "message-image";
    imgEl.alt = "Stego cover PNG";
    imgEl.src = pngUrl;

    const actions = document.createElement("div");
    actions.className = "message-media-actions";

    const downloadLink = document.createElement("a");
    downloadLink.className = "btn btn--ghost btn--small download-link";
    downloadLink.href = pngUrl;
    downloadLink.download = `stego-${safeTs}.png`;
    downloadLink.textContent = "Download PNG";

    const reveal = createStegoRevealBlock({
      plaintext: text,
      metaText: "Verified ECDSA signature · Decrypted from PNG RGB LSBs",
      warnings: scanWarnings,
      onFirstReveal: () => { if (messageRecord && !isSelf) stampRecordViewed(messageRecord); },
    });
    actions.append(downloadLink, reveal.button);
    if (reveal.warningBadge) actions.appendChild(reveal.warningBadge);

    mediaContainer.append(imgEl, actions, reveal.box);
    item.appendChild(mediaContainer);
  } else if (kind === "audio_stego" && audioBlob) {
    const mediaContainer = document.createElement("div");
    mediaContainer.className = "message-media";

    const audioEl = document.createElement("audio");
    audioEl.className = "message-audio";
    audioEl.controls = true;
    // SECURITY: never autoplay received audio carriers.
    audioEl.autoplay = false;
    audioEl.preload = "metadata";
    const audioUrl = trackObjectUrl(audioBlob);
    revokers.push(() => revokeTrackedUrl(audioUrl));
    audioEl.src = audioUrl;

    const actions = document.createElement("div");
    actions.className = "message-media-actions";

    const downloadLink = document.createElement("a");
    downloadLink.className = "btn btn--ghost btn--small download-link";
    downloadLink.href = audioUrl;
    downloadLink.download = `stego-${safeTs}.wav`;
    downloadLink.textContent = "Download WAV";

    const reveal = createStegoRevealBlock({
      plaintext: text,
      metaText: "Verified ECDSA signature · Decrypted from 16-bit WAV LSBs",
      warnings: scanWarnings,
      onFirstReveal: () => { if (messageRecord && !isSelf) stampRecordViewed(messageRecord); },
    });
    actions.append(downloadLink, reveal.button);
    if (reveal.warningBadge) actions.appendChild(reveal.warningBadge);

    mediaContainer.append(audioEl, actions, reveal.box);
    item.appendChild(mediaContainer);
  } else {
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
      const reveal = createStegoRevealBlock({
        plaintext: hiddenSecret,
        labelText: "Hidden secret",
        warnings: secretScanWarnings,
        buttonLabel: "Stego carrier detected · Reveal hidden message",
        hideLabel: "Hide hidden message",
        buttonClass: "stego-pill-btn",
        secretClass: "message-body text-stego-secret stego-secret-text",
        onFirstReveal: () => { if (messageRecord && !isSelf) stampRecordViewed(messageRecord); },
      });
      const controls = document.createElement("div");
      controls.className = "stego-text-controls";
      controls.appendChild(reveal.button);
      if (reveal.warningBadge) controls.appendChild(reveal.warningBadge);
      item.append(controls, reveal.box);
    }

    // ATTACH HOOK: render verified image or audio attachment via DOM APIs only.
    if ((kind === "attach_image" || kind === "attach_audio") && attachment?.blob) {
      const { element: mediaEl, revoke } = createAttachmentMediaElement({
        kind,
        blob: attachment.blob,
        mime: attachment.mime,
        ts: attachment.ts,
        onRemove: () => {
          item.remove();
          if (messageRecord) {
            const liveIdx = liveMessages.indexOf(messageRecord);
            if (liveIdx !== -1) liveMessages.splice(liveIdx, 1);
            if (messageRecord.recordKey) {
              void deleteCachedMessage(currentUsername, messageRecord.recordKey).catch(() => {});
            }
          }
          if (isSplitChat && messageRecord) {
            const list = threads.get(peerKey);
            if (list) {
              const idx = list.indexOf(messageRecord);
              if (idx !== -1) list.splice(idx, 1);
            }
            syncPreview(peerKey);
            if (peerKey === activePeer) renderActiveThread();
          }
        },
      });
      revokers.push(revoke);
      item.appendChild(mediaEl);
    }
  }
  messageRecord = {
    element: item,
    revokers,
    peerKey,
    preview,
    ts: safeTs,
    recordKey,
    kind,
    isStego,
    isSelf,
    viewedAt,
    expiresAt,
    timerEl,
  };
  liveMessages.push(messageRecord);
  // Route the message into the conversation with `peer` (the other person).
  if (isSplitChat) {
    if (!threads.has(peerKey)) threads.set(peerKey, []);
    threads.get(peerKey).push(messageRecord);
    syncPreview(peerKey);
    if (peerKey === activePeer) {
      renderActiveThread();
    } else if (!isSelf && countUnread) {
      unreadCounts.set(peerKey, (unreadCounts.get(peerKey) || 0) + 1);
      syncPeerBadge(peerKey);
    }
  } else {
    conversations.add(peer, item, { incoming: !isSelf });
  }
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
async function restoreCachedThreads() {
  if (!isSplitChat || cacheRestored) return;
  cacheRestored = true;
  try {
    const entries = await loadCachedMessages(currentUsername);
    for (const entry of entries) {
      const p = entry.payload || {};
      const stegoBlob = p.kind === "stego" && p.carrierB64
        ? new Blob([fromB64(p.carrierB64)], { type: "image/png" })
        : null;
      const audioBlob = p.kind === "audio_stego" && p.carrierB64
        ? new Blob([fromB64(p.carrierB64)], { type: "audio/wav" })
        : null;
      let attachment = null;
      if (p.kind === "attach_image" || p.kind === "attach_audio") {
        if (!p.mediaB64) continue;
        try {
          // SECURITY: re-validate cached bytes exactly like a fresh delivery
          // before any Blob/object URL is created.
          const validated = validateReceivedAttachment(fromB64(p.mediaB64), p.kind, {
            maxDim: scanMaxImageDim, maxPixels: scanMaxImagePixels,
          });
          attachment = { blob: validated.blob, mime: validated.mime, ts: p.ts || entry.createdAt };
        } catch {
          void deleteCachedMessage(currentUsername, entry.recordKey).catch(() => {});
          continue;
        }
      }
      appendMessage(
        entry.peer,
        p.sender || entry.peer,
        p.text || "",
        Boolean(p.isSelf),
        p.kind || "text",
        p.hiddenSecret ?? null,
        audioBlob,
        p.scanWarnings || [],
        attachment,
        {
          stegoBlob,
          ts: p.ts || entry.createdAt,
          secretScanWarnings: p.secretScanWarnings || [],
          recordKey: entry.recordKey,
          viewedAt: entry.viewedAt,
          expiresAt: entry.expiresAt,
          countUnread: !p.isSelf && entry.viewedAt === null,
        },
      );
    }
  } catch { /* Ignore cache restore failures; live session remains functional. */ }
}

async function activateIdentity(identity) {
  localIdentity = identity;
  element("my-fingerprint").textContent = identity.fingerprint;
  const pillLabel = element("my-key-pill-label");
  if (pillLabel) pillLabel.textContent = "Identity key · Verified";
  hideAlert();
  await restoreCachedThreads();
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
  await activateIdentity(identity);
}
function showIdentityWarning(title, message) {
  localIdentity = null;
  socket.disconnect();
  element("my-fingerprint").textContent = "KEYS MISSING";
  const pillLabel = element("my-key-pill-label");
  if (pillLabel) pillLabel.textContent = "Identity key · Missing";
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
      await activateIdentity(identity);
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
  safetyPopovers.closeContactPopover();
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
    rememberHandled(payload.id);
    await acknowledge(payload.id);
    setStatus("Duplicate skipped: replayed message");
    return;
  }
  // SCAN HOOK: scan received carrier bytes after signature verification and before any decode or extraction.
  let verifiedPngBytes = null;
  if (env.kind === "stego" || env.kind === "audio_stego") {
    let carrierScan;
    let pngBytes = null;
    try {
      if (env.kind === "stego") {
        pngBytes = fromB64(env.img);
        carrierScan = scanPng(pngBytes);
      } else {
        carrierScan = scanWav(fromB64(env.audio));
      }
    } catch {
      // SECURITY: fail closed on any scanner error.
      carrierScan = { verdict: "blocked", codes: ["scan_error"] };
    }
    if (carrierScan.verdict !== "clean") {
      const error = new Error("unsafe file");
      error.code = "unsafe_file";
      throw error;
    }
    if (env.kind === "stego") verifiedPngBytes = pngBytes;
  }
  let text = "", audioBlob = null, audioBytes = null, stegoBlob = null, attachment = null;
  try {
    if (env.kind === "stego") {
      text = await decryptStego({ ownEcdhPrivateKey: localIdentity.ecdhPrivateKey, env });
      stegoBlob = new Blob([verifiedPngBytes], { type: "image/png" });
    } else if (env.kind === "audio_stego") {
      const decrypted = await decryptAudioStego({ ownEcdhPrivateKey: localIdentity.ecdhPrivateKey, env });
      text = decrypted.plaintext;
      audioBytes = decrypted.wavBytes;
      audioBlob = new Blob([audioBytes], { type: "audio/wav" });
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
    attachment = { blob: validated.blob, mime: validated.mime, ts: env.ts, plainBytes: attachment.plainBytes };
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
  const isStego = env.kind === "stego" || env.kind === "audio_stego" || Boolean(hidden?.hidden);
  const viewedNow = !isStego && isSplitChat && env.sender === activePeer && document.visibilityState === "visible";
  const viewedAt = viewedNow ? Date.now() : null;
  const expiresAt = viewedNow ? viewedAt + POST_VIEW_TTL_MS : null;
  const carrierBytes = env.kind === "stego"
    ? verifiedPngBytes
    : env.kind === "audio_stego"
      ? audioBytes
      : null;
  const recordKey = await cacheMessageRecord({
    peer: env.sender,
    sender: env.sender,
    text: hidden?.cover ?? text,
    isSelf: false,
    kind: env.kind,
    hiddenSecret: hidden?.secret ?? null,
    scanWarnings: outerScan.codes,
    secretScanWarnings: secretScan.codes,
    carrierBytes,
    mediaBytes: attachment?.plainBytes || null,
    ts: env.ts,
    viewedAt,
    expiresAt,
  });
  appendMessage(
    env.sender,
    env.sender,
    hidden?.cover ?? text,
    false,
    env.kind,
    hidden?.secret ?? null,
    audioBlob,
    outerScan.codes,
    attachment,
    { stegoBlob, ts: env.ts, secretScanWarnings: secretScan.codes, recordKey, viewedAt, expiresAt },
  );
  await markSignatureSeen(hash);
  rememberHandled(payload.id);
  clearRejectedNotice(payload.id);
  if (isSplitChat && env.sender === activePeer) renderActiveThread();
  await acknowledge(payload.id);
}
// Delivery ids this tab already rendered (or is rendering). Queue sync skips
// them; a rejected delivery stays visible and is retried on the next reload.
const handledDeliveryIds = new Set();
const inFlightDeliveryIds = new Set();
function rememberHandled(id) {
  if (!Number.isSafeInteger(id)) return;
  handledDeliveryIds.add(id);
  if (handledDeliveryIds.size > 500) handledDeliveryIds.delete(handledDeliveryIds.values().next().value);
}
socket.on("message", (payload) => {
  const id = payload?.id;
  if (Number.isSafeInteger(id) && (inFlightDeliveryIds.has(id) || rejectedDeliveries.has(id))) return;
  if (Number.isSafeInteger(id)) inFlightDeliveryIds.add(id);
  // SECURITY: serialize deliveries so duplicates cannot race within this tab.
  incomingQueue = incomingQueue.then(async () => {
    try { await handleIncoming(payload); }
    catch (error) {
      const failure = deliveryFailure(error);
      setStatus(`Message rejected: ${failure.reason}`, "error");
      showRejectedDelivery(payload?.id, failure, payload?.sender);
    } finally {
      if (Number.isSafeInteger(id)) inFlightDeliveryIds.delete(id);
    }
  });
});

// Live relay only reaches sockets on the same server instance. On multi-instance
// hosting, pull this account's queue on connect, when the tab becomes visible,
// and periodically while visible. Duplicates are skipped by id and by the
// anti-replay signature store, so nothing renders twice.
const QUEUE_SYNC_INTERVAL_MS = 15000;
function requestQueueSync() {
  if (!socket.connected || !localIdentity || document.visibilityState !== "visible") return;
  const skip = [...new Set([...handledDeliveryIds, ...inFlightDeliveryIds, ...rejectedDeliveries.keys()])].slice(-200);
  socket.timeout(10000).emit("sync_pending", { skip }, () => {});
}
setInterval(requestQueueSync, QUEUE_SYNC_INTERVAL_MS);
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") requestQueueSync();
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
    let outPngBytes = null;
    if (result) {
      let outScan;
      try {
        outPngBytes = fromB64(result.envelope.img);
        outScan = scanPng(outPngBytes);
      } catch {
        outPngBytes = null;
        outScan = { verdict: "blocked", codes: ["png_truncated"] };
      }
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
    const viewedAt = Date.now();
    const expiresAt = viewedAt + POST_VIEW_TTL_MS;
    const recordKey = await cacheMessageRecord({
      peer: recipient,
      sender: currentUsername,
      text,
      isSelf: true,
      kind: envelope.kind,
      hiddenSecret: null,
      scanWarnings: sentWarnings,
      secretScanWarnings: [],
      carrierBytes: outPngBytes,
      ts: envelope.ts,
      viewedAt,
      expiresAt,
    });
    appendMessage(
      recipient,
      currentUsername,
      text,
      true,
      envelope.kind,
      null,
      null,
      sentWarnings,
      null,
      { stegoBlob: outPngBytes ? new Blob([outPngBytes], { type: "image/png" }) : null, ts: envelope.ts, recordKey, viewedAt, expiresAt },
    );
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
    const viewedAt = Date.now();
    const expiresAt = viewedAt + POST_VIEW_TTL_MS;
    const recordKey = await cacheMessageRecord({
      peer: recipient, sender: currentUsername, text: "", isSelf: true, kind,
      hiddenSecret: null, scanWarnings: [], secretScanWarnings: [], carrierBytes: null,
      mediaBytes: staged.bytes, ts: envelope.ts, viewedAt, expiresAt,
    });
    appendMessage(recipient, currentUsername, "", true, kind, null, null, [], {
      blob: new Blob([staged.bytes], { type: staged.mime }),
      mime: staged.mime,
      ts: envelope.ts,
    }, { recordKey, viewedAt, expiresAt });
    setStatus(staged.recorded ? "Voice message sent" : `${label} sent`, "success");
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


// ---------------------------------------------------------------------------
// Unified composer: Attach menu, live voice notes, and the in-chat Stego popup.
// ---------------------------------------------------------------------------
async function emitEnvelope(envelope) {
  return new Promise((resolve, reject) => {
    socket.timeout(15000).emit("send_message", envelope, (error, response) => {
      if (error) reject(new Error("send timed out")); else resolve(response);
    });
  });
}

class StegoSendError extends Error {}

/** Encrypt, embed and send a draft from the Stego popup. Returns true when delivered to the queue. */
async function sendStegoDraft(draft) {
  if (sending) return false;
  const recipient = draft.peer;
  if (!recipient || recipient !== selectedRecipient() || !canSendToCurrentRecipient()) {
    setStatus("This conversation is not ready for sending. Check the contact and connection.", "error");
    return false;
  }
  const secret = draft.secret || "";
  if (!secret.length || secret.length > 2000) {
    setStatus("The secret must be 1–2,000 characters.", "error");
    return false;
  }
  sending = true;
  updateSendButton();
  let coverHash = null;
  try {
    clearTimeout(recipientTimer);
    // SECURITY: recheck the contact's key on every send (TOFU).
    const keys = await checkContactKeys(recipient);
    if (!keys || selectedRecipient() !== recipient || changedContacts.has(recipient)) return false;
    const identity = localIdentity;
    const params = { ownIdentity: identityKeyPairs(identity), recipientEcdhJwk: keys.ecdh_jwk,
      sender: currentUsername, recipient, text: secret };
    let envelope;
    let carrierBytes = null, stegoBlob = null, audioBlob = null;
    let selfText = secret, hiddenSecret = null;
    if (draft.mode === "image") {
      if (!draft.imageFile) throw new StegoSendError("Choose a cover PNG first.");
      setStatus("Encrypting and hiding the secret in the PNG...");
      coverHash = await sha256Hex(await draft.imageFile.arrayBuffer());
      if (usedCovers.has(coverHash)) throw new StegoSendError("This cover PNG was already used. Choose a fresh image.");
      const result = await encryptStego({ ...params, coverBlob: draft.imageFile, maxStegoBytes });
      let outScan;
      try { carrierBytes = fromB64(result.envelope.img); outScan = scanPng(carrierBytes); }
      catch { outScan = { verdict: "blocked", codes: ["png_truncated"] }; }
      // SECURITY: fail closed if the generated carrier fails validation.
      if (outScan.verdict !== "clean") throw new StegoSendError(`Generated PNG failed safety check (${outScan.codes.join(", ")}).`);
      envelope = result.envelope;
      stegoBlob = new Blob([carrierBytes], { type: "image/png" });
    } else if (draft.mode === "audio") {
      if (!draft.audioBuffer) throw new StegoSendError("Record a clip or choose a WAV first.");
      setStatus("Encrypting and hiding the secret in the audio...");
      coverHash = await sha256Hex(new Uint8Array(draft.audioBuffer));
      if (usedCovers.has(coverHash)) throw new StegoSendError("This audio carrier was already used. Record or choose a fresh clip.");
      const result = await encryptAudioStego({ ...params, coverBuffer: draft.audioBuffer, maxAudioBytes });
      let outScan;
      try { carrierBytes = fromB64(result.envelope.audio); outScan = scanWav(carrierBytes); }
      catch { outScan = { verdict: "blocked", codes: ["wav_bad_header"] }; }
      if (outScan.verdict !== "clean") throw new StegoSendError(`Generated WAV failed safety check (${outScan.codes.join(", ")}).`);
      envelope = result.envelope;
      audioBlob = new Blob([carrierBytes], { type: "audio/wav" });
    } else {
      const cover = draft.coverText || "";
      setStatus("Encrypting and hiding the secret in the cover text...");
      // Inner encryption of the secret, then the unchanged outer text encryption.
      const text = await embedText({ ...params, cover, secret });
      envelope = await encryptText({ ...params, text });
      assertEnvelopeSize(envelope, Number(chatPanel.dataset.maxTextBytes));
      selfText = cover;
      hiddenSecret = secret;
    }
    if (selectedRecipient() !== recipient || localIdentity !== identity
      || currentRecipientKeyData !== keys || changedContacts.has(recipient)
      || !phonebook.isAccepted(recipient)) return false;
    // SECURITY: reserve the cover before emitting, including uncertain delivery.
    if (coverHash) usedCovers.add(coverHash);
    const ack = await emitEnvelope(envelope);
    if (!ack?.ok) {
      const reasons = new Set(["queue_full", "rate_limited", "recipient not found", "message too large",
        "image too large", "audio too large", "unauthorized", "contact not approved", "unsafe image", "unsafe audio"]);
      setStatus(`Not sent: ${reasons.has(ack?.error) ? ack.error : "server rejected the envelope"}`, "error");
      return false;
    }
    const viewedAt = Date.now();
    const expiresAt = viewedAt + POST_VIEW_TTL_MS;
    const scanWarnings = scanText(selfText, { stegoCarriersExpected: false }).codes;
    const secretScanWarnings = hiddenSecret ? scanText(hiddenSecret, { stegoCarriersExpected: false }).codes : [];
    const recordKey = await cacheMessageRecord({
      peer: recipient, sender: currentUsername, text: selfText, isSelf: true, kind: envelope.kind,
      hiddenSecret, scanWarnings, secretScanWarnings, carrierBytes, ts: envelope.ts, viewedAt, expiresAt,
    });
    appendMessage(recipient, currentUsername, selfText, true, envelope.kind, hiddenSecret, audioBlob, scanWarnings, null,
      { stegoBlob, ts: envelope.ts, secretScanWarnings, recordKey, viewedAt, expiresAt });
    setStatus(`Hidden message sent (${{ image: "image", audio: "audio", text: "text" }[draft.mode]})`, "success");
    return true;
  } catch (error) {
    if (error instanceof StegoSendError) setStatus(error.message, "error");
    else if (/^(Enter a non-empty|Secret is too large|This cover contains|Hidden message exceeds)/.test(error?.message || "")) {
      setStatus(error.message, "error");
    } else if (error?.message === "image too large") {
      setStatus(`The stego PNG would exceed the ${(maxStegoBytes / 1048576).toFixed(0)} MiB limit. Choose a smaller cover.`, "error");
    } else if (error?.message === "audio too large") {
      setStatus(`The stego WAV would exceed the ${(maxAudioBytes / 1048576).toFixed(0)} MiB limit. Use a shorter clip.`, "error");
    } else {
      setStatus("Could not confirm sending. Check the carrier and your connection, then retry.", "error");
    }
    return false;
  } finally {
    sending = false;
    updateSendButton();
  }
}

function initAttachMenu() {
  const menuBtn = element("attach-menu-btn");
  const menu = element("attach-menu");
  if (!menuBtn || !menu) return;
  const setOpen = (open) => {
    menu.hidden = !open;
    menuBtn.setAttribute("aria-expanded", String(open));
    if (open) menu.querySelector('[role="menuitem"]')?.focus();
  };
  menuBtn.addEventListener("click", (event) => {
    event.stopPropagation();
    setOpen(menu.hidden);
  });
  for (const item of menu.querySelectorAll('[role="menuitem"]')) {
    // attachments.js opens the matching file picker; close the menu first.
    item.addEventListener("click", () => setOpen(false));
  }
  menu.addEventListener("keydown", (event) => {
    const items = [...menu.querySelectorAll('[role="menuitem"]')];
    const index = items.indexOf(document.activeElement);
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      items[(index + (event.key === "ArrowDown" ? 1 : items.length - 1)) % items.length]?.focus();
    }
  });
  document.addEventListener("click", (event) => {
    if (!menu.hidden && !menu.contains(event.target) && event.target !== menuBtn) setOpen(false);
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !menu.hidden) { setOpen(false); menuBtn.focus(); }
  });
}

const VOICE_NOTE_MAX_SECONDS = 120;
function setVoiceUi(recording) {
  element("voice-recorder")?.classList.toggle("is-hidden", !recording);
  element("chat-form")?.classList.toggle("is-recording", recording);
  const btn = element("voice-record-btn");
  if (btn) {
    btn.classList.toggle("is-recording", recording);
    btn.setAttribute("aria-pressed", String(recording));
  }
}
function cancelVoiceRecording() {
  if (!voiceRecorder) return;
  voiceRecorder.cancel();
  voiceRecorder = null;
  setVoiceUi(false);
  updateSendButton();
}
async function finishVoiceRecording() {
  if (!voiceRecorder) return;
  const handle = voiceRecorder;
  voiceRecorder = null;
  setVoiceUi(false);
  updateSendButton();
  const result = handle.stop();
  try {
    setStatus("Preparing voice message...");
    const prepared = await prepareRecordedAudio(result, { maxOutputBytes: maxAttachAudioBytes });
    attachmentComposer?.stage({ ...prepared, recorded: true });
    setStatus("Voice message ready. Listen, then send or remove it.");
  } catch (error) {
    setStatus(error?.message || "Could not prepare the voice message.", "error");
  }
}
function initVoiceNotes() {
  const recordBtn = element("voice-record-btn");
  if (!recordBtn) return;
  recordBtn.addEventListener("click", async () => {
    if (voiceRecorder) { await finishVoiceRecording(); return; }
    if (!activePeer) { setStatus("Choose a chat before recording.", "error"); return; }
    recordBtn.disabled = true;
    try {
      voiceRecorder = await startRecording({
        maxSeconds: VOICE_NOTE_MAX_SECONDS,
        onTick: (seconds) => {
          const timer = element("voice-recorder-timer");
          if (timer) timer.textContent = formatDuration(seconds);
        },
        onAutoStop: () => { void finishVoiceRecording(); },
      });
      element("voice-recorder-timer").textContent = "0:00";
      setVoiceUi(true);
      setStatus("Recording... press Stop when you are done.");
    } catch (error) {
      setStatus(error instanceof RecorderError ? error.message : "Could not start recording.", "error");
    } finally {
      updateSendButton();
    }
  });
  element("voice-stop-btn")?.addEventListener("click", () => { void finishVoiceRecording(); });
  element("voice-cancel-btn")?.addEventListener("click", () => {
    cancelVoiceRecording();
    setStatus("Recording discarded.");
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && voiceRecorder) { cancelVoiceRecording(); setStatus("Recording discarded."); }
  });
}

function initStegoButton() {
  const openBtn = element("stego-open-btn");
  if (!openBtn) return;
  stegoDialog = createStegoDialog({ onSend: sendStegoDraft });
  openBtn.addEventListener("click", () => {
    if (!canSendToCurrentRecipient() || !activePeer) {
      setStatus("Select an approved contact with a verified key before hiding a message.", "error");
      return;
    }
    cancelVoiceRecording();
    stegoDialog?.open(activePeer);
  });
}

// Panic wipe (Ctrl+Shift+X or the sidebar Wipe button, see navigation.js):
// empty every conversation immediately. Keys, contacts, the anti-replay store
// and the session are untouched; navigation.js then erases the encrypted cache.
window.addEventListener("stegchat:panic", (event) => {
  event.preventDefault(); // this page clears its own state; no reload needed
  const peers = new Set([...threads.keys(), ...unreadCounts.keys(), ...rejectedByPeer.keys()]);
  for (const record of liveMessages) {
    for (const revoke of record.revokers) revoke();
  }
  liveMessages.length = 0;
  threads.clear();
  unreadCounts.clear();
  // Rejected deliveries stay queued server-side; hide them and do not re-show
  // them this session (a reload re-evaluates them).
  for (const id of rejectedDeliveries.keys()) rememberHandled(id);
  rejectedDeliveries.clear();
  rejectedByPeer.clear();
  revokeAllAttachmentUrls();
  cancelAllRecordings();
  voiceRecorder = null;
  setVoiceUi(false);
  stegoDialog?.wipe();
  attachmentComposer?.clear();
  if (!requiresCover) removeCover();
  messageInput.value = "";
  scanConfirm.reset();
  for (const peer of peers) {
    if (peer === "_general") continue;
    phonebook.setPreview(peer, "", "");
    phonebook.setBadge(peer, { unread: 0, rejected: 0 });
  }
  if (isSplitChat) renderActiveThread();
  else messagesList?.replaceChildren();
  safetyPopovers.closeContactPopover();
  syncComposerScan({ resetText: true, resetCover: true });
  setStatus("All chats cleared", "success");
});

initAttachMenu();
initVoiceNotes();
initStegoButton();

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
