/**
 * Audio Steganography chat and standalone embed/extract controller.
 * Connects audio_stego.js, crypto.js, keystore.js, phonebook.js with the UI.
 */
import {
  generateIdentity, exportPublicJwk, fingerprint, fingerprintFromJwks,
  encryptAudioStego, assertMessageEnvelope, verifyMessageSignature, assertTimestamp,
  signatureHash, decryptText, decryptBytes, decryptStego, decryptAudioStego, importPeerEcdsa, sha256Hex, fromB64,
} from "./crypto.js";
import { parseWav, capacityBits, audioUsage } from "./audio_stego.js";
import {
  getIdentity, saveIdentity, getContact, saveContact, hasSeenSignature, markSignatureSeen,
  POST_VIEW_TTL_MS, saveCachedMessage, markCachedMessageViewed, purgeExpiredCachedMessages,
} from "./keystore.js";
import { trackObjectUrl, revokeTrackedUrl, validateReceivedAttachment, createAttachmentMediaElement } from "./attachments.js";
import { createPhonebook } from "./phonebook.js";
import { createConversations } from "./conversations.js";
// SCAN HOOK: WAV sanitizer, carrier/text scanners, and warning helpers.
import {
  scanPng, scanWav, scanText, sanitizeWav, lsbAdvisory,
  formatBidiText, mergeScanCodes, createScanBanner, createSendConfirmation,
} from "./scanner.js";

if (typeof io !== "function") throw new Error("Socket.IO client not loaded");
const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";
const element = (id) => document.getElementById(id);
const currentUsername = element("current-username").textContent.trim().toLowerCase();
const recipientInput = element("recipient-input");
const messageInput = element("audio-message-input");
const messageCounter = element("audio-message-counter");
const sendButton = element("audio-send-btn");
const clearMessageButton = element("clear-message-btn");
const audioCoverInput = element("audio-cover-input");
const removeAudioButton = element("remove-audio");
const recordAudioButton = element("record-audio-btn");
const recordBtnText = element("record-btn-text");
const recordingStatus = element("recording-status");
const audioPlayer = element("audio-player");
const chatPanel = document.querySelector(".chat-panel");
const maxAudioBytes = Number(chatPanel.dataset.maxAudioBytes || 10485760);
const maxStegoBytes = Number(chatPanel.dataset.maxStegoBytes || 3145728);
const maxAttachImageBytes = Number(chatPanel.dataset.maxAttachImageBytes || 3145728);
const maxAttachAudioBytes = Number(chatPanel.dataset.maxAttachAudioBytes || 4194304);
const scanMaxImageDim = Number(chatPanel.dataset.scanMaxImageDim || 4096);
const scanMaxImagePixels = Number(chatPanel.dataset.scanMaxImagePixels || 16777216);
let settingUpIdentity = false;
const usedCovers = new Set();

let selectedAudioFile = null;
let selectedAudioBuffer = null;
let parsedWavInfo = null;
let audioPreviewUrl = null;
let audioTooLarge = false;
let audioLoading = false;
let audioRequest = 0;
// SCAN HOOK: audio/text scan state and confirmation control.
let audioBlocked = false;
let coverCleaned = false;
let audioAdvisoryCodes = [];
let textScanCodes = [];

let mediaRecorder = null;
let audioChunks = [];
let isRecording = false;

// Tabs
const tabEmbedBtn = element("tab-embed-btn");
const tabExtractBtn = element("tab-extract-btn");
const embedSection = element("embed-section");
const extractSection = element("extract-section");

tabEmbedBtn.addEventListener("click", () => {
  tabEmbedBtn.classList.add("is-active");
  tabExtractBtn.classList.remove("is-active");
  embedSection.classList.remove("is-hidden");
  extractSection.classList.add("is-hidden");
});

tabExtractBtn.addEventListener("click", () => {
  tabExtractBtn.classList.add("is-active");
  tabEmbedBtn.classList.remove("is-active");
  extractSection.classList.remove("is-hidden");
  embedSection.classList.add("is-hidden");
});

function previewAudio(file = null, buffer = null, info = null) {
  if (audioPreviewUrl) {
    URL.revokeObjectURL(audioPreviewUrl);
    audioPreviewUrl = null;
  }
  const emptyPreview = element("audio-preview-empty");
  const contentPreview = element("audio-preview-content");

  if (!file || !info) {
    audioPlayer.pause();
    audioPlayer.removeAttribute("src");
    emptyPreview.classList.remove("is-hidden");
    contentPreview.classList.add("is-hidden");
    element("audio-filename").textContent = "No WAV file selected";
    removeAudioButton.classList.add("is-hidden");
    element("audio-capacity-bar-track").classList.add("is-hidden");
    element("audio-capacity-details").textContent = "";
    element("audio-usage").textContent = "";
    element("audio-warning").textContent = "";
    return;
  }

  audioPreviewUrl = URL.createObjectURL(file);
  audioPlayer.src = audioPreviewUrl;
  emptyPreview.classList.add("is-hidden");
  contentPreview.classList.remove("is-hidden");
  element("audio-filename").textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
  removeAudioButton.classList.remove("is-hidden");

  element("spec-channels").textContent = info.numChannels === 1 ? "1 (Mono)" : `${info.numChannels} (Stereo)`;
  element("spec-rate").textContent = `${info.sampleRate.toLocaleString()} Hz`;
  element("spec-depth").textContent = `${info.bitsPerSample}-bit PCM`;
  element("spec-samples").textContent = info.totalSamples.toLocaleString();
  const maxPayloadBytes = Math.floor(info.totalSamples * 0.10 / 8) - 4;
  element("spec-capacity").textContent = `${maxPayloadBytes.toLocaleString()} bytes max payload (10%)`;
  element("audio-capacity-details").textContent = coverCleaned
    ? "Cover cleaned: non-audio chunks and trailing bytes removed."
    : "";

  updateAudioUsage();
}

window.addEventListener("pagehide", (event) => {
  if (!event.persisted && audioPreviewUrl) URL.revokeObjectURL(audioPreviewUrl);
});

function updateAudioUsage() {
  audioTooLarge = false;
  element("audio-warning").textContent = "";
  const usageEl = element("audio-usage");
  const track = element("audio-capacity-bar-track");
  const fill = element("audio-capacity-bar-fill");

  if (!parsedWavInfo) {
    usageEl.textContent = "";
    track.classList.add("is-hidden");
    updateSendButton();
    return;
  }

  try {
    const textBytes = new TextEncoder().encode(messageInput.value).length;
    // Frame includes 12-byte IV, 16-byte GCM tag, and 4-byte length header (total 32 bytes overhead)
    const metrics = audioUsage(textBytes + 28, parsedWavInfo.totalSamples);
    const pct = metrics.usedFraction * 100;
    track.classList.remove("is-hidden");
    fill.style.width = `${Math.min(pct * 10, 100)}%`; // normalized to 10% max
    fill.classList.toggle("is-warning", metrics.warning);
    fill.classList.remove("is-danger");

    usageEl.textContent = `${pct.toFixed(2)}% of audio sample capacity used (${textBytes} chars secret).`;
    if (metrics.warning) {
      element("audio-warning").textContent = "Warning: above 5% capacity. Payload may be more susceptible to acoustic or statistical detection.";
    }
  } catch (err) {
    audioTooLarge = true;
    track.classList.remove("is-hidden");
    fill.style.width = "100%";
    fill.classList.add("is-danger");
    element("audio-warning").textContent = "Payload exceeds 10% of audio sample capacity. Choose a longer audio file or shorten your secret message.";
  }
  updateSendButton();
}

function removeAudio() {
  ++audioRequest;
  selectedAudioFile = null;
  selectedAudioBuffer = null;
  parsedWavInfo = null;
  audioTooLarge = false;
  audioLoading = false;
  audioBlocked = false;
  coverCleaned = false;
  audioAdvisoryCodes = [];
  audioCoverInput.value = "";
  previewAudio(null);
  syncAudioComposerScan({ resetAudio: true });
}

removeAudioButton.addEventListener("click", removeAudio);

audioCoverInput.addEventListener("change", async () => {
  const req = ++audioRequest;
  const file = audioCoverInput.files[0];
  if (!file) { removeAudio(); return; }

  audioLoading = true;
  audioBlocked = false;
  coverCleaned = false;
  audioAdvisoryCodes = [];
  syncAudioComposerScan({ resetAudio: true });
  setStatus("Validating and cleaning WAV header...");

  try {
    const buffer = await file.arrayBuffer();
    if (req !== audioRequest) return;
    // SCAN HOOK: sanitize WAV to canonical 44-byte header + data before preview or embed.
    let rawScan;
    try { rawScan = scanWav(buffer); }
    catch { rawScan = { verdict: "blocked", codes: ["wav_bad_header"] }; }
    const sanitized = sanitizeWav(buffer);
    const cleanScan = scanWav(sanitized);
    if (cleanScan.verdict !== "clean") {
      throw new Error(`Unsafe WAV blocked (${cleanScan.codes.join(", ")}).`);
    }
    coverCleaned = sanitized.byteLength !== buffer.byteLength || rawScan.verdict !== "clean";
    const cleanFile = new File([sanitized], file.name, { type: "audio/wav" });
    const info = parseWav(sanitized.buffer);
    const advisory = lsbAdvisory(sanitized, { kind: "wav" });
    audioAdvisoryCodes = advisory.verdict === "suspicious" ? advisory.codes : [];
    selectedAudioFile = cleanFile;
    selectedAudioBuffer = sanitized.buffer;
    parsedWavInfo = info;
    previewAudio(cleanFile, sanitized.buffer, info);
    syncAudioComposerScan({ resetAudio: true });
    setStatus(
      coverCleaned
        ? "Cover WAV cleaned (non-audio chunks and trailing bytes removed)."
        : "16-bit PCM WAV loaded successfully.",
      "success"
    );
  } catch (err) {
    if (req === audioRequest) {
      removeAudio();
      audioBlocked = true;
      element("audio-warning").textContent = err.message || "Invalid audio: must be a 16-bit linear PCM WAV file.";
      setStatus("Invalid WAV file", "error");
      updateSendButton();
    }
  } finally {
    if (req === audioRequest) {
      audioLoading = false;
      updateSendButton();
    }
  }
});

// Microphone recording to 16-bit PCM WAV
recordAudioButton.addEventListener("click", async () => {
  if (isRecording) {
    stopRecording();
    return;
  }
  startRecording();
});

async function startRecording() {
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    element("audio-warning").textContent = "Audio recording is not supported in this browser.";
    return;
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const audioContext = new (window.AudioContext || window.webkitAudioContext)();
    const source = audioContext.createMediaStreamSource(stream);
    // Buffer size 4096, 1 input channel, 1 output channel
    const processor = audioContext.createScriptProcessor(4096, 1, 1);
    const pcmSamples = [];

    processor.onaudioprocess = (e) => {
      if (!isRecording) return;
      const inputData = e.inputBuffer.getChannelData(0);
      for (let i = 0; i < inputData.length; i++) {
        // Convert float [-1.0, 1.0] to 16-bit signed int
        const s = Math.max(-1, Math.min(1, inputData[i]));
        pcmSamples.push(s < 0 ? s * 0x8000 : s * 0x7FFF);
      }
    };

    source.connect(processor);
    processor.connect(audioContext.destination);

    isRecording = true;
    recordBtnText.textContent = "Stop Recording";
    recordAudioButton.classList.add("btn--danger");
    recordingStatus.classList.remove("is-hidden");

    window._activeRecordContext = {
      stop: () => {
        isRecording = false;
        recordBtnText.textContent = "Record 16-bit WAV";
        recordAudioButton.classList.remove("btn--danger");
        recordingStatus.classList.add("is-hidden");
        source.disconnect();
        processor.disconnect();
        stream.getTracks().forEach((track) => track.stop());
        audioContext.close();

        // Build valid WAV byte buffer and pass through canonical sanitizer + scanner
        const rawWavBuffer = buildWavBuffer(Int16Array.from(pcmSamples), audioContext.sampleRate);
        const sanitized = sanitizeWav(rawWavBuffer);
        if (scanWav(sanitized).verdict !== "clean") {
          element("audio-warning").textContent = "Recorded WAV failed safety validation.";
          return;
        }
        const wavBlob = new Blob([sanitized], { type: "audio/wav" });
        const wavFile = new File([wavBlob], `recorded_${Date.now()}.wav`, { type: "audio/wav" });

        const info = parseWav(sanitized.buffer);
        const advisory = lsbAdvisory(sanitized, { kind: "wav" });
        audioBlocked = false;
        coverCleaned = false;
        audioAdvisoryCodes = advisory.verdict === "suspicious" ? advisory.codes : [];
        selectedAudioFile = wavFile;
        selectedAudioBuffer = sanitized.buffer;
        parsedWavInfo = info;
        previewAudio(wavFile, sanitized.buffer, info);
        syncAudioComposerScan({ resetAudio: true });
        setStatus("Recorded audio converted to 16-bit PCM WAV.", "success");
      }
    };
  } catch (err) {
    element("audio-warning").textContent = `Could not access microphone: ${err.message}`;
  }
}

function stopRecording() {
  if (window._activeRecordContext) {
    window._activeRecordContext.stop();
    window._activeRecordContext = null;
  }
}

function buildWavBuffer(int16Samples, sampleRate) {
  const dataSize = int16Samples.length * 2;
  const totalRiff = 36 + dataSize;
  const buffer = new ArrayBuffer(44 + dataSize);
  const view = new DataView(buffer);
  const u8 = new Uint8Array(buffer);

  u8.set([0x52, 0x49, 0x46, 0x46], 0); // "RIFF"
  view.setUint32(4, totalRiff, true);
  u8.set([0x57, 0x41, 0x56, 0x45], 8); // "WAVE"
  u8.set([0x66, 0x6d, 0x74, 0x20], 12); // "fmt "
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true); // PCM
  view.setUint16(22, 1, true); // Mono
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, sampleRate * 2, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  u8.set([0x64, 0x61, 0x74, 0x61], 36); // "data"
  view.setUint32(40, dataSize, true);

  for (let i = 0; i < int16Samples.length; i++) {
    view.setInt16(44 + i * 2, int16Samples[i], true);
  }
  return buffer;
}

// Secret message input counter
messageInput.addEventListener("input", () => {
  const len = messageInput.value.length;
  messageCounter.textContent = `${len} / 2,000`;
  updateAudioUsage();
  // SCAN HOOK: scan secret message text on edit.
  syncAudioComposerScan({ resetText: true });
});

clearMessageButton.addEventListener("click", () => {
  messageInput.value = "";
  messageCounter.textContent = "0 / 2,000";
  updateAudioUsage();
  syncAudioComposerScan({ resetText: true });
});

// Chat & Socket.IO integration
const selectedRecipient = () => recipientInput.value.trim().toLowerCase();
// Each contact gets a separate message area; only the selected contact's thread is visible.
const conversations = createConversations({
  list: element("messages-list"), recipientInput, selectedRecipient,
});
const socket = io({ transports: ["websocket"], autoConnect: false });
const changedContacts = new Map();
let localIdentity = null;
let currentRecipientKeyData = null;
let contactRequest = 0;
let checkingContact = false;
let sending = false;
let recipientTimer;
let incomingQueue = Promise.resolve();
const rejectedDeliveries = new Map();
const scanConfirm = createSendConfirmation(() => updateSendButton());
element("chat-status").before(scanConfirm.element);

function syncAudioComposerScan({ resetText = false, resetAudio = false } = {}) {
  const nextTextCodes = scanText(messageInput.value, { stegoCarriersExpected: false }).codes;
  if (resetAudio || (resetText && (nextTextCodes.length > 0 || textScanCodes.length > 0))) {
    scanConfirm.reset();
  }
  textScanCodes = nextTextCodes;
  scanConfirm.setCodes(mergeScanCodes(audioAdvisoryCodes, textScanCodes));
  updateSendButton();
}

const phonebook = createPhonebook({
  socket,
  onChange: () => {
    clearTimeout(recipientTimer);
    if (!phonebook.isAccepted(selectedRecipient())) {
      ++contactRequest;
      currentRecipientKeyData = null;
      element("contact-security-bar").classList.add("is-hidden");
      safetyPopovers.closeContactPopover();
    } else if (localIdentity) {
      recipientTimer = setTimeout(() => checkContactKeys(selectedRecipient()), 300);
    }
    updateSendButton();
  }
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

function updateSendButton() {
  const recipient = selectedRecipient();
  const hasText = Boolean(messageInput.value.trim());
  const hasValidAudio = Boolean(selectedAudioFile && parsedWavInfo && !audioTooLarge && !audioLoading && !audioBlocked);
  const contactOk = phonebook.isAccepted(recipient) && !changedContacts.has(recipient);
  sendButton.disabled = sending || !localIdentity || !socket.connected || !contactOk || !hasText || !hasValidAudio
    || !scanConfirm.confirmed();
}

function setStatus(message, type = "") {
  const el = element("chat-status");
  el.textContent = message;
  el.className = `chat-status ${type ? `chat-status--${type}` : ""}`;
}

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
      "This browser could not open the message with its current keys. If your keys were reset after it was sent, ask the sender to send it again."],
    lookup_limited: ["public-key lookup temporarily limited", "Public-key lookup temporarily limited",
      "Wait a minute, then refresh this page to retry the delivery."],
    session_expired: ["session expired", "Sign in again to receive this message",
      "Your session has expired. Sign in again in this browser, then reopen Audio Stego."],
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

const liveMessages = [];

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

setInterval(() => {
  const now = Date.now();
  for (let i = liveMessages.length - 1; i >= 0; i--) {
    const record = liveMessages[i];
    if (record.expiresAt !== null && record.expiresAt <= now) {
      for (const revoke of record.revokers) revoke();
      record.element.remove();
      liveMessages.splice(i, 1);
    } else if (record.timerEl) {
      record.timerEl.textContent = formatCountdown(record.expiresAt, record.isStego);
    }
  }
  if (localIdentity) {
    void purgeExpiredCachedMessages(currentUsername).catch(() => {});
  }
}, 5000);

function createStegoRevealBlock({
  plaintext,
  metaText = null,
  warnings = [],
  buttonLabel = "Extract & Reveal Message",
  hideLabel = "Hide Message",
  onFirstReveal = null,
}) {
  const box = document.createElement("div");
  box.className = "stego-secret-box is-hidden";
  box.hidden = true;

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
  secretEl.className = "message-body stego-secret-text";
  // SECURITY: textContent only; bidi controls rendered as visible markers.
  secretEl.textContent = formatBidiText(plaintext);
  box.appendChild(secretEl);

  let hasRevealed = false;
  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn btn--primary btn--small stego-reveal-btn";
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

function appendMessage(peer, sender, text, isSelf = false, kind = "audio_stego", audioBlob = null, scanWarnings = [], { stegoBlob = null, ts = null, recordKey = null, viewedAt = null, expiresAt = null, attachment = null } = {}) {
  const item = document.createElement("div");
  item.className = `message-item message-item--${isSelf ? "outgoing" : "incoming"}`;
  item.dataset.kind = kind;
  const header = document.createElement("div");
  header.className = "message-header";
  const name = document.createElement("span");
  name.className = "message-sender";
  name.textContent = isSelf ? "You" : sender;
  header.appendChild(name);

  const label = document.createElement("span");
  label.className = "muted message-carrier-badge";
  const kindLabels = {
    audio_stego: "Hidden in 16-bit WAV",
    stego: "Hidden in PNG",
    attach_image: "Image attachment",
    attach_audio: "Audio attachment",
  };
  label.textContent = kindLabels[kind] || "Encrypted text";
  header.appendChild(label);

  const isStego = kind === "audio_stego" || kind === "stego";
  const timerEl = document.createElement("span");
  timerEl.className = "message-timer";
  timerEl.textContent = formatCountdown(expiresAt, isStego);
  header.appendChild(timerEl);
  item.appendChild(header);

  const safeTs = Number.isSafeInteger(ts) && ts > 0 ? ts : Date.now();
  const revokers = [];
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
    // SCAN HOOK: display warning banner for suspicious text indicators.
    if (scanWarnings.length > 0) {
      item.appendChild(createScanBanner(scanWarnings));
    }

    const body = document.createElement("div");
    body.className = "message-body";
    // SECURITY: textContent only; bidi controls rendered as visible markers.
    if (text && text.length > 0) {
      body.textContent = formatBidiText(text);
      item.appendChild(body);
    }

    if ((kind === "attach_image" || kind === "attach_audio") && attachment?.blob) {
      const { element: mediaEl, revoke } = createAttachmentMediaElement({
        kind,
        blob: attachment.blob,
        mime: attachment.mime,
        ts: attachment.ts,
        onRemove: () => {
          item.remove();
          if (messageRecord) {
            const idx = liveMessages.indexOf(messageRecord);
            if (idx !== -1) liveMessages.splice(idx, 1);
          }
        },
      });
      revokers.push(revoke);
      item.appendChild(mediaEl);
    }
  }

  messageRecord = { element: item, revokers, recordKey, isStego, isSelf, viewedAt, expiresAt, timerEl };
  liveMessages.push(messageRecord);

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
  if (!response.ok && (response.status !== 409
    || (await fetchKeys(currentUsername)).fingerprint !== identity.fingerprint)) {
    throw new Error("Public key upload failed; reload to retry safely");
  }
}

function activateIdentity(identity) {
  localIdentity = identity;
  element("my-fingerprint").textContent = identity.fingerprint;
  const pillLabel = element("my-key-pill-label");
  if (pillLabel) pillLabel.textContent = "Identity key · Verified";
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
  setStatus("Identity keys active.", "success");
}

function showIdentityWarning(title, message) {
  localIdentity = null;
  socket.disconnect();
  element("my-fingerprint").textContent = "KEYS MISSING";
  const pillLabel = element("my-key-pill-label");
  if (pillLabel) pillLabel.textContent = "Identity key · Missing";
  updateSendButton();
  showAlert(title, message, [{
    label: "Reset keys",
    onClick: async () => {
      try { await createAndUploadIdentity(true); }
      catch {
        showAlert("Key setup incomplete", "Your saved keys have been retained. Reload to check the server and retry safely.", [
          { label: "Retry key setup", onClick: initIdentity },
        ]);
      }
    },
  }]);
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
  } finally {
    settingUpIdentity = false;
    updateSendButton();
  }
}

function showAlert(title, message, actions = []) {
  element("alert-title").textContent = title;
  element("alert-message").textContent = message;
  const actionsEl = element("alert-actions");
  // SECURITY: clear action buttons using DOM API rather than raw HTML assignment.
  actionsEl.replaceChildren();
  for (const action of actions) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn--primary btn--small";
    btn.textContent = action.label;
    btn.addEventListener("click", action.onClick);
    actionsEl.appendChild(btn);
  }
  element("security-alert").classList.remove("is-hidden");
}

function hideAlert() {
  element("security-alert").classList.add("is-hidden");
}

function showKeyChange(username, stored, live) {
  const change = { stored, live };
  changedContacts.set(username, change);
  updateSendButton();
  showAlert("SECURITY WARNING: Key Changed!",
    `Review ${username}'s key before continuing. Stored: ${stored.fingerprint}. Received: ${live.fingerprint}. Compare fingerprints through a separate trusted channel.`, [{
      label: "Trust new key", onClick: async () => {
        const latest = await fetchKeys(username);
        if (latest.fingerprint !== live.fingerprint) { showKeyChange(username, stored, latest); return; }
        await saveContact({ owner: currentUsername, username, ecdhJwk: live.ecdh_jwk,
          ecdsaJwk: live.ecdsa_jwk, fingerprint: live.fingerprint });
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
  if (!username) return null;
  const requestId = ++contactRequest;
  checkingContact = true;
  updateSendButton();
  try {
    const keys = await fetchKeys(username);
    if (requestId !== contactRequest) return null;
    if (!(await trustContact(username, keys))) return null;
    if (requestId !== contactRequest) return null;
    currentRecipientKeyData = keys;
    element("contact-fingerprint").textContent = keys.fingerprint;
    element("contact-security-bar").classList.remove("is-hidden");
    return keys;
  } catch (err) {
    if (requestId === contactRequest) {
      currentRecipientKeyData = null;
      element("contact-security-bar").classList.add("is-hidden");
      safetyPopovers.closeContactPopover();
    }
    return null;
  } finally {
    if (requestId === contactRequest) {
      checkingContact = false;
      updateSendButton();
    }
  }
}

recipientInput.addEventListener("input", () => {
  clearTimeout(recipientTimer);
  const username = selectedRecipient();
  if (phonebook.isAccepted(username)) {
    recipientTimer = setTimeout(() => checkContactKeys(username), 300);
  } else {
    element("contact-security-bar").classList.add("is-hidden");
    safetyPopovers.closeContactPopover();
  }
  updateSendButton();
});

socket.on("connect", () => { setStatus("Connected to secure messaging server", "success"); updateSendButton(); });
socket.on("disconnect", () => { setStatus("Disconnected from server", "error"); updateSendButton(); });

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

  const keys = await fetchKeys(env.sender);
  if (!(await trustContact(env.sender, keys))) throw new Error("sender key requires explicit trust");
  await verifyMessageSignature(env, await importPeerEcdsa(keys.ecdsa_jwk));
  assertTimestamp(env.ts);
  const hash = `${currentUsername}:${await signatureHash(env.sig)}`;
  if (await hasSeenSignature(hash)) {
    await acknowledge(payload.id);
    return;
  }

  // SCAN HOOK: scan received carrier bytes after signature verification and before any decode or extraction.
  let verifiedPngBytes = null;
  if (env.kind === "audio_stego" || env.kind === "stego") {
    let carrierScan;
    let pngBytes = null;
    try {
      if (env.kind === "audio_stego") {
        carrierScan = scanWav(fromB64(env.audio));
      } else {
        pngBytes = fromB64(env.img);
        carrierScan = scanPng(pngBytes);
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
    if (env.kind === "audio_stego") {
      const decrypted = await decryptAudioStego({ ownEcdhPrivateKey: localIdentity.ecdhPrivateKey, env });
      text = decrypted.plaintext;
      audioBytes = decrypted.wavBytes;
      audioBlob = new Blob([audioBytes], { type: "audio/wav" });
    } else if (env.kind === "stego") {
      text = await decryptStego({ ownEcdhPrivateKey: localIdentity.ecdhPrivateKey, env });
      stegoBlob = new Blob([verifiedPngBytes], { type: "image/png" });
    } else if (env.kind === "attach_image" || env.kind === "attach_audio") {
      const plainBytes = await decryptBytes({ ownEcdhPrivateKey: localIdentity.ecdhPrivateKey, env });
      attachment = { plainBytes, ts: env.ts };
    } else {
      text = await decryptText({ ownEcdhPrivateKey: localIdentity.ecdhPrivateKey, env });
    }
  } catch (err) {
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
    const viewedAt = Date.now();
    const expiresAt = viewedAt + POST_VIEW_TTL_MS;
    appendMessage(env.sender, env.sender, "", false, env.kind, null, [], {
      ts: env.ts,
      viewedAt,
      expiresAt,
      attachment,
    });
  } else {
    // SCAN HOOK: scan decrypted text before display.
    const textScan = scanText(text, { stegoCarriersExpected: false });
    const carrierBytes = env.kind === "stego"
      ? verifiedPngBytes
      : env.kind === "audio_stego"
        ? audioBytes
        : null;
    let recordKey = null;
    try {
      const saved = await saveCachedMessage(currentUsername, env.sender, {
        sender: env.sender,
        text,
        isSelf: false,
        kind: env.kind,
        hiddenSecret: null,
        scanWarnings: textScan.codes,
        secretScanWarnings: [],
        ts: env.ts,
        carrierB64: carrierBytes ? bytesToB64(carrierBytes) : null,
      }, { createdAt: env.ts || Date.now(), viewedAt: null, expiresAt: null });
      recordKey = saved?.recordKey || null;
    } catch { /* Cache failure must not block live delivery. */ }
    appendMessage(env.sender, env.sender, text, false, env.kind, audioBlob, textScan.codes, {
      stegoBlob,
      ts: env.ts,
      recordKey,
      viewedAt: null,
      expiresAt: null,
    });
  }
  await markSignatureSeen(hash);
  rejectedDeliveries.get(payload.id)?.remove();
  rejectedDeliveries.delete(payload.id);
  await acknowledge(payload.id);
}

socket.on("message", (payload) => {
  incomingQueue = incomingQueue.then(async () => {
    try { await handleIncoming(payload); }
    catch (err) {
      const failure = deliveryFailure(err);
      setStatus(`Message rejected: ${failure.reason}`, "error");
      showRejectedDelivery(payload?.id, failure);
    }
  });
});

// Handle send
element("audio-chat-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (sending) return;

  if (!selectedAudioBuffer || !parsedWavInfo || audioTooLarge || audioBlocked) {
    setStatus("Please choose a valid 16-bit PCM WAV carrier under 10% capacity.", "error");
    return;
  }
  // SCAN HOOK: require explicit confirmation for suspicious warnings before sending.
  if (!scanConfirm.confirmed()) {
    setStatus("Confirm the security warning before sending.", "error");
    return;
  }
  const recipient = selectedRecipient();
  if (!phonebook.isAccepted(recipient)) {
    setStatus("Choose an approved phonebook contact first.", "error");
    return;
  }
  const text = messageInput.value.trim();
  if (!text || text.length > 2000) {
    setStatus("Secret message must be between 1 and 2,000 characters.", "error");
    return;
  }

  sending = true;
  updateSendButton();

  try {
    const keys = await checkContactKeys(recipient);
    if (!keys) throw new Error("Could not fetch recipient keys");

    setStatus("Encrypting secret and embedding into 16-bit WAV samples...");
    const coverHash = await sha256Hex(new Uint8Array(selectedAudioBuffer));
    if (usedCovers.has(coverHash)) {
      element("audio-warning").textContent = "This carrier was already used. Please choose a fresh audio file.";
      sending = false;
      updateSendButton();
      return;
    }

    const params = {
      ownIdentity: identityKeyPairs(localIdentity),
      recipientEcdhJwk: keys.ecdh_jwk,
      sender: currentUsername,
      recipient,
      text,
      coverBuffer: selectedAudioBuffer,
      maxAudioBytes,
    };

    const result = await encryptAudioStego(params);
    // SCAN HOOK: verify final embedded WAV passes canonical WAV rules before preview/send.
    const generatedRawBytes = fromB64(result.envelope.audio);
    let outScan;
    try { outScan = scanWav(generatedRawBytes); }
    catch { outScan = { verdict: "blocked", codes: ["wav_bad_header"] }; }
    if (outScan.verdict !== "clean") {
      // SECURITY: fail closed if embedded WAV fails structural verification.
      setStatus(`Generated WAV failed safety check (${outScan.codes.join(", ")}).`, "error");
      return;
    }
    usedCovers.add(coverHash);

    // Provide download link for generated WAV
    const wavBlob = new Blob([generatedRawBytes], { type: "audio/wav" });
    const downloadLink = element("download-stego-wav");
    downloadLink.href = URL.createObjectURL(wavBlob);
    downloadLink.classList.remove("is-hidden");

    setStatus("Sending encrypted audio envelope over WebSocket...");
    const ack = await new Promise((resolve, reject) => {
      socket.timeout(10000).emit("send_message", result.envelope, (err, resp) => {
        if (err) reject(err);
        else resolve(resp);
      });
    });

    if (ack?.ok) {
      setStatus("Encrypted audio message delivered to server queue.", "success");
      const viewedAt = Date.now();
      const expiresAt = viewedAt + POST_VIEW_TTL_MS;
      let recordKey = null;
      try {
        const saved = await saveCachedMessage(currentUsername, recipient, {
          sender: currentUsername,
          text,
          isSelf: true,
          kind: "audio_stego",
          hiddenSecret: null,
          scanWarnings: textScanCodes,
          secretScanWarnings: [],
          ts: result.envelope.ts,
          carrierB64: bytesToB64(generatedRawBytes),
        }, { createdAt: result.envelope.ts || viewedAt, viewedAt, expiresAt });
        recordKey = saved?.recordKey || null;
      } catch { /* Ignore cache write failure. */ }
      appendMessage(recipient, "You", text, true, "audio_stego", wavBlob, textScanCodes, {
        ts: result.envelope.ts,
        recordKey,
        viewedAt,
        expiresAt,
      });
      messageInput.value = "";
      messageCounter.textContent = "0 / 2,000";
      removeAudio();
      syncAudioComposerScan({ resetText: true, resetAudio: true });
    } else {
      setStatus(`Send failed: ${ack?.error || "unknown error"}`, "error");
    }
  } catch (err) {
    setStatus(`Error: ${err.message}`, "error");
  } finally {
    sending = false;
    updateSendButton();
  }
});

// Local extraction section logic
const extractFileInput = element("extract-file-input");
const extractPlayerContainer = element("extract-player-container");
const extractAudioPlayer = element("extract-audio-player");
const extractEnvelopeInput = element("extract-envelope-input");
const extractActionBtn = element("extract-action-btn");
const extractStatus = element("extract-status");
const extractResultBox = element("extract-result-box");
const extractedTextOutput = element("extracted-text-output");

let extractAudioBuffer = null;
let extractPreviewUrl = null;

extractFileInput.addEventListener("change", async () => {
  const file = extractFileInput.files[0];
  if (extractPreviewUrl) {
    revokeTrackedUrl(extractPreviewUrl);
    extractPreviewUrl = null;
  }
  if (!file) {
    extractAudioBuffer = null;
    extractActionBtn.disabled = true;
    extractPlayerContainer.classList.add("is-hidden");
    return;
  }
  try {
    const buffer = await file.arrayBuffer();
    // SCAN HOOK: scan WAV before parsing or creating a blob URL for playback.
    let wavScan;
    try { wavScan = scanWav(buffer); }
    catch { wavScan = { verdict: "blocked", codes: ["wav_bad_header"] }; }
    if (wavScan.verdict !== "clean") {
      throw new Error(`Unsafe WAV blocked (${wavScan.codes.join(", ")})`);
    }
    parseWav(buffer);
    extractAudioBuffer = buffer;
    extractActionBtn.disabled = !extractEnvelopeInput.value.trim();
    extractPreviewUrl = trackObjectUrl(file);
    extractAudioPlayer.src = extractPreviewUrl;
    extractPlayerContainer.classList.remove("is-hidden");
    extractStatus.textContent = "WAV file validated. Paste the signed envelope JSON to verify and extract.";
    extractStatus.className = "chat-status chat-status--success";
  } catch (err) {
    extractAudioBuffer = null;
    extractActionBtn.disabled = true;
    extractPlayerContainer.classList.add("is-hidden");
    extractStatus.textContent = `Invalid WAV: ${err.message}`;
    extractStatus.className = "chat-status chat-status--error";
  }
});

extractEnvelopeInput.addEventListener("input", () => {
  extractActionBtn.disabled = !extractAudioBuffer || !extractEnvelopeInput.value.trim();
});

extractActionBtn.addEventListener("click", async () => {
  if (!extractAudioBuffer || !localIdentity) return;
  extractStatus.textContent = "Verifying envelope signature and extracting hidden payload...";
  extractStatus.className = "chat-status";
  extractResultBox.classList.add("is-hidden");

  try {
    let parsed;
    try { parsed = JSON.parse(extractEnvelopeInput.value.trim()); }
    catch { throw new Error("Invalid envelope JSON."); }

    const env = assertMessageEnvelope(parsed);
    if (env.kind !== "audio_stego") {
      throw new Error("Envelope must be an audio_stego message.");
    }
    if (env.recipient !== currentUsername) {
      throw new Error("This envelope is addressed to another account.");
    }

    const fileHash = await sha256Hex(new Uint8Array(extractAudioBuffer));
    const envHash = await sha256Hex(fromB64(env.audio));
    if (fileHash !== envHash) {
      throw new Error("Selected WAV file does not match the signed envelope.");
    }

    const keys = await fetchKeys(env.sender);
    if (!(await trustContact(env.sender, keys))) {
      throw new Error("Sender key requires explicit trust before extracting.");
    }
    await verifyMessageSignature(env, await importPeerEcdsa(keys.ecdsa_jwk));

    let wavScan;
    try { wavScan = scanWav(extractAudioBuffer); }
    catch { wavScan = { verdict: "blocked", codes: ["wav_bad_header"] }; }
    if (wavScan.verdict !== "clean") {
      throw new Error(`Unsafe WAV blocked (${wavScan.codes.join(", ")})`);
    }

    const { plaintext } = await decryptAudioStego({
      ownEcdhPrivateKey: localIdentity.ecdhPrivateKey,
      env,
    });

    // SCAN HOOK: scan extracted text and make bidi controls visible without auto-linking.
    extractResultBox.querySelectorAll(".scan-warning-banner").forEach((el) => el.remove());
    const textScan = scanText(plaintext, { stegoCarriersExpected: false });
    if (textScan.codes.length > 0) {
      extractResultBox.insertBefore(createScanBanner(textScan.codes), extractedTextOutput);
    }
    extractedTextOutput.textContent = formatBidiText(plaintext);
    extractResultBox.classList.remove("is-hidden");
    extractStatus.textContent = "Signature verified and secret extracted!";
    extractStatus.className = "chat-status chat-status--success";
  } catch (err) {
    extractStatus.textContent = `Extraction failed: ${err.message}`;
    extractStatus.className = "chat-status chat-status--error";
  }
});

// Auto-initialize
initIdentity().catch((err) => {
  setStatus(`Identity error: ${err.message}`, "error");
});
