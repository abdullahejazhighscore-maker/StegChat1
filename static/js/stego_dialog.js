/**
 * In-chat 3-mode steganography popup (Image PNG, Audio WAV, Text zero-width).
 *
 * The recipient is always the conversation the popup was opened from. This
 * module validates carriers locally and shows the smart recommender; the
 * caller's onSend(draft) performs encryption, embedding and delivery.
 *
 * SECURITY:
 * - Cover PNG/WAV bytes are scanned before decoding (scanPng / sanitizeWav + scanWav).
 * - Close, Cancel, Escape, contact switch and panic wipe stop the microphone,
 *   revoke preview blob: URLs and clear the secret and cover inputs.
 * - All text is rendered with textContent and DOM APIs only (no HTML parsing sinks).
 */
import { loadImage } from "./stego.js";
import { parseWav } from "./audio_stego.js";
import { scanPng, scanWav, sanitizeWav, scanText, lsbAdvisory, mergeScanCodes, createSendConfirmation, buildCanonicalWav } from "./scanner.js";
import { float32ToInt16Pcm } from "./attachments.js";
import { adviseStego } from "./stego_advisor.js";
import { startRecording, formatDuration, RecorderError } from "./recorder.js";

const STEGO_RECORD_MAX_SECONDS = 90;
const modeTitles = { image: "Image", audio: "Audio", text: "Text" };

export function createStegoDialog({ onSend }) {
  const dialog = document.getElementById("stego-dialog");
  if (!dialog || typeof dialog.showModal !== "function") return null;
  const $ = (id) => document.getElementById(id);
  const secretInput = $("stego-secret");
  const imageInput = $("stego-image-input");
  const imagePreview = $("stego-image-preview");
  const imageInfo = $("stego-image-info");
  const audioInput = $("stego-audio-input");
  const audioPreview = $("stego-audio-preview");
  const audioInfo = $("stego-audio-info");
  const recordBtn = $("stego-record-btn");
  const recordLabel = $("stego-record-label");
  const recordTimer = $("stego-record-timer");
  const coverText = $("stego-cover-text");
  const textInfo = $("stego-text-info");
  const adviceBox = $("stego-advice");
  const sendBtn = $("stego-send-btn");
  const sendLabel = $("stego-send-label");
  const peerLabel = $("stego-dialog-peer");
  const tabs = [...dialog.querySelectorAll('[role="tab"][data-mode]')];
  const confirm = createSendConfirmation(() => refresh());
  adviceBox.after(confirm.element);

  let mode = "image";
  let peer = "";
  let busy = false;
  let image = null; // { file, width, height, advisory } | { error }
  let wav = null; // { buffer, totalSamples, sampleRate, numChannels, recorded, advisory } | { error }
  let imageUrl = null;
  let audioUrl = null;
  let recorder = null;
  let request = 0;

  function revokePreviews() {
    if (imageUrl) URL.revokeObjectURL(imageUrl);
    if (audioUrl) URL.revokeObjectURL(audioUrl);
    imageUrl = null; audioUrl = null;
    imagePreview.removeAttribute("src");
    imagePreview.classList.add("is-hidden");
    audioPreview.pause();
    audioPreview.removeAttribute("src");
    audioPreview.classList.add("is-hidden");
  }

  function stopRecorder({ keep = false } = {}) {
    if (!recorder) return null;
    const handle = recorder;
    recorder = null;
    recordLabel.textContent = "Record clip";
    recordBtn.classList.remove("is-recording");
    recordTimer.textContent = "";
    if (!keep) { handle.cancel(); return null; }
    return handle.stop();
  }

  /** Wipe every draft input and preview (used on close, cancel, send, contact switch, panic). */
  function clearDraft() {
    ++request;
    stopRecorder();
    revokePreviews();
    secretInput.value = "";
    coverText.value = "";
    imageInput.value = "";
    audioInput.value = "";
    image = null; wav = null;
    imageInfo.textContent = ""; audioInfo.textContent = ""; textInfo.textContent = "";
    confirm.reset();
    refresh();
  }

  function selectMode(next) {
    if (!modeTitles[next]) return;
    if (mode === "audio" && next !== "audio" && recorder) finishRecording();
    mode = next;
    for (const tab of tabs) {
      const selected = tab.dataset.mode === mode;
      tab.setAttribute("aria-selected", String(selected));
      tab.tabIndex = selected ? 0 : -1;
      const panel = $(tab.getAttribute("aria-controls"));
      if (panel) panel.hidden = !selected;
    }
    confirm.reset();
    refresh();
  }

  function scanCodes() {
    const secretCodes = scanText(secretInput.value, { stegoCarriersExpected: false }).codes;
    if (mode === "image") return mergeScanCodes(image?.advisory || [], secretCodes);
    if (mode === "audio") return mergeScanCodes(wav?.advisory || [], secretCodes);
    return mergeScanCodes(scanText(coverText.value, { stegoCarriersExpected: false }).codes, secretCodes);
  }

  function renderAdvice(advice) {
    const nodes = advice.map((item) => {
      const row = document.createElement("div");
      row.className = `stego-advice-item stego-advice-item--${item.level}`;
      const text = document.createElement("span");
      text.textContent = item.text;
      row.appendChild(text);
      for (const target of item.switchTo || []) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "stego-advice-switch";
        button.textContent = `Use ${modeTitles[target]}`;
        button.addEventListener("click", () => {
          selectMode(target);
          dialog.querySelector(`[role="tab"][data-mode="${target}"]`)?.focus();
        });
        row.appendChild(button);
      }
      return row;
    });
    adviceBox.replaceChildren(...nodes);
  }

  function refresh() {
    const secret = secretInput.value;
    let input;
    if (mode === "image") input = { secret, cover: image ? (image.error ? { error: image.error } : image) : null };
    else if (mode === "audio") input = { secret, wav: wav ? (wav.error ? { error: wav.error } : wav) : null };
    else input = { secret, cover: coverText.value };
    const { advice, blocking } = adviseStego(mode, input);
    renderAdvice(advice);
    confirm.setCodes(scanCodes());
    sendBtn.disabled = busy || blocking || Boolean(recorder) || !confirm.confirmed();
  }

  async function loadImageCover(file) {
    const req = ++request;
    revokePreviews();
    image = null; imageInfo.textContent = file ? "Checking PNG…" : "";
    refresh();
    if (!file) return;
    try {
      const raw = new Uint8Array(await file.arrayBuffer());
      if (req !== request) return;
      let scan;
      try { scan = scanPng(raw); } catch { scan = { verdict: "blocked", codes: ["png_truncated"] }; }
      if (scan.verdict !== "clean") throw new Error(`Unsafe PNG blocked (${scan.codes.join(", ")}).`);
      const decoded = await loadImage(file);
      if (req !== request) return;
      const advisory = lsbAdvisory(decoded.imageData.data, { kind: "png" });
      image = { file, width: decoded.width, height: decoded.height,
        advisory: advisory.verdict === "suspicious" ? advisory.codes : [] };
      imageUrl = URL.createObjectURL(file);
      imagePreview.src = imageUrl;
      imagePreview.classList.remove("is-hidden");
      imageInfo.textContent = `${decoded.width}×${decoded.height} PNG`;
    } catch (error) {
      if (req !== request) return;
      const message = /^Unsafe PNG/.test(error?.message || "") ? error.message
        : "This file is not an opaque PNG between 256 and 4096 pixels per side.";
      image = { error: message };
      imageInput.value = "";
      imageInfo.textContent = "";
    }
    refresh();
  }

  function useWavBuffer(buffer, { recorded, label }) {
    const sanitized = sanitizeWav(buffer);
    const cleanScan = scanWav(sanitized);
    if (cleanScan.verdict !== "clean") throw new Error(`Unsafe WAV blocked (${cleanScan.codes.join(", ")}).`);
    const info = parseWav(sanitized.buffer);
    const advisory = lsbAdvisory(sanitized, { kind: "wav" });
    wav = { buffer: sanitized.buffer, totalSamples: info.totalSamples, sampleRate: info.sampleRate,
      numChannels: info.numChannels, recorded, advisory: advisory.verdict === "suspicious" ? advisory.codes : [] };
    audioUrl = URL.createObjectURL(new Blob([sanitized], { type: "audio/wav" }));
    audioPreview.src = audioUrl;
    audioPreview.classList.remove("is-hidden");
    const seconds = info.totalSamples / Math.max(1, info.sampleRate * info.numChannels);
    audioInfo.textContent = `${label} • ${seconds.toFixed(1)} s • ${info.sampleRate.toLocaleString()} Hz`;
  }

  async function loadAudioCover(file) {
    const req = ++request;
    stopRecorder();
    revokePreviews();
    wav = null; audioInfo.textContent = file ? "Checking WAV…" : "";
    refresh();
    if (!file) return;
    try {
      const buffer = await file.arrayBuffer();
      if (req !== request) return;
      useWavBuffer(buffer, { recorded: false, label: "WAV file" });
    } catch (error) {
      if (req !== request) return;
      wav = { error: /^Unsafe WAV/.test(error?.message || "") ? error.message
        : "This file is not a valid 16-bit PCM WAV." };
      audioInput.value = "";
      audioInfo.textContent = "";
    }
    refresh();
  }

  function finishRecording() {
    const result = stopRecorder({ keep: true });
    if (!result) return;
    try {
      if (result.samples.length / result.sampleRate < 0.5) throw new Error("short");
      const wavBytes = buildCanonicalWav(float32ToInt16Pcm(result.samples), result.sampleRate);
      useWavBuffer(wavBytes, { recorded: true, label: "Recorded clip" });
    } catch {
      wav = { error: "The recording was too short or could not be processed.", recorded: true };
    }
    refresh();
  }

  recordBtn.addEventListener("click", async () => {
    if (recorder) { finishRecording(); return; }
    ++request;
    revokePreviews();
    audioInput.value = "";
    wav = null; audioInfo.textContent = "";
    recordBtn.disabled = true;
    try {
      recorder = await startRecording({
        maxSeconds: STEGO_RECORD_MAX_SECONDS,
        onTick: (s) => { recordTimer.textContent = `${formatDuration(s)} / ${formatDuration(STEGO_RECORD_MAX_SECONDS)}`; },
        onAutoStop: () => finishRecording(),
      });
      if (!dialog.open) { stopRecorder(); return; }
      recordLabel.textContent = "Stop recording";
      recordBtn.classList.add("is-recording");
    } catch (error) {
      recorder = null;
      wav = { error: error instanceof RecorderError ? error.message : "Could not start recording." };
    } finally {
      recordBtn.disabled = false;
      refresh();
    }
  });

  imageInput.addEventListener("change", () => { void loadImageCover(imageInput.files?.[0]); });
  audioInput.addEventListener("change", () => { void loadAudioCover(audioInput.files?.[0]); });
  secretInput.addEventListener("input", () => { confirm.reset(); refresh(); });
  coverText.addEventListener("input", () => {
    textInfo.textContent = coverText.value ? `${coverText.value.length.toLocaleString()} visible characters` : "";
    confirm.reset();
    refresh();
  });
  for (const tab of tabs) {
    tab.addEventListener("click", () => selectMode(tab.dataset.mode));
    tab.addEventListener("keydown", (event) => {
      if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
      event.preventDefault();
      const index = tabs.indexOf(tab);
      const next = tabs[(index + (event.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
      selectMode(next.dataset.mode);
      next.focus();
    });
  }

  function close() {
    clearDraft();
    if (dialog.open) dialog.close();
  }
  $("stego-close-btn").addEventListener("click", close);
  $("stego-cancel-btn").addEventListener("click", close);
  // Escape fires "cancel" on a modal dialog.
  dialog.addEventListener("cancel", (event) => { event.preventDefault(); close(); });
  dialog.addEventListener("close", () => { if (recorder || secretInput.value || coverText.value) clearDraft(); });

  sendBtn.addEventListener("click", async () => {
    if (busy || sendBtn.disabled) return;
    if (recorder) finishRecording();
    const draft = {
      peer,
      mode,
      secret: secretInput.value,
      imageFile: mode === "image" ? image?.file : null,
      audioBuffer: mode === "audio" ? wav?.buffer : null,
      coverText: mode === "text" ? coverText.value : null,
    };
    busy = true;
    refresh();
    sendLabel.textContent = "Encrypting…";
    let sent = false;
    try {
      sent = await onSend(draft);
    } finally {
      busy = false;
      sendLabel.textContent = "Encrypt & send";
    }
    if (sent) close(); else refresh();
  });

  window.addEventListener("pagehide", () => clearDraft());

  return {
    open(forPeer) {
      if (!forPeer) return;
      if (dialog.open && peer !== forPeer) clearDraft();
      peer = forPeer;
      peerLabel.textContent = forPeer;
      selectMode(mode);
      if (!dialog.open) dialog.showModal();
      secretInput.focus();
    },
    close,
    isOpen: () => dialog.open,
    peer: () => peer,
    /** Panic wipe: close without leaving any draft behind. */
    wipe: close,
  };
}
