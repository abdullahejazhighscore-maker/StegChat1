/**
 * Client-side encrypted image and audio attachment pipelines (Step 14 Parts C & D).
 *
 * // SECURITY:
 * - Never trust filenames or browser-reported file.type; detect PNG/JPEG from magic bytes only,
 *   and re-encode all sender audio into canonical 16 kHz mono 16-bit PCM WAV.
 * - Scan raw image input bytes BEFORE calling createImageBitmap (blocks decompression bombs and bad containers).
 * - Re-encode images via Canvas and audio via Web Audio + buildCanonicalWav to drop metadata and smuggled chunks.
 * - Receiver scans decrypted bytes with scanAttachment BEFORE creating any Blob, object URL, <img>, <audio>, or download link.
 * - Decrypted attachment bytes are never written to storage in plaintext. Chat may keep them for the
 *   5-minute post-view timer only inside the AES-256-GCM encrypted IndexedDB cache (keystore.js), and
 *   re-runs validateReceivedAttachment on them before creating any object URL after a reload.
 */

import {
  scanPng,
  scanJpeg,
  scanWav,
  scanAttachment,
  buildCanonicalWav,
  ATTACH_IMAGE_MAX_EDGE,
  ATTACH_IMAGE_JPEG_QUALITY,
  ATTACH_INPUT_MAX_BYTES,
  ATTACH_AUDIO_MAX_SECONDS,
  ATTACH_AUDIO_RATE,
  DEFAULT_MAX_IMAGE_DIM,
  DEFAULT_MAX_IMAGE_PIXELS,
} from "./scanner.js";

const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const DEFAULT_MAX_ATTACH_IMAGE_BYTES = 3145728;
const DEFAULT_MAX_ATTACH_AUDIO_BYTES = 4194304;
const MAX_SHRINK_RETRIES = 3;
const activeObjectUrls = new Set();

export function trackObjectUrl(blob) {
  const url = URL.createObjectURL(blob);
  activeObjectUrls.add(url);
  return url;
}

export function revokeTrackedUrl(url) {
  if (!url) return;
  URL.revokeObjectURL(url);
  activeObjectUrls.delete(url);
}

/**
 * Revoke all tracked attachment object URLs (e.g. on pagehide).
 */
export function revokeAllAttachmentUrls() {
  for (const url of activeObjectUrls) {
    URL.revokeObjectURL(url);
  }
  activeObjectUrls.clear();
}

if (typeof window !== "undefined") {
  window.addEventListener("pagehide", (event) => {
    if (!event.persisted) revokeAllAttachmentUrls();
  });
}

/**
 * Detect PNG or JPEG solely from leading magic bytes.
 *
 * @param {Uint8Array} bytes
 * @returns {{ mime: "image/png" | "image/jpeg" } | null}
 */
export function detectImageFormat(bytes) {
  if (!(bytes instanceof Uint8Array)) return null;
  if (bytes.byteLength >= 8 && PNG_MAGIC.every((b, idx) => bytes[idx] === b)) {
    return { mime: "image/png" };
  }
  if (bytes.byteLength >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return { mime: "image/jpeg" };
  }
  return null;
}

function canvasHasTransparency(ctx, width, height) {
  const { data } = ctx.getImageData(0, 0, width, height);
  for (let i = 3; i < data.length; i += 4) {
    if (data[i] < 255) return true;
  }
  return false;
}

function canvasToBlob(canvas, mime, quality) {
  return new Promise((resolve, reject) => {
    canvas.toBlob(
      (blob) => {
        if (blob) resolve(blob);
        else reject(new Error("Could not encode image."));
      },
      mime,
      quality
    );
  });
}

function drawResized(bitmap, width, height) {
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("Canvas context unavailable.");
  ctx.drawImage(bitmap, 0, 0, width, height);
  return { canvas, ctx };
}

/**
 * Sender image pipeline (Step 14 Part C):
 * 1. Read bytes and enforce 25 MiB input cap.
 * 2. Detect PNG/JPEG by magic bytes and scan raw input BEFORE createImageBitmap.
 * 3. Decode with createImageBitmap(blob, { imageOrientation: "from-image" }).
 * 4. Downscale longest edge to <= 1600 px.
 * 5. Re-encode via canvas.toBlob (PNG if transparent PNG, else JPEG 0.85), shrinking by 25% up to 3 times if > limit.
 * 6. Self-test output bytes with scanAttachment.
 *
 * @param {File} file
 * @param {object} [options]
 * @returns {Promise<{ bytes: Uint8Array, blob: Blob, mime: string, width: number, height: number }>}
 */
export async function prepareImageAttachment(
  file,
  {
    maxInputBytes = ATTACH_INPUT_MAX_BYTES,
    maxOutputBytes = DEFAULT_MAX_ATTACH_IMAGE_BYTES,
    maxEdge = ATTACH_IMAGE_MAX_EDGE,
    jpegQuality = ATTACH_IMAGE_JPEG_QUALITY,
    maxDim = DEFAULT_MAX_IMAGE_DIM,
    maxPixels = DEFAULT_MAX_IMAGE_PIXELS,
  } = {}
) {
  if (!file || typeof file.arrayBuffer !== "function") {
    throw new Error("Choose a PNG or JPEG image file.");
  }
  if (typeof file.size === "number" && file.size > maxInputBytes) {
    throw new Error("Image exceeds the 25 MiB upload limit.");
  }

  const rawBytes = new Uint8Array(await file.arrayBuffer());
  if (rawBytes.byteLength === 0) {
    throw new Error("Selected file is empty.");
  }
  if (rawBytes.byteLength > maxInputBytes) {
    throw new Error("Image exceeds the 25 MiB upload limit.");
  }

  // SECURITY: format comes strictly from magic bytes, never file.name or file.type.
  const detected = detectImageFormat(rawBytes);
  if (!detected) {
    throw new Error("Blocked unsupported image format (attach_unsupported_type). Only PNG and JPEG are allowed.");
  }

  // SECURITY: validate container structure and dimension caps BEFORE createImageBitmap
  // so decompression bombs, animated PNGs, EXIF/COM/trailing data, etc. never reach the decoder.
  let rawScan;
  try {
    rawScan = detected.mime === "image/png"
      ? scanPng(rawBytes, { maxDim, maxPixels })
      // SECURITY: allow at most one Exif\0\0 APP1 on sender raw input so phone
      // orientation is applied by createImageBitmap before Canvas drops EXIF/GPS.
      : scanJpeg(rawBytes, { maxDim, maxPixels, allowInputExif: true });
  } catch {
    rawScan = { verdict: "blocked", codes: ["scan_error"] };
  }
  if (rawScan.verdict !== "clean") {
    throw new Error(`Blocked unsafe image (${rawScan.codes.join(", ")}).`);
  }

  const inputBlob = new Blob([rawBytes], { type: detected.mime });
  const bitmap = await createImageBitmap(inputBlob, { imageOrientation: "from-image" });

  let outBytes = null;
  let outMime = null;
  let targetWidth = 0;
  let targetHeight = 0;

  try {
    if (!bitmap.width || !bitmap.height) {
      throw new Error("Invalid image dimensions.");
    }
    const longest = Math.max(bitmap.width, bitmap.height);
    const scale = longest > maxEdge ? maxEdge / longest : 1;
    targetWidth = Math.max(1, Math.round(bitmap.width * scale));
    targetHeight = Math.max(1, Math.round(bitmap.height * scale));

    let { canvas, ctx } = drawResized(bitmap, targetWidth, targetHeight);
    const keepPng = detected.mime === "image/png" && canvasHasTransparency(ctx, targetWidth, targetHeight);
    const encodeMime = keepPng ? "image/png" : "image/jpeg";
    const quality = encodeMime === "image/jpeg" ? jpegQuality : undefined;

    let encodedBlob = await canvasToBlob(canvas, encodeMime, quality);
    for (let attempt = 0; attempt < MAX_SHRINK_RETRIES && encodedBlob.size > maxOutputBytes; attempt++) {
      targetWidth = Math.max(1, Math.round(targetWidth * 0.75));
      targetHeight = Math.max(1, Math.round(targetHeight * 0.75));
      ({ canvas } = drawResized(bitmap, targetWidth, targetHeight));
      encodedBlob = await canvasToBlob(canvas, encodeMime, quality);
    }

    if (encodedBlob.size > maxOutputBytes) {
      throw new Error("Cleaned image exceeds the 3 MiB attachment limit.");
    }

    outBytes = new Uint8Array(await encodedBlob.arrayBuffer());
    // SECURITY: self-test the re-encoded bytes before allowing preview or send.
    let selfScan;
    try {
      selfScan = scanAttachment(outBytes, "attach_image", { maxDim, maxPixels });
    } catch {
      selfScan = { verdict: "blocked", codes: ["scan_error"], mime: null };
    }
    if (selfScan.verdict !== "clean" || !selfScan.mime) {
      throw new Error(`Cleaned image failed safety check (${selfScan.codes.join(", ")}).`);
    }
    outMime = selfScan.mime;
  } finally {
    if (typeof bitmap.close === "function") bitmap.close();
  }

  return {
    kind: "attach_image",
    bytes: outBytes,
    blob: new Blob([outBytes], { type: outMime }),
    mime: outMime,
    width: targetWidth,
    height: targetHeight,
  };
}

/**
 * Convert Float32 Web Audio samples in [-1, 1] into clamped signed 16-bit PCM.
 * Exported for unit testing.
 *
 * @param {Float32Array} floatSamples
 * @returns {Int16Array}
 */
export function float32ToInt16Pcm(floatSamples) {
  const pcm = new Int16Array(floatSamples.length);
  for (let i = 0; i < floatSamples.length; i++) {
    const raw = floatSamples[i];
    const clamped = Number.isFinite(raw) ? Math.max(-1, Math.min(1, raw)) : 0;
    pcm[i] = clamped < 0 ? Math.round(clamped * 0x8000) : Math.round(clamped * 0x7fff);
  }
  return pcm;
}

/**
 * Sender audio pipeline (Step 14 Part D):
 * 1. Read bytes and enforce 25 MiB input cap.
 * 2. Decode with AudioContext.decodeAudioData inside try/catch.
 * 3. Enforce 120-second duration cap.
 * 4. Mix to mono and resample to 16000 Hz with OfflineAudioContext; convert to 16-bit PCM with clipping.
 * 5. Build canonical 44-byte WAV with buildCanonicalWav.
 * 6. Self-test output bytes with scanWav and enforce MAX_ATTACH_AUDIO_BYTES.
 *
 * @param {File} file
 * @param {object} [options]
 * @returns {Promise<{ kind: "attach_audio", bytes: Uint8Array, blob: Blob, mime: "audio/wav", duration: number, sampleRate: number }>}
 */
export async function prepareAudioAttachment(
  file,
  {
    maxInputBytes = ATTACH_INPUT_MAX_BYTES,
    maxOutputBytes = DEFAULT_MAX_ATTACH_AUDIO_BYTES,
    maxSeconds = ATTACH_AUDIO_MAX_SECONDS,
    targetRate = ATTACH_AUDIO_RATE,
  } = {}
) {
  if (!file || typeof file.arrayBuffer !== "function") {
    throw new Error("Choose an audio file.");
  }
  if (typeof file.size === "number" && file.size > maxInputBytes) {
    throw new Error("Audio file exceeds the 25 MiB upload limit.");
  }

  const rawBytes = new Uint8Array(await file.arrayBuffer());
  if (rawBytes.byteLength === 0) {
    throw new Error("Selected audio file is empty.");
  }
  if (rawBytes.byteLength > maxInputBytes) {
    throw new Error("Audio file exceeds the 25 MiB upload limit.");
  }

  const AudioCtx = window.AudioContext || window.webkitAudioContext;
  const OfflineCtx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
  if (typeof AudioCtx !== "function" || typeof OfflineCtx !== "function") {
    throw new Error("Web Audio API is unavailable in this browser.");
  }

  let decoded;
  const audioCtx = new AudioCtx();
  try {
    // SECURITY: pass a detached copy to decodeAudioData inside try/catch so corrupt
    // or non-audio inputs fail cleanly without leaving hanging AudioContext resources.
    decoded = await audioCtx.decodeAudioData(rawBytes.slice().buffer);
  } catch {
    throw new Error("Could not decode audio file. Choose a valid audio clip.");
  } finally {
    await audioCtx.close().catch(() => {});
  }

  if (!decoded || !Number.isFinite(decoded.duration) || decoded.duration <= 0) {
    throw new Error("Audio file contains no playable samples.");
  }
  if (decoded.duration > maxSeconds) {
    throw new Error(`Audio exceeds the ${maxSeconds}-second duration limit.`);
  }

  return encodeCanonicalAudio(decoded, { maxOutputBytes, maxSeconds, targetRate });
}

/**
 * Voice-note pipeline: raw microphone samples -> 16 kHz mono canonical WAV,
 * identical in format to cleaned audio uploads (same receiver validation).
 *
 * @param {{ samples: Float32Array, sampleRate: number }} recording
 */
export async function prepareRecordedAudio(
  { samples, sampleRate },
  {
    maxOutputBytes = DEFAULT_MAX_ATTACH_AUDIO_BYTES,
    maxSeconds = ATTACH_AUDIO_MAX_SECONDS,
    targetRate = ATTACH_AUDIO_RATE,
  } = {}
) {
  if (!(samples instanceof Float32Array) || samples.length === 0 || !(sampleRate > 0)) {
    throw new Error("The recording is empty. Record again.");
  }
  if (samples.length / sampleRate < 0.3) {
    throw new Error("The recording is too short. Hold Record a little longer.");
  }
  let buffer;
  try {
    buffer = new AudioBuffer({ length: samples.length, numberOfChannels: 1, sampleRate });
    buffer.copyToChannel(samples, 0);
  } catch {
    throw new Error("Could not process the recording in this browser.");
  }
  return encodeCanonicalAudio(buffer, { maxOutputBytes, maxSeconds, targetRate });
}

async function encodeCanonicalAudio(decoded, { maxOutputBytes, maxSeconds, targetRate }) {
  const OfflineCtx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
  if (typeof OfflineCtx !== "function") {
    throw new Error("Web Audio API is unavailable in this browser.");
  }
  if (decoded.duration > maxSeconds + 0.5) {
    throw new Error(`Audio exceeds the ${maxSeconds}-second duration limit.`);
  }
  const maxFrames = maxSeconds * targetRate;
  const frameCount = Math.min(maxFrames, Math.max(1, Math.round(decoded.duration * targetRate)));

  let rendered;
  try {
    // SECURITY: mix down to mono and resample to 16 kHz in OfflineAudioContext so all
    // metadata, tags, and container quirks from MP3/M4A/OGG/WAV are discarded.
    const offline = new OfflineCtx(1, frameCount, targetRate);
    const source = offline.createBufferSource();
    source.buffer = decoded;
    source.connect(offline.destination);
    source.start(0);
    rendered = await offline.startRendering();
  } catch {
    throw new Error("Could not resample audio clip.");
  }

  const pcm = float32ToInt16Pcm(rendered.getChannelData(0));
  const wavBytes = buildCanonicalWav(pcm, targetRate);
  if (wavBytes.byteLength > maxOutputBytes) {
    const seconds = Math.floor((maxOutputBytes - 44) / (2 * targetRate));
    throw new Error(`Cleaned audio exceeds the ${(maxOutputBytes / 1048576).toFixed(0)} MiB attachment limit (about ${seconds} seconds).`);
  }

  // SECURITY: self-test the generated canonical WAV with scanWav before preview or send.
  let selfScan;
  try {
    selfScan = scanWav(wavBytes);
  } catch {
    selfScan = { verdict: "blocked", codes: ["scan_error"] };
  }
  if (selfScan.verdict !== "clean") {
    throw new Error(`Cleaned audio failed safety check (${selfScan.codes.join(", ")}).`);
  }

  const mime = "audio/wav";
  return {
    kind: "attach_audio",
    bytes: wavBytes,
    blob: new Blob([wavBytes], { type: mime }),
    mime,
    duration: pcm.length / targetRate,
    sampleRate: targetRate,
  };
}

/**
 * Receiver attachment gate: run scanAttachment on decrypted bytes BEFORE
 * creating any Blob, object URL, <img>, or download link.
 *
 * @param {Uint8Array} plainBytes
 * @param {string} kind
 * @param {object} [options]
 * @returns {{ kind: string, blob: Blob, mime: string, codes: string[] }}
 */
export function validateReceivedAttachment(
  plainBytes,
  kind,
  { maxDim = DEFAULT_MAX_IMAGE_DIM, maxPixels = DEFAULT_MAX_IMAGE_PIXELS } = {}
) {
  // SECURITY: receiver is the authoritative gate; fail closed on any scanner error.
  let scan;
  try {
    scan = scanAttachment(plainBytes, kind, { maxDim, maxPixels });
  } catch {
    scan = { verdict: "blocked", codes: ["scan_error"], mime: null };
  }
  if (scan?.verdict !== "clean" || !scan.mime) {
    const error = new Error("unsafe file");
    error.code = "unsafe_file";
    throw error;
  }
  // SECURITY: MIME type comes strictly from the byte scan, never from the sender.
  const blob = new Blob([plainBytes], { type: scan.mime });
  return { kind, blob, mime: scan.mime, codes: scan.codes };
}

/**
 * Build the DOM media block for a verified image or audio attachment bubble.
 * Uses DOM APIs (createElement/textContent) only and revokes the object URL on removal.
 *
 * @param {object} params
 * @param {string} [params.kind]
 * @param {Blob} params.blob
 * @param {string} params.mime
 * @param {number} params.ts
 * @param {() => void} [params.onRemove]
 * @returns {{ element: HTMLElement, revoke: () => void }}
 */
export function createAttachmentMediaElement({ kind, blob, mime, ts, onRemove }) {
  const mediaContainer = document.createElement("div");
  mediaContainer.className = "message-media";

  const objectUrl = trackObjectUrl(blob);
  const safeTs = Number.isSafeInteger(ts) && ts > 0 ? ts : Date.now();
  const isAudio = kind === "attach_audio" || mime === "audio/wav";

  let mediaEl;
  let downloadName;
  let downloadText;
  if (isAudio) {
    const audioEl = document.createElement("audio");
    audioEl.className = "message-audio";
    audioEl.controls = true;
    // SECURITY: never autoplay received audio attachments.
    audioEl.autoplay = false;
    audioEl.preload = "metadata";
    audioEl.src = objectUrl;
    mediaEl = audioEl;
    downloadName = `audio-${safeTs}.wav`;
    downloadText = "Download audio";
  } else {
    const ext = mime === "image/png" ? "png" : "jpg";
    const imgEl = document.createElement("img");
    imgEl.className = "message-image";
    imgEl.alt = "Encrypted image attachment";
    imgEl.src = objectUrl;
    mediaEl = imgEl;
    downloadName = `image-${safeTs}.${ext}`;
    downloadText = "Download image";
  }

  const actions = document.createElement("div");
  actions.className = "message-media-actions";

  const downloadLink = document.createElement("a");
  downloadLink.className = "btn btn--ghost btn--small download-link";
  downloadLink.href = objectUrl;
  downloadLink.download = downloadName;
  downloadLink.textContent = downloadText;

  const removeBtn = document.createElement("button");
  removeBtn.type = "button";
  removeBtn.className = "btn btn--ghost btn--small remove-attachment-btn";
  removeBtn.textContent = "Remove";

  const revoke = () => revokeTrackedUrl(objectUrl);
  removeBtn.addEventListener("click", () => {
    revoke();
    if (typeof onRemove === "function") onRemove();
  });

  actions.append(downloadLink, removeBtn);
  mediaContainer.append(mediaEl, actions);
  return { element: mediaContainer, revoke };
}

/**
 * Wire the image and audio attachment pickers and unified cleaned-media preview UI.
 *
 * @param {object} params
 * @param {HTMLElement} params.chatPanel
 * @param {(staged: { kind: string, bytes: Uint8Array, blob: Blob, mime: string }) => Promise<boolean>} params.onSendAttachment
 * @param {() => void} params.onStateChange
 * @param {(text: string, type?: string) => void} params.setStatus
 */
export function createAttachmentComposer({ chatPanel, onSendAttachment, onStateChange, setStatus }) {
  const attachImageBtn = document.getElementById("attach-image-btn");
  const attachImageInput = document.getElementById("attach-image-input");
  const attachAudioBtn = document.getElementById("attach-audio-btn");
  const attachAudioInput = document.getElementById("attach-audio-input");
  const previewBox = document.getElementById("attach-preview");
  const previewImg = document.getElementById("attach-preview-img");
  const previewAudio = document.getElementById("attach-preview-audio");
  const previewTitle = document.getElementById("attach-preview-title");
  const previewInfo = document.getElementById("attach-preview-info");
  const sendAttachBtn = document.getElementById("attach-send-btn");
  const sendAttachLabel = document.getElementById("attach-send-label");
  const removeAttachBtn = document.getElementById("attach-remove-btn");

  if (!attachImageBtn || !attachImageInput || !previewBox || !previewImg || !sendAttachBtn || !removeAttachBtn) {
    return null;
  }

  const maxImageOutputBytes = Number(chatPanel.dataset.maxAttachImageBytes || DEFAULT_MAX_ATTACH_IMAGE_BYTES);
  const maxAudioOutputBytes = Number(chatPanel.dataset.maxAttachAudioBytes || DEFAULT_MAX_ATTACH_AUDIO_BYTES);
  const maxDim = Number(chatPanel.dataset.scanMaxImageDim || DEFAULT_MAX_IMAGE_DIM);
  const maxPixels = Number(chatPanel.dataset.scanMaxImagePixels || DEFAULT_MAX_IMAGE_PIXELS);

  let staged = null;
  let previewUrl = null;
  let loading = false;
  let requestCounter = 0;

  const clearPreview = () => {
    ++requestCounter;
    staged = null;
    loading = false;
    if (previewUrl) {
      revokeTrackedUrl(previewUrl);
      previewUrl = null;
    }
    previewImg.removeAttribute("src");
    previewImg.classList.add("is-hidden");
    if (previewAudio) {
      previewAudio.pause();
      previewAudio.removeAttribute("src");
      previewAudio.classList.add("is-hidden");
    }
    if (previewTitle) previewTitle.textContent = "Cleaned attachment ready to send";
    if (previewInfo) previewInfo.textContent = "";
    previewBox.classList.add("is-hidden");
    attachImageInput.value = "";
    if (attachAudioInput) attachAudioInput.value = "";
    sendAttachBtn.disabled = true;
    onStateChange();
  };

  function showStaged(prepared, isAudio) {
    staged = prepared;
    previewUrl = trackObjectUrl(prepared.blob);
    if (isAudio && previewAudio) {
      previewAudio.autoplay = false;
      previewAudio.src = previewUrl;
      previewAudio.classList.remove("is-hidden");
      if (previewTitle) previewTitle.textContent = prepared.recorded ? "Voice message ready to send" : "Cleaned audio ready to send";
      if (previewInfo) {
        previewInfo.textContent = `WAV • 16 kHz mono • ${prepared.duration.toFixed(1)} s • ${(prepared.bytes.byteLength / 1024).toFixed(1)} KB`;
      }
      if (sendAttachLabel) sendAttachLabel.textContent = prepared.recorded ? "Send voice message" : "Send audio";
    } else {
      previewImg.src = previewUrl;
      previewImg.classList.remove("is-hidden");
      if (previewTitle) previewTitle.textContent = "Cleaned image ready to send";
      if (previewInfo) {
        const formatLabel = prepared.mime === "image/png" ? "PNG" : "JPEG";
        previewInfo.textContent = `${formatLabel} • ${prepared.width}×${prepared.height} • ${(prepared.bytes.byteLength / 1024).toFixed(1)} KB (metadata stripped)`;
      }
      if (sendAttachLabel) sendAttachLabel.textContent = "Send image";
    }
    previewBox.classList.remove("is-hidden");
  }

  async function handlePickedFile(kind, file, inputEl) {
    if (!file) {
      clearPreview();
      return;
    }
    const requestId = ++requestCounter;
    if (previewUrl) {
      revokeTrackedUrl(previewUrl);
      previewUrl = null;
    }
    previewImg.removeAttribute("src");
    previewImg.classList.add("is-hidden");
    if (previewAudio) {
      previewAudio.pause();
      previewAudio.removeAttribute("src");
      previewAudio.classList.add("is-hidden");
    }
    previewBox.classList.add("is-hidden");
    staged = null;
    loading = true;
    sendAttachBtn.disabled = true;
    onStateChange();

    const isAudio = kind === "attach_audio";
    setStatus(isAudio ? "Decoding and cleaning audio..." : "Scanning and cleaning image...");

    try {
      const prepared = isAudio
        ? await prepareAudioAttachment(file, { maxOutputBytes: maxAudioOutputBytes })
        : await prepareImageAttachment(file, {
            maxOutputBytes: maxImageOutputBytes,
            maxDim,
            maxPixels,
          });
      if (requestId !== requestCounter) return;
      showStaged(prepared, isAudio);
      setStatus(isAudio ? "Audio cleaned and ready to send." : "Image cleaned and ready to send.");
    } catch (error) {
      if (requestId !== requestCounter) return;
      staged = null;
      inputEl.value = "";
      previewBox.classList.add("is-hidden");
      setStatus(
        error?.message || (isAudio ? "Could not prepare audio attachment." : "Could not prepare image attachment."),
        "error"
      );
    } finally {
      if (requestId === requestCounter) {
        loading = false;
        onStateChange();
      }
    }
  }

  attachImageBtn.addEventListener("click", () => {
    if (!loading) {
      window.dispatchEvent(new CustomEvent("stegchat:native-prompt"));
      attachImageInput.click();
    }
  });
  attachImageInput.addEventListener("change", () => {
    void handlePickedFile("attach_image", attachImageInput.files?.[0], attachImageInput);
  });

  if (attachAudioBtn && attachAudioInput) {
    attachAudioBtn.addEventListener("click", () => {
      if (!loading) {
        window.dispatchEvent(new CustomEvent("stegchat:native-prompt"));
        attachAudioInput.click();
      }
    });
    attachAudioInput.addEventListener("change", () => {
      void handlePickedFile("attach_audio", attachAudioInput.files?.[0], attachAudioInput);
    });
  }

  removeAttachBtn.addEventListener("click", () => {
    const wasAudio = staged?.kind === "attach_audio";
    clearPreview();
    setStatus(wasAudio ? "Audio attachment removed." : "Image attachment removed.");
  });

  sendAttachBtn.addEventListener("click", async () => {
    if (!staged || loading) return;
    const toSend = staged;
    sendAttachBtn.disabled = true;
    try {
      const sent = await onSendAttachment(toSend);
      if (sent && staged === toSend) {
        clearPreview();
      }
    } finally {
      onStateChange();
    }
  });

  return {
    hasStaged: () => staged !== null,
    isLoading: () => loading,
    syncReady: (canSend) => {
      sendAttachBtn.disabled = !staged || loading || !canSend;
      attachImageBtn.disabled = loading;
      if (attachAudioBtn) attachAudioBtn.disabled = loading;
    },
    clear: clearPreview,
    /** Stage an already-prepared attachment (e.g. a recorded voice note) for preview and send. */
    stage(prepared) {
      clearPreview();
      showStaged(prepared, prepared.kind === "attach_audio");
      onStateChange();
    },
  };
}

export const createImageAttachmentComposer = createAttachmentComposer;
