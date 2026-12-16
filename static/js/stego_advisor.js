/**
 * Smart stego recommender for the in-chat Stego popup.
 *
 * Pure functions: no DOM, no network, no storage. Given what the user is about
 * to send in one mode, return actionable advice. "error" advice blocks sending;
 * "warn" advice is shown but does not block. `switchTo` lists other modes that
 * could carry the same secret.
 *
 * Capacity rules mirror the encoders exactly:
 * - Image (stego.js usage): payload = secret + 28 bytes (12-byte IV + 16-byte
 *   GCM tag), plus a 4-byte frame header; refuse above 50% of RGB LSBs, warn above 10%.
 * - Audio (audio_stego.js audioUsage): same 28-byte payload overhead plus a
 *   4-byte header; refuse above 10% of 16-bit samples, warn above 5%.
 * - Text (text_stego.js): secretCapacity(cover) UTF-8 bytes under the
 *   2,000-character message limit; the cover must not contain U+200C/U+200D.
 */
import { secretCapacity, COVER_CONFLICT } from "./text_stego.js";

export const MODES = Object.freeze(["image", "audio", "text"]);
export const CRYPTO_OVERHEAD_BYTES = 28;
export const FRAME_HEADER_BYTES = 4;
export const IMAGE_MAX_FRACTION = 0.5;
export const IMAGE_WARN_FRACTION = 0.1;
export const AUDIO_MAX_FRACTION = 0.1;
export const AUDIO_WARN_FRACTION = 0.05;
export const MAX_SECRET_CHARACTERS = 2000;
export const MIN_NATURAL_COVER_CHARS = 20;
const MIN_IMAGE_EDGE = 256;

const utf8Length = (text) => new TextEncoder().encode(text || "").length;

/** Bits the encoder writes for a secret of `secretBytes` UTF-8 bytes. */
export function payloadBits(secretBytes) {
  return (secretBytes + CRYPTO_OVERHEAD_BYTES + FRAME_HEADER_BYTES) * 8;
}

/** Largest secret (UTF-8 bytes) an opaque PNG of this size accepts. */
export function imageSecretCapacity(width, height) {
  const bits = Math.floor(width * height * 3 * IMAGE_MAX_FRACTION);
  return Math.max(0, Math.floor(bits / 8) - CRYPTO_OVERHEAD_BYTES - FRAME_HEADER_BYTES);
}

/** Largest secret (UTF-8 bytes) a 16-bit PCM WAV with `totalSamples` accepts. */
export function audioSecretCapacity(totalSamples) {
  const bits = Math.floor(totalSamples * AUDIO_MAX_FRACTION);
  return Math.max(0, Math.floor(bits / 8) - CRYPTO_OVERHEAD_BYTES - FRAME_HEADER_BYTES);
}

/** Which modes could carry this secret at all (image/audio assume a suitable carrier exists). */
function viableModes(secretBytes, exclude) {
  const modes = ["image", "audio"];
  if (secretBytes <= secretCapacity("Hello, how are you doing today?")) modes.push("text");
  return modes.filter((mode) => mode !== exclude);
}

const modeLabel = { image: "Image", audio: "Audio", text: "Text" };
function switchHint(modes) {
  return modes.length ? ` or switch to ${modes.map((m) => modeLabel[m]).join("/")} mode` : "";
}

function secretAdvice(secret) {
  if (!secret || !secret.length) {
    return { level: "info", code: "secret_missing", text: "Type the secret message you want to hide." };
  }
  if (secret.length > MAX_SECRET_CHARACTERS) {
    return { level: "error", code: "secret_too_long",
      text: `Shorten the secret to ${MAX_SECRET_CHARACTERS.toLocaleString()} characters or fewer.` };
  }
  return null;
}

/**
 * @param {{ secret: string, cover: null | { width: number, height: number } | { error: string } }} input
 */
export function adviseImage({ secret, cover }) {
  const advice = [];
  const secretIssue = secretAdvice(secret);
  if (secretIssue) advice.push(secretIssue);
  const secretBytes = utf8Length(secret);
  if (!cover) {
    advice.push({ level: "info", code: "cover_missing",
      text: "Choose an opaque PNG cover (256–4096 pixels per side). Use a fresh image for every message." });
    return advice;
  }
  if (cover.error) {
    advice.push({ level: "error", code: "cover_invalid", switchTo: viableModes(secretBytes, "image"),
      text: `${cover.error} Choose a different PNG${switchHint(viableModes(secretBytes, "image"))}.` });
    return advice;
  }
  if (cover.width < MIN_IMAGE_EDGE || cover.height < MIN_IMAGE_EDGE) {
    advice.push({ level: "error", code: "cover_too_small", switchTo: viableModes(secretBytes, "image"),
      text: `This PNG is smaller than ${MIN_IMAGE_EDGE}×${MIN_IMAGE_EDGE}. Choose a larger cover image.` });
    return advice;
  }
  if (secretIssue?.level === "error" || !secretBytes) return advice;
  const capacity = imageSecretCapacity(cover.width, cover.height);
  const fraction = payloadBits(secretBytes) / (cover.width * cover.height * 3);
  if (secretBytes > capacity) {
    const over = secretBytes - capacity;
    const alternatives = viableModes(secretBytes, "image");
    advice.push({ level: "error", code: "image_capacity", switchTo: alternatives,
      text: `Secret is too large for this ${cover.width}×${cover.height} PNG (max ${capacity.toLocaleString()} bytes). Choose a larger cover, shorten the secret by ${over.toLocaleString()} bytes${switchHint(alternatives)}.` });
  } else if (fraction > IMAGE_WARN_FRACTION) {
    advice.push({ level: "warn", code: "image_density",
      text: `This uses ${(fraction * 100).toFixed(1)}% of the image's hiding space, so changes are easier to detect. A larger PNG or a shorter secret hides it better.` });
  } else {
    advice.push({ level: "ok", code: "image_ok", text: "Looks good: the secret fits comfortably in this image." });
  }
  return advice;
}

/**
 * @param {{ secret: string, wav: null | { totalSamples: number, sampleRate: number, numChannels: number, recorded?: boolean } | { error: string } }} input
 */
export function adviseAudio({ secret, wav }) {
  const advice = [];
  const secretIssue = secretAdvice(secret);
  if (secretIssue) advice.push(secretIssue);
  const secretBytes = utf8Length(secret);
  if (!wav) {
    advice.push({ level: "info", code: "carrier_missing",
      text: "Record a clip or choose a 16-bit PCM WAV file to carry the secret." });
    return advice;
  }
  if (wav.error) {
    const alternatives = viableModes(secretBytes, "audio");
    advice.push({ level: "error", code: "carrier_invalid", switchTo: alternatives,
      text: `${wav.error} Record again or choose a 16-bit PCM WAV${switchHint(alternatives)}.` });
    return advice;
  }
  if (secretIssue?.level === "error" || !secretBytes) return advice;
  const capacity = audioSecretCapacity(wav.totalSamples);
  const fraction = payloadBits(secretBytes) / wav.totalSamples;
  const samplesPerSecond = Math.max(1, wav.sampleRate * wav.numChannels);
  if (secretBytes > capacity) {
    const neededSamples = Math.ceil(payloadBits(secretBytes) / AUDIO_MAX_FRACTION);
    const extraSeconds = Math.max(1, Math.ceil((neededSamples - wav.totalSamples) / samplesPerSecond));
    const alternatives = viableModes(secretBytes, "audio");
    const longer = wav.recorded
      ? `Record about ${extraSeconds} s longer`
      : `Choose a WAV at least ${extraSeconds} s longer`;
    advice.push({ level: "error", code: "audio_capacity", switchTo: alternatives,
      text: `Secret is too large for this clip (max ${capacity.toLocaleString()} bytes). ${longer}, shorten the secret by ${(secretBytes - capacity).toLocaleString()} bytes${switchHint(alternatives)}.` });
  } else if (fraction > AUDIO_WARN_FRACTION) {
    advice.push({ level: "warn", code: "audio_density",
      text: `This uses ${(fraction * 100).toFixed(1)}% of the clip's hiding space. A longer clip makes the hidden data harder to detect.` });
  } else {
    advice.push({ level: "ok", code: "audio_ok", text: "Looks good: the secret fits comfortably in this clip." });
  }
  return advice;
}

/**
 * @param {{ secret: string, cover: string }} input
 */
export function adviseText({ secret, cover }) {
  const advice = [];
  const secretIssue = secretAdvice(secret);
  if (secretIssue) advice.push(secretIssue);
  const secretBytes = utf8Length(secret);
  const visible = cover || "";
  if (!visible.trim()) {
    advice.push({ level: "info", code: "cover_missing",
      text: "Write the visible cover message your contact will see in the chat." });
    return advice;
  }
  if (/[‌‍]/.test(visible)) {
    advice.push({ level: "error", code: "cover_conflict", text: `${COVER_CONFLICT} Rewrite the cover without those emoji.` });
    return advice;
  }
  if (secretIssue?.level === "error" || !secretBytes) return advice;
  const capacity = secretCapacity(visible);
  if (secretBytes > capacity) {
    const alternatives = viableModes(Number.MAX_SAFE_INTEGER, "text");
    // A shorter cover frees space, but only if the secret fits an empty-ish cover.
    const fitsShorterCover = secretBytes <= secretCapacity(visible.slice(0, MIN_NATURAL_COVER_CHARS));
    advice.push({ level: "error", code: "text_capacity", switchTo: alternatives,
      text: `Secret is too large for text hiding with this cover (max ${capacity.toLocaleString()} bytes). ${fitsShorterCover ? "Shorten the cover, " : ""}Shorten the secret by ${(secretBytes - capacity).toLocaleString()} bytes${switchHint(alternatives)}.` });
    return advice;
  }
  const trimmed = visible.trim();
  // Every extra visible character costs 1/8 byte of hidden capacity.
  const spareCoverChars = (capacity - secretBytes) * 8;
  if (trimmed.length < MIN_NATURAL_COVER_CHARS || trimmed.split(/\s+/).length < 4) {
    advice.push({ level: "warn", code: "cover_short", switchTo: ["image", "audio"],
      text: spareCoverChars >= MIN_NATURAL_COVER_CHARS
        ? "The cover is very short for a message that carries hidden data. Lengthen it into a natural sentence or two."
        : "The cover is very short and there is little room to lengthen it. Consider Image or Audio mode for this secret." });
  } else if (secretBytes > trimmed.length) {
    advice.push({ level: "warn", code: "cover_disproportionate", switchTo: ["image", "audio"],
      text: "The hidden part is larger than the visible text. A longer, natural-sounding cover (or Image/Audio mode) is less suspicious." });
  } else {
    advice.push({ level: "ok", code: "text_ok", text: "Looks good: the cover reads naturally and the secret fits." });
  }
  return advice;
}

/** Advice for whichever mode is active; returns { advice, blocking }. */
export function adviseStego(mode, input) {
  const advice = mode === "image" ? adviseImage(input) : mode === "audio" ? adviseAudio(input) : adviseText(input);
  const blocking = advice.some((item) => item.level === "error" || item.code === "secret_missing"
    || item.code === "cover_missing" || item.code === "carrier_missing");
  return { advice, blocking };
}
