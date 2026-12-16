/**
 * Shared microphone recorder for voice notes and audio-stego carriers.
 *
 * Captures raw PCM (Float32) through Web Audio, so no MediaRecorder container
 * or codec is involved: callers always build a canonical 16-bit PCM WAV, which
 * the receiver's WAV scanner accepts on every browser.
 *
 * SECURITY / privacy:
 * - Every MediaStream track is stopped on stop(), cancel(), maxSeconds, and pagehide.
 * - Samples live only in memory and are dropped on cancel().
 * - A "stegchat:native-prompt" event is dispatched before asking for the
 *   microphone so the privacy shield does not blur the page during the browser's
 *   permission prompt.
 */

const active = new Set();

export class RecorderError extends Error {}

function friendlyError(error) {
  const name = error?.name || "";
  if (name === "NotAllowedError" || name === "SecurityError") {
    return "Microphone access was blocked. Allow the microphone for this site in your browser settings, then try again.";
  }
  if (name === "NotFoundError" || name === "OverconstrainedError") {
    return "No microphone was found. Connect a microphone and try again.";
  }
  if (name === "NotReadableError" || name === "AbortError") {
    return "The microphone is in use by another app. Close it and try again.";
  }
  return "Could not start recording in this browser.";
}

/** True when this browser can capture microphone audio. */
export function recordingSupported() {
  return Boolean(navigator.mediaDevices?.getUserMedia)
    && typeof (window.AudioContext || window.webkitAudioContext) === "function";
}

/**
 * Start recording. Resolves once the microphone is live.
 * @param {{ maxSeconds?: number, onTick?: (seconds: number) => void, onAutoStop?: () => void }} options
 */
export async function startRecording({ maxSeconds = 120, onTick = () => {}, onAutoStop = () => {} } = {}) {
  if (!recordingSupported()) throw new RecorderError("Audio recording is not supported in this browser.");
  window.dispatchEvent(new CustomEvent("stegchat:native-prompt"));
  let stream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({
      audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true },
    });
  } catch (error) {
    throw new RecorderError(friendlyError(error));
  }
  const AudioCtx = window.AudioContext || window.webkitAudioContext;
  let context;
  try {
    context = new AudioCtx();
    if (context.state === "suspended") await context.resume().catch(() => {});
  } catch {
    stream.getTracks().forEach((track) => track.stop());
    throw new RecorderError("Could not start recording in this browser.");
  }
  const source = context.createMediaStreamSource(stream);
  // ScriptProcessor is deprecated but universally supported and needs no extra
  // module script (keeps the strict CSP and the existing recording behaviour).
  const processor = context.createScriptProcessor(4096, 1, 1);
  const sampleRate = context.sampleRate;
  const maxFrames = Math.floor(maxSeconds * sampleRate);
  const chunks = [];
  let frames = 0;
  let finished = false;
  let tickTimer = null;

  processor.onaudioprocess = (event) => {
    if (finished) return;
    const input = event.inputBuffer.getChannelData(0);
    const take = Math.min(input.length, maxFrames - frames);
    if (take > 0) {
      chunks.push(new Float32Array(input.subarray(0, take)));
      frames += take;
    }
    if (frames >= maxFrames) {
      onAutoStop();
    }
  };
  source.connect(processor);
  processor.connect(context.destination);

  const startedAt = Date.now();
  tickTimer = setInterval(() => onTick(Math.min(maxSeconds, (Date.now() - startedAt) / 1000)), 250);

  function release() {
    if (finished) return;
    finished = true;
    clearInterval(tickTimer);
    try { source.disconnect(); } catch { /* already disconnected */ }
    try { processor.disconnect(); } catch { /* already disconnected */ }
    processor.onaudioprocess = null;
    stream.getTracks().forEach((track) => track.stop());
    void context.close().catch(() => {});
    active.delete(handle);
  }

  const handle = {
    sampleRate,
    elapsed: () => frames / sampleRate,
    isActive: () => !finished,
    /** Stop and return the captured mono samples. */
    stop() {
      release();
      const samples = new Float32Array(frames);
      let offset = 0;
      for (const chunk of chunks) { samples.set(chunk, offset); offset += chunk.length; }
      chunks.length = 0;
      return { samples, sampleRate };
    },
    /** Stop and discard everything captured. */
    cancel() {
      release();
      chunks.length = 0;
    },
  };
  active.add(handle);
  return handle;
}

/** Stop every live recording on this page (panic wipe, navigation). */
export function cancelAllRecordings() {
  for (const handle of [...active]) handle.cancel();
}

if (typeof window !== "undefined") {
  window.addEventListener("pagehide", cancelAllRecordings);
  window.addEventListener("stegchat:panic", cancelAllRecordings);
}

/** Format seconds as m:ss for recording timers. */
export function formatDuration(seconds) {
  const whole = Math.max(0, Math.floor(seconds));
  return `${Math.floor(whole / 60)}:${String(whole % 60).padStart(2, "0")}`;
}
