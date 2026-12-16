/** Dedicated text composer; plaintext stays in controls and transient memory only. */
import { embedText, secretCapacity, validateInputs, COVER_CONFLICT } from "./text_stego.js";
// SCAN HOOK: scan cover and secret inputs before sending.
import { scanText, mergeScanCodes } from "./scanner.js";

/** Mount optional composer controls; normal Chat and PNG pages return null. */
export function createTextStegoComposer(onChange) {
  const fields = document.getElementById("text-stego-fields");
  if (!fields) return null;
  const form = document.getElementById("chat-form");
  form.insertBefore(fields.content.cloneNode(true), document.getElementById("send-btn"));
  document.querySelector(".workspace-heading h1").textContent = "Text steganography";
  document.querySelector(".workspace-heading p").textContent = "Send a cover with an encrypted hidden message.";
  const original = document.getElementById("message-input");
  const cover = document.createElement("textarea");
  cover.id = original.id; cover.className = original.className;
  cover.rows = 3; cover.maxLength = 2000; cover.autocomplete = "off";
  cover.placeholder = "Write the visible cover text";
  original.replaceWith(cover);
  const label = document.querySelector('label[for="message-input"]');
  label.classList.remove("visually-hidden"); label.textContent = "Cover text";
  form.classList.add("image-message-form");
  const secret = document.getElementById("text-stego-secret");
  const counter = document.getElementById("text-stego-capacity");
  const error = document.getElementById("text-stego-error");
  let lastScanCodes = [];

  function validate() {
    try { validateInputs(cover.value, secret.value); return true; }
    catch { return false; }
  }
  function update() {
    const used = new TextEncoder().encode(secret.value).length;
    const capacity = secretCapacity(cover.value);
    counter.textContent = `${capacity - used} UTF-8 bytes remaining (${used} of ${capacity} used).`;
    error.textContent = "";
    if (/[\u200c\u200d]/.test(cover.value)) error.textContent = COVER_CONFLICT;
    else if (used > capacity) error.textContent = `Secret is too large for this cover. Maximum: ${capacity} UTF-8 bytes.`;
    else if (!cover.value.trim()) error.textContent = "Enter a non-empty cover text.";
    else if (!secret.value.length) error.textContent = "Enter a non-empty secret message.";
    // SCAN HOOK: scan both visible cover and hidden secret for spoofing/URL warnings.
    lastScanCodes = mergeScanCodes(
      scanText(cover.value, { stegoCarriersExpected: false }).codes,
      scanText(secret.value, { stegoCarriersExpected: false }).codes
    );
    onChange();
  }
  cover.addEventListener("input", update);
  secret.addEventListener("input", update);
  // SECURITY: browser history must not restore a plaintext secret after leaving.
  window.addEventListener("pagehide", () => { secret.value = ""; });
  return {
    valid: validate,
    update,
    scanCodes() { return [...lastScanCodes]; },
    capture() { return secret.value; },
    async prepare(params, snapshot) {
      const text = await embedText({ ...params, cover: params.text, secret: snapshot });
      return { text, clear() { if (secret.value === snapshot) secret.value = ""; update(); } };
    },
  };
}
