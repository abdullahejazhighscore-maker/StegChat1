/**
 * Window-blur Privacy Shield and the non-sensitive preference store.
 *
 * When enabled in Settings, switching tabs or leaving the window blurs the
 * whole workspace (messages, media, revealed secrets, safety-number popovers
 * and open dialogs) until the user clicks "Click to show your chats".
 *
 * - Pure CSS classes; no inline styles.
 * - Native file pickers and microphone permission prompts also blur the
 *   window. Those are announced via a click on input[type=file] or the
 *   "stegchat:native-prompt" event, and blur is ignored until focus returns.
 * - Only a boolean is stored, under the single "stegchat.prefs" key. This is a
 *   shoulder-surfing control: it does not stop screenshots or page inspection.
 */

export const PREFS_KEY = "stegchat.prefs";
const NATIVE_PROMPT_GRACE_MS = 60000;

export function readPrefs() {
  try {
    const parsed = JSON.parse(localStorage.getItem(PREFS_KEY) || "{}");
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

export function writePrefs(update) {
  const next = { ...readPrefs(), ...update };
  // SECURITY: only known non-sensitive booleans are ever stored.
  const safe = { privacyShield: next.privacyShield === true };
  try { localStorage.setItem(PREFS_KEY, JSON.stringify(safe)); }
  catch { /* the preference still applies for this page */ }
  return safe;
}

export function initPrivacyShield({ toggle, shieldDialog, revealButton }) {
  if (!shieldDialog || typeof shieldDialog.showModal !== "function") return null;
  let enabled = readPrefs().privacyShield === true;
  let suppressedUntil = 0;
  let shielded = false;

  function apply() {
    document.body.classList.toggle("privacy-shield-on", enabled);
    if (toggle) toggle.checked = enabled;
    if (!enabled) unshield();
  }

  function shield() {
    if (!enabled || shielded || Date.now() < suppressedUntil) return;
    shielded = true;
    document.body.classList.add("is-shielded");
    // A modal dialog sits in the top layer above any other open dialog, so the
    // reveal button stays clickable even while the Stego popup is open.
    try { shieldDialog.showModal(); } catch { shieldDialog.setAttribute("open", ""); }
  }

  function unshield() {
    shielded = false;
    document.body.classList.remove("is-shielded");
    if (shieldDialog.open) shieldDialog.close();
  }

  function suppress() { suppressedUntil = Date.now() + NATIVE_PROMPT_GRACE_MS; }

  window.addEventListener("blur", shield);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") {
      suppressedUntil = 0; // leaving the tab always shields
      shield();
    }
  });
  window.addEventListener("focus", () => {
    if (suppressedUntil) setTimeout(() => { suppressedUntil = 0; }, 500);
  });
  window.addEventListener("stegchat:native-prompt", suppress);
  document.addEventListener("click", (event) => {
    const target = event.target;
    if (target instanceof HTMLInputElement && target.type === "file") suppress();
  }, true);
  document.addEventListener("change", (event) => {
    if (event.target instanceof HTMLInputElement && event.target.type === "file") suppressedUntil = 0;
  }, true);

  revealButton?.addEventListener("click", unshield);
  shieldDialog.addEventListener("cancel", (event) => { event.preventDefault(); unshield(); });

  toggle?.addEventListener("change", () => {
    enabled = writePrefs({ privacyShield: toggle.checked }).privacyShield;
    apply();
  });

  apply();
  return { isEnabled: () => enabled, shield, unshield };
}
