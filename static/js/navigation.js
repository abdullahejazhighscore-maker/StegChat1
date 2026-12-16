/** Sidebar state, Settings, Privacy Shield, Panic Wipe, and cache wipe on logout. */
import { clearAllCachedMessages } from "./keystore.js";
import { initPrivacyShield } from "./privacy_shield.js";

const workspace = document.getElementById("workspace");
const toggle = document.getElementById("sidebar-toggle");
if (workspace && toggle) {
  const preference = "stegchat.sidebar.collapsed";
  const compactViewport = window.matchMedia("(max-width: 760px)");
  let collapsed = compactViewport.matches;
  try {
    const saved = localStorage.getItem(preference);
    if (saved !== null && !compactViewport.matches) collapsed = saved === "true";
  } catch { /* Layout remains usable when browser storage is unavailable. */ }
  function render() {
    workspace.dataset.sidebarCollapsed = String(collapsed);
    toggle.setAttribute("aria-expanded", String(!collapsed));
    toggle.setAttribute("aria-label", collapsed ? "Expand sidebar" : "Collapse sidebar");
  }
  toggle.addEventListener("click", () => {
    collapsed = !collapsed;
    render();
    try { localStorage.setItem(preference, String(collapsed)); }
    catch { /* The current page still remembers its own layout. */ }
  });
  compactViewport.addEventListener("change", ({ matches }) => {
    collapsed = matches;
    if (!matches) {
      try { collapsed = localStorage.getItem(preference) === "true"; }
      catch { /* Use the desktop default when preferences cannot be read. */ }
    }
    render();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && compactViewport.matches && !collapsed) {
      collapsed = true;
      render();
      toggle.focus();
    }
  });
  render();
}

const logoutForm = document.getElementById("logout-form");
if (logoutForm) {
  let loggingOut = false;
  logoutForm.addEventListener("submit", async (event) => {
    if (loggingOut) return;
    event.preventDefault();
    loggingOut = true;
    const username = (logoutForm.dataset.username || "").trim().toLowerCase();
    if (username) {
      await Promise.race([
        clearAllCachedMessages(username).catch(() => {}),
        new Promise((resolve) => setTimeout(resolve, 1500)),
      ]);
    }
    logoutForm.submit();
  });
}

// --- Settings dialog -------------------------------------------------------
const settingsDialog = document.getElementById("settings-dialog");
const settingsOpen = document.getElementById("settings-open-btn");
if (settingsDialog && settingsOpen && typeof settingsDialog.showModal === "function") {
  settingsOpen.addEventListener("click", () => settingsDialog.showModal());
  document.getElementById("settings-close-btn")?.addEventListener("click", () => settingsDialog.close());
  settingsDialog.addEventListener("click", (event) => {
    if (event.target === settingsDialog) settingsDialog.close(); // backdrop click
  });
}

// --- Privacy Shield --------------------------------------------------------
initPrivacyShield({
  toggle: document.getElementById("privacy-shield-toggle"),
  shieldDialog: document.getElementById("privacy-shield"),
  revealButton: document.getElementById("privacy-shield-reveal"),
});

// --- Panic Wipe (Ctrl+Shift+X or two taps on Wipe) ---------------------------
// Empties every chat and erases the encrypted message cache. It never logs out
// and never touches identity keys, trusted contacts, or the anti-replay store.
const panicButton = document.getElementById("panic-wipe-btn");
const panicLabel = document.getElementById("panic-wipe-label");
const panicToast = document.getElementById("panic-toast");
let panicArmedTimer = null;
let wiping = false;

function showPanicToast(text) {
  if (!panicToast) return;
  panicToast.textContent = text;
  panicToast.hidden = false;
  clearTimeout(showPanicToast.timer);
  showPanicToast.timer = setTimeout(() => { panicToast.hidden = true; }, 2500);
}

function disarmPanic() {
  clearTimeout(panicArmedTimer);
  panicArmedTimer = null;
  panicButton?.classList.remove("is-armed");
  if (panicLabel) panicLabel.textContent = "Wipe";
}

async function panicWipe() {
  if (wiping) return;
  wiping = true;
  disarmPanic();
  if (settingsDialog?.open) settingsDialog.close();
  // Pages with live chat state clear themselves synchronously and call preventDefault().
  const event = new CustomEvent("stegchat:panic", { cancelable: true });
  window.dispatchEvent(event);
  showPanicToast("All chats cleared");
  const username = (logoutForm?.dataset.username || "").trim().toLowerCase();
  if (username) await clearAllCachedMessages(username).catch(() => {});
  wiping = false;
  // Other workspace pages hold messages only in memory: reload to drop them.
  if (!event.defaultPrevented) window.location.reload();
}

window.addEventListener("keydown", (event) => {
  // Capture phase + preventDefault: fires inside inputs and dialogs and blocks
  // browser defaults (Firefox uses Ctrl+Shift+X to switch text direction).
  if ((event.ctrlKey || event.metaKey) && event.shiftKey && !event.altKey
    && (event.code === "KeyX" || event.key === "X" || event.key === "x")) {
    event.preventDefault();
    event.stopPropagation();
    void panicWipe();
  }
}, true);

panicButton?.addEventListener("click", () => {
  if (panicArmedTimer) { void panicWipe(); return; }
  panicButton.classList.add("is-armed");
  if (panicLabel) panicLabel.textContent = "Tap again";
  panicButton.setAttribute("aria-label", "Tap again within 3 seconds to empty all chats");
  panicArmedTimer = setTimeout(() => {
    disarmPanic();
    panicButton.setAttribute("aria-label", "Panic wipe: empty all chats");
  }, 3000);
});
