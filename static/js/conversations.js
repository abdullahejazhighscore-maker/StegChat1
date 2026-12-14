/** Per-contact conversation threads: each contact gets its own message area. */

const USERNAME_PATTERN = /^[a-z0-9_]{3,32}$/;

/**
 * @param {object} options
 * @param {HTMLElement} options.list The #messages-list container.
 * @param {HTMLInputElement} options.recipientInput The "To" field.
 * @param {() => string} options.selectedRecipient Normalised recipient username.
 */
export function createConversations({ list, recipientInput, selectedRecipient }) {
  const threads = new Map();
  const unread = new Map();
  const tabs = document.createElement("div");
  tabs.className = "conversation-tabs is-hidden";
  tabs.setAttribute("role", "tablist");
  tabs.setAttribute("aria-label", "Conversations");
  list.before(tabs);

  function threadFor(peer) {
    let thread = threads.get(peer);
    if (!thread) {
      thread = document.createElement("div");
      thread.className = "message-thread is-hidden";
      thread.dataset.peer = peer;
      list.appendChild(thread);
      threads.set(peer, thread);
    }
    return thread;
  }

  function openConversation(peer) {
    // Reuse the normal recipient flow so contact approval and key checks still run.
    recipientInput.value = peer;
    recipientInput.dispatchEvent(new Event("input", { bubbles: true }));
    recipientInput.focus();
  }

  function renderTabs() {
    const active = selectedRecipient();
    tabs.replaceChildren();
    for (const peer of threads.keys()) {
      const tab = document.createElement("button");
      tab.type = "button";
      tab.className = "conversation-tab";
      tab.setAttribute("role", "tab");
      tab.setAttribute("aria-selected", peer === active ? "true" : "false");
      if (peer === active) tab.classList.add("conversation-tab--active");
      // SECURITY: usernames are shown with textContent only.
      const label = document.createElement("span");
      label.textContent = peer;
      tab.appendChild(label);
      const count = unread.get(peer) || 0;
      if (count > 0) {
        const badge = document.createElement("span");
        badge.className = "conversation-badge";
        badge.textContent = String(count);
        badge.setAttribute("aria-label", `${count} unread`);
        tab.appendChild(badge);
      }
      tab.addEventListener("click", () => openConversation(peer));
      tabs.appendChild(tab);
    }
    tabs.classList.toggle("is-hidden", threads.size === 0);
  }

  /** Show only the thread of the currently selected contact. */
  function sync() {
    const active = selectedRecipient();
    unread.delete(active);
    for (const [peer, thread] of threads) thread.classList.toggle("is-hidden", peer !== active);
    renderTabs();
    list.scrollTop = list.scrollHeight;
  }

  /**
   * Add a rendered message item to the conversation with `peer`.
   * Incoming messages for a contact that is not on screen raise an unread badge.
   */
  function add(peer, item, { incoming = false } = {}) {
    if (!USERNAME_PATTERN.test(peer)) {
      // Unknown peer shape: fall back to the visible area rather than dropping the message.
      list.appendChild(item);
      list.scrollTop = list.scrollHeight;
      return;
    }
    const thread = threadFor(peer);
    thread.appendChild(item);
    if (incoming && selectedRecipient() === "") {
      // Nothing selected yet, so open the sender's conversation.
      openConversation(peer);
      return;
    }
    if (incoming && selectedRecipient() !== peer) {
      unread.set(peer, (unread.get(peer) || 0) + 1);
    }
    sync();
  }

  recipientInput.addEventListener("input", sync);
  return { add, sync };
}
