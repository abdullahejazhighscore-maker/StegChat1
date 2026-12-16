/** Explicit contact requests; independent from cryptographic key trust. */
export function createPhonebook({ socket, onChange, onSelectContact = null }) {
  const element = (id) => document.getElementById(id);
  const accepted = new Set();
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const splitMode = Boolean(element("phonebook-requests-list"));
  const badges = new Map();
  const previews = new Map();
  let activePeer = "";
  let refreshNumber = 0;
  let changing = false;

  const drawerToggle = element("phonebook-drawer-toggle");
  const drawer = element("phonebook-drawer");
  if (splitMode && drawerToggle && drawer) {
    drawerToggle.addEventListener("click", () => {
      const open = drawer.hidden;
      drawer.hidden = !open;
      drawer.classList.toggle("is-hidden", !open);
      drawerToggle.setAttribute("aria-expanded", String(open));
    });
  }

  function status(message) { element("phonebook-status").textContent = message; }
  function node(tag, text, className = "") {
    const result = document.createElement(tag);
    // SECURITY: usernames and all other dynamic labels are plain text.
    result.textContent = text;
    result.className = className;
    return result;
  }
  function action(label, operation) {
    const button = node("button", label, "btn btn--ghost btn--small");
    button.type = "button";
    button.addEventListener("click", async () => {
      button.disabled = true;
      try { await operation(); }
      finally { button.disabled = false; }
    });
    return button;
  }
  function applyRowState(row, username) {
    if (!row) return;
    row.classList.toggle("is-active", username === activePeer);
    const state = badges.get(username) || { unread: 0, rejected: 0 };
    const unreadEl = row.querySelector(".contact-unread-badge");
    if (unreadEl) {
      unreadEl.textContent = String(state.unread);
      unreadEl.classList.toggle("is-hidden", state.unread <= 0);
    }
    const alertEl = row.querySelector(".contact-alert-badge");
    if (alertEl) {
      alertEl.classList.toggle("is-hidden", state.rejected <= 0);
    }
  }

  function renderSplit(contacts) {
    const list = element("phonebook-list");
    const requestsList = element("phonebook-requests-list");
    const options = element("phonebook-options");
    const pendingBadge = element("phonebook-pending-badge");
    list.replaceChildren();
    requestsList.replaceChildren();
    options.replaceChildren();

    const approved = contacts.filter((c) => c.status === "accepted");
    const pending = contacts.filter((c) => c.status !== "accepted");
    const incomingCount = pending.filter((c) => c.status === "incoming").length;
    if (pendingBadge) {
      pendingBadge.textContent = String(incomingCount);
      pendingBadge.classList.toggle("is-hidden", incomingCount <= 0);
    }

    if (!approved.length) {
      list.append(node("li", "No approved contacts yet. Use Add / Requests above to connect.", "phonebook-empty"));
    }
    for (const contact of approved) {
      const option = document.createElement("option");
      option.value = contact.username;
      options.append(option);

      const row = node("li", "", "phonebook-entry contact-row");
      row.dataset.username = contact.username;
      row.dataset.status = contact.status;

      const selectBtn = document.createElement("button");
      selectBtn.type = "button";
      selectBtn.className = "contact-select-btn";

      const avatar = node("span", contact.username.slice(0, 1).toUpperCase(), "avatar");
      avatar.setAttribute("aria-hidden", "true");
      const meta = node("div", "", "phonebook-identity");
      meta.append(node("strong", contact.username),
        node("span", previews.get(contact.username)?.text || "No messages yet", "contact-row-sub"));
      const time = node("span", previews.get(contact.username)?.time || "", "contact-row-time");

      const badgeGroup = node("span", "", "contact-badges");
      const unreadEl = node("span", "0", "conversation-badge contact-unread-badge is-hidden");
      const alertEl = node("span", "!", "contact-alert-badge is-hidden");
      alertEl.title = "Rejected message";
      badgeGroup.append(time, unreadEl, alertEl);

      selectBtn.append(avatar, meta, badgeGroup);
      selectBtn.addEventListener("click", () => {
        if (typeof onSelectContact === "function") {
          onSelectContact(contact.username);
        } else {
          const recipient = element("recipient-input");
          recipient.value = contact.username;
          recipient.dispatchEvent(new Event("input"));
        }
      });

      const removeBtn = action("Remove", () => mutate("/api/contacts/" + encodeURIComponent(contact.username), "DELETE"));
      removeBtn.classList.add("contact-remove-btn");

      row.append(selectBtn, removeBtn);
      applyRowState(row, contact.username);
      list.append(row);
    }

    if (!pending.length) {
      requestsList.append(node("li", "No pending requests.", "phonebook-empty"));
      return;
    }
    for (const contact of pending) {
      const row = node("li", "", "phonebook-entry");
      row.dataset.username = contact.username;
      row.dataset.status = contact.status;
      const identity = node("div", "", "phonebook-identity");
      identity.append(node("strong", contact.username), node("span", {
        incoming: "Wants to connect", outgoing: "Waiting for acceptance",
      }[contact.status]));
      const actions = node("div", "", "phonebook-actions");
      const path = "/api/contacts/" + encodeURIComponent(contact.username);
      if (contact.status === "incoming") {
        actions.append(action("Accept", () => mutate(path + "/accept", "POST")));
      }
      actions.append(action({ incoming: "Decline", outgoing: "Cancel request" }[contact.status],
        () => mutate(path, "DELETE")));
      row.append(identity, actions);
      requestsList.append(row);
    }
  }

  function render(contacts) {
    if (splitMode) { renderSplit(contacts); return; }
    const list = element("phonebook-list");
    const options = element("phonebook-options");
    list.replaceChildren(); options.replaceChildren();
    if (!contacts.length) list.append(node("li", "Your phonebook is empty. Send a request to someone you know.", "phonebook-empty"));
    for (const contact of contacts) {
      const row = node("li", "", "phonebook-entry");
      row.dataset.username = contact.username;
      row.dataset.status = contact.status;
      const identity = node("div", "", "phonebook-identity");
      identity.append(node("strong", contact.username), node("span", {
        accepted: "Approved contact", incoming: "Wants to connect", outgoing: "Waiting for acceptance",
      }[contact.status]));
      const actions = node("div", "", "phonebook-actions");
      const path = "/api/contacts/" + encodeURIComponent(contact.username);
      if (contact.status === "accepted") {
        const option = document.createElement("option");
        option.value = contact.username;
        options.append(option);
        actions.append(action("Chat", () => {
          const recipient = element("recipient-input");
          recipient.value = contact.username;
          recipient.dispatchEvent(new Event("input"));
          recipient.focus();
        }));
      } else if (contact.status === "incoming") {
        actions.append(action("Accept", () => mutate(path + "/accept", "POST")));
      }
      actions.append(action({accepted: "Remove", incoming: "Decline", outgoing: "Cancel request"}[contact.status],
        () => mutate(path, "DELETE")));
      row.append(identity, actions); list.append(row);
    }
  }
  async function refresh() {
    const number = ++refreshNumber;
    try {
      const response = await fetch("/api/contacts", { cache: "no-store" });
      if (!response.ok) throw new Error("phonebook unavailable");
      const data = await response.json();
      if (number !== refreshNumber) return;
      accepted.clear();
      for (const contact of data.contacts) if (contact.status === "accepted") accepted.add(contact.username);
      render(data.contacts); onChange();
    } catch {
      if (number !== refreshNumber) return;
      // SECURITY: an unavailable phonebook disables sending rather than bypassing consent.
      accepted.clear();
      element("phonebook-options").replaceChildren();
      element("phonebook-list").replaceChildren(node("li", "Phonebook unavailable. Refresh to retry.", "phonebook-empty"));
      onChange();
      status("Could not load your phonebook. Check your connection and refresh it.");
    }
  }
  async function mutate(path, method, body) {
    if (changing) return;
    changing = true;
    element("phonebook-request-button").disabled = true;
    try {
      const response = await fetch(path, { method,
        headers: { "X-CSRFToken": csrf, "Content-Type": "application/json" },
        ...(body ? { body: JSON.stringify(body) } : {}),
      });
      if (!response.ok) {
        const messages = {
          400: "Enter a different valid username.", 401: "Sign in again to update your phonebook.",
          403: "Only the recipient can accept a request.", 404: "That user or request was not found.",
          409: "That contact or request already exists. Check your phonebook below.",
          429: "Too many phonebook changes. Try again later.",
        };
        status(messages[response.status] || "Could not update your phonebook. Try again.");
        await refresh(); return;
      }
      status(path.endsWith("/accept") ? "Contact accepted. You can now message each other."
        : method === "DELETE" ? "Contact or request removed. Messaging is blocked."
          : "Request sent. Messaging unlocks when they accept.");
      if (body) element("phonebook-username").value = "";
      await refresh();
    } catch { status("Could not update your phonebook. Check your connection and retry."); }
    finally { changing = false; element("phonebook-request-button").disabled = false; }
  }
  element("phonebook-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const username = element("phonebook-username").value.trim().toLowerCase();
    if (!/^[a-z0-9_]{3,32}$/.test(username)) { status("Enter a valid username, 3–32 letters, digits or underscores."); return; }
    void mutate("/api/contacts", "POST", { username });
  });
  element("phonebook-refresh").addEventListener("click", () => { status(""); void refresh(); });
  socket.on("contacts_changed", refresh);
  socket.on("connect", refresh);
  function setActive(username) {
    activePeer = (username || "").trim().toLowerCase();
    if (!splitMode) return;
    for (const row of element("phonebook-list").querySelectorAll(".contact-row")) {
      row.classList.toggle("is-active", row.dataset.username === activePeer);
    }
  }

  function setBadge(username, { unread = 0, rejected = 0 } = {}) {
    const key = (username || "").trim().toLowerCase();
    if (!key) return;
    badges.set(key, { unread, rejected });
    if (!splitMode) return;
    for (const row of element("phonebook-list").querySelectorAll(".contact-row")) {
      if (row.dataset.username === key) {
        applyRowState(row, key);
        break;
      }
    }
  }

  /** Last-message line for a contact row. Plain text only; never hidden secrets. */
  function setPreview(username, text = "", time = "") {
    previews.set(username, { text, time });
    if (!splitMode) return;
    for (const row of element("phonebook-list").querySelectorAll(".contact-row")) {
      if (row.dataset.username !== username) continue;
      row.querySelector(".contact-row-sub").textContent = text || "No messages yet";
      row.querySelector(".contact-row-time").textContent = time;
    }
  }

  return { isAccepted: (username) => accepted.has(username), refresh, setActive, setBadge, setPreview };
}
