/** IndexedDB storage for nonextractable identities, contact trust, replays, and encrypted disappearing message cache. */
const DB_NAME = "e2ee-chat";
const DB_VERSION = 3;
export const POST_VIEW_TTL_MS = 5 * 60 * 1000;
const MAX_CACHED_MESSAGES = 200;
// Encrypted media (images/voice notes) is cached too; cap total ciphertext per account.
export const MAX_CACHED_BYTES = 64 * 1024 * 1024;
let dbPromise = null;
const cacheKeyPromises = new Map();
const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

function contactKey(owner, username) {
  return `${owner.toLowerCase()}:${username.toLowerCase()}`;
}

function openDb() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains("identity")) db.createObjectStore("identity", { keyPath: "username" });
      if (!db.objectStoreNames.contains("seen")) db.createObjectStore("seen", { keyPath: "sigHash" });
      if (!db.objectStoreNames.contains("contacts")) {
        db.createObjectStore("contacts", { keyPath: "key" });
      } else {
        const oldStore = request.transaction.objectStore("contacts");
        if (oldStore.keyPath !== "key") {
          // SECURITY: preserve existing trust records in an atomic migration.
          // Records predating account scoping need explicit review on use.
          const records = oldStore.getAll();
          records.onsuccess = () => {
            db.deleteObjectStore("contacts");
            const store = db.createObjectStore("contacts", { keyPath: "key" });
            for (const record of records.result) {
              const owner = (record.owner || "").toLowerCase();
              store.put({ ...record, owner, key: contactKey(owner, record.username),
                needsReview: !owner || Boolean(record.needsReview) });
            }
          };
        }
      }
      if (!db.objectStoreNames.contains("cache_keys")) {
        db.createObjectStore("cache_keys", { keyPath: "username" });
      }
      if (!db.objectStoreNames.contains("messages")) {
        const msgStore = db.createObjectStore("messages", { keyPath: "recordKey" });
        msgStore.createIndex("owner", "owner", { unique: false });
        msgStore.createIndex("expiresAt", "expiresAt", { unique: false });
      }
    };
    request.onsuccess = () => {
      const db = request.result;
      db.onversionchange = () => { db.close(); dbPromise = null; };
      resolve(db);
    };
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(new Error("Close other chat tabs, then reload to update key storage"));
  }).catch((error) => { dbPromise = null; throw error; });
  return dbPromise;
}

async function runStore(name, mode, operation) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(name, mode);
    let result;
    // SECURITY: wait for commit; request success alone is not a durable write.
    tx.oncomplete = () => resolve(result);
    tx.onabort = () => reject(tx.error || new Error("Key storage transaction aborted"));
    tx.onerror = () => reject(tx.error || new Error("Key storage failed"));
    const request = operation(tx.objectStore(name));
    request.onsuccess = () => { result = request.result; };
  });
}

export async function getIdentity(username) {
  return (await runStore("identity", "readonly", (s) => s.get(username.toLowerCase()))) || null;
}
export async function saveIdentity(identity) {
  await runStore("identity", "readwrite", (s) => s.put({ ...identity, username: identity.username.toLowerCase() }));
}
export async function clearIdentity(username) {
  await runStore("identity", "readwrite", (s) => s.delete(username.toLowerCase()));
}
export async function getContact(username, owner = "") {
  const record = await runStore("contacts", "readonly", (s) => s.get(contactKey(owner, username)));
  if (record) return record;
  if (owner) {
    const legacy = await runStore("contacts", "readonly", (s) => s.get(contactKey("", username)));
    if (legacy) return { ...legacy, needsReview: true };
  }
  return null;
}
export async function saveContact(contact) {
  const owner = (contact.owner || "").toLowerCase();
  const username = contact.username.toLowerCase();
  await runStore("contacts", "readwrite", (s) => s.put({ ...contact, username, owner,
    key: contactKey(owner, username), needsReview: false, trustedAt: contact.trustedAt || Date.now() }));
}
export async function hasSeenSignature(sigHash) {
  return Boolean(await runStore("seen", "readonly", (s) => s.get(sigHash)));
}
export async function markSignatureSeen(sigHash) {
  await runStore("seen", "readwrite", (s) => s.put({ sigHash, seenAt: Date.now() }));
}

function generateRecordId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, "0")).join("");
}

function makeCacheAad(owner, peer, recordKey, expiresAt) {
  return utf8Encoder.encode(`local-cache-v1|${owner}|${peer}|${recordKey}|${String(expiresAt ?? "unviewed")}`);
}

async function encryptCachePayload(key, payloadObj, aad) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = utf8Encoder.encode(JSON.stringify(payloadObj));
  const ctBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, plaintext);
  return { iv, ct: new Uint8Array(ctBuf) };
}

async function decryptCachePayload(key, iv, ct, aad) {
  const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, key, ct);
  return JSON.parse(utf8Decoder.decode(plainBuf));
}

export async function getOrCreateCacheKey(username) {
  const owner = (username || "").trim().toLowerCase();
  if (!owner) throw new Error("username required");
  if (cacheKeyPromises.has(owner)) return cacheKeyPromises.get(owner);
  const promise = (async () => {
    const existing = await runStore("cache_keys", "readonly", (s) => s.get(owner));
    if (existing?.key) return existing.key;
    const key = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
    await runStore("cache_keys", "readwrite", (s) => s.put({ username: owner, key }));
    return key;
  })().catch((err) => {
    cacheKeyPromises.delete(owner);
    throw err;
  });
  cacheKeyPromises.set(owner, promise);
  return promise;
}

export async function saveCachedMessage(
  username,
  peer,
  payloadObj,
  { recordId = null, createdAt = Date.now(), viewedAt = null, expiresAt = null } = {}
) {
  const owner = (username || "").trim().toLowerCase();
  const peerName = (peer || "").trim().toLowerCase();
  if (!owner || !peerName) return null;
  const id = recordId || generateRecordId();
  const recordKey = `${owner}:${id}`;
  const key = await getOrCreateCacheKey(owner);
  const aad = makeCacheAad(owner, peerName, recordKey, expiresAt);
  const { iv, ct } = await encryptCachePayload(key, payloadObj, aad);
  const record = { recordKey, owner, peer: peerName, createdAt, viewedAt, expiresAt, iv, ct };

  const db = await openDb();
  await new Promise((resolve, reject) => {
    const tx = db.transaction("messages", "readwrite");
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error || new Error("Cache write aborted"));
    tx.onerror = () => reject(tx.error || new Error("Cache write failed"));
    const store = tx.objectStore("messages");
    store.put(record);
    const req = store.index("owner").getAll(IDBKeyRange.only(owner));
    req.onsuccess = () => {
      const all = req.result || [];
      // Bound both record count and encrypted bytes (media records can be MiB-sized).
      all.sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0));
      let count = all.length;
      let bytes = all.reduce((sum, r) => sum + (r.ct?.byteLength || 0), 0);
      for (const r of all) {
        if (count <= MAX_CACHED_MESSAGES && bytes <= MAX_CACHED_BYTES) break;
        if (r.recordKey === recordKey) continue;
        store.delete(r.recordKey);
        count -= 1;
        bytes -= r.ct?.byteLength || 0;
      }
    };
  });
  return { recordKey, createdAt, viewedAt, expiresAt };
}

export async function markCachedMessageViewed(username, recordKey, viewedAt, expiresAt) {
  const owner = (username || "").trim().toLowerCase();
  if (!owner || !recordKey) return false;
  const record = await runStore("messages", "readonly", (s) => s.get(recordKey));
  if (!record || record.owner !== owner || record.viewedAt !== null) return false;

  const key = await getOrCreateCacheKey(owner);
  let payload;
  try {
    const oldAad = makeCacheAad(owner, record.peer, recordKey, record.expiresAt);
    payload = await decryptCachePayload(key, record.iv, record.ct, oldAad);
  } catch {
    await deleteCachedMessage(owner, recordKey);
    return false;
  }

  const newAad = makeCacheAad(owner, record.peer, recordKey, expiresAt);
  const { iv, ct } = await encryptCachePayload(key, payload, newAad);
  await runStore("messages", "readwrite", (s) => s.put({
    ...record,
    viewedAt,
    expiresAt,
    iv,
    ct,
  }));
  return true;
}

export async function purgeExpiredCachedMessages(username) {
  const owner = (username || "").trim().toLowerCase();
  if (!owner) return [];
  const now = Date.now();
  const db = await openDb();
  const deleted = [];
  await new Promise((resolve, reject) => {
    const tx = db.transaction("messages", "readwrite");
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error || new Error("Cache purge aborted"));
    tx.onerror = () => reject(tx.error || new Error("Cache purge failed"));
    const store = tx.objectStore("messages");
    const req = store.index("owner").getAll(IDBKeyRange.only(owner));
    req.onsuccess = () => {
      for (const r of req.result || []) {
        if (r.expiresAt !== null && r.expiresAt <= now) {
          store.delete(r.recordKey);
          deleted.push(r.recordKey);
        }
      }
    };
  });
  return deleted;
}

export async function loadCachedMessages(username) {
  const owner = (username || "").trim().toLowerCase();
  if (!owner) return [];
  await purgeExpiredCachedMessages(owner);
  const db = await openDb();
  const records = await new Promise((resolve, reject) => {
    const tx = db.transaction("messages", "readonly");
    tx.onabort = () => reject(tx.error || new Error("Cache load aborted"));
    tx.onerror = () => reject(tx.error || new Error("Cache load failed"));
    const req = tx.objectStore("messages").index("owner").getAll(IDBKeyRange.only(owner));
    req.onsuccess = () => resolve(req.result || []);
  });
  if (records.length === 0) return [];

  const keyRecord = await runStore("cache_keys", "readonly", (s) => s.get(owner));
  if (!keyRecord?.key) {
    await new Promise((resolve, reject) => {
      const tx = db.transaction("messages", "readwrite");
      tx.oncomplete = () => resolve();
      tx.onabort = () => reject(tx.error || new Error("Orphan cleanup aborted"));
      tx.onerror = () => reject(tx.error || new Error("Orphan cleanup failed"));
      const store = tx.objectStore("messages");
      for (const r of records) store.delete(r.recordKey);
    });
    return [];
  }

  records.sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0));
  const out = [];
  for (const r of records) {
    try {
      const aad = makeCacheAad(owner, r.peer, r.recordKey, r.expiresAt);
      const payload = await decryptCachePayload(keyRecord.key, r.iv, r.ct, aad);
      out.push({
        recordKey: r.recordKey,
        owner: r.owner,
        peer: r.peer,
        createdAt: r.createdAt,
        viewedAt: r.viewedAt,
        expiresAt: r.expiresAt,
        payload,
      });
    } catch {
      await deleteCachedMessage(owner, r.recordKey);
    }
  }
  return out;
}

export async function clearCachedThread(username, peer) {
  const owner = (username || "").trim().toLowerCase();
  const peerName = (peer || "").trim().toLowerCase();
  if (!owner || !peerName) return;
  const db = await openDb();
  await new Promise((resolve, reject) => {
    const tx = db.transaction("messages", "readwrite");
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error || new Error("Thread clear aborted"));
    tx.onerror = () => reject(tx.error || new Error("Thread clear failed"));
    const store = tx.objectStore("messages");
    const req = store.index("owner").getAll(IDBKeyRange.only(owner));
    req.onsuccess = () => {
      for (const r of req.result || []) {
        if (r.peer === peerName) store.delete(r.recordKey);
      }
    };
  });
}

export async function deleteCachedMessage(username, recordKey) {
  const owner = (username || "").trim().toLowerCase();
  if (!owner || !recordKey) return;
  const existing = await runStore("messages", "readonly", (s) => s.get(recordKey));
  if (existing && existing.owner === owner) {
    await runStore("messages", "readwrite", (s) => s.delete(recordKey));
  }
}

export async function clearAllCachedMessages(username) {
  const owner = (username || "").trim().toLowerCase();
  if (!owner) return;
  cacheKeyPromises.delete(owner);
  const db = await openDb();
  await new Promise((resolve, reject) => {
    const tx = db.transaction(["messages", "cache_keys"], "readwrite");
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error || new Error("Cache wipe aborted"));
    tx.onerror = () => reject(tx.error || new Error("Cache wipe failed"));
    const msgStore = tx.objectStore("messages");
    const cursorReq = msgStore.index("owner").openKeyCursor(IDBKeyRange.only(owner));
    cursorReq.onsuccess = () => {
      const cursor = cursorReq.result;
      if (cursor) {
        msgStore.delete(cursor.primaryKey);
        cursor.continue();
      }
    };
    tx.objectStore("cache_keys").delete(owner);
  });
}
