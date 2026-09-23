const PBKDF2_ITERATIONS = 600000;
const PASS_FLAG = "~p";

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder();

function toB64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromB64url(str) {
  const s = atob(str.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

async function aesKey(linkKey, passphrase, salt) {
  let raw = linkKey;
  if (passphrase) {
    const base = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveBits"]);
    const derived = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS }, base, 256));
    const both = new Uint8Array(64);
    both.set(linkKey);
    both.set(derived, 32);
    raw = new Uint8Array(await crypto.subtle.digest("SHA-256", both));
  }
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;

function renderBars(el, lengths) {
  el.replaceChildren(...lengths.map((n, i) => {
    const bar = document.createElement("span");
    bar.style.width = `${Math.min(n, 14)}ch`;
    bar.style.setProperty("--i", i);
    return bar;
  }));
}

function burn(el) {
  if (reducedMotion) return Promise.resolve();
  el.classList.add("burning");
  const count = el.children.length;
  return new Promise((r) => setTimeout(r, 500 + count * 35));
}

function showError(el, msg) {
  el.textContent = msg;
  el.hidden = false;
}

async function copy(button, text) {
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = "Copied";
    setTimeout(() => (button.textContent = "Copy"), 1800);
  } catch {
    button.textContent = "Select and copy manually";
  }
}

function initCreate() {
  const form = $("create");
  const err = $("create-error");

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.hidden = true;
    const message = $("message").value;
    const passphrase = $("passphrase").value;
    if (!message.trim()) return showError(err, "Write a secret first.");

    const button = $("seal");
    button.disabled = true;
    button.textContent = "Sealing…";
    try {
      const linkKey = crypto.getRandomValues(new Uint8Array(32));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const salt = passphrase ? crypto.getRandomValues(new Uint8Array(16)) : null;
      const key = await aesKey(linkKey, passphrase, salt);
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(message)));

      const body = { ct: toB64url(ct), iv: toB64url(iv), ttl: Number($("ttl").value) };
      if (salt) body.salt = toB64url(salt);
      const res = await fetch("/api/secret", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!res.ok) throw new Error(await res.text());
      const { id } = await res.json();

      $("link").value = `${location.origin}/s/${id}#${toB64url(linkKey)}${passphrase ? PASS_FLAG : ""}`;
      $("pass-hint").hidden = !passphrase;
      renderBars($("sealed-bars"), message.split(/\s+/).filter(Boolean).slice(0, 40).map((w) => w.length));
      form.reset();
      form.hidden = true;
      $("result").hidden = false;
      $("link").select();
    } catch (e) {
      showError(err, e.message || "Couldn't seal the secret. Check your connection and try again.");
    } finally {
      button.disabled = false;
      button.textContent = "Seal and get link";
    }
  });

  $("copy-link").addEventListener("click", (e) => copy(e.target, $("link").value));
  $("another").addEventListener("click", () => {
    $("result").hidden = true;
    form.hidden = false;
    $("message").focus();
  });
}

function initReveal() {
  const id = location.pathname.split("/")[2] || "";
  let fragment = location.hash.slice(1);
  const needsPass = fragment.endsWith(PASS_FLAG);
  if (needsPass) fragment = fragment.slice(0, -PASS_FLAG.length);
  history.replaceState(null, "", location.pathname);

  const form = $("reveal");
  const err = $("reveal-error");
  const gone = () => {
    form.hidden = true;
    $("reveal-lede").hidden = true;
    $("gone").hidden = false;
  };

  let linkKey;
  try {
    linkKey = fromB64url(fragment);
  } catch {
    linkKey = new Uint8Array();
  }
  if (linkKey.length !== 32) {
    showError(err, "This link is incomplete. Ask the sender to copy the whole link, including the part after #.");
    $("open").disabled = true;
    return;
  }
  $("pass-field").hidden = !needsPass;
  renderBars($("reveal-bars"), Array.from({ length: 18 }, () => 2 + Math.floor(Math.random() * 10)));

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.hidden = true;
    const passphrase = $("reveal-pass").value;
    if (needsPass && !passphrase) return showError(err, "Enter the passphrase the sender gave you.");

    const button = $("open");
    button.disabled = true;
    button.textContent = "Opening…";
    try {
      const res = await fetch(`/api/secret/${encodeURIComponent(id)}/open`, { method: "POST" });
      if (res.status === 404) return gone();
      if (!res.ok) throw new Error(await res.text());
      const sealed = await res.json();
      const salt = sealed.salt ? fromB64url(sealed.salt) : null;
      const key = await aesKey(linkKey, needsPass ? passphrase : "", salt);
      let plain;
      try {
        plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64url(sealed.iv) }, key, fromB64url(sealed.ct));
      } catch {
        gone();
        $("gone").querySelector(".error-lg").textContent =
          "The secret couldn't be decrypted, so the passphrase or link was wrong. It has been burned.";
        return;
      }
      $("plaintext").value = dec.decode(plain);
      await burn($("reveal-bars"));
      form.hidden = true;
      $("reveal-lede").hidden = true;
      $("revealed").hidden = false;
    } catch (e) {
      showError(err, e.message || "Couldn't reach the server. Check your connection and try again.");
      button.disabled = false;
      button.textContent = "Open and burn";
    }
  });

  $("copy-secret").addEventListener("click", (e) => copy(e.target, $("plaintext").value));
}

if ($("create")) initCreate();
if ($("reveal")) initReveal();
