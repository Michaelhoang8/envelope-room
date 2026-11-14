import { inspect, MAX_BYTES } from "./core.js";
const $ = (id) => document.getElementById(id),
  worker = new Worker("/worker.js", { type: "module" });
let mode = "seal",
  input = null,
  output = null,
  metadata = null,
  filename = "",
  busy = false,
  sequence = 0;
function message(text, error = false) {
  $("message").textContent = text;
  $("message").classList.toggle("error", error);
}
function el(tag, text) {
  const n = document.createElement(tag);
  n.textContent = text;
  return n;
}
function discardOutput() {
  if (output) output.fill(0);
  output = null;
  metadata = null;
  $("download").disabled = $("report").disabled = true;
  $("recover").hidden = true;
}
function showMetadata(data) {
  $("metadata").replaceChildren();
  if (!data) {
    $("metadata").append(
      el(
        "p",
        "Authenticated encryption with AES-256-GCM. A fresh salt and nonce for every seal.",
      ),
    );
    return;
  }
  $("metadata").append(
    el(
      "p",
      data.authenticated
        ? mode === "seal"
          ? "Envelope created successfully."
          : "Authentication verified before recovery."
        : "Header only · not yet authenticated.",
    ),
    el("p", `${data.algorithm} · ${data.tagBits}-bit tag`),
    el("p", `${data.kdf} · ${data.iterations.toLocaleString()} iterations`),
    el(
      "p",
      `${data.plaintextBytes.toLocaleString()} original bytes · ${data.envelopeBytes.toLocaleString()} envelope bytes`,
    ),
  );
  if (data.ciphertextSha256) {
    const p = el("p", "Envelope SHA-256: ");
    p.append(el("code", data.ciphertextSha256));
    $("metadata").append(p);
  }
}
function sync() {
  const art = document.querySelector(".envelope-art");
  art.classList.toggle("sealed", !!metadata?.authenticated && mode === "seal");
  art.classList.toggle("opened", !!metadata?.authenticated && mode === "open");
  art.classList.toggle("working", busy);
  $("seal-state").textContent = busy
    ? "Processing locally"
    : metadata?.authenticated
      ? mode === "seal"
        ? "Envelope sealed"
        : "Authentication verified"
      : input
        ? mode === "seal"
          ? "Ready to seal"
          : "Header unverified"
        : "No file selected";
  $("seal-state").classList.toggle("verified", !!metadata?.authenticated);
  for (const id of [
    "seal-mode",
    "open-mode",
    "choose",
    "example",
    "clear",
    "password",
    "confirmation",
  ])
    $(id).disabled = busy;
  $("execute").disabled = busy || !input;
  $("execute").textContent = busy
    ? "Working locally…"
    : mode === "seal"
      ? "Seal this file"
      : "Authenticate and recover";
  $("seal-mode").setAttribute("aria-pressed", String(mode === "seal"));
  $("open-mode").setAttribute("aria-pressed", String(mode === "open"));
  $("confirmation-label").hidden = mode === "open";
  $("confirmation").required = mode === "seal";
  $("example").hidden = mode === "open";
  $("filename").textContent = input ? filename : "No file selected";
  $("filesize").textContent = input
    ? `${input.length.toLocaleString()} bytes selected`
    : mode === "seal"
      ? "Up to 8 MiB · any file type"
      : "ENVROOM1 envelopes · .envr";
  $("file-label").textContent =
    mode === "seal" ? "Choose the contents" : "Choose an envelope";
  $("password-note").textContent =
    mode === "seal"
      ? "Use a long, unique passphrase. At least 12 characters; spaces are preserved."
      : "Enter the original passphrase exactly. No trimming or normalization.";
  $("download").disabled = busy || !output;
  $("report").disabled = busy || !metadata;
  $("recover").hidden = mode !== "seal" || !output;
}
function clear() {
  sequence++;
  discardOutput();
  if (input) input.fill(0);
  input = null;
  filename = "";
  $("password").value = $("confirmation").value = "";
  $("file").value = "";
  showMetadata(null);
  sync();
  message("Workspace cleared. Downloaded files are unaffected.");
}
function setMode(next) {
  if (busy) return;
  clear();
  mode = next;
  sync();
  message(
    next === "seal"
      ? "Choose a file or load the fictional example."
      : "Choose an envelope, then enter its original passphrase.",
  );
}
function load(bytes, name) {
  discardOutput();
  if (input) input.fill(0);
  input = bytes;
  filename = name;
  $("password").value = $("confirmation").value = "";
  showMetadata(mode === "open" ? inspect(input) : null);
  sync();
  message(
    mode === "open"
      ? "Header parsed. Its contents are untrusted until authentication succeeds."
      : "File loaded. Enter and repeat a passphrase.",
  );
}
function download(name, bytes, type = "application/octet-stream") {
  const url = URL.createObjectURL(new Blob([bytes], { type })),
    a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
$("seal-mode").onclick = () => setMode("seal");
$("open-mode").onclick = () => setMode("open");
$("clear").onclick = clear;
$("choose").onclick = () => $("file").click();
$("example").onclick = () =>
  load(
    new TextEncoder().encode(
      "Envelope Room sample\nRecord: DEMO-2048\nStatus: test data\n",
    ),
    "sample-record.txt",
  );
$("file").onchange = async () => {
  const file = $("file").files[0];
  if (!file) return;
  clear();
  const loadId = sequence;
  try {
    if (file.size > (mode === "seal" ? MAX_BYTES : MAX_BYTES + 60))
      throw Error("This file exceeds the 8 MiB payload limit.");
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (loadId !== sequence) {
      bytes.fill(0);
      return;
    }
    if (mode === "open") inspect(bytes);
    load(bytes, file.name);
  } catch (error) {
    message(error.message, true);
  } finally {
    $("file").value = "";
  }
};
for (const id of ["password", "confirmation"])
  $(id).oninput = () => {
    discardOutput();
    showMetadata(mode === "open" && input ? inspect(input) : null);
    sync();
  };
$("operation").onsubmit = (e) => {
  e.preventDefault();
  if (busy || !input) return;
  discardOutput();
  if (mode === "seal" && $("password").value !== $("confirmation").value) {
    message("The passphrases do not match.", true);
    return;
  }
  const password = $("password").value;
  busy = true;
  sync();
  showMetadata(null);
  message(
    mode === "seal"
      ? "Deriving a key and sealing the file locally…"
      : "Deriving a key and verifying the authentication tag…",
  );
  worker.postMessage({
    id: ++sequence,
    mode,
    password,
    bytes: input.slice().buffer,
  });
  $("password").value = $("confirmation").value = "";
};
worker.onmessage = ({ data }) => {
  if (data.id !== sequence) return;
  busy = false;
  if (data.error) {
    discardOutput();
    showMetadata(mode === "open" && input ? inspect(input) : null);
    sync();
    message(data.error, true);
    return;
  }
  output = new Uint8Array(data.bytes);
  metadata = data.metadata;
  showMetadata(metadata);
  sync();
  $("download").textContent =
    mode === "seal" ? "Download sealed.envr" : "Download recovered.bin";
  message(
    mode === "seal"
      ? "Sealed. Save the envelope and keep the passphrase separately."
      : "Authentication passed. Recovered bytes are ready to download.",
  );
};
worker.onerror = () => {
  busy = false;
  discardOutput();
  sync();
  $("execute").disabled = true;
  message("The crypto worker failed. Reload before trying again.", true);
};
$("download").onclick = () => {
  if (output)
    download(mode === "seal" ? "sealed.envr" : "recovered.bin", output);
};
$("report").onclick = () => {
  if (metadata)
    download(
      "envelope-room-report.json",
      JSON.stringify(metadata, null, 2) + "\n",
      "application/json",
    );
};
$("recover").onclick = () => {
  if (!output || busy) return;
  const envelope = output.slice();
  setMode("open");
  load(envelope, "sealed.envr");
};
sync();
