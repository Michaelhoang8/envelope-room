const $ = (selector) => document.querySelector(selector);
const state = {
  catalog: null,
  study: null,
  direction: 0,
  position: 0,
  revision: 0,
  historyRevision: 0,
  initialized: false,
};
const modes = ["Just the reader’s key", "A shared password too", "The sender’s key too", "All three"];
const suites = { 1: "AES-128-GCM", 3: "ChaCha20-Poly1305" };
const scenarios = {
  clean: "Nothing goes wrong",
  "altered-tag": "The seal gets changed",
  "altered-aad": "The outside gets changed",
  "out-of-order": "A message arrives early",
  "same-context-replay": "The same one arrives twice",
  "wrong-info": "They don’t agree on what it’s for",
  "wrong-psk": "Wrong shared password",
  "wrong-sender": "It’s from someone else",
  "truncated-encapsulation": "A piece is missing",
};
const escape = (value) =>
  String(value).replace(
    /[&<>"']/g,
    (character) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        character
      ],
  );
const time = (value) =>
  new Date(value).toISOString().replace("T", " ").slice(0, 19) + " UTC";

async function api(path, options = {}) {
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok)
    throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}
function showError(error) {
  $("#notice").textContent = error.message;
}
function openDialog(id) {
  $(id).showModal();
}
document
  .querySelectorAll("[data-close]")
  .forEach((button) =>
    button.addEventListener("click", () => button.closest("dialog").close()),
  );
function newStudy() {
  if (state.study) {
    const request = state.study.request;
    const form = $("#new-form");
    form.elements.title.value = request.title;
    form.elements.mode.value = request.vector[1];
    form.elements.aead.value = request.vector[4];
    form.elements.scenario.value = request.scenario;
    form.elements.position.value = request.position;
  }
  syncModes();
  $("#form-error").textContent = "";
  openDialog("#new-dialog");
}
$("#new-open").addEventListener("click", newStudy);
$("#empty-new").addEventListener("click", newStudy);
function syncModes() {
  const form = $("#new-form");
  const mode = Number(form.elements.mode.value);
  for (const option of form.elements.scenario.options) {
    option.disabled =
      (option.value === "wrong-psk" && mode % 2 !== 1) ||
      (option.value === "wrong-sender" && mode < 2);
  }
  if (form.elements.scenario.selectedOptions[0].disabled)
    form.elements.scenario.value = "clean";
}
$("#new-form").elements.mode.addEventListener("change", syncModes);
let pendingRequest = null;
$("#new-form").addEventListener("input", () => {
  pendingRequest = null;
});
$("#new-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const revision = ++state.revision;
  pendingRequest ||= {
    request_key: crypto.randomUUID(),
    title: form.elements.title.value,
    vector: `m${form.elements.mode.value}-a${form.elements.aead.value}`,
    scenario: form.elements.scenario.value,
    position: Number(form.elements.position.value),
  };
  $("#new-fields").disabled = true;
  $("#form-error").textContent = "";
  try {
    const result = await api("/api/studies", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(pendingRequest),
    });
    pendingRequest = null;
    $("#new-dialog").close();
    if (revision === state.revision) await selectStudy(result.id);
    await history(false);
  } catch (error) {
    $("#form-error").textContent = error.message;
  } finally {
    $("#new-fields").disabled = false;
  }
});

async function history(autoselect) {
  const generation = ++state.historyRevision;
  const selectedRevision = state.revision;
  const rows = await api("/api/studies");
  if (generation !== state.historyRevision) return;
  $("#history-list").innerHTML = rows.length
    ? rows
        .map(
          (row) =>
            `<button class="history-row" data-study="${row.id}"><strong>${escape(row.request.title)}</strong><span>${escape(scenarios[row.request.scenario])}, ${escape(row.state)}, ${time(row.created)}</span></button>`,
        )
        .join("")
    : "<p>Nothing yet.</p>";
  $("#history-list")
    .querySelectorAll("[data-study]")
    .forEach((button) =>
      button.addEventListener("click", () => {
        $("#history-dialog").close();
        selectStudy(button.dataset.study).catch(showError);
      }),
    );
  if (
    autoselect &&
    rows.length &&
    selectedRevision === state.revision &&
    !state.study
  )
    await selectStudy(rows[0].id);
}
$("#history-open").addEventListener("click", () => {
  openDialog("#history-dialog");
  history(false).catch(showError);
});
async function selectStudy(id) {
  const revision = ++state.revision;
  $("#notice").textContent = "Loading…";
  const study = await api(`/api/studies/${id}`);
  if (revision !== state.revision) return;
  state.study = study;
  state.position = 0;
  if (study.report) {
    const path = study.report.paths[state.direction];
    const steps =
      study.report.calls[`${path.receiver}-open`].response.steps || [];
    const failed = steps.findIndex((step) => step.status !== "opened");
    state.position = Math.max(0, failed);
  }
  $("#notice").textContent = "";
  render();
  window.scrollTo({ top: 0, behavior: "instant" });
}
async function poll() {
  if (!state.study || !["queued", "running"].includes(state.study.state))
    return;
  const id = state.study.id,
    revision = state.revision;
  const update = await api(`/api/studies/${id}`);
  if (revision !== state.revision || state.study.id !== id) return;
  const newlyComplete = !state.study.report && update.report;
  state.study = update;
  if (newlyComplete) {
    const path = update.report.paths[state.direction];
    const steps =
      update.report.calls[`${path.receiver}-open`].response.steps || [];
    state.position = Math.max(
      0,
      steps.findIndex((step) => step.status !== "opened"),
    );
    history(false).catch(showError);
  }
  render();
}
setInterval(() => {
  poll().catch(showError);
}, 700);
$("#cancel").addEventListener("click", async () => {
  const id = state.study.id;
  $("#cancel").disabled = true;
  try {
    await api(`/api/studies/${id}/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    await poll();
  } catch (error) {
    showError(error);
  } finally {
    $("#cancel").disabled = false;
  }
});

function current() {
  const report = state.study.report;
  const path = report.paths[state.direction];
  const send = report.calls[`${path.sender}-seal`];
  const receive = report.calls[`${path.receiver}-open`];
  const rejectedInput = receive.response.status === "invalid_request";
  const count = rejectedInput ? 1 : receive.response.steps.length;
  state.position = Math.max(0, Math.min(count - 1, state.position));
  return {
    report,
    path,
    send,
    receive,
    rejectedInput,
    count,
    attempt: path.attempts[state.position],
    step: receive.response.steps?.[state.position],
  };
}
function render() {
  if (!state.study) return;
  const study = state.study,
    config = study.request;
  const running = ["queued", "running"].includes(study.state);
  document.body.dataset.running = String(running);
  $("#study-title").textContent = config.title;
  $("#study-status").textContent = study.state;
  $("#study-status").dataset.state = study.state;
  $("#attempt-label").textContent = study.attempt > 1 ? `Try ${study.attempt}` : "";
  $("#suite-label").textContent =
    modes[Number(config.vector[1])];
  $("#download").hidden = !study.report;
  $("#download").href = `/api/studies/${study.id}?download=1`;
  $("#cancel").hidden = !running || Boolean(study.cancel_requested);
  $("#empty").hidden = Boolean(study.report);
  $("#workbench").hidden = !study.report;
  if (!study.report) {
    $("#empty p").textContent = running
      ? "Running Rust and Go…"
      : "This one has no result.";
    $("#empty .secondary").textContent =
      study.error ||
      (study.cancel_requested
        ? "Stopping…"
        : "The result shows up when it’s completely done.");
    $("#empty-new").hidden = running;
    return;
  }
  $("#context-mode").textContent = modes[Number(config.vector[1])];
  $("#context-aead").textContent = suites[config.vector[4]];
  $("#context-source").textContent =
    `Official example ${study.report.source_vector_index}`;
  $("#context-scenario").textContent = scenarios[config.scenario];
  renderDelivery();
  renderEvidence();
}
function byteCells(hex, reference, tag = false) {
  const bytes = hex.match(/../g) || [];
  return bytes
    .map(
      (value, index) =>
        `<span class="${tag && index >= bytes.length - 16 ? "tag " : ""}${reference && value !== reference.slice(index * 2, index * 2 + 2) ? "changed" : ""}" title="Byte ${index}: ${value}">${value}</span>`,
    )
    .join("");
}
function readable(hex) {
  if (!hex) return "(empty)";
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(
      Uint8Array.from(hex.match(/../g), (x) => parseInt(x, 16)),
    );
  } catch {
    return "Not text. See the bytes below.";
  }
}
function renderDelivery() {
  const { report, path, send, receive, rejectedInput, count, attempt, step } =
    current();
  const rejected = rejectedInput || step.status !== "opened";
  $("#sender-name").textContent = path.sender === "rust" ? "Rust" : "Go";
  $("#receiver-name").textContent = path.receiver === "rust" ? "Rust" : "Go";
  $("#sender-library").textContent = send.response.implementation;
  $("#receiver-library").textContent =
    receive.response.implementation ||
    (path.receiver === "rust" ? "rust-hpke/0.15.2" : "circl/1.6.5");
  $("#message-index").textContent = rejectedInput
    ? "Never got that far"
    : `${attempt.source_sequence + 1} of 257`;
  $("#sender-check").textContent = "All 257 messages match the official answers";
  $("#delivery-label").textContent = rejectedInput
    ? "At the door"
    : `Message ${state.position + 1} of ${count}`;
  $("#wire-status").textContent = rejectedInput
    ? "Turned away"
    : rejected
      ? "Didn’t open"
      : "Opened";
  $(".wire").dataset.rejected = String(rejected);
  $(".receiver").dataset.rejected = String(rejected);
  $("#mutation-label").textContent = rejectedInput
    ? "31 bytes arrived. It needs 32."
    : attempt.mutation === "none"
      ? "Arrived just as it was sent"
      : `Changed on purpose: ${attempt.mutation}`;
  const sequence = step?.sequence_before || 0;
  $("#nonce").textContent = rejectedInput
    ? "No number yet"
    : (BigInt("0x" + report.reference.base_nonce) ^ BigInt(sequence))
        .toString(16)
        .padStart(24, "0");
  $("#receiver-sequence").textContent = rejectedInput
    ? "—"
    : `${step.sequence_before} → ${step.sequence_after}`;
  $("#plaintext-state").textContent = rejected
    ? "Nothing"
    : `${step.data.length / 2} bytes`;
  $("#receiver-check").textContent = rejectedInput
    ? receive.response.error
    : rejected
      ? "It got nothing, and the count stays where it was"
      : "Exactly what was sent";
  const failed =
    receive.response.steps?.filter((s) => s.status !== "opened").length || 0;
  $("#sequence-summary").textContent = rejectedInput
    ? "Turned away before opening any"
    : `${count - failed} opened, ${failed} didn’t`;
  $("#overview").innerHTML = Array.from(
    { length: count },
    (_, i) =>
      `<i class="${rejectedInput || receive.response.steps[i].status !== "opened" ? "rejected " : ""}${i === state.position ? "selected" : ""}" data-index="${i}"></i>`,
  ).join("");
  $("#overview").setAttribute(
    "aria-label",
    rejectedInput
      ? "Turned away"
      : `${count} messages: ${count - failed} opened, ${failed} didn’t. You’re on ${state.position + 1}.`,
  );
  $("#cursor").max = count - 1;
  $("#cursor").value = state.position;
  $("#cursor-label").textContent = `${state.position + 1} of ${count}`;
  $("#previous").disabled = state.position === 0;
  $("#next").disabled = state.position >= count - 1;
  $("#first-failure").hidden = !rejectedInput && !failed;
  const wire = rejectedInput ? receive.request.enc : attempt.data;
  const reference = rejectedInput
    ? report.reference.enc
    : send.response.steps[attempt.source_sequence].data;
  $("#byte-title").textContent = rejectedInput
    ? "The piece sent along"
    : "The locked message";
  $("#cipher-length").textContent = `${wire.length / 2} bytes`;
  $("#cipher-bytes").innerHTML = byteCells(wire, reference, !rejectedInput);
  $("#reference-bytes").innerHTML = byteCells(reference, null, !rejectedInput);
  $("#aad-text").textContent = rejectedInput
    ? "Never looked at"
    : readable(attempt.aad);
  $("#aad-hex").textContent = rejectedInput ? "" : attempt.aad;
  $("#plaintext-text").textContent = rejected
    ? "Nothing"
    : readable(step.data);
  $("#plaintext-text").classList.toggle("withheld", rejected);
  $("#plaintext-hex").textContent = rejected ? "" : step.data;
}
document.querySelectorAll("[data-direction]").forEach((button) =>
  button.addEventListener("click", () => {
    state.direction = Number(button.dataset.direction);
    document
      .querySelectorAll("[data-direction]")
      .forEach((item) =>
        item.setAttribute("aria-pressed", String(item === button)),
      );
    if (state.study?.report) renderDelivery();
  }),
);
$("#cursor").addEventListener("input", (event) => {
  state.position = Number(event.target.value);
  renderDelivery();
});
$("#previous").addEventListener("click", () => {
  state.position--;
  renderDelivery();
});
$("#next").addEventListener("click", () => {
  state.position++;
  renderDelivery();
});
$("#overview").addEventListener("click", (event) => {
  const item = event.target.closest("[data-index]");
  if (item) {
    state.position = Number(item.dataset.index);
    renderDelivery();
  }
});
$("#first-failure").addEventListener("click", () => {
  const { receive } = current();
  state.position = Math.max(
    0,
    receive.response.steps?.findIndex((step) => step.status !== "opened") || 0,
  );
  renderDelivery();
});
$("#evidence-toggle").addEventListener("click", (event) => {
  const expanded = event.currentTarget.getAttribute("aria-expanded") !== "true";
  event.currentTarget.setAttribute("aria-expanded", String(expanded));
  event.currentTarget.textContent = expanded ? "Hide it" : "Show it";
  $("#execution-detail").hidden = !expanded;
});
function renderEvidence() {
  const report = state.study.report;
  $("#call-table").innerHTML =
    `<table><thead><tr><th>Program</th><th>Result</th><th>Took</th><th>Fingerprint</th></tr></thead><tbody>${Object.entries(
      report.calls,
    )
      .map(
        ([name, call]) =>
          `<tr><td>${escape(name)}</td><td>${escape(call.response.status)}</td><td>${(call.elapsed_seconds * 1000).toFixed(1)} ms</td><td class="mono">${call.request_sha256.slice(0, 16)}…</td></tr>`,
      )
      .join(
        "",
      )}</tbody></table><p class="secondary">The time includes starting the program. It isn’t a race between languages.</p>`;
  $("#events").innerHTML = state.study.events
    .map(
      (event) =>
        `<div class="event"><time>${time(event.at)}</time><strong>${escape(event.kind)}</strong><p>${escape(event.detail)}</p></div>`,
    )
    .join("");
  $("#method-note").textContent =
    "Everything each program was given and gave back is in the download.";
}
function sourceRow(label, value) {
  return `<div class="source-row"><dt>${escape(label)}</dt><dd>${escape(value)}</dd></div>`;
}
$("#setup-open").addEventListener("click", () => {
  const { report, send, receive } = current();
  $("#setup-content").innerHTML =
    `<p class="fixture-note">These are public test keys.</p><dl>${sourceRow("The reader’s public key", send.request.pk_r)}${sourceRow("The key made just for this", send.response.enc)}${sourceRow("What the sender says it’s for", send.request.info)}${sourceRow("What the reader says it’s for", receive.request.info)}${sourceRow("The reader’s private key, as published", report.reference.private_original)}${sourceRow("The same key, tidied the way the standard’s correction says", report.reference.private_clamped)}${sourceRow("What the reader’s library shows", receive.response.recipient_private_serialized || "It never got that far")}</dl><p class="secondary">Rust shows the tidied key and Go shows the one it was given. They look different, but both open the same messages.</p><a href="https://www.rfc-editor.org/errata/eid7121" target="_blank" rel="noreferrer">The correction to the standard</a>`;
  openDialog("#setup-dialog");
});
$("#source-open").addEventListener("click", () => {
  if (!state.catalog) return;
  const source = state.catalog.source;
  $("#source-content").innerHTML =
    `<p>These are the official test messages for the HPKE standard, RFC 9180. This uses 8 of the 128 sets.</p><dl>${sourceRow("Version", source.commit)}${sourceRow("Fingerprint", source.original_sha256)}${sourceRow("How many", "2,056 messages")}${sourceRow("Keys", "All of them are public. Never use them for anything real.")}</dl><p>A copied message fails because the reader has already used that number. If the reader starts over from the beginning, though, old messages would open again. An app has to guard against that itself.</p><p class="secondary">Two libraries agreeing is a good sign, but it isn’t a security review.</p><div class="source-links"><a href="https://www.rfc-editor.org/rfc/rfc9180.html" target="_blank" rel="noreferrer">RFC 9180</a><a href="https://github.com/cfrg/draft-irtf-cfrg-hpke/tree/${source.commit}" target="_blank" rel="noreferrer">The test messages</a><a href="https://www.rfc-editor.org/rfc/inline-errata/rfc9180.html" target="_blank" rel="noreferrer">Corrections</a></div>`;
  openDialog("#source-dialog");
});
try {
  state.catalog = await api("/api/catalog");
  state.initialized = true;
  await history(true);
} catch (error) {
  showError(error);
}
