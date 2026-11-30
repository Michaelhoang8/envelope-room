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
const modes = ["Base", "PSK", "Auth", "AuthPSK"];
const suites = { 1: "AES-128-GCM", 3: "ChaCha20-Poly1305" };
const scenarios = {
  clean: "Unmodified sequence",
  "altered-tag": "Altered tag + retry",
  "altered-aad": "Altered AAD + retry",
  "out-of-order": "Early delivery + retry",
  "same-context-replay": "Same-context replay",
  "wrong-info": "Wrong setup info",
  "wrong-psk": "Wrong preshared key",
  "wrong-sender": "Wrong sender public key",
  "truncated-encapsulation": "Truncated encapsulation",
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
            `<button class="history-row" data-study="${row.id}"><strong>${escape(row.request.title)}</strong><span>${escape(scenarios[row.request.scenario])} · ${escape(row.state)} · ${time(row.created)}</span></button>`,
        )
        .join("")
    : "<p>No studies in this workspace.</p>";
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
  $("#notice").textContent = "Loading study…";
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
  $("#attempt-label").textContent = `Attempt ${study.attempt}`;
  $("#suite-label").textContent =
    `${modes[Number(config.vector[1])]} / X25519 · HKDF-SHA256`;
  $("#download").hidden = !study.report;
  $("#download").href = `/api/studies/${study.id}?download=1`;
  $("#cancel").hidden = !running || Boolean(study.cancel_requested);
  $("#empty").hidden = Boolean(study.report);
  $("#workbench").hidden = !study.report;
  if (!study.report) {
    $("#empty p").textContent = running
      ? "Executing owned Rust and Go adapters…"
      : "This study has no published result.";
    $("#empty .secondary").textContent =
      study.error ||
      (study.cancel_requested
        ? "Cancellation requested."
        : "Only a complete verified result is published.");
    $("#empty-new").hidden = running;
    return;
  }
  $("#context-mode").textContent = modes[Number(config.vector[1])];
  $("#context-aead").textContent = suites[config.vector[4]];
  $("#context-source").textContent =
    `CFRG vector ${study.report.source_vector_index}`;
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
    return "Binary data · inspect hexadecimal bytes";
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
    ? "Context not created"
    : `${attempt.source_sequence + 1} of 257`;
  $("#sender-check").textContent = "257 ciphertexts + 3 exporters match source";
  $("#delivery-label").textContent = rejectedInput
    ? "Input boundary"
    : `Delivery ${state.position + 1} of ${count}`;
  $("#wire-status").textContent = rejectedInput
    ? "Rejected before setup"
    : rejected
      ? "Authentication failed"
      : "Authenticated";
  $(".wire").dataset.rejected = String(rejected);
  $(".receiver").dataset.rejected = String(rejected);
  $("#mutation-label").textContent = rejectedInput
    ? "31-byte encapsulation; 32 required"
    : attempt.mutation === "none"
      ? "Unmodified wire message"
      : `Authored exercise: ${attempt.mutation}`;
  const sequence = step?.sequence_before || 0;
  $("#nonce").textContent = rejectedInput
    ? "No nonce established"
    : (BigInt("0x" + report.reference.base_nonce) ^ BigInt(sequence))
        .toString(16)
        .padStart(24, "0");
  $("#receiver-sequence").textContent = rejectedInput
    ? "—"
    : `${step.sequence_before} → ${step.sequence_after}`;
  $("#plaintext-state").textContent = rejected
    ? "None"
    : `${step.data.length / 2} bytes`;
  $("#receiver-check").textContent = rejectedInput
    ? receive.response.error
    : rejected
      ? "No plaintext returned; success count unchanged"
      : "Plaintext matches the published message";
  const failed =
    receive.response.steps?.filter((s) => s.status !== "opened").length || 0;
  $("#sequence-summary").textContent = rejectedInput
    ? "Input rejected before any open"
    : `${count - failed} opened · ${failed} rejected`;
  $("#overview").innerHTML = Array.from(
    { length: count },
    (_, i) =>
      `<i class="${rejectedInput || receive.response.steps[i].status !== "opened" ? "rejected " : ""}${i === state.position ? "selected" : ""}" data-index="${i}"></i>`,
  ).join("");
  $("#overview").setAttribute(
    "aria-label",
    rejectedInput
      ? "Input rejected before processing"
      : `${count} deliveries: ${count - failed} opened, ${failed} rejected; selected delivery ${state.position + 1}`,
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
    ? "Encapsulation bytes"
    : "Wire bytes";
  $("#cipher-length").textContent = `${wire.length / 2} bytes`;
  $("#cipher-bytes").innerHTML = byteCells(wire, reference, !rejectedInput);
  $("#reference-bytes").innerHTML = byteCells(reference, null, !rejectedInput);
  $("#aad-text").textContent = rejectedInput
    ? "Not processed"
    : readable(attempt.aad);
  $("#aad-hex").textContent = rejectedInput ? "" : attempt.aad;
  $("#plaintext-text").textContent = rejected
    ? "No plaintext returned"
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
  event.currentTarget.textContent = expanded ? "Hide checks" : "Show checks";
  $("#execution-detail").hidden = !expanded;
});
function renderEvidence() {
  const report = state.study.report;
  $("#call-table").innerHTML =
    `<table><thead><tr><th>Owned process</th><th>Result</th><th>Elapsed</th><th>Request SHA-256</th></tr></thead><tbody>${Object.entries(
      report.calls,
    )
      .map(
        ([name, call]) =>
          `<tr><td>${escape(name)}</td><td>${escape(call.response.status)}</td><td>${(call.elapsed_seconds * 1000).toFixed(1)} ms</td><td class="mono">${call.request_sha256.slice(0, 16)}…</td></tr>`,
      )
      .join(
        "",
      )}</tbody></table><p class="secondary">Elapsed time includes local process startup and JSON handling. These are execution observations, not cross-language performance claims.</p>`;
  $("#events").innerHTML = state.study.events
    .map(
      (event) =>
        `<div class="event"><time>${time(event.at)}</time><strong>${escape(event.kind)}</strong><p>${escape(event.detail)}</p></div>`,
    )
    .join("");
  $("#method-note").textContent =
    `Captured method ${report.method_identity}${report.method_identity === state.catalog.method_identity ? " · current executor" : " · earlier captured method"}. Complete native requests and outputs are in the export.`;
}
function sourceRow(label, value) {
  return `<div class="source-row"><dt>${escape(label)}</dt><dd>${escape(value)}</dd></div>`;
}
$("#setup-open").addEventListener("click", () => {
  const { report, send, receive } = current();
  $("#setup-content").innerHTML =
    `<p class="fixture-note">Published fixture keys only. The original source bytes are retained unchanged.</p><dl>${sourceRow("Recipient public key", send.request.pk_r)}${sourceRow("Encapsulated ephemeral public key", send.response.enc)}${sourceRow("Sender info", send.request.info)}${sourceRow("Receiver info", receive.request.info)}${sourceRow("Original recipient private serialization", report.reference.private_original)}${sourceRow("Clamped form — RFC erratum 7121", report.reference.private_clamped)}${sourceRow("Observed receiver private serialization", receive.response.recipient_private_serialized || "Context was not created")}</dl><p class="secondary">Rust serializes the clamped X25519 private key. CIRCL preserves the supplied bytes. Both produce the published recipient public key and matching cryptographic results. This display does not modify the original vectors.</p><a href="https://www.rfc-editor.org/errata/eid7121" target="_blank" rel="noreferrer">Verified erratum 7121</a>`;
  openDialog("#setup-dialog");
});
$("#source-open").addEventListener("click", () => {
  if (!state.catalog) return;
  const source = state.catalog.source;
  $("#source-content").innerHTML =
    `<p>Finalized CFRG HPKE test vectors, pinned by RFC 9180 Appendix A. Eight of 128 vectors are selected: X25519, HKDF-SHA256, two AEADs and all four modes.</p><dl>${sourceRow("Pinned commit", source.commit)}${sourceRow("Original SHA-256", source.original_sha256)}${sourceRow("Selection", "8 vectors · 2,056 sequential encryptions · 24 exporter values")}${sourceRow("Fixture ownership", "Keys, PSKs, entropy and messages are public test data.")}</dl><p>Same-context replay can fail because the expected sequence changed. Creating a fresh HPKE context does not provide application replay protection. Authentication modes do not establish sender identity by themselves or protect against a malicious recipient.</p><p class="secondary">The restricted profile and two-library agreement do not establish complete RFC compliance, implementation audit, timing resistance or production suitability. Source material retains its IETF/IRTF contribution and Trust Legal Provisions notices, separately from the app licence.</p><div class="source-links"><a href="https://www.rfc-editor.org/rfc/rfc9180.html" target="_blank" rel="noreferrer">RFC 9180</a><a href="https://github.com/cfrg/draft-irtf-cfrg-hpke/tree/${source.commit}" target="_blank" rel="noreferrer">Pinned source</a><a href="https://www.rfc-editor.org/rfc/inline-errata/rfc9180.html" target="_blank" rel="noreferrer">Verified errata</a></div>`;
  openDialog("#source-dialog");
});
try {
  state.catalog = await api("/api/catalog");
  state.initialized = true;
  await history(true);
} catch (error) {
  showError(error);
}
