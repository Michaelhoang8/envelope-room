const $ = (id) => document.getElementById(id),
  esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;"),
  INFO = text("letters from Ana to Ben"),
  read = (b) => new TextDecoder().decode(b);
const TRY = {
  read: ["Send one on untouched", "Ben opens it. All you ever saw was the front and a pile of nonsense."],
  change: ["Change something inside", "Even one changed letter breaks the seal. Ben throws it out."],
  front: ["Change what’s on the front", "Anyone can read the front, but the seal covers it too."],
  copy: ["Deliver the same one twice", "Every letter has a number mixed into its lock. Ben already used that one."],
  order: ["Deliver them out of order", "Ben expects letter 1 before letter 2, so letter 2 stays shut until letter 1 arrives."],
  other: ["Give one to Cleo", "Only Ben’s key fits. Cleo can’t open it either."],
  fake: ["Write a fake one from Ana", "Without Ana’s own key in the lock, this works! Ben can’t tell who sealed it. Tick the box on Ana’s desk and try again."],
  caught: ["Get caught with a fake", "With Ana’s key in the lock, only Ana could have sealed it. The fake doesn’t open."],
};
let ana, ben, cleo, line, bag, table, chosen, next, done, count;

async function begin(first = true) {
  if (first) ((ana = keyPair()), (ben = keyPair()), (cleo = keyPair()), (done = new Set()));
  const sign = $("sign").checked;
  line = await writeTo(ben.open, INFO, { sender: sign ? ana : null });
  line.sign = sign;
  line.readers = new Map();
  bag = [];
  table = [];
  next = 1;
  count = 0;
  for (const words of ["Dinner at 7? I’ll bring the good cheese.", "Don’t tell Dad about the party on Saturday."]) await seal(words, "To Ben, from Ana");
  chosen = bag[0].id;
  $("letter").value = "Meet me by the big tree at noon.";
  $("front").value = "To Ben, from Ana";
  draw();
}
async function seal(words, front) {
  const inside = await line.context.seal(text(front), text(words));
  bag.push({ id: ++count, number: next++, front, was: front, inside, sealed: inside.slice(), start: line.start, note: "" });
}
/** Ben keeps a separate count for each person who starts writing to him. */
async function open(who, letter) {
  const key = who + hex(letter.start);
  if (!line.readers.has(key)) line.readers.set(key, await readFrom(who === "Ben" ? ben : cleo, letter.start, INFO, { from: line.sign ? ana.open : null }));
  return line.readers.get(key).open(text(letter.front), letter.inside);
}
async function deliver(who) {
  const letter = bag.find((l) => l.id === chosen),
    twice = table.some((t) => t.who === who && t.number === letter.number && !letter.fake && t.words),
    words = await open(who, letter);
  let why = "",
    how = words ? "" : "no";
  if (words) {
    why = letter.fake ? "Ben thinks this is from Ana. It’s yours!" : "It opened, and it’s exactly what Ana wrote.";
    if (letter.fake) (done.add("fake"), (how = "trick"));
    else done.add("read");
  } else if (who === "Cleo") ((why = "Her key doesn’t fit. It was sealed for Ben."), done.add("other"));
  else if (letter.fake) ((why = "Ana’s own key isn’t in the lock, so Ben knows it isn’t from her."), done.add("caught"));
  else if (letter.changed) ((why = "Something inside was changed after Ana sealed it."), done.add("change"));
  else if (letter.front !== letter.was) ((why = "The front was changed after Ana sealed it."), done.add("front"));
  else if (twice) ((why = `Ben’s already opened letter ${letter.number}. The same one can’t be used again.`), done.add("copy"));
  else ((why = `This is letter ${letter.number}, and Ben’s still waiting for an earlier one. Keep it and try again later.`), done.add("order"));
  table.unshift({ who, number: letter.number, words: words && read(words), front: letter.front, why, how });
  // Ones that opened, or never will, leave the bag. An early one comes back, and so does a letter Cleo couldn't open.
  const early = !words && who === "Ben" && !letter.fake && !letter.changed && letter.front === letter.was && !twice;
  if (!early && who === "Ben") bag = bag.filter((l) => l !== letter);
  if (!bag.some((l) => l.id === chosen)) chosen = bag[0]?.id;
  draw();
}

const envelope = (l) => {
  const torn = l.changed || l.front !== l.was;
  return `<svg viewBox="0 0 150 100" aria-hidden="true"><path d="M2 2h146v96H2z" fill="${l.fake ? "#cfd8e6" : "#e9c994"}" stroke="#241a12" stroke-width="3"/><path d="M2 2l73 52L148 2" fill="none" stroke="#241a12" stroke-width="3"/><path d="M2 98l52-44M148 98L96 54" stroke="#241a12" stroke-width="2"/><circle cx="75" cy="55" r="17" fill="#b0182b" stroke="#6d0a18" stroke-width="3"/><text x="75" y="62" text-anchor="middle" font-family="Show" font-size="20" fill="#ffd9d9">${l.fake ? "?" : "A"}</text>${torn ? '<path d="M64 41l9 10-7 6 10 13" fill="none" stroke="#fff" stroke-width="3"/>' : ""}</svg>`;
};
const nonsense = (b) => btoa(String.fromCharCode(...b));

function draw() {
  $("signsays").textContent = line.sign ? "" : "Changing this starts over with new letters.";
  $("bag").innerHTML = bag.map((l) => `<button data-id="${l.id}" aria-pressed="${l.id === chosen}">${envelope(l)}<small>${l.fake ? "Your fake" : `Letter ${l.number}`}${l.note ? `, ${l.note}` : ""}</small></button>`).join("") || '<p class="empty" style="grid-column:1/-1">The bag’s empty. Seal another letter.</p>';
  for (const b of $("bag").querySelectorAll("button")) b.onclick = () => ((chosen = +b.dataset.id), draw());
  const l = bag.find((x) => x.id === chosen);
  const acts = {
    "Deliver it to Ben": () => deliver("Ben"),
    "Give it to Cleo": () => deliver("Cleo"),
    "Change one letter inside": () => {
      l.inside = l.inside.slice();
      l.inside[Math.floor((l.inside.length - 16) / 2)] ^= 1;
      l.changed = l.inside.some((x, i) => x !== l.sealed[i]);
      l.note = l.changed ? "changed" : "";
    },
    "Change the front": () => {
      l.front = l.front === l.was ? l.was.replace("Ana", "Eve").replace(/^(?!.*Eve)/, "Urgent! ") : l.was;
      l.note = l.front === l.was ? "" : "new front";
    },
    "Make a copy": () => bag.splice(bag.indexOf(l) + 1, 0, { ...l, id: ++count, note: "copy" }),
    "Write a fake from Ana": fake,
  };
  $("tricks").innerHTML = Object.keys(acts).map((t, i) => `<button class="${i ? "" : "send"}" ${l || i === 5 ? "" : "disabled"}>${t}</button>`).join("");
  [...$("tricks").children].forEach((b, i) => (b.onclick = async () => (await Object.values(acts)[i](), draw(), $("tricks").children[i].focus({ preventScroll: true }))));
  if (l) {
    const now = nonsense(l.inside),
      then = nonsense(l.sealed);
    $("look").innerHTML = `<h3>What you can see</h3><p><b>On the front:</b> ${esc(l.front)}</p><p><b>Inside:</b> about ${l.inside.length - 16} letters long, and it reads</p><div class="bytes" tabindex="0">${[...now].map((c, i) => (c === then[i] || l.fake ? esc(c) : `<mark>${esc(c)}</mark>`)).join("")}</div>`;
  }
  $("look").hidden = !l;
  $("table").innerHTML = table.map((t) => `<div class="got ${t.how}"><b>${t.who} ${t.words ? "opened it" : "couldn’t open it"}</b>${t.words ? `<q>${esc(t.words)}</q>` : ""}<span>${t.why}</span></div>`).join("") || '<p class="empty">Nothing’s been delivered yet.</p>';
  $("goals").innerHTML = Object.entries(TRY).map(([k, [name, what]]) => `<li class="${done.has(k) ? "did" : ""}"><i>${done.has(k) ? "✓" : ""}</i><div><b>${name}</b>${done.has(k) ? `<p>${what}</p>` : ""}</div></li>`).join("");
  explain();
}
async function fake() {
  // Ben's lock is public, so anyone can seal something for him.
  const mine = await writeTo(ben.open, INFO),
    front = "To Ben, from Ana",
    inside = await mine.context.seal(text(front), text("Please give the postman $50. Love, Ana"));
  bag.push({ id: ++count, number: 0, front, was: front, inside, sealed: inside, start: mine.start, fake: true, note: "" });
  chosen = count;
}
const bit = (b, n = 10) => `<b>${hex(b).slice(0, n * 2)}</b>${b.length > n ? "…" : ""}`;
function explain() {
  const c = line.context;
  $("steps").innerHTML = [
    ["Ben gives everyone an open padlock. Anyone can snap it shut, but only Ben’s own key opens it.", `Ben’s padlock ${bit(ben.open)}`],
    [`Ana makes a key to use just for these letters${line.sign ? ", and adds her own key as well" : ""}. She combines it with Ben’s padlock. Ben combines his key with the other half, which came with the letters. They both land on the same secret, and you can’t.`, `Sent along with the letters ${bit(line.start)}<br>The secret they share ${bit(c.shared)}`],
    ["The secret gets stirred into a key and a starting number.", `Key ${bit(c.key, 16)}<br>Starting number ${bit(c.nonce, 12)}`],
    ["Every letter gets the next number, so no two are ever locked the same way.", [0, 1, 2].map((n) => `Letter ${n + 1} &nbsp;<b>${hex(c.number(n))}</b>`).join("<br>")],
    ["The last 16 bytes are the seal. It’s worked out from the letter, the front and the key. Change any of them and it won’t match.", bag[0] ? `The seal on this one <b>${hex(bag.find((l) => l.id === chosen).inside.slice(-16))}</b>` : "Seal a letter to see one"],
  ].map(([a, b]) => `<li><div><p>${a}</p><code>${b}</code></div></li>`).join("");
}
$("seal").onclick = async () => {
  const words = $("letter").value.trim();
  if (!words) return $("letter").focus();
  await seal(words, $("front").value.trim() || "To Ben");
  chosen = count;
  $("letter").value = "";
  draw();
};
$("sign").onchange = () => begin(false);
begin();
