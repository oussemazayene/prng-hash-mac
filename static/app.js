"use strict";
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const INK = [23, 23, 28], PAPER = [251, 248, 242];
const FAM = { hash: "#2D4BD6", mac: "#E4572E", weak: "#A8A296", system: "#1F7A50" };
let GENS = [], current = "hmac_drbg";

async function api(path, body = {}) {
  const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json();
  if (j && j.error) { toast(j.error); throw new Error(j.error); }
  return j;
}
function toast(msg) { const t = $("#toast"); t.textContent = msg; t.classList.add("on"); setTimeout(() => t.classList.remove("on"), 3500); }
function b64bytes(b64) { const s = atob(b64); const a = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) a[i] = s.charCodeAt(i); return a; }
function busy(btn, on, label) {
  if (on) { btn.dataset.l = btn.innerHTML; btn.innerHTML = `<span class="spin"></span>${label || "…"}`; btn.disabled = true; }
  else { btn.innerHTML = btn.dataset.l; btn.disabled = false; }
}
const fmt = (x, d = 3) => x.toLocaleString("fr-FR", { minimumFractionDigits: d, maximumFractionDigits: d });

/* ------------------------------------------------------------ navigation */
function show(page) {
  $$(".page").forEach(p => p.classList.toggle("on", p.id === "page-" + page));
  $$(".nav").forEach(n => n.classList.toggle("on", n.dataset.page === page));
}
$$(".nav").forEach(n => n.addEventListener("click", e => { e.preventDefault(); show(n.dataset.page); history.replaceState(null, "", "#" + n.dataset.page); }));

/* ------------------------------------------------------------ logo (bruit vivant) */
(function logo() {
  const c = $("#logo"), x = c.getContext("2d"), img = x.createImageData(11, 11);
  c.width = c.height = 11;
  function tick() {
    const r = new Uint8Array(121); crypto.getRandomValues(r);
    for (let i = 0; i < 121; i++) {
      const on = r[i] & 1, k = i * 4;
      const col = on ? [228, 87, 46] : [237, 231, 219];
      img.data[k] = col[0]; img.data[k + 1] = col[1]; img.data[k + 2] = col[2]; img.data[k + 3] = 255;
    }
    x.putImageData(img, 0, 0);
  }
  tick(); setInterval(tick, 900);
})();

/* ------------------------------------------------------------ 01 générer */
function drawBits(canvas, bytes, side = 256) {
  canvas.width = canvas.height = side;
  const x = canvas.getContext("2d"), img = x.createImageData(side, side);
  for (let i = 0; i < side * side; i++) {
    const bit = (bytes[i >> 3] >> (7 - (i & 7))) & 1, k = i * 4, c = bit ? INK : PAPER;
    img.data[k] = c[0]; img.data[k + 1] = c[1]; img.data[k + 2] = c[2]; img.data[k + 3] = 255;
  }
  x.putImageData(img, 0, 0);
}
function drawHist(counts) {
  const c = $("#hist"), dpr = window.devicePixelRatio || 1, W = c.clientWidth, H = 150;
  c.width = W * dpr; c.height = H * dpr;
  const x = c.getContext("2d"); x.scale(dpr, dpr); x.clearRect(0, 0, W, H);
  const max = Math.max(...counts), mean = counts.reduce((a, b) => a + b, 0) / 256, bw = W / 256;
  x.fillStyle = "#17171C";
  counts.forEach((v, i) => { const h = (v / max) * (H - 18); x.fillRect(i * bw, H - h, Math.max(bw - .5, .6), h); });
  const y = H - (mean / max) * (H - 18);
  x.strokeStyle = "#E4572E"; x.setLineDash([5, 4]); x.lineWidth = 1.5;
  x.beginPath(); x.moveTo(0, y); x.lineTo(W, y); x.stroke(); x.setLineDash([]);
  x.font = "12px Consolas, monospace"; const lab = "moyenne attendue : " + mean.toFixed(0), tw = x.measureText(lab).width;
  x.fillStyle = "rgba(251,248,242,.92)"; x.fillRect(W - tw - 12, 0, tw + 12, 16);
  x.fillStyle = "#E4572E"; x.fillText(lab, W - tw - 6, 12);
}
function chip(g, on) {
  return `<button class="chip f-${g.family}${on ? " on" : ""}" data-id="${g.id}"><i></i>${g.label}</button>`;
}
function renderGenChips() {
  $("#gen-chips").innerHTML = GENS.map(g => chip(g, g.id === current)).join("");
  $$("#gen-chips .chip").forEach(b => b.addEventListener("click", () => { current = b.dataset.id; renderGenChips(); generate(); }));
}
async function generate() {
  const btn = $("#btn-gen"); busy(btn, true, "Génération");
  try {
    const g = GENS.find(x => x.id === current);
    const r = await api("/api/generate", { id: current, seed: $("#seed").value, n: 8192 });
    const bytes = b64bytes(r.data);
    drawBits($("#bitmap"), bytes);
    drawHist(r.hist);
    $("#bm-title").textContent = g.label + " · 65 536 bits";
    const pill = $("#bm-pill");
    pill.textContent = g.crypto ? "cryptographique" : "non cryptographique";
    pill.className = "pill " + (g.crypto ? "green" : "red");
    $("#k-ones").textContent = fmt(r.ones, 4);
    $("#k-ent").textContent = fmt(r.entropy, 3);
    $("#k-ms").textContent = r.ms < 1 ? "< 1 ms" : fmt(r.ms, 1) + " ms";
    $("#desc").textContent = g.desc;
    let hex = "";
    for (let i = 0; i < 192; i++) hex += bytes[i].toString(16).padStart(2, "0") + (i % 16 === 15 ? "\n" : i % 2 ? " " : "");
    $("#hexdump").textContent = hex;
    if (!$("#seed").value) $("#seed").placeholder = "graine utilisée : " + r.seed.slice(0, 32) + "…";
  } finally { busy(btn, false); }
}
async function wall() {
  const btn = $("#btn-wall"); busy(btn, true, "Calcul");
  const seed = $("#seed").value;
  try {
    const out = await Promise.all(GENS.map(g => api("/api/generate", { id: g.id, seed, n: 2048 })));
    $("#wall").innerHTML = GENS.map(g => `<figure><canvas data-id="${g.id}"></canvas><figcaption><i style="background:${FAM[g.family]}"></i>${g.label}</figcaption></figure>`).join("");
    GENS.forEach((g, i) => drawBits($(`#wall canvas[data-id="${g.id}"]`), b64bytes(out[i].data), 128));
  } finally { busy(btn, false); }
}
$("#btn-gen").addEventListener("click", generate);
$("#btn-wall").addEventListener("click", wall);
$("#seed-rand").addEventListener("click", () => {
  const r = new Uint8Array(32); crypto.getRandomValues(r);
  $("#seed").value = [...r].map(b => b.toString(16).padStart(2, "0")).join(""); generate();
});

/* ------------------------------------------------------------ 02 sous le capot */
let dtype = "hmac", lastState = {};
const DIAG = {
  hmac: `<svg viewBox="0 0 400 150" aria-label="Fonction Update du HMAC_DRBG">
    <defs><marker id="a1" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0L10 5L0 10z" fill="#17171C"/></marker></defs>
    <g stroke="#17171C" stroke-width="1.6" fill="none" marker-end="url(#a1)">
    <path d="M68 39H113"/><path d="M68 102H88V56H113"/><path d="M68 115H113"/><path d="M275 39H326"/><path d="M300 39V72H195V82"/><path d="M275 109H326"/></g>
    <g font-family="Consolas,monospace" font-size="13">
    <rect x="8" y="22" width="60" height="34" rx="8" fill="#17171C"/><text x="38" y="44" fill="#FFB59C" text-anchor="middle">K</text>
    <rect x="8" y="92" width="60" height="34" rx="8" fill="#17171C"/><text x="38" y="114" fill="#FFB59C" text-anchor="middle">V</text>
    <rect x="115" y="14" width="160" height="50" rx="10" fill="#E4572E"/><text x="195" y="35" fill="#fff" text-anchor="middle" font-weight="700">HMAC</text>
    <text x="195" y="53" fill="#FFE3D8" text-anchor="middle" font-size="10.5">clé K · V‖00‖données</text>
    <rect x="115" y="84" width="160" height="50" rx="10" fill="#E4572E"/><text x="195" y="105" fill="#fff" text-anchor="middle" font-weight="700">HMAC</text>
    <text x="195" y="123" fill="#FFE3D8" text-anchor="middle" font-size="10.5">clé K' · V</text>
    <rect x="328" y="22" width="64" height="34" rx="8" fill="#FBF8F2" stroke="#17171C"/><text x="360" y="44" fill="#17171C" text-anchor="middle">K'</text>
    <rect x="328" y="92" width="64" height="34" rx="8" fill="#FBF8F2" stroke="#17171C"/><text x="360" y="114" fill="#17171C" text-anchor="middle">V'</text>
    </g></svg>
    <p class="small muted">Update : K' = HMAC(K, V ‖ 0x00 ‖ données), V' = HMAC(K', V). La sortie est V = HMAC(K, V) répété.</p>`,
  hash: `<svg viewBox="0 0 400 150" aria-label="Fonctionnement du Hash_DRBG">
    <defs><marker id="a2" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0L10 5L0 10z" fill="#17171C"/></marker></defs>
    <g font-family="Consolas,monospace" font-size="13">
    <rect x="8" y="58" width="70" height="34" rx="8" fill="#17171C"/><text x="43" y="80" fill="#9FB0FF" text-anchor="middle">V</text>
    <rect x="130" y="12" width="96" height="40" rx="10" fill="#2D4BD6"/><text x="178" y="37" fill="#fff" text-anchor="middle">H(V+i)</text>
    <rect x="130" y="98" width="140" height="40" rx="10" fill="#2D4BD6"/><text x="200" y="123" fill="#fff" text-anchor="middle">H(0x03 ‖ V)</text>
    <rect x="282" y="12" width="110" height="40" rx="8" fill="#FBF8F2" stroke="#17171C"/><text x="337" y="37" fill="#17171C" text-anchor="middle">sortie</text>
    <rect x="296" y="98" width="96" height="40" rx="8" fill="#FBF8F2" stroke="#17171C"/><text x="344" y="116" fill="#17171C" text-anchor="middle">V' = V + H</text><text x="344" y="131" fill="#17171C" text-anchor="middle" font-size="11">+ C + compteur</text>
    </g>
    <g stroke="#17171C" stroke-width="1.6" fill="none" marker-end="url(#a2)">
    <path d="M78 70H104V32H128"/><path d="M78 80H104V118H128"/><path d="M226 32H280"/><path d="M270 118H294"/></g></svg>
    <p class="small muted">Mode compteur : sortie = H(V) ‖ H(V+1) ‖ … puis V est modifié de façon irréversible.</p>`,
};
function renderDiagram() { $("#diagram").innerHTML = DIAG[dtype]; }
$$("#drbg-type button").forEach(b => b.addEventListener("click", () => {
  dtype = b.dataset.v; $$("#drbg-type button").forEach(x => x.classList.toggle("on", x === b)); renderDiagram();
  $("#d-state").innerHTML = ""; $("#d-log").innerHTML = ""; $("#d-counter").textContent = "compteur —"; lastState = {};
}));
function regHTML(name, hex, old) {
  const bytes = hex.match(/../g) || [];
  const prev = old ? old.match(/../g) : null;
  const cells = bytes.map((b, i) => `<span class="${prev && prev[i] !== b ? "ch" : ""}">${b}</span>`).join("");
  return `<div class="reg"><div class="rn"><span>${name}</span><span>${bytes.length * 8} bits</span></div><div class="bytes">${cells}</div></div>`;
}
function renderDRBG(r) {
  const st = r.state, keys = Object.keys(st).filter(k => k !== "reseed_counter");
  $("#d-state").innerHTML = keys.map(k => regHTML(k, st[k], lastState[k])).join("");
  setTimeout(() => $$("#d-state .ch").forEach(s => s.classList.remove("ch")), 1600);
  lastState = st;
  $("#d-counter").textContent = "compteur de reseed = " + st.reseed_counter;
  const label = { init: "initialisation", instantiate: "instanciation", reseed: "reseed", additional: "entrée additionnelle",
                  generate: "génération", hashgen: "génération", update: "mise à jour de l'état" };
  const firstNew = r.trace.findIndex(t => t.first);
  $("#d-log").innerHTML = r.trace.map((t, i) => `<li class="${i >= Math.max(firstNew, r.trace.length - 4) ? "new" : ""}">
      <div class="st">${String(i + 1).padStart(2, "0")} · ${label[t.step] || t.step}</div>
      <div class="nt">${t.note || ""}</div>
      ${t.output ? `<div class="out">sortie : ${t.output}</div>` : ""}</li>`).reverse().join("");
}
async function drbg(op) {
  const body = { op, type: dtype, entropy: $("#d-ent").value, nonce: $("#d-non").value, pers: $("#d-pers").value,
                 n: +$("#d-n").value, add: $("#d-add").value, pr: $("#d-pr").checked };
  if (op === "instantiate") lastState = {};
  if (op === "reseed") body.entropy = "";
  renderDRBG(await api("/api/drbg", body));
}
$("#d-inst").addEventListener("click", () => drbg("instantiate"));
$("#d-gen").addEventListener("click", () => drbg("generate"));
$("#d-res").addEventListener("click", () => drbg("reseed"));

/* ------------------------------------------------------------ 03 tester */
let testSel = new Set(["hmac_drbg", "hash_drbg", "mt", "lcg"]);
function renderTestChips() {
  $("#test-chips").innerHTML = GENS.map(g => chip(g, testSel.has(g.id))).join("");
  $$("#test-chips .chip").forEach(b => b.addEventListener("click", () => {
    testSel.has(b.dataset.id) ? testSel.delete(b.dataset.id) : testSel.add(b.dataset.id); renderTestChips();
  }));
}
async function runTests() {
  if (!testSel.size) return toast("Choisissez au moins un générateur.");
  const btn = $("#btn-tests"); busy(btn, true, "Tests en cours");
  const ids = GENS.filter(g => testSel.has(g.id)).map(g => g.id);
  try {
    const t0 = performance.now();
    const r = await api("/api/tests", { ids, seqs: +$("#t-seqs").value });
    const tests = r.table[0].tests;
    let h = `<table><tr><th>Test (${r.seqs} × ${r.bits.toLocaleString("fr-FR")} bits)</th>` +
            r.table.map(g => `<th class="g">${g.label}</th>`).join("") + "</tr>";
    tests.forEach((t, i) => {
      h += `<tr><td>${t.label}</td>` + r.table.map(g => {
        const c = g.tests[i], ok = c.passed >= r.min_pass;
        return `<td><div class="cell ${ok ? "ok" : "ko"}">${c.passed}/${r.seqs}<small>p̄ = ${fmt(c.p_mean, 2)}</small></div></td>`;
      }).join("") + "</tr>";
    });
    h += `<tr class="sum"><td>Verdict</td>` + r.table.map(g => {
      const bad = g.tests.filter(c => c.passed < r.min_pass).length;
      return `<td><div class="cell ${bad ? "ko" : "ok"}">${bad ? bad + " test(s) échoué(s)" : "conforme"}</div></td>`;
    }).join("") + "</tr></table>";
    $("#t-table").innerHTML = h; $("#t-table").classList.remove("muted");
    $("#t-info").textContent = `seuil NIST : au moins ${r.min_pass}/${r.seqs} séquences réussies · ${fmt((performance.now() - t0) / 1000, 1)} s`;
  } finally { busy(btn, false); }
}
$("#btn-tests").addEventListener("click", runTests);

/* ------------------------------------------------------------ 04 attaquer */
async function attackMT() {
  const btn = $("#btn-mt"); busy(btn, true, "Observation");
  const grid = $("#mt-grid"); grid.innerHTML = "<i></i>".repeat(624); $("#mt-res").innerHTML = "";
  try {
    const r = await api("/api/attack/mt");
    const cells = $$("#mt-grid i");
    for (let i = 0; i < 624; i += 12) { cells.slice(i, i + 12).forEach(c => c.classList.add("seen")); await new Promise(f => setTimeout(f, 12)); }
    const ok = r.predicted.every((v, i) => v === r.actual[i]);
    $("#mt-res").innerHTML = `<p class="small">624 sorties observées → état reconstruit en ${fmt(r.ms, 1)} ms. Prédictions :</p>
      <table class="ptable"><tr><th>#</th><th>prédit</th><th>réel</th><th></th></tr>` +
      r.predicted.slice(0, 6).map((v, i) => `<tr><td>${625 + i}</td><td>${v.toString(16).padStart(8, "0")}</td><td>${r.actual[i].toString(16).padStart(8, "0")}</td><td class="${v === r.actual[i] ? "ok-t" : "ko-t"}">${v === r.actual[i] ? "✓" : "✗"}</td></tr>`).join("") +
      `</table><div class="verdict ${ok ? "bad" : "good"}">Jeton « secret » prédit : ${r.token_pred}<br>Jeton réellement généré : ${r.token_real}<br>${r.token_pred === r.token_real ? "Identiques : l’attaquant connaît tout le futur." : "Différents."}</div>`;
  } finally { busy(btn, false); }
}
async function attackState() {
  const btn = $("#btn-st"); busy(btn, true, "Vol");
  try {
    const r = await api("/api/attack/state");
    const same = (a, b) => a === b;
    const steps = [
      ["Sortie passée (avant le vol)", r.past, "Pour la retrouver, il faudrait inverser HMAC : impossible. Le passé est protégé (backtracking resistance).", "good", "protégée"],
      ["État volé", "K = " + r.K.slice(0, 32) + "…<br>V = " + r.V.slice(0, 32) + "…", "L’attaquant connaît maintenant l’état interne complet.", "", "compromis"],
      ["Sortie suivante prédite", r.future_pred + "<br>réelle : " + r.future_real, same(r.future_pred, r.future_real) ? "Sans nouvel aléa, le futur est prévisible : il faut réinjecter de l’entropie." : "", "bad", "exposée"],
      ["Après un reseed (aléa frais)", r.after_pred + "<br>réelle : " + r.after_real, same(r.after_pred, r.after_real) ? "" : "Le reseed coupe l’attaquant : sa prédiction est fausse (prediction resistance).", "good", "protégée"],
    ];
    $("#st-res").innerHTML = steps.map(s => `<div class="tl"><div class="h"><span>${s[0]}</span><span class="pill ${s[3] === "good" ? "green" : s[3] === "bad" ? "red" : ""}">${s[4]}</span></div><div class="v">${s[1]}</div><p class="small" style="margin:.4em 0 0">${s[2]}</p></div>`).join("");
  } finally { busy(btn, false); }
}
$("#btn-mt").addEventListener("click", attackMT);
$("#btn-st").addEventListener("click", attackState);

/* ------------------------------------------------------------ 05 conformité */
const DN = { sha1: "SHA-1", sha224: "SHA-224", sha256: "SHA-256", sha384: "SHA-384", sha512: "SHA-512", sha512_224: "SHA-512/224", sha512_256: "SHA-512/256" };
async function runVectors(full) {
  const btn = full ? $("#btn-vf") : $("#btn-vq"); busy(btn, true, "Vérification");
  try {
    const r = await api("/api/vectors", { full });
    $("#v-big").textContent = `${r.ok.toLocaleString("fr-FR")} / ${r.total.toLocaleString("fr-FR")}`;
    $("#v-big").style.color = r.ok === r.total ? "var(--green)" : "var(--red-d)";
    $("#v-sub").textContent = `vecteurs identiques au bit près · ${fmt(r.seconds, 2)} s`;
    $("#v-table").innerHTML = "<table>" + r.rows.map(x => `<tr><td>${x.type === "HASH-DRBG" ? "Hash_DRBG" : "HMAC_DRBG"}</td><td>${DN[x.digest] || x.digest}</td><td class="${x.ok === x.total ? "ok-t" : "ko-t"}">${x.ok}/${x.total}</td></tr>`).join("") + "</table>";
  } finally { busy(btn, false); }
}
async function runKat() {
  const r = await api("/api/kat");
  $("#kat").innerHTML = "<table>" + r.map(k => `<tr><td><b>${k.name}</b><br><span class="muted small">${k.ref}</span></td><td class="${k.ok ? "ok-t" : "ko-t"}">${k.ok ? "✓ conforme" : "✗"}</td></tr>`).join("") + "</table>";
}
async function runBench() {
  const btn = $("#btn-bench"); busy(btn, true, "Mesure");
  try {
    const r = await api("/api/bench");
    const max = Math.max(...r.map(x => x.mbps));
    $("#bench").innerHTML = r.map(x => `<div class="bar"><span>${x.label}</span><div class="track"><div class="fill ${x.crypto ? "" : "weak"}" style="width:${(x.mbps / max) * 100}%"></div></div><b>${fmt(x.mbps, 1)} Mo/s</b></div>`).join("") +
      `<p class="small muted">Python pur (sauf SHA-256 de hashlib). La sécurité a un coût, mais reste largement suffisante pour des clés.</p>`;
  } finally { busy(btn, false); }
}
$("#btn-vq").addEventListener("click", () => runVectors(false));
$("#btn-vf").addEventListener("click", () => runVectors(true));
$("#btn-kat").addEventListener("click", runKat);
$("#btn-bench").addEventListener("click", runBench);

/* ------------------------------------------------------------ démarrage */
(async function init() {
  GENS = await api("/api/generators");
  renderGenChips(); renderTestChips(); renderDiagram();
  generate();
  const h = location.hash.slice(1);
  if (["gen", "inside", "tests", "attack", "nist"].includes(h)) show(h);
})();
