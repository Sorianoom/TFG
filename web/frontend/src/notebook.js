/* Chat sin servidor: responde con los fragmentos más parecidos a la pregunta dentro de los
 * análisis que se hicieron con NotebookLM para cada ataque (Docs/NotebookLLM/). No hay IA en
 * vivo: es una búsqueda local por palabras, y cada respuesta dice de qué documento sale. */
const DOCS = import.meta.glob([
  "../../../Docs/NotebookLLM/0[789]_analisis_*.md", "../../../Docs/NotebookLLM/1[456]_analisis_*.md",
  "../../../Docs/NotebookLLM/10_modelo_comportamiento_sintetico.md",
  "../../../Docs/NotebookLLM/13_limitaciones_y_trabajo_futuro.md",
], { query: "?raw", import: "default" });

// Documentos de cada ataque (análisis propio) y comunes (modelo, validación, multifuente).
const BY_ATTACK = {
  scan11: ["14_analisis_scan11.md"],
  scan44: ["15_analisis_scan44.md"],
  "anomaly-udpscan": ["08_analisis_udp_scan.md"],
  dos: ["07_analisis_dos.md"],
  nerisbotnet: ["09_analisis_nerisbotnet.md"],
  "anomaly-sshscan": ["16_analisis_anomaly_sshscan.md"],
};
const COMMON = ["10_modelo_comportamiento_sintetico.md", "13_limitaciones_y_trabajo_futuro.md"];
// Palabras con las que los documentos comunes nombran a cada ataque (para no mezclar ataques).
const NAMES = {
  scan11: ["scan11", "vertical"], scan44: ["scan44", "vertical"], "anomaly-udpscan": ["udp", "udpscan"],
  dos: ["dos", "flood", "denegacion"], nerisbotnet: ["neris", "botnet"], "anomaly-sshscan": ["ssh", "sshscan"],
};

const STOP = new Set(("el la los las un una unos unas de del al a en y o u que se por para con sin es son " +
  "como qué que cual cuál cuales lo le les su sus mas más muy este esta esto estos estas ese esa eso hay " +
  "ser fue era tiene tienen puede pueden cómo por porqué porque cuando donde dónde me mi te tu nos ya " +
  "también tambien entre sobre si no pero the of and to in is are what how why").split(" ").map((w) => norm(w)));

function norm(s) { return s.toLowerCase().normalize("NFD").replace(/\p{M}/gu, ""); }
const words = (s) => norm(s).match(/[a-z0-9_.-]{2,}/g)?.filter((w) => !STOP.has(w)) || [];

function chunks(name, text) {
  // Una sección por encabezado (hasta ~900 caracteres): se lee mejor que párrafos sueltos.
  const out = [];
  let head = "", body = [];
  const flush = () => {
    const t = body.join("\n\n").replace(/^-{3,}\s*$/gm, "").replace(/\n{3,}/g, "\n\n").replace(/\*\*/g, "").replace(/\s*\[\d[\d,\s-]*\]/g, "").trim();
    if (t.length >= 40) out.push({ doc: name, head, text: t.length > 900 ? t.slice(0, 900).replace(/\s+\S*$/, "") + " …" : t });
    body = [];
  };
  for (const block of text.split(/\n\s*\n/)) {
    const b = block.trim();
    if (!b) continue;
    const h = b.match(/^#{1,4}\s+(.+)$/);
    if (h) { flush(); head = h[1]; const rest = b.split("\n").slice(1).join("\n").trim(); if (rest) body.push(rest); continue; }
    if (/^-{3,}$/.test(b)) continue;
    if (b.startsWith("|")) { // tabla → «22 — SSH; 23 — Telnet…» (sin cabecera ni separador)
      const rows = b.split("\n").map((r) => r.split("|").slice(1, -1).map((c) => c.trim()))
        .filter((r, i) => i > 0 && !r.every((c) => /^:?-+:?$/.test(c)));
      const flat = rows.map((r) => r.join(" — ")).join("; ");
      if (flat && flat.length <= 500) body.push(flat);
      continue;
    }
    if (b.startsWith("```")) { // bloques cortos (listas de puertos, IPs…) sí aportan; los largos no
      const inner = b.replace(/^```\w*\n?|```$/g, "").trim();
      if (inner.length <= 240) body.push(inner);
      continue;
    }
    body.push(b);
  }
  flush();
  return out;
}

const cache = {};
async function load(names) {
  const all = [];
  for (const n of names) {
    if (!cache[n]) {
      const key = Object.keys(DOCS).find((k) => k.endsWith("/" + n));
      cache[n] = key ? chunks(n, await DOCS[key]()) : [];
    }
    all.push(...cache[n]);
  }
  return all;
}

/** Los fragmentos más relevantes para la pregunta (hasta 2), primero del análisis del propio ataque. */
export async function ask(attackId, question) {
  const q = words(question);
  if (!q.length) return [];
  const own = await load(BY_ATTACK[attackId] || []);
  const names = NAMES[attackId] || [];
  const common = (await load(COMMON)).filter((c) => names.some((n) => norm(c.head + " " + c.text).includes(n)));
  const best = rank([...own, ...common], q, new Set(BY_ATTACK[attackId] || []));
  return best.filter((c) => c.score > 0).slice(0, 2);
}

function rank(pool, q, ownDocs) {
  const df = {};
  for (const c of pool) for (const w of new Set(words(c.head + " " + c.text))) df[w] = (df[w] || 0) + 1;
  return pool.map((c) => {
    const ws = words(c.head + " " + c.text);
    const tf = {};
    for (const w of ws) tf[w] = (tf[w] || 0) + 1;
    let s = 0;
    for (const w of q) {
      let t = tf[w] || 0;
      if (!t && w.length >= 5) for (const k in tf) if (k.startsWith(w.slice(0, 5))) t += tf[k];
      if (t) s += (1 + Math.log(t)) * Math.log(1 + pool.length / (df[w] || 1));
    }
    s = s / Math.sqrt(1 + ws.length / 60);
    if (ownDocs.has(c.doc)) s *= 1.6;
    return { ...c, score: s };
  }).sort((a, b) => b.score - a.score);
}

/** Preguntas de ejemplo que funcionan bien con los documentos. */
export const SUGGESTED = [
  "¿Qué señales delatan este ataque?",
  "¿Por qué se confunde con tráfico normal?",
  "¿Qué limitaciones tiene la detección?",
];
