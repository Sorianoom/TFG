import { useState } from "react";
import { TECH } from "../attackMeta";
import { ask, SUGGESTED } from "../notebook";

// Chat contextual flotante (esquina inferior derecha). Responde con los fragmentos más
// relevantes de los análisis que se hicieron con NotebookLM para este ataque. La web es
// estática: no hay IA en vivo ni credenciales, y cada respuesta dice de qué documento sale.
export default function FloatingAttackChat({ attack }) {
  const [open, setOpen] = useState(false);
  const [question, setQuestion] = useState("");
  const [history, setHistory] = useState([]); // [{role:'user'|'bot', text, source}]
  const [loading, setLoading] = useState(false);

  if (!attack) return null;

  const tech = TECH[attack.id] || {};
  const localAnswer =
    tech.plain_explanation || tech.defense_explanation || `${attack.descripcion || ""}`.trim() ||
    "No hay explicación local disponible para este ataque.";

  async function send(text) {
    const q = (text ?? question).trim();
    if (!q || loading) return;
    setHistory((h) => [...h, { role: "user", text: q }]);
    setQuestion("");
    setLoading(true);
    try {
      const hits = await ask(attack.id, q);
      const msgs = hits.length
        ? hits.map((c) => ({ role: "bot", text: c.text, source: `${c.doc.replace(/\.md$/, "")}${c.head ? " · " + c.head : ""}` }))
        : [{ role: "bot", text: localAnswer, source: "Ficha del ataque" }];
      setHistory((h) => [...h, ...msgs]);
    } finally {
      setLoading(false);
    }
  }

  if (!open) {
    return (
      <button className="fchat-launch" onClick={() => setOpen(true)} aria-label="Abrir preguntas del ataque">
        💬 Preguntar
      </button>
    );
  }

  return (
    <div className="fchat-panel" role="dialog" aria-label={`Preguntas sobre ${attack.nombre}`}>
      <div className="fchat-head">
        <div>
          <strong>Preguntar sobre {attack.nombre}</strong>
          <span className="fchat-mode off">análisis NotebookLM</span>
        </div>
        <button className="fchat-close" onClick={() => setOpen(false)} aria-label="Cerrar">✕</button>
      </div>

      <div className="fchat-body">
        {history.length === 0 && (
          <>
            <p className="fchat-hint">
              Respondo con los fragmentos más relevantes del análisis que hice con NotebookLM para este
              ataque. No es IA en vivo: busco en esos documentos y te digo de cuál sale cada respuesta.
            </p>
            <div className="fchat-suggest">
              {SUGGESTED.map((s) => <button key={s} onClick={() => send(s)}>{s}</button>)}
            </div>
          </>
        )}
        {history.map((m, i) => (
          <div key={i} className={`fchat-msg ${m.role}`}>
            {m.role === "bot" && <span className="fchat-src">{m.source}</span>}
            <p>{m.text}</p>
          </div>
        ))}
        {loading && <div className="fchat-msg bot"><p className="fchat-loading">Buscando en el análisis…</p></div>}
      </div>

      <div className="fchat-bar">
        <input
          type="text"
          placeholder={`Ej.: ¿por qué ${attack.nombre} es difícil de detectar?`}
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter") send(); }}
          disabled={loading}
        />
        <button className="fchat-send" onClick={() => send()} disabled={loading || !question.trim()}>Enviar</button>
      </div>
    </div>
  );
}
