import { useState } from "react";
import { py, pythonWarm, sendToClassifier } from "../api";

const FLOW_OPTIONS = [20, 50, 100];
const SECTION_LABEL = {
  background_before: "normal (antes)",
  attack: "ataque",
  background_after: "normal (después)",
};

export default function AttackSimulator({ attack }) {
  const [attackFlows, setAttackFlows] = useState(50);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  async function generate() {
    setLoading(true);
    setError(null);
    try {
      setResult(await py("simulate", { attack_id: attack.id, attack_flows: attackFlows, include_context_background: true }));
    } catch (e) {
      setResult(null);
      setError({ message: e.message });
    } finally {
      setLoading(false);
    }
  }

  function toCsv() {
    const cols = result.columns;
    return [cols.join(","), ...result.rows.map((r) => cols.map((c) => r[c]).join(","))].join("\n");
  }

  function downloadCsv() {
    if (!result) return;
    const csv = toCsv();
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `ventana_${result.attack_id}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <section className="detail-block detail-wide sim-section">
      <h2>Simulación del patrón</h2>
      <p className="muted small">
        Crea una <strong>ventana de ejemplo</strong> (datos inventados, no tráfico real) con esta forma:
        <strong> 5 conexiones normales antes</strong>, las <strong>trazas del ataque</strong> en medio y
        <strong> 5 conexiones normales después</strong>. Así se ve el patrón del ataque rodeado de tráfico
        corriente, como aparecería en una captura real.
      </p>
      <p className="sim-howto muted small">
        <strong>Esto no es un dataset sintético fijo.</strong> Es un <strong>generador de ventanas
        sintéticas</strong>: cada ejecución crea una variante distinta del mismo patrón. Cambian las IPs,
        los puertos y los valores, pero se mantiene la estructura del ataque. Esto ayuda a comprobar que
        el patrón <strong>no depende de una IP concreta, sino del comportamiento</strong>.
      </p>
      <p className="sim-howto muted small">
        Las plantillas salen del análisis de cada ataque hecho con NotebookLM: el modelo propuso el patrón y
        unos rangos, y el generador (Python, ejecutándose en tu navegador) crea las filas y comprueba que el
        ataque mantiene su forma.
      </p>

      <div className="sim-controls">
        <span className="sim-ctl-label">Trazas de ataque:</span>
        {FLOW_OPTIONS.map((n) => (
          <button
            key={n}
            className={`sim-chip ${attackFlows === n ? "on" : ""}`}
            onClick={() => setAttackFlows(n)}
          >{n}</button>
        ))}
        <button className="sim-go" onClick={generate} disabled={loading}>
          {loading ? (pythonWarm() ? "Generando…" : "Cargando Python…") : "Generar ventana sintética"}
        </button>
      </div>

      {error && (
        <div className="banner-error sim-error">
          <strong>{error.message}</strong>
          {error.reason && <div className="muted small">{error.reason}</div>}
          {error.suggestion && <div className="muted small">{error.suggestion}</div>}
        </div>
      )}

      {result && (
        <div className="sim-result">
          <div className="sim-meta">
            <span className="sim-badge">Plantilla del análisis · generada en tu navegador</span>
            <button className="sim-download" onClick={() => sendToClassifier(`ventana_${result.attack_id}.csv`, toCsv(), result.attack_id)}>▶ Probarla en el clasificador</button>
            <button className="sim-download" onClick={downloadCsv}>⬇ Descargar CSV ({result.summary.total_rows})</button>
          </div>

          <p className="sim-explain">{result.explanation_for_teacher}</p>

          {result.signals?.length > 0 && (
            <div className="chips">
              {result.signals.map((sg, i) => <span className="chip-sig" key={i}>{sg}</span>)}
            </div>
          )}

          <div className="table-wrap">
            <table className="data-table sim-table">
              <thead>
                <tr><th>sección</th>{result.columns.map((c) => <th key={c}>{c}</th>)}</tr>
              </thead>
              <tbody>
                {result.rows.map((r, i) => (
                  <tr key={i} className={`sec-${r.section}`}>
                    <td className="sec-cell">{SECTION_LABEL[r.section] || r.section}</td>
                    {result.columns.map((c) => <td key={c}>{r[c]}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <p className="sim-notice">{result.synthetic_notice}</p>
        </div>
      )}
    </section>
  );
}
