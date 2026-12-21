import { useEffect, useRef, useState } from "react";
import { ATTACKS, py, pythonWarm, takeHandoff } from "../api";
import sampleScan11 from "../../../../data/pruebas/muestra_scan11_sintetica.csv?raw";
import sampleUdp from "../../../../data/pruebas/muestra_udpscan_sintetica.csv?raw";

const SAMPLES = [
  { name: "muestra_scan11_sintetica.csv", label: "Escaneo vertical (scan11)", csv: sampleScan11 },
  { name: "muestra_udpscan_sintetica.csv", label: "Escaneo UDP", csv: sampleUdp },
];

const MAX_BYTES = 5 * 1024 * 1024;

function fmtPct(x) {
  return x === null || x === undefined ? null : `${(x * 100).toFixed(1)} %`;
}

// Predicción legible (el backend usa los términos internos attack/background/...).
const PRED_LABEL = {
  attack: "ataque",
  background: "normal",
  insufficient_evidence: "evidencia insuficiente",
};

export default function ClassifierRunner() {
  const [expected, setExpected] = useState(null);
  const [file, setFile] = useState(null);
  const [csvText, setCsvText] = useState(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  const box = useRef(null);
  const [fromSim, setFromSim] = useState(null); // ataque de la ventana que vino del simulador

  useEffect(() => {
    py("expected_columns", {}).then(setExpected).catch(() => setExpected(null));
    const h = takeHandoff();
    if (h) {
      pick(h.name, h.csv, true, ATTACKS.ataques.find((a) => a.id === h.attackId) || null);
      setTimeout(() => box.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 50);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function pick(name, text, autorun, simAttack = null) {
    setFromSim(simAttack);
    setError(null);
    setResult(null);
    setFile({ name });
    setCsvText(text);
    if (autorun) run(text, name);
  }

  function onFile(e) {
    setFromSim(null);
    const f = e.target.files?.[0];
    setError(null);
    setResult(null);
    setFile(f || null);
    setCsvText(null);
    if (!f) return;
    if (f.size > MAX_BYTES) {
      setError({ message: `El archivo supera 5 MB (${(f.size / 1024 / 1024).toFixed(1)} MB).` });
      return;
    }
    const reader = new FileReader();
    reader.onload = () => setCsvText(String(reader.result || ""));
    reader.onerror = () => setError({ message: "No se pudo leer el archivo." });
    reader.readAsText(f);
  }

  async function run(text = csvText, name = file?.name) {
    if (!text) return;
    setLoading(true);
    setError(null);
    try {
      setResult(await py("classify", { csv_text: text }));
    } catch (e) {
      setResult(null);
      setError({ message: e.message });
    } finally {
      setLoading(false);
    }
  }

  const s = result?.summary;
  const hasLabels = !!result?.rows?.some((r) => r.true_label !== null && r.true_label !== undefined);

  return (
    <section className="csec" id="clasificador" ref={box}>
      <h2 className="csec-title">Probar el clasificador v5</h2>
      <p className="csec-lead">
        Sube una <strong>ventana CSV pequeña</strong> (máximo 5 MB) o prueba con una muestra. El código real
        del clasificador v5 se ejecuta <strong>en tu navegador</strong> (Python con Pyodide): el CSV no sale de tu
        equipo. Etiqueta cada traza (cada conexión de red) como <strong>ataque</strong> o
        <strong> tráfico normal</strong>, y explica por qué lo marca así.
      </p>

      <div className="clf-bar">
        <label className="clf-file">
          <input type="file" accept=".csv,text/csv" onChange={onFile} />
          <span>{file ? file.name : "Elegir CSV…"}</span>
        </label>
        <button className="clf-go" onClick={() => run()} disabled={!csvText || loading}>
          {loading ? (pythonWarm() ? "Analizando…" : "Cargando Python…") : "Ejecutar clasificador"}
        </button>
      </div>
      <div className="clf-samples">
        <span className="muted small">o prueba con una muestra:</span>
        {SAMPLES.map((m) => (
          <button key={m.name} className="sim-chip" onClick={() => pick(m.name, m.csv, true)} disabled={loading}>{m.label}</button>
        ))}
      </div>

      <details className="help-box">
        <summary>¿Qué CSV necesito y cómo se leen los resultados?</summary>
        <p>
          <strong>Columnas esperadas:</strong> <code>timestamp, src_ip, dst_ip, protocol, src_port,
          dst_port, packets, bytes, flags</code> y <code>label</code> (opcional). También se acepta el
          formato original de UGR'16 (13 columnas, sin cabecera).
        </p>
        <p>
          <strong>Acierto vs confianza.</strong> Si el CSV trae la columna de etiqueta real
          (<code>label</code>, <code>true_label</code> o <code>etiqueta</code>), se calcula el
          <strong> acierto</strong> comparando la predicción con esa etiqueta. Si <em>no</em> hay
          etiqueta, no se puede calcular el acierto: en su lugar se muestra la <strong>confianza</strong>,
          que es la fuerza de la evidencia de las reglas (no es una probabilidad de Machine Learning).
        </p>
        <p className="muted">
          Cómo leer la confianza: <strong>alta (0,92)</strong> = evidencia fuerte ·
          <strong> media (0,61)</strong> = evidencia moderada · <strong>baja (0,35)</strong> = señal débil.
        </p>
        {expected && <p className="muted small">Motor: {expected.engine}.</p>}
      </details>

      {error && <div className="banner-error">{error.message}</div>}

      {s && (
        <div className="clf-result">
          <div className="clf-cards">
            <div className="clf-card"><strong>{s.total_rows}</strong><span>filas analizadas</span></div>
            <div className="clf-card attack"><strong>{s.predicted_attack}</strong><span>predichas ataque</span></div>
            <div className="clf-card"><strong>{s.predicted_background}</strong><span>predichas normal</span></div>
            <div className="clf-card"><strong>{s.dominant_attack || "—"}</strong><span>ataque dominante</span></div>
            <div className="clf-card"><strong>{(s.average_confidence * 100).toFixed(0)} %</strong><span>confianza media</span></div>
            <div className="clf-card v5"><strong>{fmtPct(s.accuracy) || "—"}</strong><span>acierto</span></div>
          </div>
          <p className={`clf-note ${s.accuracy === null ? "warn" : ""}`}>{s.accuracy_note}</p>
          {fromSim && (
            <p className={`clf-note ${s.predicted_attack === 0 ? "warn" : ""}`}>
              Ventana simulada de <strong>{fromSim.nombre}</strong>.{" "}
              {s.predicted_attack === 0
                ? <>El clasificador no la marca como ataque: es una de sus limitaciones conocidas. {fromSim.limitaciones}</>
                : <>El clasificador reconoce el patrón en {s.predicted_attack} de {s.total_rows} filas.</>}
            </p>
          )}

          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th title="Protocolo de red de la conexión (TCP o UDP)">Protocolo</th>
                  <th title="Puerto del destino: identifica el servicio (22=SSH, 25=correo, 80/443=web)">Puerto destino</th>
                  <th title="Qué decide el clasificador: ataque o tráfico normal">Predicción</th>
                  <th title="Tipo de comportamiento detectado">Familia</th>
                  <th title="Nombre concreto del ataque dentro de la familia">Subtipo</th>
                  <th title="Fuerza de la evidencia de las reglas (no es probabilidad de ML)">Confianza</th>
                  {hasLabels && <th title="Etiqueta real incluida en el CSV">Etiqueta real</th>}
                  {hasLabels && <th title="¿La predicción coincide con la etiqueta real?">Correcto</th>}
                  <th title="Motivo por el que el clasificador decide esa etiqueta">Explicación</th>
                </tr>
              </thead>
              <tbody>
                {result.rows.map((r) => (
                  <tr key={r.row} className={r.prediction === "attack" ? "row-attack" : ""}>
                    <td>{r.row}</td>
                    <td>{r.protocol || "—"}</td>
                    <td>{r.dst_port}</td>
                    <td><strong>{PRED_LABEL[r.prediction] || r.prediction}</strong></td>
                    <td>{r.family || "—"}</td>
                    <td>{r.subtype || "—"}</td>
                    <td>{r.confidence} <span className="muted">({r.confidence_score})</span></td>
                    {hasLabels && <td>{r.true_label || "—"}</td>}
                    {hasLabels && <td className={r.correct === false ? "clf-wrong" : r.correct ? "clf-right" : ""}>{r.correct === null ? "—" : r.correct ? "✓" : "✗"}</td>}
                    <td className="explanation-cell">{r.explanation || "Sin explicación disponible"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="muted small">
            Mostrando {s.returned_rows} de {s.total_rows} filas. <strong>Confianza</strong> = cuán segura
            está la regla; <strong>acierto</strong> = comparación con la etiqueta real (solo si el CSV la
            incluye). La validación científica completa está en los scripts de análisis.
          </p>
        </div>
      )}
    </section>
  );
}
