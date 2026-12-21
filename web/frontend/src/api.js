/* Capa de datos de la web estática (GitHub Pages): no hay servidor.
 * - Ataques y resumen: JSON del repo, empaquetados en la web.
 * - Simulador y clasificador v5: el Python real del repo, ejecutado en el navegador (Pyodide).
 * - Chat: fragmentos de los análisis hechos con NotebookLM (ver notebook.js). */
import attacksData from "../../data/attacks.json";
import summaryData from "../../data/project_summary.json";
import webApi from "../../backend/web_api.py?raw";
import simulator from "../../backend/simulator.py?raw";
import classifier from "../../backend/services/classifier_service.py?raw";
import servicesInit from "../../backend/services/__init__.py?raw";
import v3 from "../../../scripts/02_attack_analysis/detect_attack_flows_contextual_v3.py?raw";

export const ATTACKS = attacksData;
export const SUMMARY = summaryData;

const FILES = {
  "/tfg/web/backend/web_api.py": webApi,
  "/tfg/web/backend/simulator.py": simulator,
  "/tfg/web/backend/services/__init__.py": servicesInit,
  "/tfg/web/backend/services/classifier_service.py": classifier,
  "/tfg/scripts/02_attack_analysis/detect_attack_flows_contextual_v3.py": v3,
};

let worker = null;
let seq = 0;
const pending = new Map();
let warm = false;

function getWorker() {
  if (!worker) {
    worker = new Worker(new URL("./py/pyWorker.js", import.meta.url));
    worker.onmessage = (e) => {
      const cb = pending.get(e.data.id);
      if (cb) { pending.delete(e.data.id); cb(e.data.result); }
    };
  }
  return worker;
}

/** Llama a una función de web_api.py. Devuelve sus datos o lanza Error con un mensaje legible. */
export function py(name, args) {
  const id = ++seq;
  return new Promise((resolve, reject) => {
    pending.set(id, (r) => { warm = true; r.ok ? resolve(r.data) : reject(new Error(r.error)); });
    getWorker().postMessage({ id, files: FILES, name, args });
  });
}

/** true cuando Python ya está cargado (la primera vez tarda unos segundos). */
export const pythonWarm = () => warm;

/** Ventana del simulador que el usuario quiere pasar al clasificador (se recoge al volver a inicio). */
let handoff = null;
export function sendToClassifier(name, csv, attackId) { handoff = { name, csv, attackId }; window.location.hash = "#/"; }
export function takeHandoff() { const h = handoff; handoff = null; return h; }

/** Empieza a cargar Python en segundo plano, sin esperar. */
export function preloadPython() {
  py("expected_columns", {}).catch(() => {});
}
