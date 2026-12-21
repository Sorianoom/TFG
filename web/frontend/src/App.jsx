import { useEffect } from "react";
import { ATTACKS, preloadPython } from "./api";
import { useHashRoute, parseAttackId } from "./useHashRoute";
import Home from "./components/Home";
import AttackDetail from "./components/AttackDetail";
import FloatingAttackChat from "./components/FloatingAttackChat";

const REPO = "https://github.com/Sorianoom/TFG";

export default function App() {
  const hash = useHashRoute();
  const attacks = ATTACKS?.ataques || [];
  const attackId = parseAttackId(hash);
  const currentAttack = attackId ? attacks.find((a) => a.id === attackId) : null;

  // Python (simulador y clasificador) tarda unos segundos en cargar la primera vez:
  // se empieza a descargar en segundo plano cuando la página ya está pintada.
  useEffect(() => {
    const t = setTimeout(preloadPython, 1500);
    return () => clearTimeout(t);
  }, []);

  return (
    <div className="app">
      <div className="topbar-global">
        <a className="brand" href="#/">NetFlow · UGR'16 · v5</a>
        <a className="top-link" href={REPO} target="_blank" rel="noreferrer">Código en GitHub ↗</a>
      </div>

      {attackId ? <AttackDetail attack={currentAttack} /> : <Home attacks={attacks} />}

      {currentAttack && <FloatingAttackChat attack={currentAttack} />}

      <footer className="foot">
        <span>TFG · Ingeniería Informática · Universidad de Granada · Mario Soriano Morón · 2026</span>
        <span className="muted">Web estática: el simulador y el clasificador v5 se ejecutan en tu navegador</span>
      </footer>
    </div>
  );
}
