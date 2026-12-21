# web/ — Web interactiva del TFG

**En línea:** https://sorianoom.github.io/TFG/

Web explicativa de la detección de anomalías NetFlow (UGR'16) con LLMs y el clasificador
contextual **v5**. Pensada para el tribunal y para cualquiera sin experiencia en redes: lenguaje
claro y la jerga explicada.

```text
web/
├── frontend/  # React + Vite: portada con los ataques, una página por ataque, simulador y clasificador
├── backend/   # Python: simulador, clasificador v5 (wrapper) y web_api.py; main.py es la versión con servidor
└── data/      # JSON pequeños del proyecto (resumen y fichas de los ataques)
```

## Cómo funciona la versión publicada

Es una web **estática** (GitHub Pages): no hay servidor, no hay claves y no se envía nada a ningún sitio.

- **Simulador y clasificador v5:** se ejecuta el **código Python real** del repositorio
  (`backend/simulator.py`, `backend/services/classifier_service.py` y el clasificador v3 de
  `scripts/02_attack_analysis/`) dentro del navegador con [Pyodide](https://pyodide.org). La
  entrada común es `backend/web_api.py`. La primera vez tarda unos segundos en cargar Python.
- **Botón «Preguntar»:** responde con los fragmentos más relevantes de los análisis hechos con
  NotebookLM para cada ataque (`Docs/NotebookLLM/`), indicando el documento de origen. Es una
  búsqueda local, no IA en vivo: NotebookLM no tiene una API pública que pueda usar una web estática.
- Se publica sola con `.github/workflows/pages.yml` en cada push a `master` que toque la web.

## En local

```bash
cd web/frontend && npm install && npm run dev   # http://localhost:5173
```

La versión con servidor (FastAPI + cuadernos de NotebookLM en vivo, solo en local y con tu propia
sesión de Google) sigue en `backend/main.py`; ver [`GUIA_LANZAR_WEB.md`](GUIA_LANZAR_WEB.md).
