"""
Capa común de la web estática: lo mismo que hacen los endpoints del simulador y del
clasificador de `main.py`, pero sin FastAPI, para poder ejecutarlo dentro del navegador
(Pyodide) en la versión publicada en GitHub Pages.

Solo usa la librería estándar. Reutiliza `simulator.py` y `services/classifier_service.py`
sin cambiarlos: el clasificador sigue importando la v3 real desde `scripts/02_attack_analysis/`.
El modo NotebookLM no existe aquí: necesita una sesión de Google que no se puede publicar.
"""

from __future__ import annotations

import json

import simulator
from services import classifier_service


class WebApiError(Exception):
    """Error con un mensaje para enseñar tal cual en la web."""


def simulate(attack_id: str, attack_flows: int = 50, intensity: str = "media",
             include_context_background: bool = True) -> dict:
    template = simulator.get_template(attack_id)
    if template is None:
        raise WebApiError(f"Ataque '{attack_id}' no soportado por el simulador.")
    if intensity not in simulator.INTENSITY_FACTOR:
        raise WebApiError("intensity debe ser 'baja', 'media' o 'alta'.")
    flows = simulator.clamp_num_flows(attack_flows)
    rules = simulator.merge_and_validate_rules(template, None)
    before = after = 5 if include_context_background else 0
    rows = simulator.generate_window(template, rules, flows, intensity, include_context_background,
                                     before=5, after=5)
    return {
        "mode_used": "offline",
        "attack_id": attack_id,
        "notebook_used": False,
        "window_structure": {"background_before": before, "attack_flows": flows, "background_after": after},
        "pattern_summary": template["pattern_summary"],
        "signals": template["signals"],
        "explanation_for_teacher": template["explanation_for_teacher"],
        "rows": rows,
        "summary": simulator.summarize(rows, rules),
        "columns": simulator.COLUMNS,
        "synthetic_notice": ("Estos datos son sintéticos: sirven para explicar patrones. "
                             "La validación real se hizo con UGR'16."),
    }


def classify(csv_text: str) -> dict:
    try:
        return classifier_service.run(csv_text)
    except ValueError as exc:
        raise WebApiError(str(exc)) from exc


def expected_columns() -> dict:
    return classifier_service.expected_columns()


def call(name: str, args_json: str) -> str:
    """Punto de entrada único para el navegador: JSON de entrada, JSON de salida."""
    args = json.loads(args_json or "{}")
    try:
        out = {"ok": True, "data": {"simulate": simulate, "classify": classify,
                                    "expected_columns": expected_columns}[name](**args)}
    except WebApiError as exc:
        out = {"ok": False, "error": str(exc)}
    return json.dumps(out, ensure_ascii=False, default=str)
