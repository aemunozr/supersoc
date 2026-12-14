"""Evaluación de SOC Workforce.

Uso (cmd, desde la carpeta del proyecto):
  .venv\\Scripts\\python src\\evaluate.py                casos simulados con respuestas preparadas (sin créditos)
  .venv\\Scripts\\python src\\evaluate.py --runner kiro  los mismos casos con los agentes reales (gasta créditos y
                                                       consulta tus herramientas con datos ficticios)
  .venv\\Scripts\\python src\\evaluate.py --validated    casos reales de data\\soc.db que una persona validó

Las métricas de calidad se calculan solo contra la clasificación esperada del caso simulado o la validada por
una persona (feedback), nunca contra la propuesta por los agentes.
Cada caso simulado corre en su propia base de datos dentro de data\\eval\\, sin tocar data\\soc.db.
"""
import argparse
import json
import time
from contextlib import closing
from datetime import datetime
from pathlib import Path

import catalog
import graph
import store
from models import PROJECT_DIR, Settings, load_settings
from runner import FakeRunner, KiroCliRunner, RunResult, ToolCall

CASES_DIR = PROJECT_DIR / "tests" / "fixtures" / "cases"
LIMIT_STOPS = {"max_rounds", "max_graph_steps", "case_timeout", "tool_budget_exhausted", "no_progress",
               "repeated_request"}
BENIGN = {"FALSE_POSITIVE", "BENIGN_TRUE_POSITIVE"}

LABELS = {
    "cases": "Casos",
    "correct": "Aciertos (clasificación exacta)",
    "accuracy": "Exactitud",
    "precision_tp": "Precisión (TRUE_POSITIVE)",
    "recall_tp": "Recall (TRUE_POSITIVE)",
    "false_positives": "Falsos positivos (dijo TP y no lo era)",
    "false_negatives": "Falsos negativos (era TP y dijo benigno)",
    "inconclusive": "Inconclusos",
    "inconclusive_on_real_tp": "Inconclusos que eran TP",
    "resolved_by_n1": "Resueltos solo por N1",
    "escalated_to_n2": "Con participación del N2",
    "stopped_by_limit": "Cortados por un límite",
    "human_interventions": "Intervenciones humanas (feedback)",
    "redundant_calls": "Consultas redundantes",
    "valid_evidence": "Evidencias válidas",
    "discarded_evidence": "Evidencias descartadas",
    "mean_seconds": "Segundos medios por caso",
    "total_credits": "Créditos totales",
}


# ---------------------------------------------------------------- Métricas


def case_row(case: dict, expected: str, seconds: float | None = None) -> dict:
    """Resume un caso (resultado de store.get_case) para las métricas."""
    runs = [r for r in case["agent_runs"] if r["agent"] in ("n1", "n2")]    # sin la auditoría
    calls = [(c["tool_id"], c["input_excerpt"]) for run in runs for c in run["tool_calls"]]
    if seconds is None:
        seconds = sum(run["duration_ms"] or 0 for run in runs) / 1000
    return {
        "id": case["case"]["id"],
        "expected": expected,
        "predicted": case["verdict"]["classification"] if case["verdict"] else "INCONCLUSIVE",
        "stop_reason": case["case"]["stop_reason"],
        "used_n2": any(run["agent"] == "n2" for run in runs),
        "credits": sum(run["credits"] or 0 for run in runs),
        "seconds": seconds,
        "valid_evidence": sum(1 for e in case["evidence"] if not e["discarded_reason"]),
        "discarded_evidence": sum(1 for e in case["evidence"] if e["discarded_reason"]),
        "redundant_calls": len(calls) - len(set(calls)),     # misma herramienta con los mismos argumentos
        "feedback": len(case["feedback"]),
    }


def compute_metrics(rows: list[dict]) -> dict:
    """TRUE_POSITIVE es la clase positiva. INCONCLUSIVE no es acierto ni falso negativo: se cuenta aparte."""
    def count(condition) -> int:
        return sum(1 for r in rows if condition(r))

    def ratio(a: int, b: int) -> float | None:
        return round(a / b, 3) if b else None

    tp = count(lambda r: r["predicted"] == "TRUE_POSITIVE" and r["expected"] == "TRUE_POSITIVE")
    fp = count(lambda r: r["predicted"] == "TRUE_POSITIVE" and r["expected"] != "TRUE_POSITIVE")
    real_tp = count(lambda r: r["expected"] == "TRUE_POSITIVE")
    correct = count(lambda r: r["predicted"] == r["expected"])
    return {
        "cases": len(rows),
        "correct": correct,
        "accuracy": ratio(correct, len(rows)),
        "precision_tp": ratio(tp, tp + fp),
        "recall_tp": ratio(tp, real_tp),
        "false_positives": fp,
        "false_negatives": count(lambda r: r["expected"] == "TRUE_POSITIVE" and r["predicted"] in BENIGN),
        "inconclusive": count(lambda r: r["predicted"] == "INCONCLUSIVE"),
        "inconclusive_on_real_tp": count(lambda r: r["expected"] == "TRUE_POSITIVE" and r["predicted"] == "INCONCLUSIVE"),
        "resolved_by_n1": count(lambda r: r["stop_reason"] == "resolved" and not r["used_n2"]),
        "escalated_to_n2": count(lambda r: r["used_n2"]),
        "stopped_by_limit": count(lambda r: r["stop_reason"] in LIMIT_STOPS),
        "human_interventions": sum(r["feedback"] for r in rows),
        "redundant_calls": sum(r["redundant_calls"] for r in rows),
        "valid_evidence": sum(r["valid_evidence"] for r in rows),
        "discarded_evidence": sum(r["discarded_evidence"] for r in rows),
        "mean_seconds": round(sum(r["seconds"] for r in rows) / len(rows), 1) if rows else None,
        "total_credits": round(sum(r["credits"] for r in rows), 3),
    }


# ---------------------------------------------------------------- Casos simulados


def load_cases(folder: Path = CASES_DIR) -> list[dict]:
    cases = []
    for path in sorted(folder.glob("*.json")):
        case = json.loads(path.read_text(encoding="utf-8"))
        case["file"] = path.stem
        cases.append(case)
    return cases


def prepared_responses(case: dict) -> list[RunResult]:
    """Convierte las respuestas del caso al formato que devuelve kiro-cli."""
    results = []
    for response in case["responses"]:
        if response["status"] != "ok":
            results.append(RunResult(status=response["status"], error=response.get("error")))
            continue
        text = "```json\n" + json.dumps(response["output"], ensure_ascii=False) + "\n```"
        calls = [ToolCall(**c) for c in response.get("tool_calls", [])]
        results.append(RunResult(status="ok", final_text=text, session_id="simulado",
                                 credits=0.0, duration_ms=0, tool_calls=calls))
    return results


def run_cases(runner_kind: str, settings: Settings, out_dir: Path, cases: list[dict] | None = None) -> list[dict]:
    """Ejecuta los casos y devuelve, por caso, su fila de métricas y las comprobaciones que fallaron."""
    tools = catalog.check_availability(catalog.load_catalog()) if runner_kind == "kiro" else []
    results = []
    for case in cases if cases is not None else load_cases():
        data_dir = out_dir / case["file"]
        external = {t.trust_id for t in tools if t.external}
        runner = KiroCliRunner(settings, external) if runner_kind == "kiro" else FakeRunner(prepared_responses(case))
        start = time.time()
        case_id = graph.start_case(case["input"], settings, data_dir)
        graph.run_case(case_id, settings, runner, tools, data_dir)
        with closing(store.connect(data_dir / "soc.db")) as conn:
            saved = store.get_case(conn, case_id)
        row = case_row(saved, case["expected_classification"], seconds=time.time() - start)

        failures = []
        if row["predicted"] != case["expected_classification"]:
            failures.append(f"clasificación {row['predicted']}, se esperaba {case['expected_classification']}")
        expected_stop = case.get("expected_stop_reason")
        if expected_stop and row["stop_reason"] != expected_stop:
            failures.append(f"cierre {row['stop_reason']}, se esperaba {expected_stop}")
        expected_text = case.get("expected_limitation")
        if expected_text and not any(expected_text in l["text"] for l in saved["limitations"]):
            failures.append(f"falta la limitación que contiene '{expected_text}'")
        results.append({"file": case["file"], "name": case["name"], "row": row, "failures": failures})
    return results


# ---------------------------------------------------------------- Casos reales validados


def validated_rows(db_path: Path) -> list[dict]:
    """Filas de los casos reales con validación humana. La clasificación esperada es la última validada."""
    rows = []
    with closing(store.connect(db_path)) as conn:
        for found in store.search_cases(conn, validated_only=True, limit=100000):
            case = store.get_case(conn, found["id"])
            rows.append(case_row(case, found["validated_classification"]))
    return rows


# ---------------------------------------------------------------- Salida


def format_report(metrics: dict, results: list[dict] | None = None) -> str:
    lines = []
    if results is not None:
        lines += ["| Caso | Esperada | Obtenida | Cierre | Resultado |", "|---|---|---|---|---|"]
        for r in results:
            status = "OK" if not r["failures"] else "FALLA: " + "; ".join(r["failures"])
            lines.append(f"| {r['file']} | {r['row']['expected']} | {r['row']['predicted']} | "
                         f"{r['row']['stop_reason']} | {status} |")
        lines.append("")
    lines += ["| Métrica | Valor |", "|---|---|"]
    lines += [f"| {LABELS[key]} | {'-' if value is None else value} |" for key, value in metrics.items()]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluación de SOC Workforce")
    parser.add_argument("--runner", choices=["fake", "kiro"], default="fake",
                        help="fake: respuestas preparadas (por defecto); kiro: agentes reales (gasta créditos)")
    parser.add_argument("--validated", action="store_true",
                        help="evaluar los casos reales de data\\soc.db con validación humana")
    args = parser.parse_args()

    settings = load_settings()
    data_dir = PROJECT_DIR / settings.paths.data_dir
    if args.validated:
        rows = validated_rows(data_dir / "soc.db")
        if not rows:
            print("No hay casos validados. Usa add_feedback para validar casos reales.")
            return 0
        print(format_report(compute_metrics(rows)))
        return 0

    out_dir = data_dir / "eval" / f"{datetime.now():%Y%m%d-%H%M%S}-{args.runner}"
    results = run_cases(args.runner, settings, out_dir)
    metrics = compute_metrics([r["row"] for r in results])
    report = format_report(metrics, results)
    (out_dir / "resultado.md").write_text(report + "\n", encoding="utf-8")
    print(report)
    print(f"\nGuardado en {out_dir}")
    return 1 if any(r["failures"] for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
