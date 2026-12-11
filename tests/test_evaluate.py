from contextlib import closing

import evaluate
import store
from models import load_settings


def test_all_simulated_cases_behave_as_expected(tmp_path):
    results = evaluate.run_cases("fake", load_settings(), tmp_path)
    assert len(results) == 8
    failed = {r["file"]: r["failures"] for r in results if r["failures"]}
    assert failed == {}


def test_simulated_metrics(tmp_path):
    results = evaluate.run_cases("fake", load_settings(), tmp_path)
    metrics = evaluate.compute_metrics([r["row"] for r in results])
    assert metrics["cases"] == 8 and metrics["correct"] == 8
    assert metrics["precision_tp"] == 1.0 and metrics["recall_tp"] == 1.0
    assert metrics["escalated_to_n2"] == 2                       # escalado y loop
    assert metrics["stopped_by_limit"] == 1                      # loop
    assert metrics["discarded_evidence"] == 1                    # herramienta denegada
    assert metrics["redundant_calls"] == 0
    assert metrics["total_credits"] == 0


def row(expected, predicted, stop="resolved", used_n2=False, **extra):
    data = {"id": "x", "expected": expected, "predicted": predicted, "stop_reason": stop, "used_n2": used_n2,
            "credits": 0.1, "seconds": 10.0, "valid_evidence": 1, "discarded_evidence": 0, "redundant_calls": 0,
            "feedback": 0}
    data.update(extra)
    return data


def test_metric_definitions():
    rows = [
        row("TRUE_POSITIVE", "TRUE_POSITIVE"),
        row("FALSE_POSITIVE", "TRUE_POSITIVE"),                  # falso positivo
        row("TRUE_POSITIVE", "BENIGN_TRUE_POSITIVE"),            # falso negativo
        row("TRUE_POSITIVE", "INCONCLUSIVE", stop="max_rounds", used_n2=True),
        row("FALSE_POSITIVE", "FALSE_POSITIVE", redundant_calls=2, feedback=1),
    ]
    m = evaluate.compute_metrics(rows)
    assert (m["correct"], m["accuracy"]) == (2, 0.4)
    assert m["precision_tp"] == 0.5                              # 1 TP de 2 predicciones TP
    assert m["recall_tp"] == 0.333                               # 1 de 3 TP reales
    assert (m["false_positives"], m["false_negatives"]) == (1, 1)
    assert (m["inconclusive"], m["inconclusive_on_real_tp"]) == (1, 1)
    assert (m["resolved_by_n1"], m["escalated_to_n2"], m["stopped_by_limit"]) == (4, 1, 1)
    assert (m["redundant_calls"], m["human_interventions"]) == (2, 1)
    assert m["mean_seconds"] == 10.0 and m["total_credits"] == 0.5


def test_empty_metrics_do_not_divide_by_zero():
    m = evaluate.compute_metrics([])
    assert m["accuracy"] is None and m["precision_tp"] is None and m["mean_seconds"] is None


def test_validated_metrics_use_feedback_not_the_agent_proposal(tmp_path):
    db = tmp_path / "soc.db"
    with closing(store.connect(db)) as conn:
        validated = store.create_case(conn, "a")
        store.save_verdict(conn, validated, "FALSE_POSITIVE", "low", "low", "x", "x")
        store.add_feedback(conn, validated, "TRUE_POSITIVE", "era real")
        unvalidated = store.create_case(conn, "b")
        store.save_verdict(conn, unvalidated, "TRUE_POSITIVE", "low", "low", "x", "x")
    rows = evaluate.validated_rows(db)
    assert [(r["id"], r["expected"], r["predicted"]) for r in rows] == [(validated, "TRUE_POSITIVE", "FALSE_POSITIVE")]
    assert evaluate.compute_metrics(rows)["false_negatives"] == 1


def test_report_lists_failures():
    results = [{"file": "01", "name": "n", "row": row("TRUE_POSITIVE", "INCONCLUSIVE"), "failures": ["motivo"]}]
    text = evaluate.format_report(evaluate.compute_metrics([r["row"] for r in results]), results)
    assert "FALLA: motivo" in text and "| Recall (TRUE_POSITIVE) | 0.0 |" in text
