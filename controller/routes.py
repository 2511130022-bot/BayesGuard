"""
Controladores HTTP y rutas REST de BayesGuard.
Incluye los endpoints principales en español (/api/eventos, /api/alertas, /api/analisis/resumen)
y compatibilidad completa con todos los módulos del frontend.
"""

import csv
import html
import io
import math
import random
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, Response, current_app, jsonify, request, send_from_directory

from dto.schemas import clamp_percent, parse_analysis, parse_thresholds
from model.domain import EVENT_TYPES, RULES_CATALOG
from repository.store import store
from service.bayes_service import (
    binomial_pmf,
    calculate_bayes,
    compute_stats,
    evidence_strength,
    risk_level,
)
from service.event_service import compute_event_summary, evaluate_access_event, seed_demo

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

api_bp = Blueprint("bayesguard", __name__)


def request_thresholds():
    source = request.args if request.method == "GET" else (request.get_json(silent=True) or request.args)
    try:
        return parse_thresholds(source)
    except ValueError:
        return 20.0, 50.0


def build_overview_payload(medium=20.0, high=50.0):
    counts = store.counts()
    events = store.fetch_events(200, medium, high)
    analyses = store.fetch_analyses(100, medium, high)
    return {
        "ok": True,
        "health": {
            "ok": True,
            "backend": store.mode,
            "backend_label": store.backend_label(),
            "detail": store.detail,
            "counts": counts,
            "count": counts["events"] + counts["analyses"],
            "status": "ok",
            "timezone": "UTC",
            "version": "4.2",
        },
        "events": events,
        "event_stats": compute_event_summary(events, medium, high),
        "history": analyses,
        "stats": compute_stats(analyses, medium, high, score_key="result"),
        "rules_catalog": RULES_CATALOG,
        "event_types": list(EVENT_TYPES.keys()),
        "thresholds": {"medium": medium, "high": high},
    }


@api_bp.get("/")
def index():
    return send_from_directory(STATIC_DIR, "index.html")


@api_bp.get("/api/health")
def health():
    try:
        counts = store.counts()
        status = "ok"
    except Exception as error:  # noqa: BLE001
        counts = {"events": 0, "analyses": 0}
        status = f"error: {str(error)[:120]}"
    return jsonify({
        "ok": True,
        "backend": store.mode,
        "backend_label": store.backend_label(),
        "detail": store.detail,
        "counts": counts,
        "count": counts["events"] + counts["analyses"],
        "status": status,
        "timezone": "UTC",
        "version": "4.2",
    })


@api_bp.get("/api/overview")
@api_bp.get("/api/analisis/resumen")
def overview():
    try:
        medium, high = request_thresholds()
        return jsonify(build_overview_payload(medium, high))
    except Exception as error:  # noqa: BLE001
        current_app.logger.warning("Error generando resumen general: %s", error)
        return jsonify({"ok": False, "message": "No se pudo consultar el estado general."}), 503


@api_bp.get("/api/alertas")
def list_alerts():
    try:
        medium, high = request_thresholds()
        events = store.fetch_events(200, medium, high)
        alerts = [e for e in events if e.get("requires_review")]
        return jsonify({
            "ok": True,
            "alertas": alerts,
            "total": len(alerts),
            "event_stats": compute_event_summary(events, medium, high),
            "rules_catalog": RULES_CATALOG,
            "thresholds": {"medium": medium, "high": high},
        })
    except Exception as error:  # noqa: BLE001
        current_app.logger.warning("Error listando alertas: %s", error)
        return jsonify({"ok": False, "message": "No se pudieron consultar las alertas."}), 503


# -- Registro y consulta de eventos (/api/eventos y /api/events) -----------
@api_bp.post("/api/events/preview")
def preview_event():
    payload = request.get_json(silent=True) or {}
    try:
        medium, high = parse_thresholds(payload)
        evaluated = evaluate_access_event(payload, medium, high)
        return jsonify({"ok": True, "evaluation": evaluated})
    except ValueError as error:
        return jsonify({"ok": False, "message": str(error)}), 400


@api_bp.get("/api/events")
@api_bp.get("/api/eventos")
def list_events():
    try:
        medium, high = request_thresholds()
        limit = request.args.get("limit", 200)
        events = store.fetch_events(limit, medium, high)
        return jsonify({
            "ok": True,
            "events": events,
            "eventos": events,
            "event_stats": compute_event_summary(events, medium, high),
        })
    except Exception as error:  # noqa: BLE001
        current_app.logger.warning("Error listando eventos: %s", error)
        return jsonify({"ok": False, "message": "No se pudieron consultar los eventos."}), 503


@api_bp.post("/api/events")
@api_bp.post("/api/eventos")
def create_event():
    payload = request.get_json(silent=True) or request.form
    try:
        medium, high = parse_thresholds(payload)
        evaluated = evaluate_access_event(payload, medium, high)
    except ValueError as error:
        return jsonify({"ok": False, "message": str(error)}), 400

    try:
        created_now = datetime.now(timezone.utc).replace(microsecond=0)
        new_id = store.insert_event(evaluated, created_at=created_now)
        evaluated["id"] = new_id
        evaluated["folio"] = f"EVT-{new_id:04d}"
        evaluated["created_at"] = created_now.strftime("%d/%m/%Y %H:%M UTC")
        evaluated["created_at_iso"] = created_now.strftime("%Y-%m-%dT%H:%M:%SZ")
        events = store.fetch_events(200, medium, high)
        return jsonify({
            "ok": True,
            "message": f"Evento {evaluated['folio']} registrado y evaluado correctamente.",
            "event": evaluated,
            "evento": evaluated,
            "events": events,
            "event_stats": compute_event_summary(events, medium, high),
        })
    except Exception as error:  # noqa: BLE001
        current_app.logger.warning("No se pudo guardar el evento: %s", error)
        return jsonify({"ok": False, "message": "No se pudo almacenar el evento en la base de datos."}), 503


@api_bp.patch("/api/events/<int:event_id>/review")
def review_event(event_id):
    payload = request.get_json(silent=True) or {}
    status = str(payload.get("review_status", "")).strip()
    try:
        medium, high = parse_thresholds(payload)
        updated = store.update_event_review(event_id, status)
        if not updated:
            return jsonify({"ok": False, "message": "Evento no encontrado."}), 404
        events = store.fetch_events(200, medium, high)
        return jsonify({
            "ok": True,
            "events": events,
            "event_stats": compute_event_summary(events, medium, high),
        })
    except ValueError as error:
        return jsonify({"ok": False, "message": str(error)}), 400


@api_bp.delete("/api/events/<int:event_id>")
def remove_event(event_id):
    medium, high = request_thresholds()
    deleted = store.delete_event(event_id)
    if not deleted:
        return jsonify({"ok": False, "message": "Evento no encontrado."}), 404
    events = store.fetch_events(200, medium, high)
    return jsonify({
        "ok": True,
        "events": events,
        "event_stats": compute_event_summary(events, medium, high),
    })


@api_bp.delete("/api/events")
def clear_all_events():
    medium, high = request_thresholds()
    store.clear_events()
    return jsonify({
        "ok": True,
        "events": [],
        "event_stats": compute_event_summary([], medium, high),
    })


# -- Análisis estadístico (Bayes, Secuencial, Simulación, Conteo) ----------
@api_bp.post("/api/analyze")
def analyze():
    payload = request.get_json(silent=True) or request.form
    try:
        analysis = parse_analysis(payload)
    except ValueError as error:
        return jsonify({"ok": False, "message": str(error)}), 400

    medium = analysis["threshold_medium"]
    high = analysis["threshold_high"]
    try:
        new_id = store.insert_analysis(analysis)
        analysis["id"] = new_id
        analysis["folio"] = f"BAY-{new_id:04d}"
        history = store.fetch_analyses(100, medium, high)
        stats_data = compute_stats(history, medium, high, score_key="result")
    except Exception as error:  # noqa: BLE001
        current_app.logger.warning("No se pudo guardar el análisis: %s", error)
        return jsonify({
            "ok": False,
            "message": "El cálculo es válido, pero no se pudo guardar el registro.",
            "analysis": analysis,
        }), 503
    return jsonify({"ok": True, "analysis": analysis, "history": history, "stats": stats_data})


@api_bp.get("/api/history")
def history():
    try:
        medium, high = request_thresholds()
        limit = request.args.get("limit", 100)
        rows = store.fetch_analyses(limit, medium, high)
        return jsonify({"ok": True, "history": rows, "stats": compute_stats(rows, medium, high, score_key="result")})
    except Exception as error:  # noqa: BLE001
        current_app.logger.warning("No se pudo cargar el historial: %s", error)
        return jsonify({"ok": False, "message": "No se pudo cargar el historial."}), 503


@api_bp.delete("/api/history/<int:item_id>")
def delete_history_item(item_id):
    medium, high = request_thresholds()
    deleted = store.delete_analysis(item_id)
    if not deleted:
        return jsonify({"ok": False, "message": "Análisis no encontrado."}), 404
    rows = store.fetch_analyses(100, medium, high)
    return jsonify({"ok": True, "history": rows, "stats": compute_stats(rows, medium, high, score_key="result")})


@api_bp.delete("/api/history")
def clear_history():
    medium, high = request_thresholds()
    store.clear_analyses()
    return jsonify({"ok": True, "history": [], "stats": compute_stats([], medium, high, score_key="result")})


@api_bp.get("/api/stats")
def stats():
    try:
        medium, high = request_thresholds()
        rows = store.fetch_analyses(500, medium, high)
        return jsonify({"ok": True, "stats": compute_stats(rows, medium, high, score_key="result")})
    except Exception as error:  # noqa: BLE001
        current_app.logger.warning("No se pudieron calcular las estadísticas: %s", error)
        return jsonify({"ok": False, "message": "No se pudieron calcular las estadísticas."}), 503


@api_bp.post("/api/seed")
def seed():
    payload = request.get_json(silent=True) or {}
    force = bool(payload.get("force", False))
    medium, high = request_thresholds()
    try:
        created = seed_demo(store, force=force)
        overview_data = build_overview_payload(medium, high)
        overview_data["created"] = created
        overview_data["message"] = (
            "Conjunto sintético de laboratorio restaurado."
            if created
            else "Las tablas ya contienen registros (usa restaurar para regenerar)."
        )
        return jsonify(overview_data)
    except Exception as error:  # noqa: BLE001
        current_app.logger.warning("No se pudieron cargar los datos sintéticos: %s", error)
        return jsonify({"ok": False, "message": "No se pudieron cargar los datos sintéticos."}), 503


@api_bp.post("/api/sequential")
def sequential():
    payload = request.get_json(silent=True) or {}
    try:
        prior = clamp_percent(payload.get("prior", 5), "La probabilidad inicial P(S)")
        medium, high = parse_thresholds(payload)
        items = payload.get("evidence") or []
        if not isinstance(items, list) or not 1 <= len(items) <= 8:
            raise ValueError("Agrega entre 1 y 8 evidencias secuenciales.")

        posterior = prior / 100.0
        steps = []
        total_lr = 1.0
        infinite_chain = False
        zero_chain = False
        cum_db = 0.0
        prod_s = 1.0
        prod_l = 1.0

        for index, item in enumerate(items, start=1):
            p_s = clamp_percent(item.get("likelihood_suspicious"), f"P(E|S) en paso {index}") / 100.0
            p_l = clamp_percent(item.get("likelihood_legitimate"), f"P(E|¬S) en paso {index}") / 100.0
            before = posterior
            p_e = (p_s * posterior) + (p_l * (1.0 - posterior))
            if p_e <= 0:
                raise ValueError(f"La evidencia {index} produce probabilidad marginal P(E) = 0.")
            posterior = (p_s * posterior) / p_e
            prod_s *= p_s
            prod_l *= p_l

            is_inf = p_l == 0 and p_s > 0
            if is_inf:
                lr = None
                db = None
                infinite_chain = True
            elif p_s == 0 and p_l > 0:
                lr = 0.0
                db = None
                zero_chain = True
                total_lr = 0.0
            else:
                lr = p_s / p_l if p_l > 0 else 1.0
                db = 10.0 * math.log10(lr) if lr > 0 else None
                if not infinite_chain and not zero_chain:
                    total_lr *= lr
                    cum_db += db or 0.0

            steps.append({
                "step": index,
                "name": str(item.get("name") or f"Evidencia {index}")[:80],
                "p_es": p_s * 100.0,
                "p_el": p_l * 100.0,
                "prior_before": before * 100.0,
                "p_e": p_e * 100.0,
                "posterior": posterior * 100.0,
                "likelihood_ratio": lr,
                "is_infinite_lr": is_inf,
                "decibans": round(db, 2) if db is not None else None,
                "strength": evidence_strength(lr, is_inf),
            })

        final = posterior * 100.0
        final_risk = risk_level(final, medium, high)
        saved_history = None
        saved_stats = None

        if payload.get("save"):
            case_name = str(payload.get("case_name") or f"Cadena secuencial ({len(steps)} señales)").strip()[:100]
            summary = " → ".join(f"{s['name']} ({s['posterior']:.1f}%)" for s in steps)[:500]
            scale = 1.0 / max(prod_s, prod_l, 1e-12)
            eff_s = max(0.01, min(99.99, prod_s * scale * 85.0))
            eff_l = max(0.01, min(99.99, prod_l * scale * 85.0))
            store.insert_analysis({
                "case_name": case_name,
                "evidence": summary,
                "prior": prior,
                "likelihood_suspicious": eff_s,
                "likelihood_legitimate": eff_l,
                "result": final,
                "risk": final_risk,
            })
            saved_history = store.fetch_analyses(100, medium, high)
            saved_stats = compute_stats(saved_history, medium, high, score_key="result")

        return jsonify({
            "ok": True,
            "steps": steps,
            "final": final,
            "final_risk": final_risk,
            "total_likelihood_ratio": None if infinite_chain else total_lr,
            "is_infinite_lr": infinite_chain,
            "total_decibans": None if (infinite_chain or zero_chain) else round(cum_db, 2),
            "prior": prior,
            "threshold_medium": medium,
            "threshold_high": high,
            "history": saved_history,
            "stats": saved_stats,
        })
    except ValueError as error:
        return jsonify({"ok": False, "message": str(error)}), 400


@api_bp.post("/api/simulate")
def simulate():
    payload = request.get_json(silent=True) or {}
    try:
        runs = int(payload.get("runs", 10000))
        attempts = int(payload.get("attempts", 8))
        alarm_threshold = int(payload.get("alarm_threshold", 4))
        if not 100 <= runs <= 100000:
            raise ValueError("El número de simulaciones debe estar entre 100 y 100 000.")
        if not 1 <= attempts <= 30:
            raise ValueError("Los intentos por sesión deben estar entre 1 y 30.")
        if not 0 <= alarm_threshold <= attempts:
            raise ValueError("El umbral k debe estar entre 0 y el total de intentos.")
        prevalence = clamp_percent(payload.get("prevalence", 5), "La prevalencia P(S)") / 100.0
        p_suspicious = clamp_percent(payload.get("p_fail_suspicious", 55), "P(fallo | sospechoso)") / 100.0
        p_legit = clamp_percent(payload.get("p_fail_legitimate", 8), "P(fallo | legítimo)") / 100.0
        medium, high = parse_thresholds(payload)
        raw_seed = payload.get("seed")
        seed_val = int(raw_seed) if raw_seed not in (None, "", False) else None
    except (TypeError, ValueError) as error:
        return jsonify({"ok": False, "message": str(error)}), 400

    pmf_s = [binomial_pmf(attempts, p_suspicious, k) for k in range(attempts + 1)]
    pmf_l = [binomial_pmf(attempts, p_legit, k) for k in range(attempts + 1)]
    p_alarm_s = sum(pmf_s[alarm_threshold:])
    p_alarm_l = sum(pmf_l[alarm_threshold:])

    if p_alarm_s + p_alarm_l == 0:
        return jsonify({"ok": False, "message": "El umbral elegido tiene probabilidad nula de alarma."}), 400

    posterior, total_evidence = calculate_bayes(prevalence * 100.0, p_alarm_s * 100.0, p_alarm_l * 100.0)
    curve = []
    best_f1_k = alarm_threshold
    best_f1_val = -1.0
    policy_k = None

    for k in range(attempts + 1):
        tail_s = sum(pmf_s[k:])
        tail_l = sum(pmf_l[k:])
        if tail_s + tail_l == 0:
            post_k = prevalence * 100.0
            ppv_k = 0.0
        else:
            post_k, _ = calculate_bayes(prevalence * 100.0, tail_s * 100.0, tail_l * 100.0)
            denom = tail_s * prevalence + tail_l * (1.0 - prevalence)
            ppv_k = (tail_s * prevalence / denom * 100.0) if denom > 0 else 0.0
        rec_k = tail_s * 100.0
        f1_k = (2.0 * ppv_k * rec_k / (ppv_k + rec_k)) if (ppv_k + rec_k) > 0 else 0.0
        if k > 0 and f1_k > best_f1_val:
            best_f1_val = f1_k
            best_f1_k = k
        if policy_k is None and post_k >= high and tail_s > 0:
            policy_k = k
        curve.append({
            "attempts": k,
            "posterior": post_k,
            "p_alarm_s": rec_k,
            "p_alarm_l": tail_l * 100.0,
            "f1": round(f1_k, 2),
        })

    rng = random.Random(seed_val)
    tp = fp = tn = fn = 0
    alarms = 0
    checkpoint = max(1, runs // 50)
    convergence = []
    for index in range(runs):
        malicious = rng.random() < prevalence
        prob = p_suspicious if malicious else p_legit
        failures = sum(1 for _ in range(attempts) if rng.random() < prob)
        alarm = failures >= alarm_threshold
        if alarm:
            alarms += 1
            if malicious:
                tp += 1
            else:
                fp += 1
        else:
            if malicious:
                fn += 1
            else:
                tn += 1
        if (index + 1) % checkpoint == 0:
            convergence.append({
                "runs": index + 1,
                "precision": (tp / alarms * 100.0) if alarms else None,
                "alarm_rate": alarms / (index + 1) * 100.0,
            })

    total = tp + fp + tn + fn
    precision = (tp / (tp + fp) * 100.0) if (tp + fp) else 0.0
    recall = (tp / (tp + fn) * 100.0) if (tp + fn) else 0.0
    specificity = (tn / (tn + fp) * 100.0) if (tn + fp) else 0.0
    accuracy = ((tp + tn) / total * 100.0) if total else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    npv = (tn / (tn + fn) * 100.0) if (tn + fn) else 0.0
    denom_ppv = p_alarm_s * prevalence + p_alarm_l * (1.0 - prevalence)
    theoretical_ppv = (p_alarm_s * prevalence / denom_ppv * 100.0) if denom_ppv > 0 else 0.0
    expected_alarm_rate = denom_ppv * 100.0

    return jsonify({
        "ok": True,
        "inputs": {
            "runs": runs,
            "attempts": attempts,
            "alarm_threshold": alarm_threshold,
            "prevalence": prevalence * 100.0,
            "p_fail_suspicious": p_suspicious * 100.0,
            "p_fail_legitimate": p_legit * 100.0,
            "seed": seed_val,
        },
        "theory": {
            "posterior": posterior,
            "p_alarm_suspicious": p_alarm_s * 100.0,
            "p_alarm_legitimate": p_alarm_l * 100.0,
            "total_evidence": total_evidence,
            "ppv": theoretical_ppv,
            "expected_alarm_rate": expected_alarm_rate,
            "expected_tp": runs * prevalence * p_alarm_s,
            "expected_fp": runs * (1.0 - prevalence) * p_alarm_l,
            "risk": risk_level(posterior, medium, high),
            "optimal_f1_k": best_f1_k,
            "optimal_f1": round(max(0.0, best_f1_val), 2),
            "policy_high_k": policy_k,
        },
        "simulation": {
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "alarms": alarms,
            "precision": precision,
            "recall": recall,
            "specificity": specificity,
            "accuracy": accuracy,
            "f1": f1,
            "npv": npv,
            "false_positive_rate": 100.0 - specificity,
            "alarm_rate": alarms / total * 100.0,
            "observed_prevalence": (tp + fn) / total * 100.0,
        },
        "pmf": {
            "suspicious": [value * 100.0 for value in pmf_s],
            "legitimate": [value * 100.0 for value in pmf_l],
        },
        "curve": curve,
        "convergence": convergence,
        "thresholds": {"medium": medium, "high": high},
    })


@api_bp.post("/api/distribution")
def distribution():
    payload = request.get_json(silent=True) or {}
    kind = str(payload.get("kind", "binomial")).lower()
    try:
        if kind == "binomial":
            n = int(payload.get("n", 10))
            p = clamp_percent(payload.get("p", 30), "La probabilidad p") / 100.0
            k = int(payload.get("k", 3))
            if not 1 <= n <= 200:
                raise ValueError("n debe estar entre 1 y 200.")
            if not 0 <= k <= n:
                raise ValueError("k debe estar entre 0 y n.")
            probabilities = [binomial_pmf(n, p, value) for value in range(n + 1)]
            mean = n * p
            variance = n * p * (1.0 - p)
            mode = min(n, math.floor((n + 1) * p))
            label = f"B({n}, {p:.2f})"
            max_x = n
        elif kind == "poisson":
            lam = float(payload.get("lambda", 4))
            if not 0.01 <= lam <= 100:
                raise ValueError("λ debe estar entre 0.01 y 100.")
            k = int(payload.get("k", 3))
            if not 0 <= k <= 200:
                raise ValueError("k debe estar entre 0 y 200.")
            max_x = min(200, max(k + 6, math.ceil(lam + 4 * math.sqrt(lam))))
            probabilities = [math.exp(-lam) * (lam ** value) / math.factorial(value) for value in range(max_x + 1)]
            mean = lam
            variance = lam
            mode = math.floor(lam)
            label = f"Poisson(λ={lam:g})"
        else:
            raise ValueError("Distribución no reconocida.")
    except (TypeError, ValueError) as error:
        return jsonify({"ok": False, "message": str(error)}), 400

    p_at_k = probabilities[k]
    cdf = sum(probabilities[: k + 1])
    sf = max(0.0, 1.0 - cdf)
    return jsonify({
        "ok": True,
        "kind": kind,
        "label": label,
        "k": k,
        "labels": list(range(max_x + 1)),
        "pmf": [value * 100.0 for value in probabilities],
        "mean": mean,
        "variance": variance,
        "stdev": math.sqrt(variance),
        "mode": mode,
        "p_at_k": p_at_k * 100.0,
        "cdf": cdf * 100.0,
        "sf": sf * 100.0,
        "expected_range": [max(0, math.floor(mean - math.sqrt(variance))), math.ceil(mean + math.sqrt(variance))],
    })


@api_bp.post("/api/combinatorics")
def combinatorics():
    payload = request.get_json(silent=True) or {}
    try:
        n = int(payload.get("n", 5))
        r = int(payload.get("r", 2))
        stages = payload.get("stages", [4, 3, 2])
        if not 0 <= n <= 60:
            raise ValueError("n debe estar entre 0 y 60.")
        if not 0 <= r <= n:
            raise ValueError("r debe estar entre 0 y n.")
        clean_stages = [max(1, min(1000, int(s))) for s in stages[:5]] if isinstance(stages, list) and stages else [4, 3]
        multiplicative = 1
        for s in clean_stages:
            multiplicative *= s
    except (TypeError, ValueError) as error:
        return jsonify({"ok": False, "message": str(error)}), 400

    return jsonify({
        "ok": True,
        "n": n,
        "r": r,
        "permutations": math.perm(n, r),
        "combinations": math.comb(n, r),
        "permutations_with_repetition": n ** r,
        "combinations_with_repetition": math.comb(n + r - 1, r) if (n > 0 or r == 0) else 0,
        "factorial_n": math.factorial(n),
        "factorial_r": math.factorial(r),
        "multiplicative": multiplicative,
    })


@api_bp.get("/api/export/events.csv")
def export_events_csv():
    medium, high = request_thresholds()
    rows = store.fetch_events(500, medium, high)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "Folio", "Fecha (UTC)", "Tipo de evento", "Usuario", "IP de laboratorio", "Subred",
        "Dispositivo", "Resultado", "Intentos fallidos", "Fuera de horario",
        "P(S) %", "P(E|S) %", "P(E|¬S) %", "P(S|E) %", "Nivel de riesgo",
        "Regla activada", "Estado de revisión", "Detalle de evidencia",
    ])
    for r in rows:
        writer.writerow([
            r["folio"], r["created_at"], r["event_type"], r["username"], r["lab_ip"], r["subnet"],
            r["device"], r["outcome"], r["failed_attempts"], "Sí" if r["off_hours"] else "No",
            f'{r["prior"]:.2f}', f'{r["likelihood_suspicious"]:.2f}', f'{r["likelihood_legitimate"]:.2f}',
            f'{r["posterior"]:.2f}', r["risk_level"], r["rule_code"], r["review_status"], r["rule_detail"],
        ])
    content = "\ufeff" + buffer.getvalue()
    return Response(
        content,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=bayesguard_eventos_laboratorio.csv"},
    )


@api_bp.get("/api/export.csv")
@api_bp.get("/api/export/analyses.csv")
def export_analyses_csv():
    medium, high = request_thresholds()
    rows = store.fetch_analyses(500, medium, high)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "Folio", "Fecha (UTC)", "Caso de prueba", "Evidencia", "P(S) %", "P(E|S) %",
        "P(E|¬S) %", "P(E) %", "Factor LR", "P(S|E) %", "Nivel de riesgo",
    ])
    for r in rows:
        lr_txt = "inf" if r.get("is_infinite_lr") else (f'{r["likelihood_ratio"]:.2f}' if r.get("likelihood_ratio") is not None else "-")
        writer.writerow([
            r["folio"], r["created_at"], r["case_name"], r["evidence"], f'{r["prior"]:.2f}',
            f'{r["likelihood_suspicious"]:.2f}', f'{r["likelihood_legitimate"]:.2f}',
            f'{r["total_evidence"]:.2f}', lr_txt, f'{r["result"]:.2f}', r["risk_level"],
        ])
    content = "\ufeff" + buffer.getvalue()
    return Response(
        content,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=bayesguard_analisis_bayes.csv"},
    )


@api_bp.get("/api/export/report.html")
def export_printable_report():
    medium, high = request_thresholds()
    events = store.fetch_events(200, medium, high)
    ev_stats = compute_event_summary(events, medium, high)
    analyses = store.fetch_analyses(100, medium, high)
    an_stats = compute_stats(analyses, medium, high, score_key="result")
    alerts = [e for e in events if e["requires_review"]]
    generated_at = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")

    alert_rows_html = "".join(
        f"""<tr>
          <td><code>{html.escape(a['folio'])}</code></td>
          <td>{html.escape(a['created_at'])}</td>
          <td><strong>{html.escape(a['username'])}</strong><br><small>{html.escape(a['lab_ip'])} · {html.escape(a['device'])}</small></td>
          <td><code>{html.escape(a['rule_code'])}</code> · {html.escape(a['rule_name'])}<br><small>{html.escape(a['rule_detail'])}</small></td>
          <td class="num"><strong>{a['posterior']:.2f}%</strong><br><small>{html.escape(a['risk_level'])}</small></td>
          <td>{html.escape(a['review_status'])}</td>
        </tr>"""
        for a in alerts[:25]
    ) or '<tr><td colspan="6">Sin alertas activas registradas.</td></tr>'

    event_rows_html = "".join(
        f"""<tr>
          <td><code>{html.escape(e['folio'])}</code></td>
          <td>{html.escape(e['created_at'])}</td>
          <td>{html.escape(e['event_type'])}</td>
          <td>{html.escape(e['username'])}</td>
          <td><code>{html.escape(e['lab_ip'])}</code></td>
          <td>{html.escape(e['device'])}</td>
          <td>{html.escape(e['outcome'])}</td>
          <td class="num">{e['posterior']:.2f}% ({html.escape(e['risk_level'])})</td>
        </tr>"""
        for e in events[:30]
    ) or '<tr><td colspan="8">Sin eventos registrados.</td></tr>'

    analysis_rows_html = "".join(
        f"""<tr>
          <td><code>{html.escape(a['folio'])}</code></td>
          <td>{html.escape(a['case_name'])}</td>
          <td class="num">{a['prior']:.2f}%</td>
          <td class="num">{a['likelihood_suspicious']:.2f}%</td>
          <td class="num">{a['likelihood_legitimate']:.2f}%</td>
          <td class="num">{a['total_evidence']:.2f}%</td>
          <td class="num"><strong>{a['result']:.2f}%</strong></td>
          <td>{html.escape(a['risk_level'])}</td>
        </tr>"""
        for a in analyses[:20]
    ) or '<tr><td colspan="8">Sin casos bayesianos guardados.</td></tr>'

    doc = f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Reporte Técnico BayesGuard · {generated_at}</title>
<style>
  body {{ font-family: "Plus Jakarta Sans", "Segoe UI", system-ui, sans-serif; color: #111827; max-width: 980px; margin: 32px auto; padding: 0 24px; font-size: 12.5px; line-height: 1.5; }}
  header {{ display: flex; justify-content: space-between; align-items: flex-end; border-bottom: 2px solid #111827; padding-bottom: 14px; margin-bottom: 22px; }}
  h1 {{ margin: 0; font-size: 22px; letter-spacing: -0.02em; }}
  h2 {{ margin: 26px 0 10px; font-size: 14px; text-transform: uppercase; letter-spacing: 0.06em; border-bottom: 1px solid #d1d5db; padding-bottom: 5px; }}
  .meta {{ text-align: right; font-size: 11.5px; color: #4b5563; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 18px; }}
  .kpi {{ border: 1px solid #d1d5db; border-radius: 6px; padding: 10px 12px; }}
  .kpi small {{ display: block; font-size: 10.5px; text-transform: uppercase; color: #6b7280; letter-spacing: 0.05em; }}
  .kpi strong {{ font-size: 20px; font-variant-numeric: tabular-nums; }}
  .formula {{ background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 6px; padding: 10px 14px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; margin-bottom: 16px; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 16px; font-size: 11.5px; }}
  th, td {{ border: 1px solid #e5e7eb; padding: 6px 8px; text-align: left; vertical-align: top; }}
  th {{ background: #f3f4f6; font-weight: 600; font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.04em; }}
  td.num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11px; }}
  small {{ color: #4b5563; }}
  footer {{ margin-top: 28px; padding-top: 10px; border-top: 1px solid #d1d5db; font-size: 11px; color: #6b7280; display: flex; justify-content: space-between; }}
  .print-bar {{ margin-bottom: 20px; padding: 10px 14px; background: #f3f4f6; border-radius: 6px; display: flex; justify-content: space-between; align-items: center; }}
  .print-bar button {{ padding: 6px 14px; background: #111827; color: #fff; border: 0; border-radius: 4px; cursor: pointer; font-weight: 600; }}
  @media print {{ .print-bar {{ display: none; }} body {{ margin: 0; max-width: none; }} }}
</style>
</head>
<body>
  <div class="print-bar">
    <span>Vista lista para impresión o guardado en PDF (A4).</span>
    <button onclick="window.print()">Imprimir / Guardar PDF</button>
  </div>
  <header>
    <div>
      <h1>BayesGuard · Reporte Estadístico de Accesos y Alertas</h1>
      <div>Motor de inferencia bayesiana y auditoría sintética de laboratorio</div>
    </div>
    <div class="meta">
      <div><strong>Generado:</strong> {generated_at}</div>
      <div><strong>Persistencia:</strong> {store.backend_label()} · Umbrales: {medium:.0f}% / {high:.0f}%</div>
    </div>
  </header>

  <div class="kpis">
    <div class="kpi"><small>Eventos de laboratorio</small><strong>{ev_stats['count']}</strong><div>Fallos/bloqueos: {ev_stats['failure_rate']:.1f}%</div></div>
    <div class="kpi"><small>Posterior medio (eventos)</small><strong>{ev_stats['average']:.2f}%</strong><div>Mediana: {ev_stats['median']:.2f}% · σ: {ev_stats['stdev']:.2f}%</div></div>
    <div class="kpi"><small>Alertas para revisión</small><strong>{ev_stats['total_alerts']}</strong><div>Pendientes: {ev_stats['pending_alerts']}</div></div>
    <div class="kpi"><small>IC Wilson 95% (Alto riesgo)</small><strong>{ev_stats['high_risk_ci']['low']:.1f}–{ev_stats['high_risk_ci']['high']:.1f}%</strong><div>Tasa observada: {ev_stats['high_risk_rate']:.1f}%</div></div>
  </div>

  <div class="formula">
    Modelo formal: P(S | E) = [ P(E | S) · P(S) ] / [ P(E | S)·P(S) + P(E | ¬S)·(1 − P(S)) ] &nbsp;|&nbsp;
    Casos bayesianos guardados: {an_stats['count']} (media posterior: {an_stats['average']:.2f}%)
  </div>

  <h2>1. Alertas clasificadas y evidencia de regla activada</h2>
  <table>
    <thead><tr><th>Folio</th><th>Fecha</th><th>Sujeto / Activo</th><th>Regla activada y evidencia</th><th>P(S|E)</th><th>Estado</th></tr></thead>
    <tbody>{alert_rows_html}</tbody>
  </table>

  <h2>2. Bitácora de eventos de acceso de laboratorio</h2>
  <table>
    <thead><tr><th>Folio</th><th>Fecha</th><th>Tipo</th><th>Usuario</th><th>IP Lab</th><th>Dispositivo</th><th>Resultado</th><th>Evaluación</th></tr></thead>
    <tbody>{event_rows_html}</tbody>
  </table>

  <h2>3. Casos de prueba y cálculos del Teorema de Bayes</h2>
  <table>
    <thead><tr><th>Folio</th><th>Caso de prueba</th><th>P(S)</th><th>P(E|S)</th><th>P(E|¬S)</th><th>P(E)</th><th>P(S|E)</th><th>Riesgo</th></tr></thead>
    <tbody>{analysis_rows_html}</tbody>
  </table>

  <footer>
    <span>BayesGuard · Proyecto académico con datos sintéticos de laboratorio.</span>
    <span>No sustituye sistemas SIEM productivos; requiere validación humana.</span>
  </footer>
</body>
</html>"""
    return Response(
        doc,
        mimetype="text/html; charset=utf-8",
        headers={"Content-Disposition": "inline; filename=bayesguard_reporte.html"},
    )
