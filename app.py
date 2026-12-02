"""
BayesGuard · Sistema estadístico de detección y auditoría de accesos de laboratorio
Proyecto académico de Estadística Aplicada a la Ciberseguridad.

Módulos integrados:
  1. Dashboard operativo e inferencial (indicadores, IC de Wilson, tendencia OLS).
  2. Registro de eventos de laboratorio (tipo, usuario, IP, dispositivo, resultado).
  3. Consulta de eventos almacenados con filtros y datos sintéticos realistas.
  4. Análisis estadístico (Teorema de Bayes, cadena secuencial, conteo, probabilidades,
     distribuciones Binomial/Poisson y simulación Monte Carlo reproducible).
  5. Alertas con catálogo explícito de reglas activadas y flujo de revisión.
  6. Reportes exportables (CSV de eventos/análisis y dossier HTML imprimible).
"""

import csv
import html
import io
import ipaddress
import math
import os
import random
import sqlite3
import statistics
from datetime import datetime, timedelta
from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request

try:
    import mysql.connector
    from mysql.connector import Error as MySQLError
except ImportError:  # pragma: no cover
    mysql = None
    MySQLError = Exception

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass


BASE_DIR = Path(__file__).resolve().parent
SQLITE_PATH = os.getenv("BAYESGUARD_SQLITE", "").strip() or str(BASE_DIR / "bayesguard.db")
DB_OVERRIDE = os.getenv("BAYESGUARD_DB", "").strip().lower()
AUTO_SEED = os.getenv("BAYESGUARD_AUTO_SEED", "1").strip().lower() not in ("0", "false", "no")

app = Flask(__name__)
app.json.sort_keys = False


# ---------------------------------------------------------------------------
# Catálogo formal de reglas y constantes de dominio
# ---------------------------------------------------------------------------
EVENT_TYPES = {
    "Inicio de sesión": {"prior": 4.0, "code": "AUTH"},
    "Autenticación MFA": {"prior": 6.0, "code": "MFA"},
    "Acceso VPN": {"prior": 7.0, "code": "VPN"},
    "Consulta a base de datos": {"prior": 8.0, "code": "DB"},
    "Transferencia de archivos": {"prior": 9.5, "code": "XFER"},
    "Elevación de privilegios": {"prior": 14.0, "code": "PRIV"},
    "Intento por fuerza bruta": {"prior": 24.0, "code": "BRUTE"},
}

VALID_OUTCOMES = ("Exitoso", "Fallido", "Bloqueado", "MFA requerido")
VALID_REVIEW_STATUSES = ("No requiere", "Pendiente", "En revisión", "Contenida", "Descartada")

RULES_CATALOG = [
    {
        "code": "R-01",
        "name": "Ráfaga de intentos fallidos / fuerza bruta",
        "condition": "failed_attempts ≥ 4 OR tipo = 'Intento por fuerza bruta'",
        "severity": "Alto",
        "lr_reference": "12.0× – 30.7×",
        "description": "Detecta secuencias repetidas de error de credenciales compatibles con ataques de diccionario o fuerza bruta.",
    },
    {
        "code": "R-02",
        "name": "Origen fuera de subred autorizada de laboratorio",
        "condition": "IP ∉ {192.168.56.0/24, 10.10.0.0/16, 172.16.0.0/12}",
        "severity": "Moderado",
        "lr_reference": "6.0×",
        "description": "Identifica conexiones originadas desde segmentos externos o redes de prueba no asignadas a estaciones docentes.",
    },
    {
        "code": "R-03",
        "name": "Dispositivo no inventariado en laboratorio",
        "condition": "dispositivo sin huella en catálogo de estaciones registradas",
        "severity": "Moderado",
        "lr_reference": "4.25×",
        "description": "Evalúa terminales personales, sistemas de auditoría no registrados o agentes desconocidos.",
    },
    {
        "code": "R-04",
        "name": "Cuenta privilegiada u operación fuera de ventana horaria",
        "condition": "(cuenta admin/root/svc ∧ fuera_de_horario) OR tipo = 'Elevación de privilegios'",
        "severity": "Alto",
        "lr_reference": "7.5×",
        "description": "Monitorea escalamiento de privilegios o actividad administrativa en madrugada.",
    },
    {
        "code": "R-05",
        "name": "Contención activa o fricción anómala en MFA",
        "condition": "resultado ∈ {'Bloqueado', 'MFA requerido'} con señales previas de fallo",
        "severity": "Moderado",
        "lr_reference": "5.29×",
        "description": "Registra sesiones retenidas por controles preventivos o desafíos MFA reiterados.",
    },
    {
        "code": "R-06",
        "name": "Umbral probabilístico bayesiano superado",
        "condition": "P(S | E) ≥ umbral_moderado por acumulación de señales",
        "severity": "Moderado",
        "lr_reference": "Acumulado",
        "description": "Dispara revisión cuando la combinación secuencial de evidencias débiles supera la política de riesgo.",
    },
]


# ---------------------------------------------------------------------------
# Motor matemático y estadístico
# ---------------------------------------------------------------------------
def calculate_bayes(prior, likelihood_suspicious, likelihood_legitimate):
    """Calcula P(S|E) y P(E) a partir de porcentajes en [0, 100]."""
    p_s = prior / 100.0
    p_e_given_s = likelihood_suspicious / 100.0
    p_e_given_not_s = likelihood_legitimate / 100.0
    p_e = (p_e_given_s * p_s) + (p_e_given_not_s * (1.0 - p_s))
    if p_e <= 0:
        raise ValueError("La probabilidad marginal P(E) debe ser mayor que cero.")
    posterior = (p_e_given_s * p_s) / p_e
    return posterior * 100.0, p_e * 100.0


def compute_lr_and_decibans(likelihood_suspicious, likelihood_legitimate):
    """Devuelve (lr, decibans, is_infinite_lr)."""
    p_s = likelihood_suspicious / 100.0
    p_l = likelihood_legitimate / 100.0
    if p_l <= 0:
        if p_s > 0:
            return None, None, True
        return 1.0, 0.0, False
    lr = p_s / p_l
    if lr <= 0:
        return 0.0, None, False
    return lr, 10.0 * math.log10(lr), False


def natural_frequencies(prior, likelihood_suspicious, likelihood_legitimate, base=1000):
    """Árbol de frecuencias naturales sobre una muestra base (p. ej. 1 000 accesos)."""
    p_s = prior / 100.0
    p_es = likelihood_suspicious / 100.0
    p_el = likelihood_legitimate / 100.0
    attacks = base * p_s
    legit = base * (1.0 - p_s)
    true_pos = attacks * p_es
    false_pos = legit * p_el
    total_alarms = true_pos + false_pos
    return {
        "base": base,
        "attacks": round(attacks, 2),
        "legitimate": round(legit, 2),
        "true_alarms": round(true_pos, 2),
        "false_alarms": round(false_pos, 2),
        "total_alarms": round(total_alarms, 2),
    }


def sensitivity_curve(likelihood_suspicious, likelihood_legitimate):
    """Curva P(S|E) en función de la tasa base P(S) para visualizar la falacia de tasa base."""
    priors = [0.5, 1, 2, 5, 10, 15, 20, 30, 40, 50, 65, 80, 90]
    points = []
    for p in priors:
        try:
            post, _ = calculate_bayes(p, likelihood_suspicious, likelihood_legitimate)
        except ValueError:
            post = 0.0
        points.append({"prior": p, "posterior": round(post, 3)})
    return points


def risk_level(result, medium=20.0, high=50.0):
    if result < medium:
        return "Bajo"
    if result < high:
        return "Moderado"
    return "Alto"


def clamp_percent(value, label):
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{label} debe ser un valor numérico.")
    if not 0.0 <= number <= 100.0:
        raise ValueError(f"{label} debe estar entre 0 y 100.")
    return number


def parse_thresholds(source):
    try:
        medium = float(source.get("threshold_medium", 20))
        high = float(source.get("threshold_high", 50))
    except (TypeError, ValueError):
        raise ValueError("Los umbrales deben ser numéricos.")
    if not 0.0 < medium < high <= 100.0:
        raise ValueError("Los umbrales deben cumplir 0 < moderado < alto ≤ 100.")
    return medium, high


def percentile(values, p):
    ordered = sorted(values)
    if not ordered:
        return 0.0
    if len(ordered) == 1:
        return float(ordered[0])
    position = (len(ordered) - 1) * p
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(ordered[lower])
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def wilson_interval(successes, total, z=1.96):
    if total == 0:
        return {"low": 0.0, "high": 0.0, "center": 0.0}
    p = successes / total
    denominator = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denominator
    margin = z * math.sqrt((p * (1.0 - p) / total) + (z * z) / (4.0 * total * total)) / denominator
    return {
        "low": max(0.0, (center - margin) * 100.0),
        "high": min(100.0, (center + margin) * 100.0),
        "center": p * 100.0,
    }


def linear_trend(values):
    n = len(values)
    if n < 2:
        return 0.0
    x_mean = (n - 1) / 2.0
    y_mean = sum(values) / n
    numerator = sum((i - x_mean) * (value - y_mean) for i, value in enumerate(values))
    denominator = sum((i - x_mean) ** 2 for i in range(n))
    if denominator == 0:
        return 0.0
    return numerator / denominator


def enrich_bayes_item(item, medium=20.0, high=50.0, score_key="result"):
    prior = float(item["prior"])
    ls = float(item["likelihood_suspicious"])
    ll = float(item["likelihood_legitimate"])
    try:
        computed_post, total_ev = calculate_bayes(prior, ls, ll)
    except ValueError:
        computed_post, total_ev = float(item.get(score_key, 0.0)), 0.0
    score = float(item.get(score_key, computed_post))
    lr, decibans, inf_lr = compute_lr_and_decibans(ls, ll)
    dynamic_risk = risk_level(score, medium, high)
    item["total_evidence"] = round(total_ev, 4)
    item["likelihood_ratio"] = round(lr, 4) if lr is not None else None
    item["is_infinite_lr"] = inf_lr
    item["decibans"] = round(decibans, 2) if decibans is not None else None
    item["lift"] = round(score / prior, 3) if prior > 0 else None
    item["risk_level"] = dynamic_risk
    return item


# ---------------------------------------------------------------------------
# Clasificador de subredes y motor de evaluación de eventos de laboratorio
# ---------------------------------------------------------------------------
def classify_ip(raw_ip):
    text = str(raw_ip or "").strip()
    if not text:
        raise ValueError("La IP de laboratorio es obligatoria.")
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        raise ValueError(f"La dirección IP '{text}' no tiene un formato IPv4/IPv6 válido.")

    ip_str = str(addr)
    if isinstance(addr, ipaddress.IPv4Address):
        if addr in ipaddress.ip_network("192.168.56.0/24"):
            return ip_str, "Lab Docente (192.168.56.0/24)", True
        if addr in ipaddress.ip_network("10.10.0.0/16"):
            return ip_str, "VLAN Servidores (10.10.0.0/16)", True
        if addr in ipaddress.ip_network("172.16.0.0/12") or addr in ipaddress.ip_network("192.168.0.0/16"):
            return ip_str, "Red Interna Auxiliar", True
        if addr.is_loopback:
            return ip_str, "Loopback Local (127.0.0.0/8)", True
        return ip_str, "Segmento Externo / No Catalogado", False

    if addr.is_private or addr.is_loopback:
        return ip_str, "IPv6 Interna de Laboratorio", True
    return ip_str, "IPv6 Externa / No Catalogada", False


def is_unregistered_device(device_text):
    lowered = device_text.lower()
    suspicious_markers = (
        "no registrad",
        "desconocid",
        "extern",
        "kali",
        "personal",
        "no catalogad",
        "temporal",
        "anon",
        "byod",
        "nuevo",
    )
    if any(token in lowered for token in suspicious_markers):
        return True
    known_prefixes = ("ws-lab", "pc-lab", "srv-", "lab-", "aula-", "docente-", "nodo-")
    if any(lowered.startswith(prefix) for prefix in known_prefixes):
        return False
    return False


def is_privileged_user(username):
    lowered = username.lower()
    return any(tag in lowered for tag in ("admin", "root", "svc", "sys", "dba", "secops", "super"))


def evaluate_access_event(payload, medium=20.0, high=50.0):
    """Evalúa un evento de laboratorio combinando reglas deterministas e inferencia bayesiana."""
    event_type = str(payload.get("event_type", "Inicio de sesión")).strip()
    if event_type not in EVENT_TYPES:
        event_type = "Inicio de sesión"

    username = str(payload.get("username", "")).strip()[:80]
    if not username:
        raise ValueError("El nombre de usuario es obligatorio.")

    ip_str, subnet_label, ip_authorized = classify_ip(payload.get("lab_ip", ""))

    device = str(payload.get("device", "")).strip()[:120]
    if not device:
        raise ValueError("El dispositivo es obligatorio.")

    outcome = str(payload.get("outcome", "Exitoso")).strip()
    if outcome not in VALID_OUTCOMES:
        raise ValueError("El resultado debe ser Exitoso, Fallido, Bloqueado o MFA requerido.")

    try:
        failed_attempts = int(payload.get("failed_attempts", 0))
    except (TypeError, ValueError):
        raise ValueError("Los intentos fallidos deben ser un número entero.")
    if not 0 <= failed_attempts <= 200:
        raise ValueError("Los intentos fallidos deben estar entre 0 y 200.")

    off_hours = bool(payload.get("off_hours", False))
    if isinstance(payload.get("off_hours"), str):
        off_hours = payload.get("off_hours").strip().lower() in ("1", "true", "si", "sí", "on", "yes")

    notes = str(payload.get("notes", "")).strip()[:400]

    prior = EVENT_TYPES[event_type]["prior"]
    signals = []
    triggered_rules = []

    # R-01: Fuerza bruta / intentos fallidos repetidos
    if failed_attempts >= 6 or event_type == "Intento por fuerza bruta":
        signals.append(("Ráfaga crítica de fallos", 0.91, 0.035))
        triggered_rules.append((
            "R-01",
            "Ráfaga de intentos fallidos / fuerza bruta",
            f"Se registraron {failed_attempts} intentos fallidos en '{event_type}' (umbral crítico ≥ 6 o vector fuerza bruta).",
        ))
    elif failed_attempts >= 4:
        signals.append(("Múltiples intentos fallidos", 0.82, 0.075))
        triggered_rules.append((
            "R-01",
            "Ráfaga de intentos fallidos / fuerza bruta",
            f"Se observaron {failed_attempts} fallos previos de autenticación para '{username}' (umbral regla ≥ 4).",
        ))
    elif failed_attempts >= 2 or outcome == "Fallido":
        signals.append(("Fallo puntual de credenciales", 0.54, 0.22))

    # R-02: IP fuera de subred autorizada
    if not ip_authorized:
        signals.append(("IP fuera de subred docente", 0.72, 0.12))
        triggered_rules.append((
            "R-02",
            "Origen fuera de subred autorizada de laboratorio",
            f"La IP {ip_str} ({subnet_label}) no pertenece a las redes internas autorizadas del laboratorio.",
        ))

    # R-03: Dispositivo no inventariado
    unregistered = is_unregistered_device(device)
    if unregistered:
        signals.append(("Dispositivo no inventariado", 0.68, 0.16))
        triggered_rules.append((
            "R-03",
            "Dispositivo no inventariado en laboratorio",
            f"El equipo '{device}' no coincide con el inventario estándar de estaciones para '{username}'.",
        ))

    # R-04: Cuenta privilegiada / fuera de ventana horaria
    privileged = is_privileged_user(username)
    if (privileged and off_hours) or event_type == "Elevación de privilegios":
        signals.append(("Operación privilegiada sensible", 0.78, 0.10))
        triggered_rules.append((
            "R-04",
            "Cuenta privilegiada u operación fuera de ventana horaria",
            f"Cuenta '{username}' ejecutó '{event_type}'" + (" fuera de horario habitual." if off_hours else " con privilegios elevados."),
        ))
    elif off_hours:
        signals.append(("Horario no habitual", 0.52, 0.19))

    # R-05: Bloqueo activo o desafío MFA con anomalía
    if outcome == "Bloqueado":
        signals.append(("Sesión bloqueada por política", 0.80, 0.09))
        triggered_rules.append((
            "R-05",
            "Contención activa o fricción anómala en MFA",
            f"El control de acceso bloqueó la sesión de '{username}' desde {ip_str}.",
        ))
    elif outcome == "MFA requerido" and (failed_attempts >= 1 or not ip_authorized or unregistered):
        signals.append(("Desafío MFA ante contexto atípico", 0.64, 0.15))
        triggered_rules.append((
            "R-05",
            "Contención activa o fricción anómala en MFA",
            f"Se exigió verificación MFA adicional por señales contextuales ({failed_attempts} fallos, {subnet_label}).",
        ))

    # Si no hubo ninguna señal anómala, evidencia de comportamiento normal
    if not signals:
        p_es_eff = 16.0
        p_el_eff = 84.0
        signal_steps = [{"label": "Patrón habitual de laboratorio", "p_es": 16.0, "p_el": 84.0, "lr": round(16.0 / 84.0, 3)}]
    else:
        # Combinación bayesiana condicional independiente (limitando subdesbordamiento)
        prod_s = 1.0
        prod_l = 1.0
        signal_steps = []
        for label, ps, pl in signals:
            prod_s *= ps
            prod_l *= pl
            signal_steps.append({
                "label": label,
                "p_es": round(ps * 100.0, 2),
                "p_el": round(pl * 100.0, 2),
                "lr": round(ps / pl, 2),
            })
        # Normalizamos escala para que P(E|S) y P(E|¬S) sigan siendo legibles en [0.05%, 99.9%]
        scale = 1.0 / max(prod_s, prod_l)
        # Mantenemos proporción exacta (LR idéntico) escalando hacia una verosimilitud interpretable
        target_peak = min(0.96, max(0.62, signals[0][1]))
        p_es_eff = max(0.05, min(99.9, prod_s * scale * target_peak * 100.0))
        p_el_eff = max(0.05, min(99.9, prod_l * scale * target_peak * 100.0))

    posterior, total_ev = calculate_bayes(prior, p_es_eff, p_el_eff)
    level = risk_level(posterior, medium, high)
    lr, decibans, _ = compute_lr_and_decibans(p_es_eff, p_el_eff)

    if not triggered_rules and level in ("Moderado", "Alto"):
        triggered_rules.append((
            "R-06",
            "Umbral probabilístico bayesiano superado",
            f"La probabilidad posterior P(S|E) = {posterior:.2f}% superó el umbral de política ({medium:.0f}%).",
        ))

    if triggered_rules:
        primary_code = triggered_rules[0][0]
        all_codes = " + ".join(dict.fromkeys(r[0] for r in triggered_rules))
        primary_name = triggered_rules[0][1] if len(triggered_rules) == 1 else f"{triggered_rules[0][1]} (+{len(triggered_rules) - 1})"
        detail_text = " | ".join(f"[{r[0]}] {r[2]}" for r in triggered_rules)[:500]
    else:
        all_codes = "R-00"
        primary_code = "R-00"
        primary_name = "Tráfico dentro de perfil base"
        detail_text = f"Acceso desde {subnet_label} en equipo '{device}' sin indicadores de anomalía."

    requires_review = 1 if (level in ("Moderado", "Alto") or primary_code != "R-00") else 0
    review_status = "Pendiente" if requires_review else "No requiere"

    return {
        "event_type": event_type,
        "username": username,
        "lab_ip": ip_str,
        "subnet": subnet_label,
        "ip_authorized": ip_authorized,
        "device": device,
        "outcome": outcome,
        "failed_attempts": failed_attempts,
        "off_hours": 1 if off_hours else 0,
        "notes": notes,
        "prior": round(prior, 3),
        "likelihood_suspicious": round(p_es_eff, 3),
        "likelihood_legitimate": round(p_el_eff, 3),
        "posterior": round(posterior, 4),
        "total_evidence": round(total_ev, 4),
        "likelihood_ratio": round(lr, 3) if lr is not None else None,
        "decibans": round(decibans, 2) if decibans is not None else None,
        "risk_level": level,
        "rule_code": all_codes[:32],
        "primary_rule": primary_code,
        "rule_name": primary_name[:140],
        "rule_detail": detail_text,
        "requires_review": requires_review,
        "review_status": review_status,
        "signals": signal_steps,
    }


# ---------------------------------------------------------------------------
# Análisis bayesiano individual y estadísticas agregadas
# ---------------------------------------------------------------------------
def parse_analysis(payload):
    case_name = str(payload.get("case_name", "Caso personalizado")).strip()[:100]
    evidence = str(payload.get("evidence", "")).strip()[:500]
    if not evidence:
        raise ValueError("La descripción de la evidencia o caso de prueba es obligatoria.")
    prior = clamp_percent(payload.get("prior"), "La probabilidad inicial P(S)")
    likelihood_suspicious = clamp_percent(payload.get("likelihood_suspicious"), "P(E|S)")
    likelihood_legitimate = clamp_percent(payload.get("likelihood_legitimate"), "P(E|¬S)")
    medium, high = parse_thresholds(payload)
    result, total_evidence = calculate_bayes(prior, likelihood_suspicious, likelihood_legitimate)
    lr, decibans, inf_lr = compute_lr_and_decibans(likelihood_suspicious, likelihood_legitimate)
    return {
        "case_name": case_name or "Caso personalizado",
        "evidence": evidence,
        "prior": prior,
        "likelihood_suspicious": likelihood_suspicious,
        "likelihood_legitimate": likelihood_legitimate,
        "result": result,
        "total_evidence": total_evidence,
        "risk": risk_level(result, medium, high),
        "risk_level": risk_level(result, medium, high),
        "likelihood_ratio": round(lr, 4) if lr is not None else None,
        "is_infinite_lr": inf_lr,
        "decibans": round(decibans, 2) if decibans is not None else None,
        "lift": (result / prior) if prior > 0 else None,
        "natural_frequencies": natural_frequencies(prior, likelihood_suspicious, likelihood_legitimate),
        "sensitivity": sensitivity_curve(likelihood_suspicious, likelihood_legitimate),
        "threshold_medium": medium,
        "threshold_high": high,
    }


def compute_stats(rows, medium=20.0, high=50.0, score_key="result"):
    """Medidas descriptivas e inferenciales sobre una serie de evaluaciones."""
    if not rows:
        return {
            "count": 0,
            "average": 0.0,
            "median": 0.0,
            "stdev": 0.0,
            "variance": 0.0,
            "minimum": 0.0,
            "maximum": 0.0,
            "q1": 0.0,
            "q3": 0.0,
            "iqr": 0.0,
            "risk_counts": {"Bajo": 0, "Moderado": 0, "Alto": 0},
            "high_risk_rate": 0.0,
            "high_risk_ci": {"low": 0.0, "high": 0.0, "center": 0.0},
            "average_prior": 0.0,
            "average_lift": None,
            "average_lr": None,
            "trend_slope": 0.0,
            "trend_label": "Sin datos",
            "last_result": None,
            "last_delta": None,
            "buckets": [0, 0, 0, 0, 0],
        }

    scores = [float(row[score_key]) for row in rows]
    chronological = list(reversed(scores))
    priors = [float(row["prior"]) for row in rows]
    counts = {"Bajo": 0, "Moderado": 0, "Alto": 0}
    lrs = []
    lifts = []
    for row in rows:
        val = float(row[score_key])
        lvl = risk_level(val, medium, high)
        counts[lvl] += 1
        p = float(row["prior"])
        if p > 0:
            lifts.append(val / p)
        lr = row.get("likelihood_ratio")
        if lr is not None and lr > 0:
            lrs.append(float(lr))

    high_count = counts["Alto"]
    slope = linear_trend(chronological)
    if abs(slope) < 0.25:
        trend_label = "Estable"
    elif slope > 0:
        trend_label = "Riesgo al alza"
    else:
        trend_label = "Riesgo a la baja"

    buckets = [0, 0, 0, 0, 0]
    for value in scores:
        buckets[min(4, int(value // 20))] += 1

    q1 = percentile(scores, 0.25)
    q3 = percentile(scores, 0.75)
    last_delta = (scores[0] - scores[1]) if len(scores) > 1 else None

    return {
        "count": len(scores),
        "average": statistics.fmean(scores),
        "median": statistics.median(scores),
        "stdev": statistics.stdev(scores) if len(scores) > 1 else 0.0,
        "variance": statistics.variance(scores) if len(scores) > 1 else 0.0,
        "minimum": min(scores),
        "maximum": max(scores),
        "q1": q1,
        "q3": q3,
        "iqr": q3 - q1,
        "risk_counts": counts,
        "high_risk_rate": (high_count / len(scores)) * 100.0,
        "high_risk_ci": wilson_interval(high_count, len(scores)),
        "average_prior": statistics.fmean(priors),
        "average_lift": statistics.fmean(lifts) if lifts else None,
        "average_lr": statistics.fmean(lrs) if lrs else None,
        "trend_slope": slope,
        "trend_label": trend_label,
        "last_result": scores[0],
        "last_delta": last_delta,
        "buckets": buckets,
    }


def compute_event_summary(events, medium=20.0, high=50.0):
    """Resumen operativo, conteo de reglas y tasas empíricas sobre access_events."""
    base = compute_stats(events, medium, high, score_key="posterior")
    outcomes = {k: 0 for k in VALID_OUTCOMES}
    review_counts = {"Pendiente": 0, "En revisión": 0, "Contenida": 0, "Descartada": 0, "No requiere": 0}
    rule_hits = {r["code"]: 0 for r in RULES_CATALOG}
    external_ips = 0
    unregistered_devs = 0
    failed_events = 0

    alert_subset = []
    normal_subset = []

    for ev in events:
        out = ev.get("outcome", "Exitoso")
        if out in outcomes:
            outcomes[out] += 1
        if out in ("Fallido", "Bloqueado"):
            failed_events += 1
        if not ev.get("ip_authorized", True):
            external_ips += 1
        if is_unregistered_device(ev.get("device", "")):
            unregistered_devs += 1

        st = ev.get("review_status", "No requiere")
        if st in review_counts:
            review_counts[st] += 1

        codes = [c.strip() for c in str(ev.get("rule_code", "")).split("+")]
        for code in codes:
            if code in rule_hits:
                rule_hits[code] += 1

        if ev.get("risk_level") in ("Moderado", "Alto"):
            alert_subset.append(ev)
        else:
            normal_subset.append(ev)

    total = len(events)
    # Tasas empíricas calculadas desde los registros almacenados para alimentar Análisis Bayes
    if total > 0:
        emp_prior = max(1.0, min(95.0, (len(alert_subset) / total) * 100.0)) if alert_subset else 5.0
        if alert_subset:
            anom_in_alert = sum(
                1 for e in alert_subset if (e["failed_attempts"] >= 3 or not e["ip_authorized"] or e["outcome"] != "Exitoso")
            )
            emp_p_es = max(5.0, min(99.0, (anom_in_alert / len(alert_subset)) * 100.0))
        else:
            emp_p_es = 80.0
        if normal_subset:
            anom_in_norm = sum(
                1 for e in normal_subset if (e["failed_attempts"] >= 3 or not e["ip_authorized"] or e["outcome"] != "Exitoso")
            )
            emp_p_el = max(2.0, min(90.0, (anom_in_norm / len(normal_subset)) * 100.0))
        else:
            emp_p_el = 10.0
    else:
        emp_prior, emp_p_es, emp_p_el = 8.0, 82.0, 12.0

    base.update({
        "outcomes": outcomes,
        "review_counts": review_counts,
        "rule_hits": rule_hits,
        "pending_alerts": review_counts["Pendiente"] + review_counts["En revisión"],
        "total_alerts": sum(1 for e in events if e.get("requires_review")),
        "external_ip_count": external_ips,
        "unregistered_device_count": unregistered_devs,
        "failure_rate": (failed_events / total * 100.0) if total else 0.0,
        "empirical": {
            "sample_size": total,
            "prior": round(emp_prior, 2),
            "likelihood_suspicious": round(emp_p_es, 2),
            "likelihood_legitimate": round(emp_p_el, 2),
            "description": (
                f"Estimado empíricamente sobre {total} eventos registrados en laboratorio "
                f"({len(alert_subset)} con riesgo moderado/alto y {len(normal_subset)} en perfil base)."
            ),
        },
    })
    return base


# ---------------------------------------------------------------------------
# Capa de persistencia dual: MySQL 8+ con respaldo automático en SQLite
# ---------------------------------------------------------------------------
MYSQL_ANALYSES_SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id INT AUTO_INCREMENT PRIMARY KEY,
    created_at DATETIME NOT NULL,
    case_name VARCHAR(100) NOT NULL,
    evidence VARCHAR(500) NOT NULL,
    prior DECIMAL(6,3) NOT NULL,
    likelihood_suspicious DECIMAL(6,3) NOT NULL,
    likelihood_legitimate DECIMAL(6,3) NOT NULL,
    result DECIMAL(7,4) NOT NULL,
    risk_level ENUM('Bajo', 'Moderado', 'Alto') NOT NULL,
    INDEX idx_analyses_created_at (created_at)
) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
"""

MYSQL_EVENTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS access_events (
    id INT AUTO_INCREMENT PRIMARY KEY,
    created_at DATETIME NOT NULL,
    event_type VARCHAR(60) NOT NULL,
    username VARCHAR(80) NOT NULL,
    lab_ip VARCHAR(45) NOT NULL,
    device VARCHAR(120) NOT NULL,
    outcome ENUM('Exitoso', 'Fallido', 'Bloqueado', 'MFA requerido') NOT NULL,
    failed_attempts INT NOT NULL DEFAULT 0,
    off_hours TINYINT(1) NOT NULL DEFAULT 0,
    notes VARCHAR(400) NOT NULL DEFAULT '',
    prior DECIMAL(6,3) NOT NULL,
    likelihood_suspicious DECIMAL(6,3) NOT NULL,
    likelihood_legitimate DECIMAL(6,3) NOT NULL,
    posterior DECIMAL(7,4) NOT NULL,
    risk_level ENUM('Bajo', 'Moderado', 'Alto') NOT NULL,
    rule_code VARCHAR(32) NOT NULL DEFAULT 'R-00',
    rule_name VARCHAR(140) NOT NULL DEFAULT 'Tráfico dentro de perfil base',
    rule_detail VARCHAR(500) NOT NULL DEFAULT '',
    requires_review TINYINT(1) NOT NULL DEFAULT 0,
    review_status ENUM('No requiere', 'Pendiente', 'En revisión', 'Contenida', 'Descartada') NOT NULL DEFAULT 'No requiere',
    INDEX idx_events_created_at (created_at),
    INDEX idx_events_risk (risk_level)
) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
"""

SQLITE_ANALYSES_SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    case_name TEXT NOT NULL,
    evidence TEXT NOT NULL,
    prior REAL NOT NULL,
    likelihood_suspicious REAL NOT NULL,
    likelihood_legitimate REAL NOT NULL,
    result REAL NOT NULL,
    risk_level TEXT NOT NULL
)
"""

SQLITE_EVENTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS access_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    event_type TEXT NOT NULL,
    username TEXT NOT NULL,
    lab_ip TEXT NOT NULL,
    device TEXT NOT NULL,
    outcome TEXT NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    off_hours INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT '',
    prior REAL NOT NULL,
    likelihood_suspicious REAL NOT NULL,
    likelihood_legitimate REAL NOT NULL,
    posterior REAL NOT NULL,
    risk_level TEXT NOT NULL,
    rule_code TEXT NOT NULL DEFAULT 'R-00',
    rule_name TEXT NOT NULL DEFAULT 'Tráfico dentro de perfil base',
    rule_detail TEXT NOT NULL DEFAULT '',
    requires_review INTEGER NOT NULL DEFAULT 0,
    review_status TEXT NOT NULL DEFAULT 'No requiere'
)
"""


class Store:
    def __init__(self):
        self.mode = "sqlite"
        self.detail = "Motor SQLite local activo (persistencia portátil)."
        self.path = SQLITE_PATH
        if DB_OVERRIDE == "sqlite":
            self._init_sqlite()
            return
        if mysql is not None:
            try:
                connection = self._mysql_connect()
                connection.close()
                self.mode = "mysql"
                self.detail = "Servidor MySQL 8 conectado."
                self._init_mysql()
                return
            except Exception as error:  # noqa: BLE001
                self.detail = f"MySQL no disponible ({str(error)[:110]}). Respaldo SQLite activo."
        else:
            self.detail = "Conector MySQL ausente; persistencia SQLite local activa."
        self._init_sqlite()

    def _mysql_connect(self):
        if mysql is None:
            raise RuntimeError("mysql-connector-python no está instalado.")
        return mysql.connector.connect(
            host=os.getenv("MYSQL_HOST", "").strip() or "localhost",
            port=int(os.getenv("MYSQL_PORT", "").strip() or "3306"),
            user=os.getenv("MYSQL_USER", "").strip() or "root",
            password=os.getenv("MYSQL_PASSWORD", ""),
            database=os.getenv("MYSQL_DATABASE", "").strip() or "bayesguard",
            connection_timeout=3,
        )

    def _sqlite_connect(self):
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def _init_mysql(self):
        connection = self._mysql_connect()
        cursor = connection.cursor()
        try:
            cursor.execute(MYSQL_ANALYSES_SCHEMA)
            cursor.execute(MYSQL_EVENTS_SCHEMA)
            connection.commit()
        finally:
            cursor.close()
            connection.close()

    def _init_sqlite(self):
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._sqlite_connect() as connection:
            connection.execute(SQLITE_ANALYSES_SCHEMA)
            connection.execute(SQLITE_EVENTS_SCHEMA)
            connection.commit()

    # -- Operaciones sobre analyses -----------------------------------------
    def insert_analysis(self, analysis, created_at=None):
        created_at = created_at or datetime.now()
        values = (
            analysis["case_name"],
            analysis["evidence"],
            analysis["prior"],
            analysis["likelihood_suspicious"],
            analysis["likelihood_legitimate"],
            analysis["result"],
            analysis["risk"],
        )
        if self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor()
            try:
                cursor.execute(
                    """INSERT INTO analyses
                       (created_at, case_name, evidence, prior, likelihood_suspicious,
                        likelihood_legitimate, result, risk_level)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                    (created_at, *values),
                )
                new_id = cursor.lastrowid
                connection.commit()
                return int(new_id)
            finally:
                cursor.close()
                connection.close()
        with self._sqlite_connect() as connection:
            cur = connection.execute(
                """INSERT INTO analyses
                   (created_at, case_name, evidence, prior, likelihood_suspicious,
                    likelihood_legitimate, result, risk_level)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (created_at.isoformat(sep=" "), *values),
            )
            connection.commit()
            return int(cur.lastrowid)

    def insert_many_analyses(self, rows):
        if not rows:
            return
        if self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor()
            try:
                cursor.executemany(
                    """INSERT INTO analyses
                       (created_at, case_name, evidence, prior, likelihood_suspicious,
                        likelihood_legitimate, result, risk_level)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                    [
                        (
                            created_at,
                            a["case_name"],
                            a["evidence"],
                            a["prior"],
                            a["likelihood_suspicious"],
                            a["likelihood_legitimate"],
                            a["result"],
                            a["risk"],
                        )
                        for created_at, a in rows
                    ],
                )
                connection.commit()
            finally:
                cursor.close()
                connection.close()
        else:
            with self._sqlite_connect() as connection:
                connection.executemany(
                    """INSERT INTO analyses
                       (created_at, case_name, evidence, prior, likelihood_suspicious,
                        likelihood_legitimate, result, risk_level)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    [
                        (
                            created_at.isoformat(sep=" "),
                            a["case_name"],
                            a["evidence"],
                            a["prior"],
                            a["likelihood_suspicious"],
                            a["likelihood_legitimate"],
                            a["result"],
                            a["risk"],
                        )
                        for created_at, a in rows
                    ],
                )
                connection.commit()

    def fetch_analyses(self, limit=100, medium=20.0, high=50.0):
        limit = max(1, min(int(limit), 500))
        if self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor(dictionary=True)
            try:
                cursor.execute(
                    """SELECT id, created_at, case_name, evidence, prior,
                              likelihood_suspicious, likelihood_legitimate,
                              result, risk_level
                       FROM analyses
                       ORDER BY created_at DESC, id DESC
                       LIMIT %s""",
                    (limit,),
                )
                rows = cursor.fetchall()
            finally:
                cursor.close()
                connection.close()
        else:
            with self._sqlite_connect() as connection:
                rows = connection.execute(
                    """SELECT id, created_at, case_name, evidence, prior,
                              likelihood_suspicious, likelihood_legitimate,
                              result, risk_level
                       FROM analyses
                       ORDER BY created_at DESC, id DESC
                       LIMIT ?""",
                    (limit,),
                ).fetchall()

        normalized = []
        for row in rows:
            item = dict(row)
            created = item["created_at"]
            if isinstance(created, str):
                try:
                    created = datetime.fromisoformat(created)
                except ValueError:
                    created = datetime.now()
            item["created_at"] = created.strftime("%d/%m/%Y %H:%M")
            item["created_at_iso"] = created.strftime("%Y-%m-%dT%H:%M")
            for key in ("prior", "likelihood_suspicious", "likelihood_legitimate", "result"):
                item[key] = float(item[key])
            item["id"] = int(item["id"])
            item["folio"] = f"BAY-{item['id']:04d}"
            enrich_bayes_item(item, medium, high, score_key="result")
            normalized.append(item)
        return normalized

    def delete_analysis(self, item_id):
        if self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor()
            try:
                cursor.execute("DELETE FROM analyses WHERE id = %s", (int(item_id),))
                deleted = cursor.rowcount > 0
                connection.commit()
                return deleted
            finally:
                cursor.close()
                connection.close()
        with self._sqlite_connect() as connection:
            cur = connection.execute("DELETE FROM analyses WHERE id = ?", (int(item_id),))
            connection.commit()
            return cur.rowcount > 0

    def clear_analyses(self):
        if self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor()
            try:
                cursor.execute("DELETE FROM analyses")
                connection.commit()
            finally:
                cursor.close()
                connection.close()
        else:
            with self._sqlite_connect() as connection:
                connection.execute("DELETE FROM analyses")
                connection.commit()

    # -- Operaciones sobre access_events ------------------------------------
    def insert_event(self, event, created_at=None):
        created_at = created_at or datetime.now()
        values = (
            event["event_type"],
            event["username"],
            event["lab_ip"],
            event["device"],
            event["outcome"],
            int(event["failed_attempts"]),
            int(event["off_hours"]),
            event["notes"],
            float(event["prior"]),
            float(event["likelihood_suspicious"]),
            float(event["likelihood_legitimate"]),
            float(event["posterior"]),
            event["risk_level"],
            event["rule_code"],
            event["rule_name"],
            event["rule_detail"],
            int(event["requires_review"]),
            event["review_status"],
        )
        if self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor()
            try:
                cursor.execute(
                    """INSERT INTO access_events
                       (created_at, event_type, username, lab_ip, device, outcome,
                        failed_attempts, off_hours, notes, prior, likelihood_suspicious,
                        likelihood_legitimate, posterior, risk_level, rule_code,
                        rule_name, rule_detail, requires_review, review_status)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                    (created_at, *values),
                )
                new_id = cursor.lastrowid
                connection.commit()
                return int(new_id)
            finally:
                cursor.close()
                connection.close()
        with self._sqlite_connect() as connection:
            cur = connection.execute(
                """INSERT INTO access_events
                   (created_at, event_type, username, lab_ip, device, outcome,
                    failed_attempts, off_hours, notes, prior, likelihood_suspicious,
                    likelihood_legitimate, posterior, risk_level, rule_code,
                    rule_name, rule_detail, requires_review, review_status)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (created_at.isoformat(sep=" "), *values),
            )
            connection.commit()
            return int(cur.lastrowid)

    def insert_many_events(self, rows):
        if not rows:
            return
        for created_at, ev in rows:
            self.insert_event(ev, created_at=created_at)

    def fetch_events(self, limit=200, medium=20.0, high=50.0):
        limit = max(1, min(int(limit), 500))
        if self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor(dictionary=True)
            try:
                cursor.execute(
                    """SELECT id, created_at, event_type, username, lab_ip, device,
                              outcome, failed_attempts, off_hours, notes, prior,
                              likelihood_suspicious, likelihood_legitimate, posterior,
                              risk_level, rule_code, rule_name, rule_detail,
                              requires_review, review_status
                       FROM access_events
                       ORDER BY created_at DESC, id DESC
                       LIMIT %s""",
                    (limit,),
                )
                rows = cursor.fetchall()
            finally:
                cursor.close()
                connection.close()
        else:
            with self._sqlite_connect() as connection:
                rows = connection.execute(
                    """SELECT id, created_at, event_type, username, lab_ip, device,
                              outcome, failed_attempts, off_hours, notes, prior,
                              likelihood_suspicious, likelihood_legitimate, posterior,
                              risk_level, rule_code, rule_name, rule_detail,
                              requires_review, review_status
                       FROM access_events
                       ORDER BY created_at DESC, id DESC
                       LIMIT ?""",
                    (limit,),
                ).fetchall()

        normalized = []
        for row in rows:
            item = dict(row)
            created = item["created_at"]
            if isinstance(created, str):
                try:
                    created = datetime.fromisoformat(created)
                except ValueError:
                    created = datetime.now()
            item["created_at"] = created.strftime("%d/%m/%Y %H:%M")
            item["created_at_iso"] = created.strftime("%Y-%m-%dT%H:%M")
            for key in ("prior", "likelihood_suspicious", "likelihood_legitimate", "posterior"):
                item[key] = float(item[key])
            item["id"] = int(item["id"])
            item["folio"] = f"EVT-{item['id']:04d}"
            item["failed_attempts"] = int(item["failed_attempts"])
            item["off_hours"] = bool(int(item["off_hours"]))
            try:
                _, subnet, ip_ok = classify_ip(item["lab_ip"])
            except ValueError:
                subnet, ip_ok = "IP sin clasificar", False
            item["subnet"] = subnet
            item["ip_authorized"] = ip_ok
            try:
                re_eval = evaluate_access_event(item, medium, high)
                item["signals"] = re_eval.get("signals", [])
            except ValueError:
                item["signals"] = []
            enrich_bayes_item(item, medium, high, score_key="posterior")
            needs_rev = item["risk_level"] in ("Moderado", "Alto") or item["rule_code"] != "R-00"
            item["requires_review"] = bool(needs_rev)
            if needs_rev and item["review_status"] == "No requiere":
                item["review_status"] = "Pendiente"
            elif not needs_rev and item["review_status"] == "Pendiente" and item["rule_code"] == "R-00":
                item["review_status"] = "No requiere"
            normalized.append(item)
        return normalized

    def update_event_review(self, event_id, status):
        if status not in VALID_REVIEW_STATUSES:
            raise ValueError("Estado de revisión inválido.")
        req = 0 if status == "No requiere" else 1
        if self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor()
            try:
                cursor.execute(
                    "UPDATE access_events SET review_status = %s, requires_review = %s WHERE id = %s",
                    (status, req, int(event_id)),
                )
                updated = cursor.rowcount > 0
                connection.commit()
                return updated
            finally:
                cursor.close()
                connection.close()
        with self._sqlite_connect() as connection:
            cur = connection.execute(
                "UPDATE access_events SET review_status = ?, requires_review = ? WHERE id = ?",
                (status, req, int(event_id)),
            )
            connection.commit()
            return cur.rowcount > 0

    def delete_event(self, event_id):
        if self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor()
            try:
                cursor.execute("DELETE FROM access_events WHERE id = %s", (int(event_id),))
                deleted = cursor.rowcount > 0
                connection.commit()
                return deleted
            finally:
                cursor.close()
                connection.close()
        with self._sqlite_connect() as connection:
            cur = connection.execute("DELETE FROM access_events WHERE id = ?", (int(event_id),))
            connection.commit()
            return cur.rowcount > 0

    def clear_events(self):
        if self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor()
            try:
                cursor.execute("DELETE FROM access_events")
                connection.commit()
            finally:
                cursor.close()
                connection.close()
        else:
            with self._sqlite_connect() as connection:
                connection.execute("DELETE FROM access_events")
                connection.commit()

    def counts(self):
        if self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor()
            try:
                cursor.execute("SELECT COUNT(*) FROM access_events")
                ev_count = int(cursor.fetchone()[0])
                cursor.execute("SELECT COUNT(*) FROM analyses")
                an_count = int(cursor.fetchone()[0])
                return {"events": ev_count, "analyses": an_count}
            finally:
                cursor.close()
                connection.close()
        with self._sqlite_connect() as connection:
            ev_count = int(connection.execute("SELECT COUNT(*) FROM access_events").fetchone()[0])
            an_count = int(connection.execute("SELECT COUNT(*) FROM analyses").fetchone()[0])
            return {"events": ev_count, "analyses": an_count}


store = Store()


# ---------------------------------------------------------------------------
# Conjuntos de datos sintéticos para laboratorio y casos bayesianos
# ---------------------------------------------------------------------------
SYNTHETIC_EVENTS = [
    {
        "event_type": "Intento por fuerza bruta",
        "username": "admin.redes",
        "lab_ip": "198.51.100.42",
        "device": "Terminal no registrada · Kali Linux",
        "outcome": "Bloqueado",
        "failed_attempts": 9,
        "off_hours": True,
        "notes": "Sondeo automatizado SSH contra pasarela del laboratorio.",
        "review_status": "Pendiente",
    },
    {
        "event_type": "Inicio de sesión",
        "username": "alu.martinez",
        "lab_ip": "192.168.56.104",
        "device": "WS-LAB-04 · Windows 11",
        "outcome": "Exitoso",
        "failed_attempts": 0,
        "off_hours": False,
        "notes": "Práctica programada de estadística computacional.",
    },
    {
        "event_type": "Autenticación MFA",
        "username": "docente.paredes",
        "lab_ip": "203.0.113.19",
        "device": "Laptop personal no registrada · macOS",
        "outcome": "MFA requerido",
        "failed_attempts": 3,
        "off_hours": False,
        "notes": "Reintentos de token desde red externa de prueba.",
        "review_status": "En revisión",
    },
    {
        "event_type": "Inicio de sesión",
        "username": "alu.quispe",
        "lab_ip": "192.168.56.112",
        "device": "WS-LAB-12 · Ubuntu 24.04",
        "outcome": "Exitoso",
        "failed_attempts": 1,
        "off_hours": False,
        "notes": "Error de teclado inicial seguido de ingreso válido.",
    },
    {
        "event_type": "Elevación de privilegios",
        "username": "root.lab",
        "lab_ip": "10.10.20.15",
        "device": "SRV-DB-01 · Debian 12",
        "outcome": "Exitoso",
        "failed_attempts": 0,
        "off_hours": True,
        "notes": "Ejecución de sudo fuera de ventana de mantenimiento (02:40).",
        "review_status": "Pendiente",
    },
    {
        "event_type": "Consulta a base de datos",
        "username": "alu.vega",
        "lab_ip": "192.168.56.108",
        "device": "WS-LAB-08 · Windows 11",
        "outcome": "Exitoso",
        "failed_attempts": 0,
        "off_hours": False,
        "notes": "Consulta SELECT sobre vistas académicas autorizadas.",
    },
    {
        "event_type": "Acceso VPN",
        "username": "svc.respaldo",
        "lab_ip": "198.51.100.88",
        "device": "Agente externo desconocido · Linux",
        "outcome": "Bloqueado",
        "failed_attempts": 5,
        "off_hours": True,
        "notes": "Cuenta de servicio intentando túnel desde rango TEST-NET.",
        "review_status": "Pendiente",
    },
    {
        "event_type": "Inicio de sesión",
        "username": "alu.rojas",
        "lab_ip": "192.168.56.101",
        "device": "WS-LAB-01 · Windows 11",
        "outcome": "Exitoso",
        "failed_attempts": 0,
        "off_hours": False,
        "notes": "Sesión regular matutina.",
    },
    {
        "event_type": "Transferencia de archivos",
        "username": "admin.lab",
        "lab_ip": "203.0.113.74",
        "device": "Equipo externo BYOD · Windows",
        "outcome": "MFA requerido",
        "failed_attempts": 2,
        "off_hours": True,
        "notes": "Exportación masiva de 1,8 GB fuera de horario lectivo.",
        "review_status": "Contenida",
    },
    {
        "event_type": "Inicio de sesión",
        "username": "alu.salazar",
        "lab_ip": "192.168.56.119",
        "device": "WS-LAB-19 · Ubuntu 24.04",
        "outcome": "Fallido",
        "failed_attempts": 4,
        "off_hours": False,
        "notes": "Cuatro contraseñas erróneas consecutivas en estación local.",
        "review_status": "En revisión",
    },
    {
        "event_type": "Acceso VPN",
        "username": "docente.medina",
        "lab_ip": "10.10.12.8",
        "device": "DOCENTE-02 · ThinkPad Linux",
        "outcome": "Exitoso",
        "failed_attempts": 0,
        "off_hours": False,
        "notes": "Conexión remota autenticada con certificado institucional.",
    },
    {
        "event_type": "Consulta a base de datos",
        "username": "alu.huaman",
        "lab_ip": "192.0.2.51",
        "device": "Terminal temporal no registrada",
        "outcome": "Bloqueado",
        "failed_attempts": 6,
        "off_hours": False,
        "notes": "Patrón de inyección UNION detectado en entorno de prácticas.",
        "review_status": "Pendiente",
    },
    {
        "event_type": "Inicio de sesión",
        "username": "alu.castro",
        "lab_ip": "192.168.56.105",
        "device": "WS-LAB-05 · Windows 11",
        "outcome": "Exitoso",
        "failed_attempts": 0,
        "off_hours": False,
        "notes": "Ingreso ordinario verificado.",
    },
    {
        "event_type": "Autenticación MFA",
        "username": "alu.flores",
        "lab_ip": "192.168.56.110",
        "device": "WS-LAB-10 · Windows 11",
        "outcome": "Exitoso",
        "failed_attempts": 0,
        "off_hours": False,
        "notes": "Segundo factor aprobado al primer intento.",
    },
]

DEMO_ANALYSES = [
    ("Fuerza bruta en pasarela VPN", "Nueve intentos fallidos desde 198.51.100.42 en cinco minutos.", 8, 88, 9),
    ("Cinco intentos fallidos previos", "Cinco fallos consecutivos antes de lograr sesión en estación local.", 5, 80, 10),
    ("Dispositivo no inventariado", "Inicio de sesión desde laptop BYOD sin registro previo en laboratorio.", 12, 68, 16),
    ("Exportación nocturna de archivos", "Transferencia saliente de 1,8 GB fuera de horario académico.", 10, 90, 14),
    ("Sesión ordinaria en WS-LAB-04", "Horario de clase, estación inventariada e IP 192.168.56.104.", 4, 15, 84),
    ("Token MFA desde subred externa", "Desafío MFA repetido desde segmento de prueba 203.0.113.0/24.", 9, 85, 11),
    ("Elevación sudo en madrugada", "Ejecución privilegiada en SRV-DB-01 a las 02:40.", 14, 78, 10),
    ("Consulta SQL fuera de perfil", "Sentencia UNION sobre catálogo de usuarios en entorno de prueba.", 11, 93, 18),
    ("Viaje imposible entre subredes", "Dos autenticaciones separadas por 15 minutos en redes distantes.", 5, 84, 6),
    ("Conexión VPN docente legítima", "Certificado válido y segundo factor aprobado al primer intento.", 3, 12, 86),
]


def seed_demo(force=False):
    current = store.counts()
    created_any = False
    now = datetime.now().replace(second=0, microsecond=0)

    if force or current["events"] == 0:
        if force and current["events"] > 0:
            store.clear_events()
        ev_rows = []
        for idx, raw in enumerate(SYNTHETIC_EVENTS):
            evaluated = evaluate_access_event(raw, 20.0, 50.0)
            if "review_status" in raw and evaluated["requires_review"]:
                evaluated["review_status"] = raw["review_status"]
            ts = now - timedelta(hours=idx * 5 + (idx % 3) * 2, minutes=(idx * 7) % 50)
            ev_rows.append((ts, evaluated))
        store.insert_many_events(ev_rows)
        created_any = True

    if force or current["analyses"] == 0:
        if force and current["analyses"] > 0:
            store.clear_analyses()
        an_rows = []
        for idx, (name, evidence, prior, susp, legit) in enumerate(DEMO_ANALYSES):
            result, _ = calculate_bayes(prior, susp, legit)
            analysis = {
                "case_name": name,
                "evidence": evidence,
                "prior": prior,
                "likelihood_suspicious": susp,
                "likelihood_legitimate": legit,
                "result": result,
                "risk": risk_level(result, 20.0, 50.0),
            }
            ts = now - timedelta(hours=idx * 9 + 1, minutes=(idx * 11) % 55)
            an_rows.append((ts, analysis))
        store.insert_many_analyses(an_rows)
        created_any = True

    return created_any


if AUTO_SEED:
    try:
        seed_demo(force=False)
    except Exception:  # noqa: BLE001
        pass


# ---------------------------------------------------------------------------
# Helpers de respuesta HTTP
# ---------------------------------------------------------------------------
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
            "backend_label": "MySQL 8" if store.mode == "mysql" else "SQLite local",
            "detail": store.detail,
            "counts": counts,
            "count": counts["events"] + counts["analyses"],
            "status": "ok",
            "version": "3.0",
        },
        "events": events,
        "event_stats": compute_event_summary(events, medium, high),
        "history": analyses,
        "stats": compute_stats(analyses, medium, high, score_key="result"),
        "rules_catalog": RULES_CATALOG,
        "event_types": list(EVENT_TYPES.keys()),
        "thresholds": {"medium": medium, "high": high},
    }


# ---------------------------------------------------------------------------
# Rutas principales y API de datos
# ---------------------------------------------------------------------------
@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/health")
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
        "backend_label": "MySQL 8" if store.mode == "mysql" else "SQLite local",
        "detail": store.detail,
        "counts": counts,
        "count": counts["events"] + counts["analyses"],
        "status": status,
        "version": "3.0",
    })


@app.get("/api/overview")
def overview():
    try:
        medium, high = request_thresholds()
        return jsonify(build_overview_payload(medium, high))
    except Exception as error:  # noqa: BLE001
        app.logger.warning("Error generando resumen general: %s", error)
        return jsonify({"ok": False, "message": "No se pudo consultar el estado general."}), 503


# -- Módulo 2 y 3: Registro y Consulta de eventos --------------------------
@app.post("/api/events/preview")
def preview_event():
    payload = request.get_json(silent=True) or {}
    try:
        medium, high = parse_thresholds(payload)
        evaluated = evaluate_access_event(payload, medium, high)
        return jsonify({"ok": True, "evaluation": evaluated})
    except ValueError as error:
        return jsonify({"ok": False, "message": str(error)}), 400


@app.get("/api/events")
def list_events():
    try:
        medium, high = request_thresholds()
        limit = request.args.get("limit", 200)
        events = store.fetch_events(limit, medium, high)
        return jsonify({
            "ok": True,
            "events": events,
            "event_stats": compute_event_summary(events, medium, high),
        })
    except Exception as error:  # noqa: BLE001
        app.logger.warning("Error listando eventos: %s", error)
        return jsonify({"ok": False, "message": "No se pudieron consultar los eventos."}), 503


@app.post("/api/events")
def create_event():
    payload = request.get_json(silent=True) or request.form
    try:
        medium, high = parse_thresholds(payload)
        evaluated = evaluate_access_event(payload, medium, high)
    except ValueError as error:
        return jsonify({"ok": False, "message": str(error)}), 400

    try:
        created_now = datetime.now()
        new_id = store.insert_event(evaluated, created_at=created_now)
        evaluated["id"] = new_id
        evaluated["folio"] = f"EVT-{new_id:04d}"
        evaluated["created_at"] = created_now.strftime("%d/%m/%Y %H:%M")
        events = store.fetch_events(200, medium, high)
        return jsonify({
            "ok": True,
            "message": f"Evento {evaluated['folio']} registrado y evaluado correctamente.",
            "event": evaluated,
            "events": events,
            "event_stats": compute_event_summary(events, medium, high),
        })
    except Exception as error:  # noqa: BLE001
        app.logger.warning("No se pudo guardar el evento: %s", error)
        return jsonify({"ok": False, "message": "No se pudo almacenar el evento en la base de datos."}), 503


@app.patch("/api/events/<int:event_id>/review")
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


@app.delete("/api/events/<int:event_id>")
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


@app.delete("/api/events")
def clear_all_events():
    medium, high = request_thresholds()
    store.clear_events()
    return jsonify({
        "ok": True,
        "events": [],
        "event_stats": compute_event_summary([], medium, high),
    })


# -- Módulo 4: Análisis estadístico (Bayes, Secuencial, Simulación, Conteo) -
@app.post("/api/analyze")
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
        app.logger.warning("No se pudo guardar el análisis: %s", error)
        return jsonify({
            "ok": False,
            "message": "El cálculo es válido, pero no se pudo guardar el registro.",
            "analysis": analysis,
        }), 503
    return jsonify({"ok": True, "analysis": analysis, "history": history, "stats": stats_data})


@app.get("/api/history")
def history():
    try:
        medium, high = request_thresholds()
        limit = request.args.get("limit", 100)
        rows = store.fetch_analyses(limit, medium, high)
        return jsonify({"ok": True, "history": rows, "stats": compute_stats(rows, medium, high, score_key="result")})
    except Exception as error:  # noqa: BLE001
        app.logger.warning("No se pudo cargar el historial: %s", error)
        return jsonify({"ok": False, "message": "No se pudo cargar el historial."}), 503


@app.delete("/api/history/<int:item_id>")
def delete_history_item(item_id):
    medium, high = request_thresholds()
    deleted = store.delete_analysis(item_id)
    if not deleted:
        return jsonify({"ok": False, "message": "Análisis no encontrado."}), 404
    rows = store.fetch_analyses(100, medium, high)
    return jsonify({"ok": True, "history": rows, "stats": compute_stats(rows, medium, high, score_key="result")})


@app.delete("/api/history")
def clear_history():
    medium, high = request_thresholds()
    store.clear_analyses()
    return jsonify({"ok": True, "history": [], "stats": compute_stats([], medium, high, score_key="result")})


@app.get("/api/stats")
def stats():
    try:
        medium, high = request_thresholds()
        rows = store.fetch_analyses(500, medium, high)
        return jsonify({"ok": True, "stats": compute_stats(rows, medium, high, score_key="result")})
    except Exception as error:  # noqa: BLE001
        app.logger.warning("No se pudieron calcular las estadísticas: %s", error)
        return jsonify({"ok": False, "message": "No se pudieron calcular las estadísticas."}), 503


@app.post("/api/seed")
def seed():
    payload = request.get_json(silent=True) or {}
    force = bool(payload.get("force", False))
    medium, high = request_thresholds()
    try:
        created = seed_demo(force=force)
        overview_data = build_overview_payload(medium, high)
        overview_data["created"] = created
        overview_data["message"] = (
            "Conjunto sintético de laboratorio restaurado."
            if created
            else "Las tablas ya contienen registros (usa restaurar para regenerar)."
        )
        return jsonify(overview_data)
    except Exception as error:  # noqa: BLE001
        app.logger.warning("No se pudieron cargar los datos sintéticos: %s", error)
        return jsonify({"ok": False, "message": "No se pudieron cargar los datos sintéticos."}), 503


def evidence_strength(lr, is_inf=False):
    if is_inf:
        return "Conclusiva (+∞)"
    if lr is None:
        return "Indeterminada"
    if lr <= 0:
        return "Exonerante total"
    if lr >= 10:
        return "Muy fuerte"
    if lr >= 3:
        return "Fuerte"
    if lr > 1.05:
        return "Moderada"
    if lr >= 0.95:
        return "Neutra"
    return "A favor de legítimo"


@app.post("/api/sequential")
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


def binomial_pmf(n, p, k):
    if p <= 0:
        return 1.0 if k == 0 else 0.0
    if p >= 1:
        return 1.0 if k == n else 0.0
    return math.comb(n, k) * (p ** k) * ((1.0 - p) ** (n - k))


@app.post("/api/simulate")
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


@app.post("/api/distribution")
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


@app.post("/api/combinatorics")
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


# ---------------------------------------------------------------------------
# Módulo 6: Exportaciones CSV y Reporte Imprimible Autónomo
# ---------------------------------------------------------------------------
@app.get("/api/export/events.csv")
def export_events_csv():
    medium, high = request_thresholds()
    rows = store.fetch_events(500, medium, high)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "Folio", "Fecha", "Tipo de evento", "Usuario", "IP de laboratorio", "Subred",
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


@app.get("/api/export.csv")
@app.get("/api/export/analyses.csv")
def export_analyses_csv():
    medium, high = request_thresholds()
    rows = store.fetch_analyses(500, medium, high)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "Folio", "Fecha", "Caso de prueba", "Evidencia", "P(S) %", "P(E|S) %",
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


@app.get("/api/export/report.html")
def export_printable_report():
    medium, high = request_thresholds()
    events = store.fetch_events(200, medium, high)
    ev_stats = compute_event_summary(events, medium, high)
    analyses = store.fetch_analyses(100, medium, high)
    an_stats = compute_stats(analyses, medium, high, score_key="result")
    alerts = [e for e in events if e["requires_review"]]
    generated_at = datetime.now().strftime("%d/%m/%Y %H:%M")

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
  body {{ font-family: "IBM Plex Sans", "Segoe UI", system-ui, sans-serif; color: #111827; max-width: 980px; margin: 32px auto; padding: 0 24px; font-size: 12.5px; line-height: 1.5; }}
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
      <div><strong>Persistencia:</strong> {store.mode.upper()} · Umbrales: {medium:.0f}% / {high:.0f}%</div>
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


@app.errorhandler(404)
def not_found(_error):
    if request.path.startswith("/api/"):
        return jsonify({"ok": False, "message": "Recurso API no encontrado."}), 404
    return render_template("index.html"), 200


if __name__ == "__main__":
    port = int(os.getenv("PORT", "").strip() or "5000")
    print(f"BayesGuard v3.0 · almacenamiento: {store.mode} · {store.detail}")
    app.run(debug=True, host="127.0.0.1", port=port)
