"""
DTOs y validadores de entrada/salida para BayesGuard.
"""

from service.bayes_service import (
    calculate_bayes,
    compute_lr_and_decibans,
    natural_frequencies,
    risk_level,
    sensitivity_curve,
)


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
