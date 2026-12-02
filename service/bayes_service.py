"""
Servicios matemáticos, probabilísticos y estadísticos de BayesGuard.
"""

import math
import statistics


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


def binomial_pmf(n, p, k):
    if p <= 0:
        return 1.0 if k == 0 else 0.0
    if p >= 1:
        return 1.0 if k == n else 0.0
    return math.comb(n, k) * (p ** k) * ((1.0 - p) ** (n - k))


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
