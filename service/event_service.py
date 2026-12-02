"""
Servicios de evaluación de eventos de acceso, reglas deterministas y datos sintéticos.
"""

import ipaddress
from datetime import datetime, timedelta, timezone

from model.domain import (
    DEMO_ANALYSES,
    EVENT_TYPES,
    RULES_CATALOG,
    SYNTHETIC_EVENTS,
    VALID_OUTCOMES,
)
from service.bayes_service import (
    calculate_bayes,
    compute_lr_and_decibans,
    compute_stats,
    risk_level,
)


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

    if not ip_authorized:
        signals.append(("IP fuera de subred docente", 0.72, 0.12))
        triggered_rules.append((
            "R-02",
            "Origen fuera de subred autorizada de laboratorio",
            f"La IP {ip_str} ({subnet_label}) no pertenece a las redes internas autorizadas del laboratorio.",
        ))

    unregistered = is_unregistered_device(device)
    if unregistered:
        signals.append(("Dispositivo no inventariado", 0.68, 0.16))
        triggered_rules.append((
            "R-03",
            "Dispositivo no inventariado en laboratorio",
            f"El equipo '{device}' no coincide con el inventario estándar de estaciones para '{username}'.",
        ))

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

    if not signals:
        p_es_eff = 16.0
        p_el_eff = 84.0
        signal_steps = [{"label": "Patrón habitual de laboratorio", "p_es": 16.0, "p_el": 84.0, "lr": round(16.0 / 84.0, 3)}]
    else:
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
        scale = 1.0 / max(prod_s, prod_l)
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


def seed_demo(store_instance, force=False):
    current = store_instance.counts()
    created_any = False
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)

    if force or current["events"] == 0:
        if force and current["events"] > 0:
            store_instance.clear_events()
        ev_rows = []
        for idx, raw in enumerate(SYNTHETIC_EVENTS):
            evaluated = evaluate_access_event(raw, 20.0, 50.0)
            if "review_status" in raw and evaluated["requires_review"]:
                evaluated["review_status"] = raw["review_status"]
            ts = now - timedelta(hours=idx * 5 + (idx % 3) * 2, minutes=(idx * 7) % 50)
            ev_rows.append((ts, evaluated))
        store_instance.insert_many_events(ev_rows)
        created_any = True

    if force or current["analyses"] == 0:
        if force and current["analyses"] > 0:
            store_instance.clear_analyses()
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
        store_instance.insert_many_analyses(an_rows)
        created_any = True

    return created_any
