"""
BayesGuard · Detección estadística de accesos sospechosos
Proyecto del curso de Estadística.

El motor Bayes es el mismo del prototipo original. Se añadieron:
  · Simulación Monte Carlo con matriz de confusión y convergencia.
  · Actualización bayesiana secuencial con likelihood ratios.
  · Distribuciones binomial y de Poisson, combinatoria y eventos.
  · Estadística descriptiva, intervalos de confianza y tendencia.
  · Persistencia en MySQL con respaldo automático en SQLite.
"""

import csv
import io
import math
import os
import random
import sqlite3
import statistics
from datetime import datetime, timedelta
from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request

try:  # MySQL es opcional: si no está instalado, se usa SQLite.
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

app = Flask(__name__)
app.json.sort_keys = False


# ---------------------------------------------------------------------------
# Motor estadístico
# ---------------------------------------------------------------------------
def calculate_bayes(prior, likelihood_suspicious, likelihood_legitimate):
    """Devuelve P(S|E) y P(E). Los tres argumentos se expresan de 0 a 100."""
    p_s = prior / 100
    p_e_given_s = likelihood_suspicious / 100
    p_e_given_not_s = likelihood_legitimate / 100
    p_e = (p_e_given_s * p_s) + (p_e_given_not_s * (1 - p_s))
    if p_e <= 0:
        raise ValueError("La probabilidad total de la evidencia debe ser mayor que cero.")
    posterior = (p_e_given_s * p_s) / p_e
    return posterior * 100, p_e * 100


def risk_level(result, medium=20, high=50):
    if result < medium:
        return "Bajo"
    if result < high:
        return "Moderado"
    return "Alto"


def clamp_percent(value, label):
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{label} debe ser un número.")
    if not 0 <= number <= 100:
        raise ValueError(f"{label} debe estar entre 0 y 100.")
    return number


def parse_thresholds(payload):
    try:
        medium = float(payload.get("threshold_medium", 20))
        high = float(payload.get("threshold_high", 50))
    except (TypeError, ValueError):
        raise ValueError("Los umbrales deben ser numéricos.")
    if not 0 <= medium < high <= 100:
        raise ValueError("Los umbrales deben cumplir 0 ≤ medio < alto ≤ 100.")
    return medium, high


def parse_analysis(payload):
    case_name = str(payload.get("case_name", "Caso personalizado")).strip()[:100]
    evidence = str(payload.get("evidence", "")).strip()[:500]
    if not evidence:
        raise ValueError("La evidencia es obligatoria.")
    prior = clamp_percent(payload.get("prior"), "La probabilidad inicial")
    likelihood_suspicious = clamp_percent(payload.get("likelihood_suspicious"), "P(E|S)")
    likelihood_legitimate = clamp_percent(payload.get("likelihood_legitimate"), "P(E|¬S)")
    medium, high = parse_thresholds(payload)
    result, total_evidence = calculate_bayes(prior, likelihood_suspicious, likelihood_legitimate)
    return {
        "case_name": case_name or "Caso personalizado",
        "evidence": evidence,
        "prior": prior,
        "likelihood_suspicious": likelihood_suspicious,
        "likelihood_legitimate": likelihood_legitimate,
        "result": result,
        "total_evidence": total_evidence,
        "risk": risk_level(result, medium, high),
        "lift": (result / prior) if prior > 0 else None,
        "threshold_medium": medium,
        "threshold_high": high,
    }


def percentile(values, p):
    """Percentil con interpolación lineal (método 7 de R)."""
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
    """Intervalo de confianza de Wilson para una proporción."""
    if total == 0:
        return {"low": 0.0, "high": 0.0, "center": 0.0}
    p = successes / total
    denominator = 1 + (z * z) / total
    center = (p + (z * z) / (2 * total)) / denominator
    margin = z * math.sqrt((p * (1 - p) / total) + (z * z) / (4 * total * total)) / denominator
    return {
        "low": max(0.0, (center - margin) * 100),
        "high": min(100.0, (center + margin) * 100),
        "center": p * 100,
    }


def linear_trend(values):
    """Pendiente de mínimos cuadrados (puntos de riesgo por análisis)."""
    n = len(values)
    if n < 2:
        return 0.0
    x_mean = (n - 1) / 2
    y_mean = sum(values) / n
    numerator = sum((i - x_mean) * (value - y_mean) for i, value in enumerate(values))
    denominator = sum((i - x_mean) ** 2 for i in range(n))
    if denominator == 0:
        return 0.0
    return numerator / denominator


def compute_stats(history):
    """Medidas descriptivas e inferenciales sobre el historial."""
    if not history:
        return {
            "count": 0,
            "average": 0,
            "median": 0,
            "stdev": 0,
            "variance": 0,
            "minimum": 0,
            "maximum": 0,
            "q1": 0,
            "q3": 0,
            "risk_counts": {"Bajo": 0, "Moderado": 0, "Alto": 0},
            "high_risk_rate": 0,
            "high_risk_ci": {"low": 0, "high": 0, "center": 0},
            "average_prior": 0,
            "average_lift": None,
            "trend_slope": 0,
            "trend_label": "Sin datos",
            "last_result": None,
            "last_delta": None,
            "buckets": [0, 0, 0, 0, 0],
        }

    results = [float(row["result"]) for row in history]
    chronological = list(reversed(results))
    priors = [float(row["prior"]) for row in history]
    counts = {"Bajo": 0, "Moderado": 0, "Alto": 0}
    for row in history:
        level = row.get("risk_level", "Bajo")
        if level in counts:
            counts[level] += 1
    high = counts["Alto"]
    lifts = [
        float(row["result"]) / float(row["prior"])
        for row in history
        if float(row["prior"]) > 0
    ]
    slope = linear_trend(chronological)
    if abs(slope) < 0.25:
        trend_label = "Estable"
    elif slope > 0:
        trend_label = "Riesgo al alza"
    else:
        trend_label = "Riesgo a la baja"
    buckets = [0, 0, 0, 0, 0]
    for value in results:
        index = min(4, int(value // 20))
        buckets[index] += 1

    last_delta = None
    if len(results) > 1:
        last_delta = results[0] - results[1]

    return {
        "count": len(results),
        "average": statistics.fmean(results),
        "median": statistics.median(results),
        "stdev": statistics.stdev(results) if len(results) > 1 else 0.0,
        "variance": statistics.variance(results) if len(results) > 1 else 0.0,
        "minimum": min(results),
        "maximum": max(results),
        "q1": percentile(results, 0.25),
        "q3": percentile(results, 0.75),
        "risk_counts": counts,
        "high_risk_rate": (high / len(results)) * 100,
        "high_risk_ci": wilson_interval(high, len(results)),
        "average_prior": statistics.fmean(priors),
        "average_lift": statistics.fmean(lifts) if lifts else None,
        "trend_slope": slope,
        "trend_label": trend_label,
        "last_result": results[0],
        "last_delta": last_delta,
        "buckets": buckets,
    }


# ---------------------------------------------------------------------------
# Persistencia: MySQL con respaldo automático en SQLite
# ---------------------------------------------------------------------------
MYSQL_SCHEMA = """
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

SQLITE_SCHEMA = """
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


class Store:
    def __init__(self):
        self.mode = "sqlite"
        self.detail = "Base local SQLite (modo portátil)."
        self.path = SQLITE_PATH
        if DB_OVERRIDE == "sqlite":
            self._init_sqlite()
            return
        if mysql is not None:
            try:
                connection = self._mysql_connect()
                connection.close()
                self.mode = "mysql"
                self.detail = "MySQL conectado."
                self._init_mysql()
                return
            except Exception as error:  # noqa: BLE001
                self.detail = f"MySQL no disponible ({str(error)[:120]}). Se usa SQLite local."
        else:
            self.detail = "mysql-connector no instalado. Se usa SQLite local."
        self._init_sqlite()

    # -- conexiones ---------------------------------------------------------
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
            cursor.execute(MYSQL_SCHEMA)
            connection.commit()
        finally:
            cursor.close()
            connection.close()

    def _init_sqlite(self):
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._sqlite_connect() as connection:
            connection.execute(SQLITE_SCHEMA)
            connection.commit()

    # -- operaciones --------------------------------------------------------
    def insert(self, analysis, created_at=None):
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
                connection.commit()
            finally:
                cursor.close()
                connection.close()
        else:
            with self._sqlite_connect() as connection:
                connection.execute(
                    """INSERT INTO analyses
                       (created_at, case_name, evidence, prior, likelihood_suspicious,
                        likelihood_legitimate, result, risk_level)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (created_at.isoformat(sep=" "), *values),
                )
                connection.commit()

    def insert_many(self, rows):
        """rows: (created_at, analysis)."""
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
                            analysis["case_name"],
                            analysis["evidence"],
                            analysis["prior"],
                            analysis["likelihood_suspicious"],
                            analysis["likelihood_legitimate"],
                            analysis["result"],
                            analysis["risk"],
                        )
                        for created_at, analysis in rows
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
                            analysis["case_name"],
                            analysis["evidence"],
                            analysis["prior"],
                            analysis["likelihood_suspicious"],
                            analysis["likelihood_legitimate"],
                            analysis["result"],
                            analysis["risk"],
                        )
                        for created_at, analysis in rows
                    ],
                )
                connection.commit()

    def fetch(self, limit=50):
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
            normalized.append(item)
        return normalized

    def count(self):
        if self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor()
            try:
                cursor.execute("SELECT COUNT(*) FROM analyses")
                return int(cursor.fetchone()[0])
            finally:
                cursor.close()
                connection.close()
        with self._sqlite_connect() as connection:
            return int(connection.execute("SELECT COUNT(*) FROM analyses").fetchone()[0])

    def clear(self):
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


store = Store()


# ---------------------------------------------------------------------------
# Datos de demostración
# ---------------------------------------------------------------------------
DEMO_CASES = [
    ("Fuerza bruta en VPN", "Cuarenta intentos fallidos desde una IP extranjera en cinco minutos.", 8, 85, 12),
    ("Acceso desde IP desconocida", "Inicio de sesión desde un rango de red nunca visto para el usuario.", 6, 70, 8),
    ("Dispositivo nuevo", "Inicio de sesión desde un dispositivo no registrado previamente.", 12, 65, 18),
    ("Descarga masiva nocturna", "Descarga de 4,2 GB de documentos fuera del horario laboral.", 10, 90, 15),
    ("Acceso habitual", "Horario laboral, dispositivo conocido e IP corporativa.", 3, 15, 75),
    ("Token MFA reutilizado", "El mismo código de verificación se usó desde dos países distintos.", 9, 88, 10),
    ("Escaneo de puertos", "Sondeo secuencial de 120 puertos en menos de un minuto.", 7, 92, 20),
    ("Phishing reportado", "El usuario reportó un correo y luego abrió el enlace adjunto.", 15, 75, 25),
    ("Viaje imposible", "Dos inicios de sesión con 20 minutos de diferencia y 8 000 km de distancia.", 5, 80, 6),
    ("MFA fallido repetido", "Tres códigos MFA incorrectos antes del acceso exitoso.", 6, 78, 9),
    ("Consulta SQL inusual", "Consulta con UNION SELECT sobre una tabla de credenciales.", 11, 95, 22),
    ("Acceso fuera de horario", "Conexión a las 03:40 desde la red corporativa.", 6, 60, 20),
    ("Credencial filtrada", "La contraseña aparece en una filtración pública reciente.", 20, 96, 18),
    ("Administrador fuera de horario", "La cuenta de administrador inició sesión a las 02:15.", 18, 97, 12),
    ("Exfiltración de datos", "Conexión saliente de 900 MB hacia un servidor no catalogado.", 4, 98, 5),
    ("Acceso remoto legítimo", "Conexión desde la VPN corporativa con MFA correcto.", 2, 10, 85),
]


def seed_demo():
    if store.count() > 0:
        return False
    rows = []
    now = datetime.now().replace(second=0, microsecond=0)
    for index, (name, evidence, prior, suspicious, legitimate) in enumerate(DEMO_CASES):
        result, _ = calculate_bayes(prior, suspicious, legitimate)
        analysis = {
            "case_name": name,
            "evidence": evidence,
            "prior": prior,
            "likelihood_suspicious": suspicious,
            "likelihood_legitimate": legitimate,
            "result": result,
            "risk": risk_level(result, 20, 50),
        }
        created_at = now - timedelta(hours=index * 17 + (index % 4) * 3)
        rows.append((created_at, analysis))
    store.insert_many(rows)
    return True


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------
@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/health")
def health():
    try:
        total = store.count()
        status = "ok"
    except Exception as error:  # noqa: BLE001
        total = 0
        status = f"error: {str(error)[:120]}"
    return jsonify({
        "ok": True,
        "backend": store.mode,
        "backend_label": "MySQL" if store.mode == "mysql" else "SQLite local",
        "detail": store.detail,
        "count": total,
        "status": status,
        "version": "2.0",
    })


@app.post("/api/analyze")
def analyze():
    payload = request.get_json(silent=True) or request.form
    try:
        analysis = parse_analysis(payload)
    except ValueError as error:
        return jsonify({"ok": False, "message": str(error)}), 400

    try:
        store.insert(analysis)
        history = store.fetch(50)
        stats = compute_stats(history)
    except Exception as error:  # noqa: BLE001
        app.logger.warning("No se pudo guardar el análisis: %s", error)
        return jsonify({
            "ok": False,
            "message": "El cálculo es válido, pero no se pudo guardar el registro. Revisa la base de datos.",
            "analysis": analysis,
        }), 503
    return jsonify({"ok": True, "analysis": analysis, "history": history, "stats": stats})


@app.get("/api/history")
def history():
    try:
        limit = request.args.get("limit", 50)
        rows = store.fetch(limit)
        return jsonify({"ok": True, "history": rows, "stats": compute_stats(rows)})
    except Exception as error:  # noqa: BLE001
        app.logger.warning("No se pudo cargar el historial: %s", error)
        return jsonify({"ok": False, "message": "No se pudo cargar el historial."}), 503


@app.get("/api/stats")
def stats():
    try:
        rows = store.fetch(500)
        return jsonify({"ok": True, "stats": compute_stats(rows)})
    except Exception as error:  # noqa: BLE001
        app.logger.warning("No se pudieron calcular las estadísticas: %s", error)
        return jsonify({"ok": False, "message": "No se pudieron calcular las estadísticas."}), 503


@app.post("/api/seed")
def seed():
    try:
        created = seed_demo()
        rows = store.fetch(50)
        return jsonify({
            "ok": True,
            "created": created,
            "message": "Datos de demostración cargados." if created else "El historial ya contiene registros.",
            "history": rows,
            "stats": compute_stats(rows),
        })
    except Exception as error:  # noqa: BLE001
        app.logger.warning("No se pudieron cargar los datos demo: %s", error)
        return jsonify({"ok": False, "message": "No se pudieron cargar los datos de demostración."}), 503


@app.delete("/api/history")
def clear_history():
    try:
        store.clear()
        return jsonify({"ok": True, "history": [], "stats": compute_stats([])})
    except Exception as error:  # noqa: BLE001
        app.logger.warning("No se pudo borrar el historial: %s", error)
        return jsonify({"ok": False, "message": "No se pudo borrar el historial."}), 503


@app.get("/api/export.csv")
def export_csv():
    try:
        rows = store.fetch(500)
    except Exception as error:  # noqa: BLE001
        return jsonify({"ok": False, "message": str(error)}), 503
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "Fecha", "Caso", "Evidencia", "P(S) %", "P(E|S) %",
        "P(E|¬S) %", "P(S|E) %", "Nivel de riesgo",
    ])
    for row in rows:
        writer.writerow([
            row["created_at"], row["case_name"], row["evidence"], f'{row["prior"]:.2f}',
            f'{row["likelihood_suspicious"]:.2f}', f'{row["likelihood_legitimate"]:.2f}',
            f'{row["result"]:.2f}', row["risk_level"],
        ])
    content = "\ufeff" + buffer.getvalue()
    return Response(
        content,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=bayesguard_historial.csv"},
    )


# ---------------------------------------------------------------------------
# Actualización bayesiana secuencial
# ---------------------------------------------------------------------------
def evidence_strength(lr):
    if lr >= 10:
        return "Muy fuerte"
    if lr >= 3:
        return "Fuerte"
    if lr >= 1:
        return "Débil"
    return "A favor de lo legítimo"


@app.post("/api/sequential")
def sequential():
    payload = request.get_json(silent=True) or {}
    try:
        prior = clamp_percent(payload.get("prior", 5), "La probabilidad inicial")
        medium, high = parse_thresholds(payload)
        items = payload.get("evidence") or []
        if not isinstance(items, list) or not 1 <= len(items) <= 8:
            raise ValueError("Agrega entre 1 y 8 evidencias.")
        posterior = prior / 100
        steps = []
        total_lr = 1.0
        for index, item in enumerate(items, start=1):
            p_s = clamp_percent(item.get("likelihood_suspicious"), f"P(E|S) de la evidencia {index}") / 100
            p_l = clamp_percent(item.get("likelihood_legitimate"), f"P(E|¬S) de la evidencia {index}") / 100
            before = posterior
            p_e = (p_s * posterior) + (p_l * (1 - posterior))
            if p_e <= 0:
                raise ValueError(f"La evidencia {index} tiene probabilidad total cero.")
            posterior = (p_s * posterior) / p_e
            lr = p_s / p_l if p_l > 0 else None
            total_lr = total_lr * lr if lr is not None else total_lr
            steps.append({
                "step": index,
                "name": str(item.get("name") or f"Evidencia {index}")[:80],
                "prior_before": before * 100,
                "p_e": p_e * 100,
                "posterior": posterior * 100,
                "likelihood_ratio": lr,
                "strength": evidence_strength(lr) if lr is not None else "Indeterminada",
            })
        final = posterior * 100
        return jsonify({
            "ok": True,
            "steps": steps,
            "final": final,
            "final_risk": risk_level(final, medium, high),
            "total_likelihood_ratio": total_lr,
            "prior": prior,
            "threshold_medium": medium,
            "threshold_high": high,
        })
    except ValueError as error:
        return jsonify({"ok": False, "message": str(error)}), 400


# ---------------------------------------------------------------------------
# Simulación Monte Carlo
# ---------------------------------------------------------------------------
def binomial_pmf(n, p, k):
    if p <= 0:
        return 1.0 if k == 0 else 0.0
    if p >= 1:
        return 1.0 if k == n else 0.0
    return math.comb(n, k) * (p ** k) * ((1 - p) ** (n - k))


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
            raise ValueError("Los intentos por acceso deben estar entre 1 y 30.")
        if not 0 <= alarm_threshold <= attempts:
            raise ValueError("El umbral de alarma debe estar entre 0 y el máximo de intentos.")
        prevalence = clamp_percent(payload.get("prevalence", 5), "La prevalencia") / 100
        p_suspicious = clamp_percent(payload.get("p_fail_suspicious", 55), "P(fallo | sospechoso)") / 100
        p_legit = clamp_percent(payload.get("p_fail_legitimate", 8), "P(fallo | legítimo)") / 100
        medium, high = parse_thresholds(payload)
    except (TypeError, ValueError) as error:
        return jsonify({"ok": False, "message": str(error)}), 400

    pmf_s = [binomial_pmf(attempts, p_suspicious, k) for k in range(attempts + 1)]
    pmf_l = [binomial_pmf(attempts, p_legit, k) for k in range(attempts + 1)]
    p_alarm_s = sum(pmf_s[alarm_threshold:])
    p_alarm_l = sum(pmf_l[alarm_threshold:])

    if p_alarm_s + p_alarm_l == 0:
        return jsonify({"ok": False, "message": "El umbral elegido no produce alarmas posibles."}), 400

    posterior, total_evidence = calculate_bayes(prevalence * 100, p_alarm_s * 100, p_alarm_l * 100)
    curve = []
    for k in range(attempts + 1):
        tail_s = sum(pmf_s[k:])
        tail_l = sum(pmf_l[k:])
        if tail_s + tail_l == 0:
            value = prevalence * 100
        else:
            value, _ = calculate_bayes(prevalence * 100, tail_s * 100, tail_l * 100)
        curve.append({
            "attempts": k,
            "posterior": value,
            "p_alarm_s": tail_s * 100,
            "p_alarm_l": tail_l * 100,
        })

    rng = random.Random()
    tp = fp = tn = fn = 0
    alarms = 0
    checkpoint = max(1, runs // 50)
    convergence = []
    for index in range(runs):
        malicious = rng.random() < prevalence
        probability = p_suspicious if malicious else p_legit
        failures = sum(1 for _ in range(attempts) if rng.random() < probability)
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
                "precision": (tp / alarms * 100) if alarms else None,
                "alarm_rate": alarms / (index + 1) * 100,
            })

    total = tp + fp + tn + fn
    precision = (tp / (tp + fp) * 100) if (tp + fp) else 0.0
    recall = (tp / (tp + fn) * 100) if (tp + fn) else 0.0
    specificity = (tn / (tn + fp) * 100) if (tn + fp) else 0.0
    accuracy = ((tp + tn) / total * 100) if total else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    npv = (tn / (tn + fn) * 100) if (tn + fn) else 0.0
    theoretical_ppv = (
        (p_alarm_s * prevalence) / (p_alarm_s * prevalence + p_alarm_l * (1 - prevalence)) * 100
    )
    expected_alarm_rate = (p_alarm_s * prevalence + p_alarm_l * (1 - prevalence)) * 100

    return jsonify({
        "ok": True,
        "inputs": {
            "runs": runs,
            "attempts": attempts,
            "alarm_threshold": alarm_threshold,
            "prevalence": prevalence * 100,
            "p_fail_suspicious": p_suspicious * 100,
            "p_fail_legitimate": p_legit * 100,
        },
        "theory": {
            "posterior": posterior,
            "p_alarm_suspicious": p_alarm_s * 100,
            "p_alarm_legitimate": p_alarm_l * 100,
            "total_evidence": total_evidence,
            "ppv": theoretical_ppv,
            "expected_alarm_rate": expected_alarm_rate,
            "expected_tp": runs * prevalence * p_alarm_s,
            "expected_fp": runs * (1 - prevalence) * p_alarm_l,
            "risk": risk_level(posterior, medium, high),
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
            "false_positive_rate": 100 - specificity,
            "alarm_rate": alarms / total * 100,
            "observed_prevalence": (tp + fn) / total * 100,
        },
        "pmf": {
            "suspicious": [value * 100 for value in pmf_s],
            "legitimate": [value * 100 for value in pmf_l],
        },
        "curve": curve,
        "convergence": convergence,
        "thresholds": {"medium": medium, "high": high},
    })


# ---------------------------------------------------------------------------
# Distribuciones
# ---------------------------------------------------------------------------
@app.post("/api/distribution")
def distribution():
    payload = request.get_json(silent=True) or {}
    kind = str(payload.get("kind", "binomial")).lower()
    try:
        if kind == "binomial":
            n = int(payload.get("n", 10))
            p = clamp_percent(payload.get("p", 30), "La probabilidad de éxito") / 100
            k = int(payload.get("k", 3))
            if not 1 <= n <= 200:
                raise ValueError("n debe estar entre 1 y 200.")
            if not 0 <= k <= n:
                raise ValueError("k debe estar entre 0 y n.")
            probabilities = [binomial_pmf(n, p, value) for value in range(n + 1)]
            mean = n * p
            variance = n * p * (1 - p)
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
    sf = max(0.0, 1 - cdf)
    return jsonify({
        "ok": True,
        "kind": kind,
        "label": label,
        "k": k,
        "labels": list(range(max_x + 1)),
        "pmf": [value * 100 for value in probabilities],
        "mean": mean,
        "variance": variance,
        "stdev": math.sqrt(variance),
        "mode": mode,
        "p_at_k": p_at_k * 100,
        "cdf": cdf * 100,
        "sf": sf * 100,
        "expected_range": [max(0, math.floor(mean - math.sqrt(variance))), math.ceil(mean + math.sqrt(variance))],
    })


@app.post("/api/combinatorics")
def combinatorics():
    payload = request.get_json(silent=True) or {}
    try:
        n = int(payload.get("n", 5))
        r = int(payload.get("r", 2))
        if not 0 <= n <= 60:
            raise ValueError("n debe estar entre 0 y 60.")
        if not 0 <= r <= n:
            raise ValueError("r debe estar entre 0 y n.")
    except (TypeError, ValueError) as error:
        return jsonify({"ok": False, "message": str(error)}), 400
    return jsonify({
        "ok": True,
        "n": n,
        "r": r,
        "permutations": math.perm(n, r),
        "combinations": math.comb(n, r),
        "permutations_with_repetition": n ** r,
        "factorial_n": math.factorial(n),
        "factorial_r": math.factorial(r),
    })


@app.errorhandler(404)
def not_found(_error):
    if request.path.startswith("/api/"):
        return jsonify({"ok": False, "message": "Recurso no encontrado."}), 404
    return render_template("index.html"), 200


if __name__ == "__main__":
    port = int(os.getenv("PORT", "").strip() or "5000")
    print(f"BayesGuard · almacenamiento: {store.mode} · {store.detail}")
    app.run(debug=True, host="127.0.0.1", port=port)
