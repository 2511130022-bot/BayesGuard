"""
Capa de persistencia (Repository):
  1. Supabase / PostgreSQL mediante variable de entorno SUPABASE_DB_URL.
  2. MySQL 8+ (opcional).
  3. SQLite local automático como respaldo.
Todas las marcas de tiempo se almacenan y normalizan en UTC.
"""

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from model.domain import (
    MYSQL_ANALYSES_SCHEMA,
    MYSQL_EVENTS_SCHEMA,
    PG_ANALYSES_SCHEMA,
    PG_EVENTS_SCHEMA,
    SQLITE_ANALYSES_SCHEMA,
    SQLITE_EVENTS_SCHEMA,
    VALID_REVIEW_STATUSES,
)
from service.bayes_service import enrich_bayes_item
from service.event_service import classify_ip, evaluate_access_event

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover
    psycopg = None
    dict_row = None

try:
    import mysql.connector
    from mysql.connector import Error as MySQLError
except ImportError:  # pragma: no cover
    mysql = None
    MySQLError = Exception


BASE_DIR = Path(__file__).resolve().parent.parent
SQLITE_PATH = os.getenv("BAYESGUARD_SQLITE", "").strip() or str(BASE_DIR / "bayesguard.db")
DB_OVERRIDE = os.getenv("BAYESGUARD_DB", "").strip().lower()


def utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _normalize_utc_dt(value):
    if isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            dt = utc_now()
    elif isinstance(value, datetime):
        dt = value
    else:
        dt = utc_now()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt


class Store:
    def __init__(self):
        self.mode = "sqlite"
        self.detail = SQLITE_PATH
        self.supabase_url = os.getenv("SUPABASE_DB_URL", "").strip()
        self.mysql_config = {
            "host": os.getenv("MYSQL_HOST", "localhost"),
            "port": int(os.getenv("MYSQL_PORT", "3306")),
            "user": os.getenv("MYSQL_USER", "root"),
            "password": os.getenv("MYSQL_PASSWORD", ""),
            "database": os.getenv("MYSQL_DATABASE", "bayesguard"),
        }
        self._init_backend()

    def _pg_connect(self):
        conninfo = self.supabase_url
        if "sslmode=" not in conninfo:
            sep = "&" if "?" in conninfo else "?"
            conninfo = f"{conninfo}{sep}sslmode=require"
        return psycopg.connect(conninfo, connect_timeout=6)

    def _mysql_connect(self):
        return mysql.connector.connect(connection_timeout=3, **self.mysql_config)

    def _sqlite_connect(self):
        connection = sqlite3.connect(SQLITE_PATH)
        connection.row_factory = sqlite3.Row
        return connection

    def _init_backend(self):
        if DB_OVERRIDE != "sqlite" and self.supabase_url and psycopg is not None:
            try:
                with self._pg_connect() as connection:
                    with connection.cursor() as cur:
                        cur.execute(PG_ANALYSES_SCHEMA)
                        cur.execute(PG_EVENTS_SCHEMA)
                    connection.commit()
                self.mode = "supabase"
                self.detail = "PostgreSQL (Supabase · UTC)"
                return
            except Exception as error:  # noqa: BLE001
                pg_err = str(error)[:120]
        else:
            pg_err = ""

        if DB_OVERRIDE not in ("sqlite", "supabase", "postgres") and mysql is not None:
            try:
                bootstrap = mysql.connector.connect(
                    host=self.mysql_config["host"],
                    port=self.mysql_config["port"],
                    user=self.mysql_config["user"],
                    password=self.mysql_config["password"],
                    connection_timeout=2,
                )
                cursor = bootstrap.cursor()
                cursor.execute(
                    f"CREATE DATABASE IF NOT EXISTS `{self.mysql_config['database']}` "
                    "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
                )
                cursor.close()
                bootstrap.close()

                connection = self._mysql_connect()
                cursor = connection.cursor()
                cursor.execute(MYSQL_ANALYSES_SCHEMA)
                cursor.execute(MYSQL_EVENTS_SCHEMA)
                connection.commit()
                cursor.close()
                connection.close()
                self.mode = "mysql"
                self.detail = f"{self.mysql_config['host']}:{self.mysql_config['port']}/{self.mysql_config['database']}"
                return
            except MySQLError as error:
                mysql_reason = str(error)
            except Exception as error:  # noqa: BLE001
                mysql_reason = str(error)
        else:
            mysql_reason = "Modo SQLite local"

        with self._sqlite_connect() as connection:
            connection.execute(SQLITE_ANALYSES_SCHEMA)
            connection.execute(SQLITE_EVENTS_SCHEMA)
            connection.commit()
        self.mode = "sqlite"
        if pg_err:
            self.detail = f"Supabase no disponible ({pg_err}). Respaldo SQLite activo."
        elif DB_OVERRIDE == "sqlite":
            self.detail = f"SQLite local ({Path(SQLITE_PATH).name})"
        else:
            self.detail = f"MySQL no disponible ({mysql_reason}). Respaldo SQLite activo."

    # -- Operaciones sobre analyses -----------------------------------------
    def insert_analysis(self, analysis, created_at=None):
        created_at = _normalize_utc_dt(created_at or utc_now())
        values = (
            analysis["case_name"],
            analysis["evidence"],
            float(analysis["prior"]),
            float(analysis["likelihood_suspicious"]),
            float(analysis["likelihood_legitimate"]),
            float(analysis["result"]),
            analysis["risk"],
        )
        if self.mode == "supabase":
            with self._pg_connect() as connection:
                with connection.cursor() as cur:
                    cur.execute(
                        """INSERT INTO analyses
                           (created_at, case_name, evidence, prior, likelihood_suspicious, likelihood_legitimate, result, risk_level)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                           RETURNING id""",
                        (created_at, *values),
                    )
                    new_id = cur.fetchone()[0]
                connection.commit()
                return int(new_id)
        if self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor()
            try:
                cursor.execute(
                    """INSERT INTO analyses
                       (created_at, case_name, evidence, prior, likelihood_suspicious, likelihood_legitimate, result, risk_level)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                    (created_at.replace(tzinfo=None), *values),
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
                   (created_at, case_name, evidence, prior, likelihood_suspicious, likelihood_legitimate, result, risk_level)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (created_at.isoformat(), *values),
            )
            connection.commit()
            return int(cur.lastrowid)

    def insert_many_analyses(self, rows):
        if not rows:
            return
        for created_at, item in rows:
            self.insert_analysis(item, created_at=created_at)

    def fetch_analyses(self, limit=100, medium=20.0, high=50.0):
        limit = max(1, min(int(limit), 500))
        if self.mode == "supabase":
            with self._pg_connect() as connection:
                with connection.cursor(row_factory=dict_row) as cur:
                    cur.execute(
                        """SELECT id, created_at, case_name, evidence, prior,
                                  likelihood_suspicious, likelihood_legitimate, result, risk_level
                           FROM analyses
                           ORDER BY created_at DESC, id DESC
                           LIMIT %s""",
                        (limit,),
                    )
                    rows = cur.fetchall()
        elif self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor(dictionary=True)
            try:
                cursor.execute(
                    """SELECT id, created_at, case_name, evidence, prior,
                              likelihood_suspicious, likelihood_legitimate, result, risk_level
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
                              likelihood_suspicious, likelihood_legitimate, result, risk_level
                       FROM analyses
                       ORDER BY created_at DESC, id DESC
                       LIMIT ?""",
                    (limit,),
                ).fetchall()

        normalized = []
        for row in rows:
            item = dict(row)
            created = _normalize_utc_dt(item["created_at"])
            item["created_at"] = created.strftime("%d/%m/%Y %H:%M UTC")
            item["created_at_iso"] = created.strftime("%Y-%m-%dT%H:%M:%SZ")
            for key in ("prior", "likelihood_suspicious", "likelihood_legitimate", "result"):
                item[key] = float(item[key])
            item["id"] = int(item["id"])
            item["folio"] = f"BAY-{item['id']:04d}"
            enrich_bayes_item(item, medium, high, score_key="result")
            normalized.append(item)
        return normalized

    def delete_analysis(self, item_id):
        if self.mode == "supabase":
            with self._pg_connect() as connection:
                with connection.cursor() as cur:
                    cur.execute("DELETE FROM analyses WHERE id = %s", (int(item_id),))
                    deleted = cur.rowcount > 0
                connection.commit()
                return deleted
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
        if self.mode == "supabase":
            with self._pg_connect() as connection:
                with connection.cursor() as cur:
                    cur.execute("DELETE FROM analyses")
                connection.commit()
        elif self.mode == "mysql":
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
        created_at = _normalize_utc_dt(created_at or utc_now())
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
        if self.mode == "supabase":
            with self._pg_connect() as connection:
                with connection.cursor() as cur:
                    cur.execute(
                        """INSERT INTO access_events
                           (created_at, event_type, username, lab_ip, device, outcome,
                            failed_attempts, off_hours, notes, prior, likelihood_suspicious,
                            likelihood_legitimate, posterior, risk_level, rule_code,
                            rule_name, rule_detail, requires_review, review_status)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                           RETURNING id""",
                        (created_at, *values),
                    )
                    new_id = cur.fetchone()[0]
                connection.commit()
                return int(new_id)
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
                    (created_at.replace(tzinfo=None), *values),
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
                (created_at.isoformat(), *values),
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
        if self.mode == "supabase":
            with self._pg_connect() as connection:
                with connection.cursor(row_factory=dict_row) as cur:
                    cur.execute(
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
                    rows = cur.fetchall()
        elif self.mode == "mysql":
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
            created = _normalize_utc_dt(item["created_at"])
            item["created_at"] = created.strftime("%d/%m/%Y %H:%M UTC")
            item["created_at_iso"] = created.strftime("%Y-%m-%dT%H:%M:%SZ")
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
        if self.mode == "supabase":
            with self._pg_connect() as connection:
                with connection.cursor() as cur:
                    cur.execute(
                        "UPDATE access_events SET review_status = %s WHERE id = %s",
                        (status, int(event_id)),
                    )
                    updated = cur.rowcount > 0
                connection.commit()
                return updated
        if self.mode == "mysql":
            connection = self._mysql_connect()
            cursor = connection.cursor()
            try:
                cursor.execute(
                    "UPDATE access_events SET review_status = %s WHERE id = %s",
                    (status, int(event_id)),
                )
                updated = cursor.rowcount > 0
                connection.commit()
                return updated
            finally:
                cursor.close()
                connection.close()
        with self._sqlite_connect() as connection:
            cur = connection.execute(
                "UPDATE access_events SET review_status = ? WHERE id = ?",
                (status, int(event_id)),
            )
            connection.commit()
            return cur.rowcount > 0

    def delete_event(self, event_id):
        if self.mode == "supabase":
            with self._pg_connect() as connection:
                with connection.cursor() as cur:
                    cur.execute("DELETE FROM access_events WHERE id = %s", (int(event_id),))
                    deleted = cur.rowcount > 0
                connection.commit()
                return deleted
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
        if self.mode == "supabase":
            with self._pg_connect() as connection:
                with connection.cursor() as cur:
                    cur.execute("DELETE FROM access_events")
                connection.commit()
        elif self.mode == "mysql":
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
        if self.mode == "supabase":
            with self._pg_connect() as connection:
                with connection.cursor() as cur:
                    cur.execute("SELECT COUNT(*) FROM access_events")
                    ev_count = int(cur.fetchone()[0])
                    cur.execute("SELECT COUNT(*) FROM analyses")
                    an_count = int(cur.fetchone()[0])
                return {"events": ev_count, "analyses": an_count}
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

    def backend_label(self):
        if self.mode == "supabase":
            return "Supabase PostgreSQL"
        if self.mode == "mysql":
            return "MySQL 8"
        return "SQLite local"


store = Store()
