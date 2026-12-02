"""
BayesGuard · Sistema estadístico de detección y auditoría de accesos de laboratorio
Arquitectura modular por capas:
  - controller/ : Rutas HTTP y controladores REST (/api/eventos, /api/alertas, /api/analisis/resumen)
  - service/    : Lógica matemática (Teorema de Bayes, reglas, Monte Carlo, distribuciones)
  - repository/ : Persistencia en Supabase (SUPABASE_DB_URL), MySQL 8+ o SQLite local en UTC
  - model/      : Entidades de dominio, catálogo de reglas y esquemas SQL
  - dto/        : Validadores y objetos de transferencia de datos
  - static/     : Interfaz web (HTML, CSS y JS)
"""

import os

from flask import Flask, jsonify, request, send_from_directory

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

from controller.routes import STATIC_DIR, api_bp
from repository.store import store
from service.event_service import seed_demo

AUTO_SEED = os.getenv("BAYESGUARD_AUTO_SEED", "1").strip().lower() not in ("0", "false", "no")


def create_app():
    flask_app = Flask(__name__, static_folder="static", static_url_path="/static")
    flask_app.json.sort_keys = False
    flask_app.register_blueprint(api_bp)

    @flask_app.errorhandler(404)
    def not_found(_error):
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "message": "Recurso API no encontrado."}), 404
        return send_from_directory(STATIC_DIR, "index.html"), 200

    return flask_app


app = create_app()

if AUTO_SEED:
    try:
        seed_demo(store, force=False)
    except Exception:  # noqa: BLE001
        pass


if __name__ == "__main__":
    port = int(os.getenv("PORT", "").strip() or "5000")
    print(f"BayesGuard v4.2 · almacenamiento: {store.mode} · {store.detail}")
    app.run(debug=True, host="127.0.0.1", port=port)
