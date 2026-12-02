"""
Modelos de dominio, catálogos de reglas y esquemas relacionales de BayesGuard.
"""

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
        "notes": "Ejecución de sudo fuera de ventana de mantenimiento (02:40 UTC).",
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
    ("Elevación sudo en madrugada", "Ejecución privilegiada en SRV-DB-01 a las 02:40 UTC.", 14, 78, 10),
    ("Consulta SQL fuera de perfil", "Sentencia UNION sobre catálogo de usuarios en entorno de prueba.", 11, 93, 18),
    ("Viaje imposible entre subredes", "Dos autenticaciones separadas por 15 minutos en redes distantes.", 5, 84, 6),
    ("Conexión VPN docente legítima", "Certificado válido y segundo factor aprobado al primer intento.", 3, 12, 86),
]

# Esquemas PostgreSQL (Supabase)
PG_ANALYSES_SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id SERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL,
    case_name VARCHAR(100) NOT NULL,
    evidence VARCHAR(500) NOT NULL,
    prior DOUBLE PRECISION NOT NULL,
    likelihood_suspicious DOUBLE PRECISION NOT NULL,
    likelihood_legitimate DOUBLE PRECISION NOT NULL,
    result DOUBLE PRECISION NOT NULL,
    risk_level VARCHAR(20) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_analyses_created_at ON analyses (created_at DESC);
"""

PG_EVENTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS access_events (
    id SERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL,
    event_type VARCHAR(60) NOT NULL,
    username VARCHAR(80) NOT NULL,
    lab_ip VARCHAR(45) NOT NULL,
    device VARCHAR(120) NOT NULL,
    outcome VARCHAR(30) NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    off_hours SMALLINT NOT NULL DEFAULT 0,
    notes VARCHAR(400) NOT NULL DEFAULT '',
    prior DOUBLE PRECISION NOT NULL,
    likelihood_suspicious DOUBLE PRECISION NOT NULL,
    likelihood_legitimate DOUBLE PRECISION NOT NULL,
    posterior DOUBLE PRECISION NOT NULL,
    risk_level VARCHAR(20) NOT NULL,
    rule_code VARCHAR(32) NOT NULL DEFAULT 'R-00',
    rule_name VARCHAR(140) NOT NULL DEFAULT 'Tráfico dentro de perfil base',
    rule_detail VARCHAR(500) NOT NULL DEFAULT '',
    requires_review SMALLINT NOT NULL DEFAULT 0,
    review_status VARCHAR(30) NOT NULL DEFAULT 'No requiere'
);
CREATE INDEX IF NOT EXISTS idx_events_created_at ON access_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_risk ON access_events (risk_level);
"""

# Esquemas MySQL 8+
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

# Esquemas SQLite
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
