-- ---------------------------------------------------------------------------
-- BayesGuard · Esquema relacional para MySQL 8+
-- Ejecutar con: mysql -u root -p < schema.sql
-- (Si MySQL no está disponible, app.py inicializa SQLite automáticamente)
-- ---------------------------------------------------------------------------

CREATE DATABASE IF NOT EXISTS bayesguard
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE bayesguard;

-- 1. Registro de eventos de acceso de laboratorio y evaluación de reglas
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
  prior DECIMAL(6, 3) NOT NULL,
  likelihood_suspicious DECIMAL(6, 3) NOT NULL,
  likelihood_legitimate DECIMAL(6, 3) NOT NULL,
  posterior DECIMAL(7, 4) NOT NULL,
  risk_level ENUM('Bajo', 'Moderado', 'Alto') NOT NULL,
  rule_code VARCHAR(32) NOT NULL DEFAULT 'R-00',
  rule_name VARCHAR(140) NOT NULL DEFAULT 'Tráfico dentro de perfil base',
  rule_detail VARCHAR(500) NOT NULL DEFAULT '',
  requires_review TINYINT(1) NOT NULL DEFAULT 0,
  review_status ENUM('No requiere', 'Pendiente', 'En revisión', 'Contenida', 'Descartada') NOT NULL DEFAULT 'No requiere',
  INDEX idx_events_created_at (created_at),
  INDEX idx_events_risk (risk_level),
  INDEX idx_events_review (requires_review, review_status)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

-- 2. Casos de prueba y análisis bayesianos guardados
CREATE TABLE IF NOT EXISTS analyses (
  id INT AUTO_INCREMENT PRIMARY KEY,
  created_at DATETIME NOT NULL,
  case_name VARCHAR(100) NOT NULL,
  evidence VARCHAR(500) NOT NULL,
  prior DECIMAL(6, 3) NOT NULL,
  likelihood_suspicious DECIMAL(6, 3) NOT NULL,
  likelihood_legitimate DECIMAL(6, 3) NOT NULL,
  result DECIMAL(7, 4) NOT NULL,
  risk_level ENUM('Bajo', 'Moderado', 'Alto') NOT NULL,
  INDEX idx_analyses_created_at (created_at)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;
