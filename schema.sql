-- ---------------------------------------------------------------------------
-- BayesGuard · Esquema para MySQL 8+
-- Ejecutar con: mysql -u root -p < schema.sql
-- ---------------------------------------------------------------------------

CREATE DATABASE IF NOT EXISTS bayesguard
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE bayesguard;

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

-- Los datos de demostración se cargan desde el panel con el botón
-- "Cargar demostración" o con: POST /api/seed
