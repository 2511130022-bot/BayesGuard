# BayesGuard

Sistema académico de auditoría de accesos de laboratorio, detección de anomalías mediante reglas e inferencia estadística con el Teorema de Bayes.

## Módulos implementados

1. **Dashboard**: Indicadores clave con números tabulares, serie temporal de riesgo posterior $P(S \mid E)$, intervalo de confianza de Wilson al 95%, tendencia lineal por mínimos cuadrados y cola prioritaria de triaje.
2. **Registro de eventos**: Formulario validado para registrar **tipo de evento**, **usuario**, **IP de laboratorio** (con clasificación automática de subredes), **dispositivo** y **resultado**, con evaluación bayesiana en vivo y tarjeta de confirmación con folio (`EVT-XXXX`).
3. **Consulta de eventos**: Tabla persistente con datos sintéticos de laboratorio, filtros combinados por tipo/resultado/riesgo, búsqueda rápida e inspector técnico.
4. **Análisis estadístico**:
   - **Teorema de Bayes**: Parámetros editables, derivación paso a paso de $P(E)$ y $P(S \mid E)$, Factor de Bayes ($\text{LR}$), decibanes ($\text{dB}$), frecuencias naturales (base 1 000), curva de sensibilidad a la tasa base y estimación empírica desde los eventos almacenados.
   - **Probabilidades y conteo**: Eventos compuestos (independientes, dependientes y excluyentes), principio multiplicativo, permutaciones, combinaciones y distribuciones Binomial y de Poisson en tiempo real.
   - **Actualización secuencial**: Cadena iterativa de evidencias con razón de verosimilitud acumulada.
   - **Simulación Monte Carlo**: Ensayos reproducibles con semilla opcional, matriz de confusión, umbral óptimo $k^*$ y convergencia del VPP.
5. **Alertas**: Clasificación por severidad, catálogo explícito de reglas (`R-01` a `R-06`), inspección de la regla activada y gestión del estado de revisión (`Pendiente`, `En revisión`, `Contenida`, `Descartada`).
6. **Reportes**: Vista ejecutiva lista para imprimir en A4 / guardar como PDF, reporte HTML autónomo (`/api/export/report.html`) y exportación CSV de eventos y análisis.

## Requisitos

- Python 3.10 o superior.
- MySQL 8+ (opcional; si no está disponible utiliza **SQLite local** de forma automática).

## Instalación y ejecución

### 1. Crear y activar entorno virtual

En Windows (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

En Linux / macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 2. Instalar dependencias

```bash
pip install -r requirements.txt
```

### 3. Iniciar el servidor

```bash
python app.py
```

Abre en el navegador: **http://127.0.0.1:5000**

## Persistencia

Por defecto, BayesGuard intenta conectarse a MySQL según las variables de `.env` (ver `.env.example`) y cae automáticamente a `bayesguard.db` (SQLite) sin requerir configuración externa. En el primer arranque inicializa un lote de **datos sintéticos de laboratorio** para facilitar la verificación inmediata de todos los módulos.

## Nota académica

Todos los registros, direcciones IP (RFC 1918 y RFC 5737 TEST-NET) y escenarios incluidos son sintéticos con fines académicos. No sustituye herramientas SIEM productivas.
