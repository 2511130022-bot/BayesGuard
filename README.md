# BayesGuard · Estadística aplicada a la ciberseguridad

Prototipo universitario que detecta accesos sospechosos combinando el **teorema de Bayes**, simulación **Monte Carlo**, inferencia secuencial y estadística descriptiva. El panel traduce probabilidades en niveles de riesgo explicables y guarda cada análisis en MySQL o, si no hay conexión, en una base SQLite local.

> **Datos simulados.** BayesGuard no inspecciona tráfico real ni identifica personas. Es un proyecto académico para el curso de Estadística; no sustituye una solución comercial de seguridad.

![Vista general del panel](docs/preview.jpg)

---

## Contenido

- [Características](#características)
- [Requisitos](#requisitos)
- [Inicio rápido con SQLite](#inicio-rápido-con-sqlite)
- [Configurar MySQL](#configurar-mysql)
- [Guía del panel](#guía-del-panel)
- [Modelo estadístico](#modelo-estadístico)
- [API](#api)
- [Estructura del proyecto](#estructura-del-proyecto)
- [Valores de prueba](#valores-de-prueba)
- [Solución de problemas](#solución-de-problemas)
- [Alcance y uso responsable](#alcance-y-uso-responsable)

---

## Características

### Análisis bayesiano
- Tres entradas: probabilidad inicial `P(S)`, verosimilitud sospechosa `P(E|S)` y verosimilitud legítima `P(E|¬S)`.
- Vista previa en vivo antes de guardar.
- Casos simulados listos para la exposición.
- Explicación numérica de la sustitución en la fórmula de Bayes.
- Recomendación preventiva según el nivel de riesgo.

### Simulación Monte Carlo
- Modelo binomial de intentos fallidos por acceso.
- Matriz de confusión: verdaderos/falsos positivos y negativos.
- Métricas: exactitud, sensibilidad, especificidad, VPP, VPN y F1.
- Curva de riesgo según el umbral de fallos.
- Convergencia de la precisión observada frente al VPP teórico.

### Inferencia secuencial
- Cadena de hasta 8 evidencias.
- Actualización paso a paso del posterior.
- Likelihood ratio (`LR`) y fuerza de cada evidencia.
- Gráfico de evolución de la creencia.

### Distribuciones y combinatoria
- Binomial: `n`, `p`, `k`, media, varianza, moda, masa, CDF y cola superior.
- Poisson: `λ`, `k` y las mismas medidas.
- Permutaciones, combinaciones, repetición y factorial.
- Calculadora de eventos compuestos: independientes y dependientes.

### Estadística del historial
- Media, mediana, desviación estándar, varianza, cuartiles, mínimo y máximo.
- Intervalo de confianza de Wilson al 95 % para la proporción de alto riesgo.
- Tendencia por mínimos cuadrados.
- Distribución por nivel de riesgo e histograma por intervalos.
- Búsqueda, filtro por riesgo y exportación CSV.

### Panel y experiencia
- Interfaz oscura tipo *glassmorphism* con acentos morados.
- Navegación lateral, pestañas rápidas, búsqueda global y alertas de riesgo alto.
- Perfil y umbrales configurables por navegador (`localStorage`).
- Estado de la base de datos visible en la barra lateral y en Configuración.
- Datos de demostración con un clic.
- Diseño adaptable a escritorio, tableta y móvil.

---

## Requisitos

- **Python 3.10 o superior** (probado con Python 3.14).
- **MySQL 8** opcional. Si no está disponible, la app usa SQLite automáticamente.
- Navegador moderno con JavaScript habilitado.
- No requiere conexión a internet: Chart.js está incluido en `static/vendor/`.

---

## Inicio rápido con SQLite

No necesitas configurar MySQL. La app detecta que no hay conexión y crea `bayesguard.db` junto a `app.py`.

### Windows (PowerShell)

```powershell
cd "C:\ruta\a\BayesGuard"
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install --upgrade pip
pip install -r requirements.txt
python app.py
```

Si PowerShell bloquea la activación:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### macOS / Linux

```bash
cd /ruta/a/BayesGuard
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python app.py
```

Abre **http://127.0.0.1:5000** en el navegador.

Para cargar los 16 casos de demostración:

1. Entra a **Panel** o **Historial**.
2. Pulsa **Cargar demostración**.
3. También puedes ejecutar:

```bash
curl -X POST http://127.0.0.1:5000/api/seed
```

La demostración solo se inserta si el historial está vacío. Si ya hay registros, bórralos primero desde **Configuración → Borrar historial**.

### Forzar SQLite

Si tienes MySQL instalado pero quieres usar la base local:

```powershell
$env:BAYESGUARD_DB = "sqlite"
python app.py
```

O crea un archivo `.env` con:

```env
BAYESGUARD_DB=sqlite
```

### Cambiar el puerto

Si el puerto 5000 está ocupado:

```powershell
$env:PORT = "5055"
python app.py
```

En macOS/Linux:

```bash
PORT=5055 python app.py
```

---

## Configurar MySQL

### 1. Crear la base de datos y la tabla

```bash
mysql -u root -p < schema.sql
```

El script crea la base `bayesguard`, la tabla `analyses` y un índice por fecha. También puedes ejecutar el contenido de `schema.sql` desde MySQL Workbench.

### 2. Crear el archivo `.env`

Copia `.env.example` a `.env` y ajusta tus credenciales:

```env
MYSQL_HOST=localhost
MYSQL_PORT=3306
MYSQL_USER=root
MYSQL_PASSWORD=tu_contrasena
MYSQL_DATABASE=bayesguard

BAYESGUARD_DB=
BAYESGUARD_SQLITE=
```

`BAYESGUARD_DB` vacío significa: intenta MySQL y, si falla, usa SQLite. Para forzar SQLite usa `sqlite`.

### 3. Verificar la conexión

Arranca la app y revisa la barra lateral o **Configuración → Fuente de datos**. Debe aparecer **MySQL** y el número de registros.

Si MySQL falla, la app **no se cae**: cambia a SQLite y muestra el detalle del error en Configuración.

### Esquema de la tabla

| Columna | Tipo | Descripción |
|---|---|---|
| `id` | `INT AUTO_INCREMENT` | Identificador |
| `created_at` | `DATETIME` | Fecha y hora del análisis |
| `case_name` | `VARCHAR(100)` | Nombre del caso |
| `evidence` | `VARCHAR(500)` | Evidencia observada |
| `prior` | `DECIMAL(6,3)` | `P(S)` en porcentaje |
| `likelihood_suspicious` | `DECIMAL(6,3)` | `P(E|S)` en porcentaje |
| `likelihood_legitimate` | `DECIMAL(6,3)` | `P(E|¬S)` en porcentaje |
| `result` | `DECIMAL(7,4)` | `P(S|E)` en porcentaje |
| `risk_level` | `ENUM` | `Bajo`, `Moderado` o `Alto` |

---

## Guía del panel

### Panel general
- **Riesgo promedio**: posterior medio del historial visible.
- **Últimos análisis**: accesos recientes con filtro por nivel de riesgo.
- **Indicadores**: total, alto riesgo, intervalo de confianza y tendencia.
- **Evolución del riesgo**: serie temporal con líneas de umbral.
- **Alertas**: campana con los casos de riesgo alto.

### Análisis Bayes
1. Elige un caso simulado o escribe uno propio.
2. Ajusta `P(S)`, `P(E|S)` y `P(E|¬S)`.
3. Observa el posterior y la explicación en vivo.
4. Pulsa **Analizar y guardar** para registrar el resultado.

Los umbrales por defecto son **20 %** (moderado) y **50 %** (alto). Se pueden cambiar en **Configuración → Umbrales de riesgo**; el cambio se aplica a los nuevos análisis, a la simulación y a la actualización secuencial.

### Simulador Monte Carlo
- **Accesos simulados**: 100 a 100 000.
- **Intentos por acceso**: 1 a 30.
- **Prevalencia `P(S)`**: proporción real de ataques en el tráfico simulado.
- **P(fallo | sospechoso)** y **P(fallo | legítimo)**: probabilidad de fallo bajo cada hipótesis.
- **Alarma desde k fallos**: umbral de decisión.

El panel compara la simulación con la teoría: VPP, tasa de alarmas, matriz de confusión y convergencia.

### Actualización secuencial
- Define la probabilidad inicial.
- Agrega evidencias con sus dos verosimilitudes.
- Pulsa **Actualizar creencias**.
- Revisa el posterior, el `LR` y la fuerza de cada paso.

### Distribuciones
- Alterna entre **Binomial** y **Poisson**.
- Calcula la masa puntual, la acumulada y la cola.
- Usa las tarjetas de combinatoria y eventos compuestos como apoyo para el curso.

### Historial
- Medidas descriptivas e inferenciales del conjunto visible.
- Donut por nivel de riesgo e histograma por intervalos de 20 puntos.
- Buscador por caso o evidencia.
- Filtro por riesgo.
- Exportación CSV con BOM para Excel.
- Botón para recargar la demostración y para borrar el historial.

### Conceptos
Resumen de Bayes, odds, likelihood ratio, Monte Carlo, distribuciones, intervalos de confianza y sesgo del falso positivo, con fórmulas y un ejemplo resuelto.

### Configuración
- Perfil local (nombre, rol, correo).
- Umbrales de riesgo.
- Estado y detalle de la base de datos.
- Acciones sobre el historial.
- Comandos de ejecución y copia al portapapeles en Soporte.

> El perfil y los umbrales se guardan en `localStorage` del navegador. No se envían a un servidor externo.

---

## Modelo estadístico

### Teorema de Bayes

```text
P(S|E) = P(E|S) · P(S) / P(E)
P(E)   = P(E|S) · P(S) + P(E|¬S) · P(1 − S)
```

- `S`: el acceso es sospechoso.
- `E`: evidencia observada.
- `P(S)`: probabilidad inicial o prevalencia.
- `P(E|S)`: verosimilitud de la evidencia si el acceso es sospechoso.
- `P(E|¬S)`: verosimilitud si el acceso es legítimo.

### Niveles de riesgo

Con los umbrales por defecto:

| Posterior | Nivel | Acción sugerida |
|---|---|---|
| `< 20 %` | Bajo | Observación preventiva |
| `20 % – < 50 %` | Moderado | Verificación adicional (MFA o revisión) |
| `≥ 50 %` | Alto | Contener y escalar a revisión humana |

Los umbrales son una **decisión de política**, no una propiedad matemática. Por eso son configurables y se registran con cada análisis.

### Likelihood ratio

```text
LR = P(E|S) / P(E|¬S)
odds_posterior = odds_prior · LR
```

Un `LR` mayor que 1 favorece la hipótesis sospechosa; un `LR` cercano a 1 aporta poca información; un `LR` menor que 1 favorece la hipótesis legítima.

### Simulación binomial

Cada acceso se modela como `n` intentos independientes con probabilidad de fallo `p`:

```text
X ~ Binomial(n, p)
P(X = k) = C(n,k) · p^k · (1 − p)^(n−k)
```

Se genera una alarma si `X ≥ k`. La simulación repite el experimento miles de veces y compara la decisión con la realidad simulada.

### Distribución de Poisson

```text
X ~ Poisson(λ)
P(X = k) = e^(−λ) · λ^k / k!
```

En Poisson, `media = varianza = λ`. Es útil para modelar eventos raros en un intervalo.

### Intervalo de Wilson

Para la proporción de casos de alto riesgo se usa el intervalo de Wilson al 95 %, más estable que la aproximación normal cuando la proporción es pequeña o el tamaño de muestra es reducido.

### Tendencia

La pendiente se calcula por mínimos cuadrados sobre los resultados en orden cronológico. El panel la etiqueta como:

- **Riesgo a la baja** si la pendiente es menor que −0.25 puntos por análisis.
- **Estable** si está entre −0.25 y 0.25.
- **Riesgo al alza** si es mayor que 0.25.

---

## API

Todas las respuestas usan JSON y el campo `ok`. Los errores de validación devuelven `400`; los fallos de persistencia devuelven `503`.

| Método | Ruta | Descripción |
|---|---|---|
| `GET` | `/` | Panel web |
| `GET` | `/api/health` | Estado, motor de base de datos y número de registros |
| `POST` | `/api/analyze` | Calcula y guarda un análisis bayesiano |
| `GET` | `/api/history?limit=50` | Historial reciente y estadísticas |
| `GET` | `/api/stats` | Estadísticas del historial |
| `POST` | `/api/seed` | Carga los 16 casos de demostración si está vacío |
| `DELETE` | `/api/history` | Borra todos los registros |
| `GET` | `/api/export.csv` | Exporta el historial en CSV |
| `POST` | `/api/sequential` | Actualización bayesiana secuencial |
| `POST` | `/api/simulate` | Simulación Monte Carlo |
| `POST` | `/api/distribution` | Binomial o Poisson |
| `POST` | `/api/combinatorics` | Permutaciones y combinaciones |

### Ejemplo: análisis

```bash
curl -X POST http://127.0.0.1:5000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "case_name": "Varios intentos fallidos",
    "evidence": "Cinco intentos fallidos antes del inicio de sesión",
    "prior": 5,
    "likelihood_suspicious": 80,
    "likelihood_legitimate": 10,
    "threshold_medium": 20,
    "threshold_high": 50
  }'
```

Resultado esperado: `P(S|E) = 29.6296 %`, nivel **Moderado**.

### Ejemplo: secuencial

```bash
curl -X POST http://127.0.0.1:5000/api/sequential \
  -H "Content-Type: application/json" \
  -d '{
    "prior": 5,
    "threshold_medium": 20,
    "threshold_high": 50,
    "evidence": [
      {"name": "Intentos fallidos", "likelihood_suspicious": 80, "likelihood_legitimate": 10},
      {"name": "IP inusual", "likelihood_suspicious": 60, "likelihood_legitimate": 8}
    ]
  }'
```

### Ejemplo: distribución binomial

```bash
curl -X POST http://127.0.0.1:5000/api/distribution \
  -H "Content-Type: application/json" \
  -d '{"kind": "binomial", "n": 10, "p": 30, "k": 3}'
```

`p` se expresa en porcentaje (0–100). La respuesta incluye `mean`, `variance`, `stdev`, `mode`, `pmf`, `cdf`, `sf` y `expected_range`.

### Ejemplo: simulación

```bash
curl -X POST http://127.0.0.1:5000/api/simulate \
  -H "Content-Type: application/json" \
  -d '{
    "runs": 10000,
    "attempts": 8,
    "alarm_threshold": 4,
    "prevalence": 5,
    "p_fail_suspicious": 55,
    "p_fail_legitimate": 8,
    "threshold_medium": 20,
    "threshold_high": 50
  }'
```

---

## Estructura del proyecto

```text
BayesGuard/
├── app.py                      # Flask, motor estadístico y API
├── schema.sql                  # Base de datos MySQL
├── requirements.txt            # Dependencias
├── .env.example                # Variables de entorno de ejemplo
├── .gitignore
├── README.md
├── docs/
│   └── preview.jpg             # Captura del panel
├── templates/
│   └── index.html              # Interfaz completa
└── static/
    ├── app.js                  # Lógica del panel y Chart.js
    ├── styles.css              # Tema oscuro glassmorphism
    └── vendor/
        └── chart.umd.min.js    # Chart.js 4.4.7 local
```

---

## Valores de prueba

Puedes usar estos valores durante la exposición:

| Prueba | Entrada | Resultado esperado |
|---|---|---|
| Bayes clásico | `P(S)=5 %`, `P(E|S)=80 %`, `P(E|¬S)=10 %` | `29.63 %` · Moderado |
| Secuencial | `5 %` + `(80,10)`, `(60,8)`, `(45,15)` | `90.45 %` · Alto |
| Binomial | `n=10`, `p=30 %`, `k=3` | `μ=3`, `σ²=2.1`, `P(X=3)=26.68 %`, `P(X≤3)=64.96 %` |
| Poisson | `λ=4`, `k=3` | `P(X=3)=19.54 %`, `μ=σ²=4` |
| Combinatoria | `n=5`, `r=2` | `P=20`, `C=10`, `n^r=25`, `n!=120` |
| Eventos independientes | `P(A)=30 %`, `P(B)=20 %` | `P(A∩B)=6 %`, `P(A∪B)=44 %` |

La simulación Monte Carlo es aleatoria: los conteos exactos cambian en cada ejecución, pero deben acercarse a los valores teóricos al aumentar `runs`.

---

## Solución de problemas

### El puerto 5000 está ocupado

Usa otro puerto:

```powershell
$env:PORT = "5055"
python app.py
```

O con Flask:

```bash
python -m flask --app app run --port 5055
```

### MySQL no conecta

1. Comprueba que el servicio MySQL esté iniciado.
2. Verifica usuario, contraseña, host y puerto en `.env`.
3. Ejecuta `schema.sql` para crear la base y la tabla.
4. Revisa **Configuración → Fuente de datos**: el detalle muestra el error y confirma si se está usando SQLite.

La app está diseñada para seguir funcionando con SQLite aunque MySQL falle.

### Error al instalar `mysql-connector-python`

Actualiza pip y usa una versión reciente de Python:

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Si solo necesitas la demostración, puedes instalar únicamente Flask y python-dotenv; la app usará SQLite.

### No se activa el entorno virtual en PowerShell

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### Los gráficos no aparecen

- Verifica que exista `static/vendor/chart.umd.min.js`.
- Abre la consola del navegador (`F12`) y revisa errores.
- Recarga con `Ctrl + F5` para evitar caché.

### El historial no persiste

- SQLite necesita permiso de escritura en la carpeta del proyecto.
- Revisa la ruta `BAYESGUARD_SQLITE` en `.env`.
- Si MySQL estaba disponible al arrancar y luego se cae, reinicia la app para que vuelva a evaluar la conexión.

### Quiero empezar de cero

- Usa **Configuración → Borrar historial**.
- O elimina `bayesguard.db` (SQLite).
- En MySQL: `TRUNCATE TABLE analyses;`.

---

## Alcance y uso responsable

- Todos los casos, probabilidades y umbrales son **simulados**.
- El sistema no lee tráfico, correos, contraseñas ni datos personales.
- Un falso positivo puede afectar a una persona: en un escenario real, la decisión debe combinar contexto, revisión humana y auditoría.
- No uses este prototipo como control de acceso real sin autenticación, registro de auditoría, pruebas de seguridad y validación estadística con datos representativos.
- El proyecto es material académico para demostrar cómo la estadística puede hacer explícita una decisión de seguridad.

---

## Créditos

Basado en el prototipo original **BayesGuard / Ciberataque-estadística** del curso de Estadística. Esta versión rediseña la interfaz, añade simulación Monte Carlo, inferencia secuencial, distribuciones, combinatoria, estadística descriptiva, intervalos de confianza, exportación CSV y persistencia con respaldo SQLite.
