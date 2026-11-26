# BayesGuard

Sistema académico de análisis de accesos sospechosos mediante el teorema de Bayes y herramientas estadísticas.

## Vista previa

![BayesGuard Dashboard](docs/preview.jpg)

## Requisitos

- Python 3.10 o superior.
- Navegador web moderno.
- MySQL 8 (opcional).

## Instalación

**1. Clonar el repositorio**

```bash
git clone https://github.com/2511130022-bot/BayesGuard.git
cd BayesGuard
```

**2. Crear un entorno virtual**

En Windows (PowerShell):

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

En Linux o macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**3. Instalar las dependencias**

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

**4. Ejecutar la aplicación**

```bash
python app.py
```

**5. Abrir en el navegador**

Accede a:

http://127.0.0.1:5000

## Base de datos

BayesGuard utiliza SQLite automáticamente cuando no encuentra una conexión MySQL disponible.

También permite configurar MySQL mediante las variables de entorno del archivo `.env.example`.

## Nota

Proyecto académico desarrollado para aplicar conceptos de estadística en el ámbito de la ciberseguridad.

Los datos utilizados son simulados. No realiza inspección de tráfico real ni sustituye herramientas profesionales de seguridad.
