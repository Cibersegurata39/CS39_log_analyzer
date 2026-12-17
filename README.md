# CD39_log_analyzer – Analizador de logs de seguridad con Python

## Introducción

En este proyecto he desarrollado una herramienta en Python para analizar archivos de logs e identificar patrones que podrían estar relacionados con actividades sospechosas o intentos de ataque contra aplicaciones web.

Los archivos de logs contienen información muy valiosa para la seguridad: direcciones IP, fechas, peticiones HTTP, códigos de respuesta y rutas solicitadas. Sin embargo, cuando el volumen de registros aumenta, revisar esta información manualmente puede convertirse en una tarea lenta y poco eficiente.

**La motivación del proyecto es automatizar este proceso**, facilitando la identificación de comportamientos sospechosos y organizando los resultados para simplificar su posterior análisis.

La herramienta está orientada al análisis de logs de servidores web con formato Apache/Nginx Combined.

## 🎯 Objetivos del proyecto

- Automatizar la lectura y el análisis de archivos de logs.
- Identificar patrones asociados a posibles ataques web.
- Agrupar los eventos detectados por dirección IP y fecha.
- Generar estadísticas sobre las detecciones realizadas.
- Exportar los resultados a un archivo JSON para facilitar su tratamiento posterior.

## 🛠️ Tecnologías y herramientas

- **Python 3:** desarrollo de la herramienta.
- **Regular Expressions (Regex):** identificación de patrones sospechosos.
- **Collections:** organización y contabilización de eventos.
- **Datetime:** procesamiento y normalización de fechas.
- **Argparse:** gestión de argumentos desde la terminal.
- **JSON:** exportación de los resultados.

## ⚙️ Funcionamiento del programa

El funcionamiento se divide en varias fases:

### 1. Definición de patrones sospechosos

Se establece un diccionario denominado `PATTERNS` que contiene las expresiones regulares utilizadas para identificar diferentes comportamientos potencialmente maliciosos.

Las categorías contempladas son:

- Fuerza bruta: respuestas HTTP 401 y 403.
- SQL Injection: cadenas como `UNION SELECT`, `OR 1=1` o `DROP TABLE`.
- Cross-Site Scripting (XSS): referencias a etiquetas `<script>`, `javascript:` o atributos como `onerror`.
- Path Traversal: secuencias como `../` y sus variantes codificadas.
- Acceso a rutas sensibles: solicitudes a recursos como `/.env`, `/etc/passwd` o `/.git`.
- Escaneo de directorios: accesos a rutas como `/admin`, `/phpmyadmin` o `/backup`.

### 2. Interpretación de los registros

Mediante una expresión regular (`LOG_REGEX`) se interpretan las líneas del archivo y se extraen los principales campos:

- Dirección IP de origen.
- Fecha y hora de la petición.
- Método HTTP.
- URL solicitada.
- Código de respuesta HTTP.

Esto permite transformar cada línea de texto en información estructurada que posteriormente puede analizarse.

### 3. Detección de patrones

La función `detect_patterns()` recorre las categorías definidas y utiliza `re.search()` para comprobar si alguno de los patrones aparece en cada registro.

Cuando encuentra una coincidencia, incorpora la categoría correspondiente a una lista de detecciones.

De esta forma, una misma petición puede quedar asociada a diferentes categorías sospechosas.

### 4. Análisis y agrupación de eventos

La función principal `analyze_logs()` procesa el archivo línea por línea.

Para organizar la información utiliza:

- `defaultdict`: permite crear automáticamente estructuras de agrupación.
- `Counter`: contabiliza las detecciones realizadas.

Los resultados se organizan mediante una estructura jerárquica:

**Dirección IP → Fecha → Eventos detectados**

Cada evento almacena la URL solicitada, el código HTTP, las categorías identificadas y la línea original del log.

También se realiza una comprobación de respuestas HTTP 401 y 403 para identificar posibles patrones de fuerza bruta.

### 5. Generación de estadísticas e informes

La función `generate_report()` presenta los resultados en la terminal, incluyendo:

- Total de líneas analizadas.
- Líneas que no han podido interpretarse.
- Número de detecciones por categoría.
- Eventos sospechosos agrupados por IP y fecha.

Además, exporta toda la información a `informe_logs.json`, permitiendo reutilizar los resultados en otros scripts o herramientas de visualización.

### 6. Ejecución desde terminal

Se utiliza `argparse` para permitir que el usuario indique el archivo que desea analizar mediante un argumento.

También se comprueba que el archivo exista antes de iniciar el procesamiento.

## ▶️ Ejecución

**1. Clonar el repositorio:**

```bash
git clone <URL_DEL_REPOSITORIO>
cd <NOMBRE_DEL_REPOSITORIO>
```

**2. Ejecutar el analizador:**

```bash
python log_analyzer.py -f access.log
```

**3. Consultar los resultados:**

El programa mostrará las estadísticas y los eventos detectados en la terminal. También generará automáticamente:

```text
informe_logs.json
```

## 📊 Ejemplo de detecciones

El analizador puede identificar solicitudes como:

| Petición | Posible actividad |
|---|---|
| `/admin` | Escaneo de directorios |
| `UNION SELECT` | SQL Injection |
| `<script>` | XSS |
| `../../etc/passwd` | Path Traversal |
| `/.env` | Acceso a recursos sensibles |
| Múltiples respuestas 401/403 | Posible actividad de fuerza bruta |

## 🚀 Posibles mejoras

Este proyecto constituye una primera versión funcional sobre la que se pueden incorporar nuevas capacidades:

- Sistema de puntuación de riesgo por dirección IP.
- Análisis temporal para identificar ráfagas de peticiones.
- Detección de patrones de automatización y escaneo.
- Listas de exclusión (*whitelist*) para direcciones IP de confianza.
- Exportación adicional a CSV.
- Dashboard visual para representar las estadísticas.
- Incorporación de nuevos patrones de detección.

## 📚 Conclusión

Con este proyecto he trabajado en la automatización del análisis de registros desde una perspectiva de ciberseguridad, combinando procesamiento de texto, expresiones regulares, estructuras de datos y generación de informes.

El objetivo no es únicamente localizar cadenas sospechosas, sino transformar grandes cantidades de registros en información estructurada que facilite la identificación y posterior investigación de posibles incidentes de seguridad.

**Un proyecto práctico para seguir desarrollando conocimientos de Python, análisis de logs y detección de amenazas.**
