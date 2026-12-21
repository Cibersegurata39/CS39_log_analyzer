import re					#Buscar patrones mediante expresiones regulares
import argparse					#Recibir argumentos desde la terminal
from collections import defaultdict, Counter	#defaultdict: crear agrupaciones automáticamente
                                            	#counter: contabilizar eventos y detecciones
from datetime import datetime			
from pathlib import Path
import json

print("")
print("   _____    _____           _____ ")
print("  / ____|  / ____|  ______ /  __ |")
print(" | |      | (___   |___  / \ \_| |")
print(" | |       \ __ \    |_  \  \__  |")
print(" | |____   ____) |  ___) |     | |")
print("  \_____| |_____/  |_____/     |_|")
print("")

# Patrones sospechosos
PATTERNS = {
    "Fuerza bruta": [
        r'401',
        r'403'
    ],
    "SQL Injection": [
        r"(?i)(union\s+select|or\s+1=1|select\s+.*from|drop\s+table)"
    ],
    "XSS": [
        r"(?i)(<script|javascript:|onerror\s*=|onload\s*=)"
    ],
    "Path Traversal": [
        r"(\.\./|%2e%2e%2f|%252e%252e)"
    ],
    "Acceso a rutas sensibles": [
        r"(?i)(/\.env|/etc/passwd|/wp-config\.php|/\.git)"
    ],
    "Escaneo de directorios": [
        r"(?i)(/admin|/phpmyadmin|/wp-login|/backup|/config)"
    ]
}

#Interpretar cada linea del log y extraer información
LOG_REGEX = re.compile(
    r'(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<date>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<url>\S+) [^"]*" '
    r'(?P<status>\d{3})'
)

#Función que identifica si existe alguno de los patrones sospechosos anteriormente definidos en la linea de log analizada
def detect_patterns(line):
    detected = []

    for category, patterns in PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, line):
                detected.append(category)
                break

    return detected

#Función donde se procesa el archivo completo
def analyze_logs(file_path):
    results = defaultdict(lambda: defaultdict(list))
    stats = Counter()
    total_lines = 0
    ignored_lines = 0
    
    #Lectura del archivo
    with open(file_path, "r", encoding="utf-8", errors="replace") as file:

        #Lectura línea por línea
        for line in file:
            total_lines += 1
            match = LOG_REGEX.search(line)

            if not match:
                ignored_lines += 1
                continue

            #Extraemos la información
            ip = match.group("ip")
            date_raw = match.group("date")
            status = match.group("status")
            url = match.group("url")

            try:
                #Conversión de fechas
                date = datetime.strptime(
                    date_raw.split()[0],
                    "%d/%b/%Y:%H:%M:%S"
                ).strftime("%Y-%m-%d")

            except ValueError:
                ignored_lines += 1
                continue

            #Detección de patrones llamando a la función detect_patterns
            findings = detect_patterns(line)

            #Se almacena el evento construyendo un diccionario
            if findings:
                event = {
                    "url": url,
                    "status": status,
                    "detections": findings,
                    "raw_log": line.strip()
                }

                #Se guarda dentro de la IP y la fecha correspondiente
                results[ip][date].append(event)

                #Se incrementa el contador de detecciones
                for finding in findings:
                    stats[finding] += 1

    #Detección de fuerza bruta de errores de autorización (401/403) por IP y fecha
    for ip, dates in results.items():
        for date, events in dates.items():
            auth_errors = sum( #Contamos un evento por cada coincidencia
                1 for event in events
                if event["status"] in ("401", "403")
            )

            #Comprobar si hay más de 5 errores de autorización
            if auth_errors >= 5:
                events.append({
                    "url": "-",
                    "status": "-",
                    "detections": ["Posible fuerza bruta"],
                    "raw_log": (
                        f"{auth_errors} respuestas 401/403 "
                        f"desde {ip} durante {date}"
                    )
                })

                stats["Posible fuerza bruta"] += 1

    return results, stats, total_lines, ignored_lines

#Muestra de estadísticas
def generate_report(results, stats, total, ignored):
    print("\n" + "=" * 65)
    print("          INFORME DE ANALISIS DE LOGS")
    print("=" * 65)
    print(f"\nTotal de líneas: {total}")
    print(f"Líneas ignoradas: {ignored}")
    print(f"Categorías detectadas: {sum(stats.values())}")
    print("\n--- RESUMEN DE DETECCIONES ---")

    #ordenando las categorías por número de apariciones
    for category, count in stats.most_common():
        print(f"{category}: {count}")

    print("\n--- RESULTADOS POR IP Y FECHA ---")

    #Se muestran los eventos ordenados por IP y fecha
    for ip, dates in sorted(results.items()):
        print(f"\n[IP] {ip}")

        for date, events in sorted(dates.items()):
            print(f"  Fecha: {date}")

            for event in events:
                print(
                    f"    [{event['status']}] "
                    f"{event['detections']} "
                    f"URL: {event['url']}"
                )

    # Exportar resultados a un archivo JSON
    report = {
        "total_lines": total,
        "ignored_lines": ignored,
        "statistics": dict(stats),
        "results": results
    }

    with open("informe_logs.json", "w", encoding="utf-8") as output:
        json.dump(report, output, indent=4, ensure_ascii=False)

    print("\n[+] Informe exportado: informe_logs.json")

#Punto de entrada del programa
def main():
    #Gestión de los argumentos de terminal
    parser = argparse.ArgumentParser(
        description="Analizador de logs de seguridad"
    )

    #Es necesario proporcionar un archivo
    parser.add_argument(
        "-f", "--file",
        required=True,
        help="Archivo de logs que se desea analizar"
    )

    args = parser.parse_args()

    #Se comprueba que el archivo exista
    if not Path(args.file).is_file():
        print("[-] El archivo indicado no existe.")
        return

    #Ejecución del análisis
    results, stats, total, ignored = analyze_logs(args.file)
    generate_report(results, stats, total, ignored)

#Se ejecuta la función main al iniciar el archivo Python y no cuando se importa desde otro script
if __name__ == "__main__":
    main()
