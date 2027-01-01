# DNSLab Monitor v0.3.0-beta.3

Esta beta añade a DNSLab Check la monitorización de uno a cinco resolvers IPv4 desde un cliente. Distingue disponibilidad y filtrado, conserva métricas en SQLite y genera un panel HTML local con ventanas de 24 horas, 7 y 30 días. El enlace al panel de administración del resolver es opcional.

## Antes de usar

Se requiere Python 3.11 o posterior. El monitor requiere POSIX. Ejecuta las pruebas con DNS simulado desde la raíz del proyecto.

```sh
python3 dnslab.py --version
python3 -m unittest discover -s tests -v
python3 dnslab.py monitor --help
```

Copia el [perfil de ejemplo](examples/profile.json.example) a un archivo privado fuera del repositorio. Usa únicamente destinos autorizados. Sigue la [guía del homelab](HOMELAB.md) para configurarlo y consultar el panel.

## Cambios de privacidad

La CLI oculta los identificadores de forma predeterminada. Quien procese informes detallados deberá activar --private-details de forma explícita. --redact conserva el resumen mínimo. El historial de la terminal puede guardar argumentos. El monitor no admite claves duplicadas en JSON y los enlaces de administración se limitan a la raíz o /admin en la IP configurada. Los perfiles con otras rutas deben retirar el enlace o usar un marcador externo.

Se mantiene el esquema SQLite v2. La comprobación de secretos de GitHub Actions se suma a la revisión local. No requiere tokens propios. Se debe validar en el repositorio tras la publicación.

## Panel interactivo

Resumen, incidencias e historial en un único archivo. Cambia el periodo, protocolo o tema y abre el diagnóstico de cada resolver. Los campos alias y latency_ms son opcionales. Se conserva SQLite v2. Genera una demo sin acceso a red con `python3 demo.py demo.html`. La interfaz está en español.

## Compatibilidad con versiones anteriores

- Las incidencias de filtrado y de disponibilidad se registran por separado.
- Las respuestas NXDOMAIN de bloqueo ya no dan éxito por defecto en la CLI.
- El monitor requiere un perfil privado del usuario (0600 o 0400). Valídalo con --check-config.
- --once devuelve 0, 1 o 2 según el diagnóstico. Respeta las próximas rondas programadas.
- Copia los datos con el proceso detenido antes de la migración automática a SQLite v2.
- El HTML distingue parada normal, prueba puntual y datos caducados. El indicador de actividad depende de la hora del equipo.

Validación local con resolvers simulados. Pendientes las pruebas con Pi-hole real, navegadores y funcionamiento prolongado. No compartas instantáneas que contengan el enlace de administración.
