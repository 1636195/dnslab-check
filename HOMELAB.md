# Monitor local para un homelab

## Preparar sin tocar el DNS

Usa Python 3.11+ en otro equipo POSIX siempre encendido con almacenamiento local privado. Si compartes el host del DNS, la caída del host también detiene el monitor y deja un hueco. No requiere sudo, DHCP, cambios en Pi-hole ni reglas de red. En Windows nativo usa la CLI puntual con una carpeta de ACL privada. Para el monitor usa un entorno Linux ya disponible y su sistema de archivos local.

Primero ejecuta desde la carpeta descomprimida, sin contactar con dispositivos reales.

```sh
python3 dnslab.py --version
python3 dnslab.py monitor --help
python3 -m unittest discover -s tests -v
python3 benchmark.py  # opcional, Linux
```

Crea fuera del repositorio un archivo nuevo ~/dns-profile.json de modo 0600. Ejemplo documental que debes adaptar antes de usarlo.

```json
{
  "targets": [
    {"ip": "192.0.2.53", "port": 53, "allow": "allowed.test", "block": "blocked.test"}
  ],
  "udp": 60, "tcp": 300, "days": 30, "budget": 3456, "timeout": 2, "jitter": 0
}
```

Elige una IPv4 unicast autorizada y dos dominios controlados con A conocida. Verifica de antemano que uno está permitido y el otro bloqueado para ese cliente. No uses rangos ni direcciones de difusión de tu subred. Solo se envían consultas DNS de tipo A. El resolver puede reenviarlas a sus upstreams. La aplicación no abre webs ni selecciona DNS externos. El monitor reconoce 0.0.0.0 y una IPv4 adicional opcional en el campo sinkhole de cada destino.

## Probar y observar

Solo tras confirmar el perfil y la autorización, ejecuta una ronda y revisa el resultado. Después inicia el bucle.

```sh
python3 dnslab.py monitor "$HOME/dns-profile.json" --check-config
python3 dnslab.py monitor "$HOME/dns-profile.json" --once
python3 dnslab.py monitor "$HOME/dns-profile.json"
```

Abre ~/.dnslab-monitor/index.html como archivo local. Actualización cada 60 s según el navegador. Comprueba siempre la hora UTC de la instantánea, que permanece estática cuando se detiene el proceso. Ctrl+C o SIGTERM termina tras el par en curso. En ejecución continua, 0 indica parada normal. En --once, 0 exige todas las pruebas nuevas correctas, 1 indica fallo DNS o de política y 2 indica incertidumbre, muestra omitida por cadencia o presupuesto, o error de uso. No se repiten consultas antes de tiempo. stdout resume la ronda y stderr recoge eventos. Los eventos se muestran en la consola y en el panel. No hay servidor ni alertas externas.

En el Query Log de Pi-hole compara hora, cliente, ambos nombres, estado y motivo de filtrado. Confirma la pertenencia a listas y grupos del cliente sin cambiar DHCP. NXDOMAIN puede indicar inexistencia. Compara los casos dudosos con la prueba puntual del README. El resultado solo describe ese cliente y esos nombres.

## Límites y lectura

- De 1 a 5 IPv4 distintas, un único sondeo simultáneo, puerto 1–65535. Una muestra allow y otra block por par. UDP 60–3600 s, TCP 300–7200 s, timeout 2–3 s por consulta, jitter añadido 0–3 s y presupuesto 4–3456 consultas por resolver en 24 h. Configuración entera. Un presupuesto bajo puede dejar protocolos sin muestras. Un monitor por carpeta. No dupliques instancias para el mismo perfil.
- Por defecto 2 × (1440 + 288) = 3456 consultas/día por resolver, unos 3,46 MB decimales si cada intercambio ocupa 1 kB. Es una estimación. No incluye retransmisiones de red. Las demoras, los límites y los fallos pueden reducir la frecuencia. No se recuperan rondas omitidas. Tras 3 pares fallidos se duplica el intervalo y desde el cuarto se cuadruplica. Un par correcto restablece la frecuencia.
- Cada transporte cuenta respuestas completas NOERROR o NXDOMAIN sobre consultas observadas. Se excluyen huecos. Cada gráfica tiene 72 intervalos. La línea representa la media de latencias de los pares con respuestas interpretables, con conexión TCP incluida. El gris indica ausencia de muestras. El rojo indica incidente, el ámbar avisos o fallos y el verde muestras correctas.
- UP requiere ambas respuestas válidas. DEGRADED indica fallo parcial, fallo pendiente de confirmación, recuperación pendiente o desacuerdo entre protocolos. Tras tres pares consecutivos con algún fallo se abre un incidente por protocolo. DOWN requiere incidente y cero respuestas válidas. Dos pares completos lo cierran. UNKNOWN indica ausencia o antigüedad superior al intervalo ajustado más 70 s. Los huecos prolongados cortan las rachas. Último éxito se refiere al último par DNS completo.
- El campo opcional block_mode de cada destino acepta auto (predeterminado), sinkhole, nxdomain y nodata. En auto, NXDOMAIN y NODATA en la prueba de bloqueo son ambiguos (WARN en CLI, INCONCLUSIVE en monitor). Un modo explícito exige la respuesta elegida. PASS solo indica coincidencia con lo esperado. El modo equivalente en CLI es --block-mode. Si el dominio permitido deja de resolver o responde con un sumidero, revisa posibles falsos positivos.
- Tres fallos de política consecutivos abren un incidente independiente por protocolo. Dos PASS consecutivos lo cierran. Un resultado ambiguo rompe la racha sin cerrar incidentes. La franja roja incluye ambos tipos de incidencia. Revisa Query Log, grupos y listas si el DNS responde pero el filtro falla.
- El aviso de actividad se basa en la fecha del HTML. Al parar normalmente se guarda una última vista detenida. Si el proceso desaparece, tras 150 segundos sin renovar se muestra la advertencia de caducidad. Requiere reloj correcto y el script local activo. Sin JavaScript figura actividad sin verificar. Una prueba puntual siempre es histórica.
- Antes de actualizar, detén la beta anterior y copia su carpeta privada completa. El primer arranque migra SQLite de v1 a v2 sin recalcular incidentes de filtrado antiguos. Para volver a beta 2 restaura la copia. Cambiar block_mode o sinkhole requiere un directorio de datos nuevo.
- Historial SQLite v2 con segundos UTC, alias por orden, huella del perfil y métricas. Sin nombres, IP literales, tráfico de clientes ni respuestas crudas. Cambiar u ordenar destinos requiere otra carpeta nueva mediante `--data "$HOME/.dnslab-otro"`. Los reinicios respetan la última muestra y el presupuesto guardado. Un corte antes de confirmar el par puede perderlo. Usa un reloj estable.
- Retención de 1–90 días, por defecto 30, limpieza al arrancar y cada hora con el proceso activo. La base reutiliza páginas y limita el archivo principal a 32768 páginas (128 MiB a 4096 bytes). Reserva espacio adicional para journal y HTML. Al agotarse el espacio se detiene. Para copia privada detén el proceso y copia la carpeta completa conservando permisos. No uses directorios compartidos ni sincronizados.

## Medición reproducible

En Linux con Python 3.12.16, una ejecución de benchmark.py hizo 720 pares UDP/TCP contra loopback y simuló una incidencia en los datos almacenados. Consumió 0,332 s de CPU del proceso con el simulador, RSS máxima 25164 KiB y SQLite pasó de 24576 a 102400 bytes (+77824). Reloj sintético, sin esperas entre pares y con 11 instantáneas. No extrapolar a consumo diario ni a otro equipo.

## Abrir el panel de tu propio DNS

DNSLab comprueba desde el cliente si se obtiene la respuesta esperada. Para investigar el motivo o gestionar las listas abre el panel del resolver. Si quieres un botón en la tarjeta, sustituye el objeto de destino del ejemplo por este, adaptando también la URL a tu instalación.

```json
{"ip":"192.0.2.53","port":53,"allow":"allowed.test","block":"blocked.test","admin_url":"http://192.0.2.53/admin/"}
```

Usa HTTPS con certificado válido si está disponible. HTTP no cifra la sesión. El enlace es opcional, solo admite la misma IPv4 del DNS, puerto web opcional y raíz o /admin con barra final opcional. No incluyas credenciales, tokens ni parámetros. Si el panel está en otro host o necesita nombre de dominio, usa un marcador en tu navegador. No hay detección automática ni comprobación de la URL. El navegador abre el panel solo al pulsar el botón. El equipo desde el que abres el HTML debe tener acceso al panel.

Al activar el enlace, el HTML privado contiene la dirección en el atributo href. No lo compartas. Puedes quitar admin_url y volver a ejecutar con --once sin perder el historial. No se guarda la URL en SQLite.


## Interpretar el panel 0.3

Añade un alias único opcional por destino (hasta 36 caracteres, letras, números, espacios, guion o guion bajo). El HTML mostrará ese texto. Puedes cambiarlo sin reiniciar el historial. No uses nombres sensibles. Con admin_url, un alias que contenga Pi-hole mostrará el enlace Abrir Pi-hole.

El parámetro opcional latency_ms, entero de 1 a 3000, marca avisos al superar ese valor en la media del par. La siguiente media dentro del límite cierra el aviso. El panel vuelve a calcular estos avisos con el umbral actual. No cambian el código de salida ni abren incidentes de disponibilidad.

En Resumen, los selectores UDP/TCP y de tiempo cambian las métricas y gráficas. Los estados de servicio y filtrado combinan los dos protocolos y corresponden a la última observación. En Historial puedes comparar ambos protocolos. Incidencias resume las aperturas y cierres recientes del historial retenido, independientemente de la ventana elegida. Los detalles explican qué comprobar. El modo oscuro sigue al sistema de inicio y puede cambiarse. Las preferencias se conservan en el fragmento de la URL local.

Activa JavaScript para navegar, cambiar de tema y actualizar automáticamente la vista en vivo. Sin JavaScript se muestran los datos estáticos de todos los periodos. La demo muestra mensajes en vez de abrir servidores.

## Comprobaciones antes de compartir

La fecha de generación describe el archivo y la última prueba describe el DNS. Una actualización reciente no garantiza que el proceso siga activo. Una disponibilidad del 100 % con 71 intervalos vacíos describe solo un intervalo observado. Consulta el recuento bajo la gráfica incluso cuando todo aparezca en verde.

El HTML de uso diario es privado. Puede incluir alias, URL de administración y horarios. Para enseñar el producto utiliza demo.py. No incluyas inventarios, claves, capturas del laboratorio ni configuraciones reales en incidencias públicas.

Revisa con teclado, ampliación y pantalla estrecha ambos temas, el foco al cambiar de sección y la lectura de estados sin depender del color. Referencias de diseño accesible [uso del color](https://www.w3.org/WAI/WCAG22/Understanding/use-of-color.html) y [tamaño de objetivos](https://www.w3.org/WAI/WCAG22/Understanding/target-size-minimum.html). Son criterios de revisión, sin certificación.


## Diagnóstico sin compartir datos privados

No escribas contraseñas, tokens ni claves en el perfil. El programa rechaza campos desconocidos, campos repetidos y algunos prefijos habituales de credenciales. Estos filtros no distinguen todos los secretos posibles. El monitor usa la IP indicada y puede reenviar los nombres a través del DNS.

La salida predeterminada de la CLI puntual conserva el resultado y la clase de error. Con --redact solo verás el resumen. Ambos modos eliminan identificadores de los archivos exportados. Para comprobar un problema en privado usa --private-details. El panel del monitor sigue siendo privado independientemente del modo de la CLI. No compartas el perfil, la carpeta de datos ni capturas de la terminal.
