# Manual de CertDiscovery

Descubrimiento de certificados · Seguridad de Plataformas, Banco Base · versión 3.0 (carpeta 0.4)

Última revisión: 14 de diciembre de 2026 · Responsable: Sergio Luna

## 1. Qué es y para qué sirve

CertDiscovery busca certificados digitales en la red y en los equipos del banco, los junta en un solo inventario y marca los que tienen algún problema: vencidos, por vencer, mal configurados o con criptografía débil. Es el reemplazo interno del módulo de descubrimiento de Venafi.

El programa no modifica nada en los servidores. Solo se conecta, lee el certificado que el servicio presenta (o el que está guardado en disco o en el almacén de Windows) y lo registra.

Corre en Windows. Se puede usar con su interfaz gráfica o en segundo plano desde el Programador de tareas.

## 2. Instalación

Hay dos formas de usarlo.

**Con el ejecutable (la recomendada).** En el equipo donde se compila, dé doble clic a `compilar.bat`. Al terminar aparece la carpeta `dist\CertDiscovery`. Copie esa carpeta completa al equipo donde se va a usar y abra `CertDiscovery.exe`. No hace falta tener Python instalado.

**Desde el código.** Dé doble clic a `INICIAR.bat`. La primera vez ejecuta `install.ps1`, que:

1. Busca Python 3.10 o superior con Tkinter. Si no lo encuentra, intenta instalar Python 3.12 con winget.
2. Crea el entorno `venv` junto al código e instala `cryptography`, que es la única dependencia.
3. Si el proxy del banco inspecciona TLS, exporta las raíces de confianza de Windows y vuelve a intentar la instalación con ellas, sin apagar la verificación.
4. Crea accesos directos en el Escritorio y en el menú Inicio.

Las siguientes veces `INICIAR.bat` solo abre la aplicación.

No se necesitan permisos de administrador. El almacén de Windows se lee en modo solo lectura.

## 3. La pantalla principal

A la izquierda está la barra lateral con cuatro secciones:

| Sección | Para qué |
| --- | --- |
| Descubrir | Elegir las fuentes, capturar qué se va a escanear y lanzar el escaneo |
| Inventario | Ver todos los certificados conocidos con su vigencia, ubicación y responsable |
| Hallazgos | Ver los problemas agrupados por tipo, con su explicación y cómo corregirlos |
| Escaneos | Administrar los escaneos guardados, su historial y su programación |

En el encabezado hay tres elementos que se usan todo el tiempo:

- **Chip ESCANEO.** Muestra qué escaneo está abierto. Al darle clic aparece un menú para cambiar de escaneo, crear uno nuevo, empezar uno sin guardar, guardar cambios o cerrar el actual.
- **Indicador Programación.** Dice si el escaneo abierto está programado en Windows. Un clic abre el diálogo para programarlo.
- **Botón Escanear.** Se habilita cuando la configuración está completa. Mientras corre un escaneo cambia a «Detener» y muestra el porcentaje de avance.

Abajo está la consola (registro de actividad), que se muestra u oculta con F12. Ahí queda todo lo que hace el programa, incluidos avisos y errores.

## 4. Configurar un escaneo (sección Descubrir)

### 4.1 Fuentes

Arriba aparecen cuatro mosaicos, uno por fuente. Cada uno tiene un interruptor para encenderlo o apagarlo. Si apaga una fuente, lo que capturó en ella se conserva, solo que no se usa.

| Fuente | Qué revisa | Qué encuentra |
| --- | --- | --- |
| Red activa | IPs, rangos, segmentos CIDR y hostnames | El certificado que presenta cada servicio por TLS directo o por STARTTLS (SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL y MySQL) |
| Transparencia (crt.sh) | Un dominio, por ejemplo bancobase.com | Subdominios que tienen certificado público emitido, incluidos los que nadie tiene registrados |
| Archivos | Una o varias carpetas locales o rutas UNC | Archivos .pem, .crt, .cer, .der, .p7b, .p12, .pfx y keystores Java (.jks, .jceks, .keystore) |
| Almacén de Windows | El equipo donde corre el programa | Certificados de LocalMachine (MY, WebHosting, Remote Desktop, CA, Root) y CurrentUser (MY). Indica cuáles tienen llave privada |

### 4.2 Red activa

| Campo | Cómo llenarlo |
| --- | --- |
| Objetivos | Separados por coma. Acepta CIDR (10.0.0.0/24), rangos (10.0.0.1-10.0.0.50 o 10.0.0.1-50), IPs sueltas y hostnames. El tope por rango es de alrededor de un millón de direcciones |
| Puertos | Separados por coma o en rango (8000-8010). El perfil completo de datacenter es 443, 8443, 9443, 25, 587, 465, 143, 993, 110, 995, 21, 389, 636, 5432, 3306 |
| STARTTLS | «auto» decide el protocolo según el puerto. «off» solo intenta TLS directo. También se puede forzar uno en particular |
| Concurrencia y timeout | Cuántas conexiones a la vez (1 a 2000) y cuántos segundos esperar cada una (0.5 a 60). Los valores de fábrica son 200 y 3 |
| Excluir | IPs, segmentos, host:puerto o un puerto suelto que no se deben tocar |
| SNI adicionales | Nombres de sitio que se prueban en cada IP. Sirve para servidores que publican varios sitios en la misma dirección |

Opciones de la red activa:

- **Pre-filtrar puertos abiertos.** Antes del handshake hace un barrido TCP rápido y solo intenta TLS donde algo responde. Déjelo encendido en segmentos grandes; sin él, cada IP apagada cuesta el timeout completo.
- **Validar cadena.** Hace un segundo handshake y revisa que la cadena del certificado sea de confianza para Windows, incluidas las raíces corporativas que se reparten por GPO.
- **Resolver nombre inverso (PTR).** Agrega al inventario el nombre DNS de cada IP.
- **Comprobar revocación (OCSP).** Pregunta a la CA si el certificado fue revocado. Solo aplica a lo que se captura por red.

### 4.3 Transparencia de certificados

Escriba el dominio sin protocolo ni comodín. Si escribe `https://BancoBase.com/` o `*.bancobase.com`, el programa lo limpia solo. El interruptor «Escanear activamente los hosts encontrados» agrega los subdominios que devuelve crt.sh a la lista de objetivos de red. Si lo apaga, solo los lista en la consola.

crt.sh es un servicio público y a veces no responde. El programa lo intenta tres veces; si no lo logra, sigue con las demás fuentes y deja el aviso en la consola.

### 4.4 Archivos en reposo

Indique una o varias carpetas separadas por punto y coma. Se recorren todas las subcarpetas, excepto papelera, `winsxs`, `node_modules` y `.git`. Se ignoran archivos de más de 8 MB.

Los keystores Java se leen sin contraseña, porque los certificados van en claro dentro del archivo. Los PKCS#12 (.p12 y .pfx) sí la necesitan; el programa prueba las contraseñas comunes de fábrica (vacía, changeit, changeme, password, secret). Los que tienen otra contraseña se omiten y se cuentan en la consola.

### 4.5 Inventario vivo y baseline

Con «Usar inventario vivo» encendido, cada escaneo se compara contra todo lo que ya se conocía y luego se suma al inventario. Así el programa puede decir qué certificados son nuevos, cuáles se renovaron y cuáles desaparecieron.

Si quiere comparar contra una foto anterior específica, indique un JSON exportado en «Baseline manual».

### 4.6 Preparación

El recuadro «Preparación», a la derecha, revisa la configuración mientras la escribe. Si falta algo o hay un error (un CIDR mal escrito, un puerto fuera de rango, una carpeta que no existe), lo dice ahí con un enlace para corregirlo. También estima cuánto tardaría el escaneo en el peor caso. El botón Escanear se habilita cuando no hay errores.

## 5. Ejecutar un escaneo

1. Revise que Preparación no marque errores.
2. Dé clic en **Escanear** o presione F5.
3. Cada mosaico de fuente muestra su estado: en curso, terminado, falló u omitido. La consola va registrando el avance.
4. Para detenerlo, dé clic en **Detener** o presione Esc. Lo que ya se capturó se conserva, pero no se calcula la comparación contra el inventario, para no reportar certificados eliminados que en realidad no se alcanzaron a revisar.

Al terminar, «Último resultado» muestra cuántos certificados se encontraron y cuántos tienen hallazgos críticos, altos, medios y bajos. Si el inventario vivo está encendido, también aparecen los nuevos, renovados y eliminados.

Sobre la comparación: un certificado cuenta como **renovado** cuando aparece uno nuevo con el mismo nombre y el mismo emisor que otro que ya no está. Un certificado cuenta como **eliminado** solo si estaba en una ubicación que este escaneo sí revisó. Escanear un segmento no marca como eliminados los certificados de otro datacenter.

## 6. Escaneos guardados y programación

### 6.1 Guardar

Con la configuración lista, presione Ctrl+S o use el menú del chip ESCANEO. Pide nombre (obligatorio), descripción y responsable o equipo. Si ya hay otro escaneo con el mismo nombre, el nuevo se guarda aparte; no lo sobrescribe.

### 6.2 Sección Escaneos

Arriba hay mosaicos que también sirven de filtro: todos los guardados, riesgo crítico, riesgo alto, programados y sin correr en 7 días. Al seleccionar uno se ve:

- El resultado de su última corrida, por severidad, con fecha, duración y si fue manual o programada.
- La comparación contra el inventario (nuevos, renovados, eliminados).
- La tendencia de las últimas corridas. Se guarda el historial de hasta 60 corridas.

Botones del detalle:

| Botón | Qué hace |
| --- | --- |
| Escanear / Cargar y escanear | Abre el escaneo en Descubrir y lo ejecuta |
| Editar | Abre el editor con todas sus opciones |
| Duplicar | Crea una copia para usarla de base |
| Eliminar | Borra el escaneo y su bitácora. Pide confirmación |

Doble clic o Enter sobre un escaneo lo abre en Descubrir. La tecla Supr lo elimina (con confirmación).

### 6.3 Programar

En el editor, en «Inventario y programación», encienda «Repetir cada» e indique los minutos, o use los atajos: cada hora, cada 6 h, diario o semanal. También se programa desde el indicador Programación del encabezado.

El programa crea una tarea en el Programador de tareas de Windows con el nombre `\BancoBase\CertDiscovery\<id del escaneo>`. La primera corrida es dos minutos después de crearla. Detalles de la tarea:

- Primero intenta que corra aunque la sesión esté cerrada, sin guardar contraseña. Si la política del equipo no lo permite, la crea para que corra solo con la sesión iniciada (una sesión de escritorio remoto desconectada cuenta como iniciada).
- Corre con privilegios normales, no como administrador.
- Si la corrida anterior sigue en curso, la nueva no arranca.
- Tiene un límite de 12 horas por corrida.
- Si el mismo escaneo ya se está ejecutando desde la interfaz, la tarea se salta esa vuelta y lo anota en la bitácora.

«Ejecutarlo al abrir la aplicación» lanza el escaneo cada vez que se abre el programa.

Una corrida programada hace exactamente lo mismo que dar clic en Escanear: usa el mismo código, actualiza el inventario y guarda el resultado en el historial del escaneo.

## 7. Inventario

Muestra todos los certificados conocidos. Cada certificado aparece una sola vez aunque esté instalado en varios lugares; se identifica por su huella SHA-256 y en «Visto en» se listan todas sus ubicaciones.

Herramientas de la sección:

- **Mosaicos.** Todos, con hallazgo crítico, con hallazgo alto, vencen en 30 días o menos, vencidos. Un clic filtra.
- **Buscador (Ctrl+F).** Busca por nombre, emisor, host, hallazgo o huella.
- **Filtro de fuente.** Red, STARTTLS, archivos, almacén de Windows.
- **Solo el alcance del escaneo activo.** Muestra únicamente lo que cubre el escaneo abierto.
- **Solo la última corrida.** Oculta lo que no apareció en la corrida más reciente.

Al seleccionar un certificado, el panel derecho muestra su vigencia, llave, algoritmo de firma, emisor, SAN, huella (un clic la copia), ubicaciones y cada hallazgo con su corrección. Ahí mismo se captura el **responsable** (equipo o persona) y una **nota**. Se guardan al presionar Enter.

El clic derecho sobre un certificado permite copiar el nombre, la huella o las ubicaciones; abrir en el Explorador el archivo donde se encontró; o abrir la consola de certificados del equipo (certlm.msc) si vino del almacén de Windows.

Los días para vencer se recalculan cada vez que se abre el inventario. Un certificado registrado hace tres meses no sigue diciendo «faltan 40 días».

## 8. Hallazgos

Agrupa los certificados por tipo de problema, de lo más grave a lo menos grave. Cada certificado cuenta una vez en los mosaicos, según su peor hallazgo. Al seleccionar un grupo se ve qué significa y qué hacer; doble clic en un certificado lo abre en Inventario.

| Severidad | Hallazgo | Qué significa | Qué hacer |
| --- | --- | --- | --- |
| Crítico | EXPIRED | Ya venció | Renovar e instalar de inmediato |
| Crítico | REVOKED | La CA lo revocó (OCSP) | Reemplazarlo |
| Crítico | WEAK\_SIGNATURE | Firmado con SHA-1 o MD5 | Reemitir con SHA-256 o superior |
| Crítico | CA\_AS\_LEAF | Un certificado de CA está atendiendo tráfico | Emitir un certificado de servidor |
| Crítico | NAME\_MISMATCH | No cubre el nombre con el que se sirve | Agregar el nombre a los SAN o corregir el sitio |
| Alto | EXPIRING\_SOON | Vence en 30 días o menos | Iniciar la renovación |
| Alto | WEAK\_KEY | RSA menor a 2048 o curva menor a 256 | Llave nueva y reemitir |
| Alto | NOT\_YET\_VALID | Su fecha de inicio es futura | Revisar el reloj o el certificado instalado |
| Alto | KEY\_REUSE | La misma llave está en varios certificados | Una llave nueva por certificado |
| Alto | DEPRECATED\_TLS | El servidor negoció TLS 1.0, 1.1 o SSL | Deshabilitar esas versiones |
| Alto | NO\_SAN | No tiene SubjectAltName | Reemitir con SAN |
| Alto | SELF\_SIGNED | Autofirmado sirviendo como servidor | Reemplazar por uno de la CA corporativa o pública |
| Medio | WILDCARD | Es comodín | Confirmar que de verdad se necesita |
| Medio | OVERLONG\_VALIDITY | Su vigencia excede el tope del CA/B Forum para su fecha de emisión | Reemitir dentro del tope |
| Medio | INTERNAL\_CA | Lo emitió una CA no pública | Informativo: confirmar que solo lo usan clientes internos |
| Medio | INCOMPLETE\_CHAIN | El servidor no envía los intermedios | Configurar la cadena completa |
| Medio | UNTRUSTED\_CHAIN | La cadena no valida contra Windows | Instalar la cadena correcta o la raíz por GPO |
| Bajo | NO\_REVOCATION\_INFO | No trae URL de OCSP ni de CRL | Informativo |
| Bajo | EXPIRING\_WINDOW | Vence en 90 días o menos | Planear la renovación |

Las reglas de certificado de servidor (SAN, autofirmado, comodín, vigencia, cadena) no se aplican a raíces e intermedios guardados en archivos o en el almacén de Windows, para que no tapen los hallazgos reales. Sí se aplican si una CA aparece sirviendo tráfico en la red.

## 9. Exportar

En Inventario hay tres botones: **JSON**, **CSV** y **Reporte HTML**. Exportan exactamente lo que se ve con los filtros activos. El HTML trae indicadores arriba (certificados únicos, críticos, altos, por vencer, vencidos), la comparación contra el inventario y la tabla ordenada por severidad; se abre solo al terminar.

El CSV se abre directo en Excel con acentos correctos. Las celdas que empiezan con `=`, `+`, `-` o `@` se escapan para que un certificado con un nombre malicioso no ejecute fórmulas al abrir el archivo.

## 10. Línea de comandos

Con el ejecutable:

```
CertDiscovery.exe --list
CertDiscovery.exe --run-saved <id>
CertDiscovery.exe --schedule <id> <minutos>
CertDiscovery.exe --unschedule <id>
```

`--list` muestra los escaneos guardados con su última corrida. `--run-saved` ejecuta uno sin abrir la interfaz (es lo que usa la tarea programada). `--schedule` y `--unschedule` crean o quitan la tarea.

Para pruebas rápidas sin guardar nada, el motor también corre solo:

```
python cert_discovery.py 10.0.0.0/24 --ports 443,8443 --html reporte.html
```

Acepta además `--starttls`, `--check-trust`, `--resolve-ptr`, `--check-revocation`, `--prefilter`, `--exclude`, `--sni`, `--ct <dominio>`, `--scan-files <carpetas>`, `--scan-windows`, `--out` (JSON) y `--csv`.

## 11. Dónde se guardan los datos

Todo queda en `%LOCALAPPDATA%\BancoBase\CertDiscovery\`:

| Archivo o carpeta | Contenido |
| --- | --- |
| inventory.json | El inventario vivo, con responsables y notas |
| scan\_profiles\\ | Un JSON por escaneo guardado, su bitácora (.log) y el índice |
| reportes\\ | Reportes generados |
| gui\_state.json | Preferencias de la interfaz |

Se puede cambiar la ubicación con la variable de entorno `BBCERTS_HOME`. La carpeta se abre desde Ayuda, «Abrir carpeta de datos».

El inventario se escribe con candado entre procesos, así que la interfaz y una tarea programada pueden trabajar al mismo tiempo sin pisarse. Si `inventory.json` llegara a dañarse, antes de reescribirlo se guarda una copia con el sufijo `.corrupt-<fecha>`.

## 12. Problemas comunes

| Síntoma | Causa probable | Qué hacer |
| --- | --- | --- |
| El botón Escanear está gris | Falta una fuente o hay un error de captura | Leer Preparación y usar su enlace |
| El escaneo de un /16 tarda horas | Pre-filtro apagado | Encender «Pre-filtrar puertos abiertos» |
| Muchos UNTRUSTED\_CHAIN | La raíz corporativa no está en este equipo | Instalarla por GPO o revisar el intermedio en el servidor |
| La fuente Transparencia falla | crt.sh saturado o sin salida a internet | Reintentar más tarde; el resto del escaneo sigue |
| Faltan .pfx en el inventario | Tienen contraseña no estándar | Revisar el aviso en la consola |
| `--list` no muestra nada | Se lanzó fuera de una consola | Ejecutarlo desde cmd o PowerShell |
| La tarea programada no corre con la sesión cerrada | La política del equipo no permite tareas sin sesión | Dejar la sesión iniciada o pedir la excepción |

Para soporte, escriba a slunam@bancobase.com e incluya el contenido de la consola (botón Copiar).

## 13. Atajos de teclado

| Tecla | Acción |
| --- | --- |
| F5 | Escanear o detener |
| Esc | Detener el escaneo o cerrar el diálogo |
| Ctrl+1 a Ctrl+4 | Ir a Descubrir, Inventario, Hallazgos o Escaneos |
| Ctrl+F | Buscar en el inventario |
| Ctrl+S | Guardar cambios del escaneo |
| F12 | Mostrar u ocultar la consola |
