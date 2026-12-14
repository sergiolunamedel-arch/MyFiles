# CertDiscovery: resumen ejecutivo

Seguridad de Plataformas, Banco Base · 14 de diciembre de 2026 · Sergio Luna

## Qué es

CertDiscovery es una herramienta interna que encuentra los certificados digitales del banco, los concentra en un inventario único y señala los que representan un riesgo. Sustituye la función de descubrimiento de Venafi sin costo de licencia y sin dependencias externas más allá de una librería de criptografía.

Solo lee. No cambia configuraciones ni instala nada en los servidores que revisa.

## Qué hace cada acción

| Acción | Qué hace | Qué se obtiene |
| --- | --- | --- |
| Escanear la red | Se conecta a cada IP y puerto indicados y lee el certificado que presenta el servicio, incluidos correo, LDAP y bases de datos | Certificados en uso real, con versión de TLS y cadena |
| Consultar Transparencia (crt.sh) | Busca en los registros públicos todos los certificados emitidos para el dominio del banco | Subdominios expuestos que no están en ningún registro interno |
| Revisar archivos | Recorre carpetas locales o compartidas buscando archivos de certificado y keystores Java | Certificados guardados en disco, aunque no estén en uso |
| Leer el almacén de Windows | Lee los almacenes de certificados del equipo donde corre | Certificados instalados en Windows y si tienen llave privada |
| Validar cadena | Revisa que el certificado sea de confianza para Windows | Detección de cadenas rotas o raíces faltantes |
| Comprobar revocación | Pregunta a la autoridad certificadora si el certificado sigue vigente | Detección de certificados revocados |
| Evaluar higiene | Aplica 19 reglas a cada certificado y les asigna severidad | Lista priorizada: crítico, alto, medio, bajo |
| Comparar contra el inventario | Contrasta el escaneo con lo que ya se conocía | Certificados nuevos, renovados y eliminados |
| Asignar responsable | Permite registrar el equipo o persona dueña de cada certificado y una nota | Quién debe actuar en cada caso |
| Guardar y programar | Guarda la configuración del escaneo y crea una tarea en Windows que lo repite | Vigilancia continua sin intervención manual |
| Exportar | Genera reporte HTML, CSV o JSON de lo filtrado en pantalla | Evidencia para auditoría y seguimiento |

## Datos que registra de cada certificado

Nombre (CN) y nombres alternativos (SAN), emisor, fechas de inicio y vencimiento, días restantes, vigencia total, tipo y tamaño de llave, algoritmo de firma, número de serie, huellas SHA-256 y SHA-1, si es de autoridad certificadora, URLs de revocación, versión de TLS y cifrado negociados, todas las ubicaciones donde aparece, origen (red, archivo, almacén), si tiene llave privada, responsable y nota.

## Avance contra el objetivo

| Etapa | Objetivo | Estado |
| --- | --- | --- |
| 1 | Escanear la compañía, encontrar certificados de todo tipo y documentar sus datos generales, tipo y vencimiento | Funcional, con huecos de cobertura (ver abajo) |
| 2 | Renovación automática | No iniciada |
| 3 | Instalación automática en cada servidor | No iniciada |

### Etapa 1: lo que falta para cerrarla

- **Tipo de certificado.** Hoy se registra el tipo de llave (RSA, EC), si es de CA y si lo emitió una CA pública o interna. No se registra el uso (servidor, cliente, firma de código, correo) ni el nivel de validación (DV, OV, EV). Ambos se pueden leer del propio certificado con poco esfuerzo.
- **Almacenes de otros servidores.** El almacén de Windows se lee solo en el equipo donde corre el programa. Para cubrir los servidores Windows del banco hace falta leerlos de forma remota o con un agente ligero.
- **Servidores Linux y appliances.** Se cubren por red, pero los archivos en disco solo si hay una ruta compartida accesible.
- **Nube.** No hay conector para AWS Certificate Manager ni equivalentes. Lo que esté detrás de un balanceador se ve por red, pero no el inventario completo de la cuenta.
- **Un solo punto de escaneo.** Corre desde un equipo. Los segmentos que ese equipo no alcanza quedan fuera.

### Etapas 2 y 3: qué se necesita

La base ya existe: el inventario sabe qué vence, dónde está instalado y quién es el responsable, y la comparación ya detecta cuándo un certificado fue renovado. Lo que falta:

- **Para renovar:** conexión con las autoridades certificadoras que usa el banco (la CA pública vía su API o ACME, y la CA interna de Microsoft si aplica), una política por certificado que defina cuándo renovar y quién aprueba, y resguardo seguro de las llaves privadas nuevas.
- **Para instalar:** un conector por tipo de destino (IIS, balanceadores, AWS, servidores Linux, keystores Java), con cuentas de servicio dedicadas, ventana de cambio y regreso automático a la versión anterior si falla.
- **Para cerrar el ciclo:** reescanear el destino después de instalar y confirmar que ya presenta el certificado nuevo. El programa ya hace esta verificación; solo hay que dispararla al final de cada instalación.

## Siguiente paso recomendado

Terminar la etapa 1 antes de abrir la 2: agregar uso y nivel de validación al inventario, cubrir almacenes remotos de Windows y AWS, y completar el campo de responsable en los certificados críticos. Sin responsable y sin ubicación exacta, la renovación automática no tiene a quién avisar ni dónde instalar.
