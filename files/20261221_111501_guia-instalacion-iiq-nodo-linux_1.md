# Guía de instalación — SailPoint IdentityIQ 8.5p1 (Dev, 2 servidores) — Banco Base

**Tus dos servidores:**

| Rol | Nombre | IP | SO |
|---|---|---|---|
| IQ Service | `QVW-M0SLPOSIQ00` | 10.50.53.86 | Windows |
| App + Base de Datos | `QVL-M0SLPOMYS00` | 10.50.54.147 | Linux (RHEL) |

Transferencia de archivos: **CyberArk** hacia Windows, **PuTTY/WinSCP** hacia Linux.
Conectores opcionales (SAP Portal SDA, Oracle EBS, OIM, ITIM) y Cloud Gateway: se agregan en una fase posterior, no en el core inicial.

---

## 🧭 Cómo retomar en una conversación nueva

**Última actualización:** 21/12/2026: **se agregan dos actividades nuevas al proyecto: (A) instalar IdentityIQ 9.0 en los 4 servidores nuevos de producción y (B) subir QA de 8.5 a 9.0** (sección 19 y guía aparte "IdentityIQ 9.0: instalación en producción nueva y upgrade de QA"). Antes, 04/11/2026: **IIQ QA ya es accesible por `https://iga-qa.bancobase.net/identityiq` (nginx en 443 con el wildcard de GoDaddy) y el SSO con Okta funciona de punta a punta** (10.9, 10.10). Ya no se usa el atajo hosts + stunnel. Antes: 21/10/2026, el Unlock desde SailPoint funciona de punta a punta, incluido el QuickLink propio `BancoBase-Unlock-Self` (16.14, 16.15). Lo siguiente es Okta C–E de 16.11 (política MFA con Okta Verify en la app existente, grupo piloto `IIQ-Unlock-Piloto`, link en la página de login), cerrar el 8080 hacia la red, la rotación de contraseña (Fase 2) y la solicitud de la cuenta de producción. Historial: 20/10/2026 diagnóstico del `Access is denied`; 19/10/2026 LCM inicializado en QA (16.10), TLS del IQService, datos de QA alineados con prod (16.12, 16.13). Cuenta de prueba: `slunam` (identidad `26634`). Acceso a MySQL: ver 0.1.

## 0.1 ⚠️ Cómo entrar a MySQL en este servidor (leer ANTES de cualquier SQL o respaldo)

**No uses `mysql -u root` ni `mysqldump -u root`: el password de root de MySQL no está disponible/válido en este ambiente** (el 19/10/2026 dio `ERROR 1045: Access denied` tres veces y se perdió tiempo). En todas las secciones, SQL y respaldos se hacen con el **usuario de aplicación `identityiq`** (mismo password unificado de 6.2), que tiene acceso completo a su base. El password se **teclea en el prompt `Enter password:`**; nunca va en el comando ni en esta guía.

```bash
# Consola SQL (prompt mysql>)
mysql -h 127.0.0.1 -P 3306 -u identityiq -p identityiq

# Respaldo (sin --routines: el usuario de aplicación no tiene ese permiso y IIQ no usa rutinas)
mysqldump -h 127.0.0.1 -P 3306 -u identityiq -p --single-transaction --no-tablespaces identityiq | gzip > /var/tmp/identityiq_respaldo_$(date +%F).sql.gz
ls -lh /var/tmp/identityiq_respaldo_*.sql.gz
gzip -t /var/tmp/identityiq_respaldo_$(date +%F).sql.gz && echo OK
```
- El respaldo debe pesar **varios MB** y `gzip -t` debe decir `OK`. La tubería `| gzip` oculta los errores de `mysqldump`: si el archivo pesa unos bytes, falló.
- Guardar respaldos en **`/var/tmp`** (14G libres), **nunca en `/home`** (5G). Contienen datos reales de empleados: `umask 077` antes de crearlos.
- Los passwords encriptados (`1:ACP:...`) de `iiq.properties` **no** son comandos ni se pegan en la shell.
- Restaurar (con Tomcat detenido): `gunzip -c /var/tmp/<archivo>.sql.gz | mysql -h 127.0.0.1 -P 3306 -u identityiq -p identityiq`.
- Si algún día hiciera falta root de MySQL, hay que resetearlo (`--skip-grant-tables --skip-networking` con `mysqld_safe`, procedimiento ya usado el 28/08/2026) y **documentar dónde queda guardado el nuevo password** (gestor de contraseñas del banco, no la guía).

**Dónde estamos:** la **prioridad #1 es la sección 16**: desbloqueo y rotación de credenciales ejecutados por **SailPoint**, con **Okta solo verificando identidad (MFA)** y un link en la página de login de Okta PROD. Okta **no** puede hacer el unlock/rotación por licenciamiento. **QA tiene prioridad sobre prod.**

**Ya hecho (19/10/2026):** los datos de QA quedaron como en prod: cada cuenta de AD y de Google cuelga de una identidad de Intelexion (AD 1,717 / Google 1,705 / Intelexion 4,097 cuentas, **0 en identidades huérfanas**), con `email` y `manager` poblados en las identidades de prueba (ver 16.12). Las apps de AD y Google ya tenían igualados correlación, reglas y Provisioning Policies (18.5, 18.9, 14.4).

**Verificado el 19/10/2026 (solo lectura):** 4,099 identidades (4,097 de Intelexion + 2 de sistema), 1,713 con email, 1,548 con manager; 1,709 identidades con las 3 cuentas, 4 con 2 y 2,384 solo con Intelexion (personas sin cuenta de AD/Google, esperado). Las tareas de AD y Google **sí** tienen marcado "Only create links if they can be correlated". `featuresString` de AD trae `UNLOCK` y `PASSWORD`; `IQService-Instance1` está `Running`.

**Cuenta de prueba elegida: `slunam`** (identidad IIQ `26634`, DN `CN=slunam,OU=Aguascalientes,OU=Foraneos,OU=Usuarios,DC=dombase,DC=net`, `adminCount` vacío, email `slunam@bancobase.com`). Psotest se descartó: no existe en el Identity Warehouse de QA. **No hay acceso directo a AD:** cada consulta o desbloqueo manual lo hace el equipo de AD, así que se pide solo cuando es indispensable y el resto se hace desde SailPoint. (`4102` pertenece a otra persona, no usar.) DC usado para el bloqueo: `MTY-ALE-PMDC002.dombase.net`.

**✅ Bloqueante resuelto (21/10/2026):** el `Access is denied` del Unlock desapareció tras la delegación de `lockoutTime` (a `usr_qasailpoint` y a `usrsailqa`, ver 16.14); causa exacta no confirmada, lo más probable es propagación de la herencia a `slunam`. **Lo que falta del flujo:** Manage Accounts nativo **no ofrece Unlock** porque el atributo `IIQLocked` no existe en el schema de cuentas de AD, ni en QA ni en prod (confirmado el 21/10/2026). Se construirá un workflow/QuickLink propio (16.14).

**⏸ Dónde nos quedamos (05/11/2026):** el acceso por `https://iga-qa.bancobase.net/identityiq` funciona para el administrador (sin hosts ni stunnel), pero **los demás usuarios no logran entrar aunque pasen por Okta**; se está diagnosticando antes de seguir (ver 10.11). El Paso A de Okta (grupo `IIQ-Unlock-Piloto`, se crea en **Okta**, no en SailPoint; solo el usuario administrador) está explicado pero **no ejecutado**; el B (política) y el C (asignar a la app) siguen después.

**Siguiente paso inmediato (04/11/2026):** (1) **Okta C–E de 16.11:** política nueva con dos reglas (piloto solo Okta Verify con user verification; catch-all igual que la global) asignada a la app existente `bancobase_sailpointqa_1`, grupo piloto `IIQ-Unlock-Piloto`; probar con una cuenta realmente bloqueada y ver qué pantalla da Okta (riesgo abierto de 16.9: el widget pide la contraseña antes del factor de posesión). Después, el link "Desbloquear cuenta" en la página de login de los dos brands. Con la cuenta bloqueada no se entra a Okta: tener a AD avisado y a un segundo SuperAdmin de Okta, y `spadmin` por `login.jsf?prompt=true` (10.8). (2) **Cerrar el 8080 hacia la red** y confirmar DNS interno/443 desde las subredes del piloto (10.9). (3) **Mensaje de resultado** en el QuickLink (hoy la página recarga sin texto; 16.15). (4) **Fase 2, rotación:** pedir aparte a AD Reset Password, Change Password y Write `pwdLastSet`. Siguen abiertos: verificar en UI lo importado el 05/10, importar las `IdentityMap` (18.8 punto 7), borrar `BancoBase-Test-Unlock` cuando ya no se use, mínimo privilegio en la delegación de `lockoutTime` (dejar una sola cuenta), la solicitud de la cuenta de producción (con su propia delegación), y agendar la renovación del wildcard (vence 19/02/2027).

**Actividades nuevas (21/12/2026), ver sección 19:** (A) instalación limpia de IIQ 9.0 en producción nueva (`PVL-Q2IGASINF00` 10.52.4.116 y `PVL-Q2IGASINF01` 10.52.4.117 Front/Infra, `PVW-Q2IGASINF02` 10.52.4.118 IQService, `PVL-Q2IGASPGS00` 10.52.4.119 BD con motor por confirmar; entrada por `selfservice-iga.bancobase.com`). **Se instala 9.0, no 8.5.** y (B) upgrade de QA de 8.5 GA a 9.0. 9.0 pasa a Jakarta EE 10: **Tomcat 9 ya no sirve, va Tomcat 10.1**. Antes de cualquier ventana: confirmar con SailPoint la ruta de upgrade desde 8.5 GA y correr el pre-check (`iiq-precheck`) en QA. Orden: B primero como ensayo, después A.

**Cómo se trabaja (reglas ya establecidas con el usuario — no cambiarlas):**
- El usuario exporta el XML desde **Debug → Object Browser** (Class + nombre) y lo pega/sube; Claude regresa **XML ya corregido, listo para importar** (nunca pedirle que edite XML a mano) y le da los comandos exactos, uno por uno.
- Todo import se hace con el **procedimiento de 18.2** (copiar a `/tmp`, `chmod 644`, `sudo -u tomcat .../iiq console`, `import`). Es el único que funciona en este servidor; las variantes "más cortas" ya se probaron y fallan.
- **Nunca `DELETE` directo en SQL** sobre tablas de IIQ (rompe integridad referencial). SQL solo para consultas de lectura.
- Antes de proponer algo basado en una suposición sobre el comportamiento de IIQ, **marcarlo como "por confirmar"** — varias suposiciones ya salieron mal en esta instalación.
- **Nombres de archivo:** el archivo que se entrega, el que subes con WinSCP, el de `/tmp` y el del `import` deben llamarse **exactamente igual** — sin renombrar en el `cp` (ya hubo confusión por esto el 05/10/2026).
- **Contraseñas:** el usuario **no quiere** que se comenten ni repitan sus contraseñas en texto plano (las borrará al final); ninguna contraseña va en la guía ni en los comandos: se teclean en el prompt (`mysql -p`, etc.).
- **Distinguir terminales en cada instrucción** (Linux `$`/`#`, consola de IIQ `>`, `mysql>`): pegar SQL en la consola de IIQ o `import` en la shell falla (16.12).
- **Cuentas de AD:** `usrsailqa` (Domain Configuration de la app de QA; LDAP de agregación y, probablemente, la que ejecuta el Unlock, por confirmar) y `usr_qasailpoint` (cuenta con la que corre el servicio del IQService y que se registra para el Client Authentication). **`usrsvcpso` se descartó el 20/10/2026**: se creó por error y no se usa; pedir a AD que la deshabilite o elimine y confirme que no tiene delegaciones. Producción tiene sus propias cuentas (`usrsailpointprd`), nunca se copian credenciales entre ambientes (18.8, regla 8). **Decisión del usuario (21/10/2026):** `usrsailqa` y `usr_qasailpoint` conservan ambas la delegación de `lockoutTime`; riesgo entendido y aceptado. No se probó cuál de las dos es la que escribe; el mínimo privilegio (dejar solo una) queda como recomendación pendiente.
- **No correr Prune Identity Cubes** (puede borrar `spadmin`, `AttributeSyncWorkGroup` o el segundo SuperAdmin); la limpieza se hace con la regla de 16.13.
- **Pruebas de unlock/reset en QA solo con cuentas de prueba:** QA lee y escribe contra el AD y el Google Workspace **reales** de producción (14, 18).
- **Lecturas correctas no prueban el IQService.** El conector de AD agrega y refresca por LDAP directo; solo usa el IQService para escribir (Unlock, SetPassword, Enable/Disable, Create). El 19/10/2026 se asumió lo contrario y se perdió tiempo (8.7).
- **Diagnóstico de IQService:** comparar siempre las horas de `sudo grep -n -A2 'ADLDAPConnector.*ERROR\|ERROR.*ADLDAPConnector' /opt/tomcat/logs/catalina.out | tail -12` (Linux) con `Get-Content C:\iqservice\IQTrace.log -Tail 6` (Windows). La tabla de 8.7 traduce cada par de mensajes a su causa.
- **Una prueba por cambio:** la cuenta de servicio `usr_qasailpoint` se bloquea a las 5 fallas de logon contra el AD real. No repetir pruebas con password dudoso.
- **Estado vivo de una app:** un `/tmp/<app>.xml` exportado antes puede estar viejo. Para ver el estado actual, usar Debug → Object Browser en la UI, o exportar de nuevo.

**Restricciones del entorno (ya documentadas, repetidas aquí por importancia):** `sudoers` bloquea `useradd`/`su`/`visudo` (4.1); el copy/paste por RDP corrompe caracteres, usar WinSCP para archivos (8.6); `/home` es de solo 5G; el usuario `tomcat` no puede leer `/home/<usuario>` y `<usuario>` no puede entrar a `.../WEB-INF/bin` (18.2).

---

## Estado actual (resumen rápido)

| Sección | Estado |
|---|---|
| 1. Transferencia de archivos a Linux | ✅ Hecho |
| 2. Prep del servidor (RHEL, Java 17) | ✅ Hecho — Java **17.0.19** |
| 3. MySQL 8 instalado y configurado (`/mysqldata`, `sql_mode`, `innodb_file_per_table`) | ✅ Hecho |
| 3.x Firewall — puerto 3306 abierto | ✅ Hecho |
| 4.1 Usuario de servicio `tomcat` (UID/GID 982) + home directory | ✅ Hecho |
| 4.2 Descargar/extraer Tomcat 9 en `/opt/tomcat` | ✅ Hecho |
| 4.3 Servicio systemd de Tomcat + firewall 8080 | ✅ Hecho |
| 5. Expandir el instalador base GA (`identityiq-8.5.zip`) | ✅ Hecho |
| 6.1 Desplegar WAR en `/opt/tomcat/webapps/identityiq` | ✅ Hecho |
| 6.2 Crear bases de datos IdentityIQ | ✅ Hecho (226 tablas confirmadas) |
| 6.3 Configurar `iiq.properties` (passwords encriptados) | ✅ Hecho |
| 6.4 Importar configuración inicial (`import init.xml`) | ✅ Hecho |
| 6.5 Arrancar Tomcat | ✅ Hecho |
| 6.6 Verificar acceso (login carga bien vía túnel SSH) | ✅ Hecho |
| 6.7 Acceso de red formal (fuera de tu laptop) | 🔄 En progreso — se resuelve vía integración con OKTA, ver sección 10 |
| 7. Cloud Gateway | ✅ Hecho — aplicación creada en IIQ, Test Connection exitoso. Falta ir creando una app por cada sistema real del banco que se vaya a intermediar |
| 8. IQService en Windows | ✅ Hecho — `IQService-Instance1` instalado, `RUNNING`, corriendo bajo `dombase\usr_qasailpoint` |
| 8.5 Conectar IdentityIQ con el IQService (app `Active Directory - QA`) | ✅ Test Connection exitoso (8.5/8.6). ⚠️ El 19/10/2026 el provisioning falló porque el XML vivo tenía `useTLSForIQService` vacío e `IQServiceUser` con el dominio `BANCOBASE`; **ambos corregidos** (8.7). Una agregación exitosa no prueba el IQService: el conector de AD lee por LDAP directo |
| 13. Cargar identidades de AD en QA (Account Aggregation) | ✅ Resuelto el 19/10/2026: se corrigieron las ranuras extendidas del Identity, se borraron 4,819 huérfanas con la regla de 16.13 y se re-agregó; AD quedó con 1,717 cuentas, todas en identidades buenas (16.12) |
| 9. Aplicar patch 8.5p1 sobre el GA validado | ⬜ Pendiente — **probablemente lo sustituye el upgrade a 9.0 (19.B)**; aplicarlo solo si SailPoint lo pide como paso previo |
| 14. Google Workspace en QA | ✅ Conectividad resuelta (**no quedó documentado cómo se resolvió el `Connection reset`** — completar en 14.3). Paridad con prod importada (14.4). Tras la limpieza del 19/10/2026 las 1,705 cuentas de Google están en identidades buenas (16.12) |
| 15. Intelexion en QA (`Intelexion - QA`) | ✅ Conectada y agregando — es la **fuente de verdad (authoritative)**, 4,097 cuentas. Carga histórica con `estatus=Todos` (15.6). Manager ya se resuelve tras poblar `extended1` (`idempleado`) y correr Intelexion + Identity Refresh (16.12). Falta confirmar que `estatus` regresó a `Dia` (18.8 punto 9) |
| 10.1–10.3 SSO SAML configurado en IIQ (SP Entity ID, ACS URL, metadata de Okta cargada) | ✅ Hecho |
| 10.4 Regla de correlación por email (`OktaEmailCorrelation.xml`) | ✅ Hecho — importada (con fix de CDATA, ver 10.4) y seleccionada en el dropdown de SSO Configuration, guardada y confirmada tras refresh |
| 10.6 Application username format en Okta (email en vez de ID) | 🔄 En progreso — lo está haciendo directamente el equipo de Okta, no confirmado terminado |
| 10.7 / 10.9 Acceso interno `iga-qa.bancobase.net` vía nginx en 443 | ✅ **Hecho el 04/11/2026:** nginx 1.20.1 en el nodo Linux, TLS con el wildcard de GoDaddy, `proxy_pass` a Tomcat 8080 y `RemoteIpValve` en Tomcat. Entran directo a la liga y Okta los autentica (SSO de punta a punta). Ya NO se usa Imperva ni el atajo hosts + stunnel. Ver 10.9 y 10.10 |
| 10.10 Certificado wildcard `*.bancobase.net` en el nginx | ✅ Instalado el 04/11/2026: emitido por **GoDaddy** (Go Daddy Secure CA - G2), cert + llave verificados, **vence el 19/02/2027** (agendar renovación, 10.10) |
| 16. 🚨 **PRIORIDAD #1:** desbloqueo y rotación de credenciales con SailPoint (Okta solo verifica con MFA; link en la página de login de Okta PROD) | 🔄 **Unlock probado en QA el 21/10/2026, con workflow y QuickLink propio funcionando (16.14, 16.15), y acceso por 443 + SSO listo el 04/11/2026.** Pendiente: Okta C–E de 16.11 (política con grupo `IIQ-Unlock-Piloto`, link en el login), rotación (Fase 2) y la solicitud de la cuenta de producción. Okta no ejecuta unlock/rotación por licenciamiento |
| 19.A Instalar IIQ 9.0 en los 4 servidores nuevos de producción (Tomcat 10.1, JDK 17, MySQL 8.4) | ⬜ Pendiente — nueva actividad (21/12/2026). Guía aparte; depende de confirmar con SailPoint matriz y parche de 9.0 |
| 19.B Upgrade de QA de 8.5 a 9.0 (Tomcat 9 → 10.1 en paralelo, rollback listo) | ⬜ Pendiente — nueva actividad (21/12/2026). Va antes que 19.A, como ensayo. Primero pre-check y ruta de upgrade |
| 17. Hallazgos en PRODUCCIÓN a corregir a futuro | 📝 Documentados (17.1–17.10; el 05/10 se agregaron 17.8 AD forms/atributos y 17.9 Google; el 19/10, 17.10 `pais` nulo en la Before Rule). **Nada se ha tocado en prod** |
| 18. Fuente de verdad Intelexion → correlación AD/Google + **procedimiento estándar para importar XML** | ✅ La correlación funciona y las huérfanas se limpiaron el 19/10/2026 (16.12, 16.13). **Leer 18.2 antes de importar cualquier XML.** Pendiente: verificar en UI lo importado el 05/10, igualar tareas con prod y Rules `IdentityMap-*` (16.12, 18.8) |

---

## 1. Transferencia de archivos

### 1.1 Al servidor Windows (CyberArk)
No subas nada a Windows todavía — el único archivo que necesita (`IQService.zip`) sale de dentro del jar que se expande en Linux primero (sección 5.2).

### 1.2 Al servidor Linux (WinSCP / PuTTY)
1. Conéctate a `10.50.54.147` con tu usuario de acceso SSH.
2. Sube a un directorio temporal en tu home, ej. `~/iiq_install/`:
   - `identityiq-8.5.zip` (instalador **base GA** — se despliega primero, trae `identityiq.war`, `database/`, `doc/`, `integration/`)
   - `identityiq-8.5-CHECKSUM.txt`
   - `identityiq-8.5p1.jar` (**patch** — se aplica después, sobre el GA ya funcionando; solo trae scripts `upgrade_*`, no sirve para una instalación desde cero)
   - `identityiq-8.5p1-CHECKSUM.txt`
3. Verifica integridad antes de tocar nada más:
```bash
cd ~/iiq_install
cat identityiq-8.5-CHECKSUM.txt
sha256sum identityiq-8.5.zip
# compara el hash — si no coincide, vuelve a transferir en modo Binary (no Auto/Text) en WinSCP
```
Repite lo mismo con `identityiq-8.5p1.jar` cuando la vayas a usar (sección 9). No mezcles los dos — el flujo de este ambiente es: GA completo primero (secciones 5–8), patch p1 al final.

---

## 2. Preparar el servidor Linux

### 2.1 Confirmar versión de RHEL y estado de seguridad
```bash
cat /etc/redhat-release
getenforce
sudo systemctl status firewalld
```

**[Layout de disco — importante para todo lo que sigue]** Este servidor usa LVM con particiones separadas de tamaño desigual:

```bash
df -h
```

En este ambiente, `/home` es chica (5G) y se llena rápido — **no la uses como staging** para zips/instaladores grandes (GA, patch p1, Cloud Gateway). Usa `/opt` o `/var` en su lugar, que tienen bastante más espacio libre. Todos los comandos de esta guía ya asumen esto.

### 2.2 Actualizar el sistema
```bash
sudo dnf update -y
sudo dnf install -y wget tar unzip vim
```

### 2.3 Instalar Java
```bash
sudo dnf install -y java-17-openjdk java-17-openjdk-devel
java -version
```
Versión usada en este ambiente: **OpenJDK 17.0.19**.

Configura `JAVA_HOME` a nivel de sistema:
```bash
sudo tee /etc/profile.d/java.sh <<'EOF'
export JAVA_HOME=$(dirname $(dirname $(readlink -f $(which java))))
export PATH=$JAVA_HOME/bin:$PATH
EOF
source /etc/profile.d/java.sh
echo $JAVA_HOME
```

---

## 3. Instalar y configurar MySQL 8 en Linux

Datadir apuntado a un volumen dedicado `/mysqldata` (63GB LVM) en vez del default `/var/lib/mysql` — ajusta el tamaño/ruta a lo que tengas disponible.

```bash
sudo systemctl stop mysqld 2>/dev/null
sudo mkdir -p /mysqldata/mysql
sudo chown -R mysql:mysql /mysqldata
sudo chmod 750 /mysqldata
```

> Si MySQL ya viene preinstalado en la plantilla del servidor y ya se auto-inicializó en `/var/lib/mysql`, primero límpialo (solo si es una inicialización fresca sin datos que conservar):
> ```bash
> sudo rm -rf /var/lib/mysql/*
> ```

Edita `/etc/my.cnf` (en RHEL normalmente todo vive en un solo archivo, no en `/etc/my.cnf.d/`). Modifica las líneas existentes dentro de `[mysqld]` — no dupliques:
```ini
datadir=/mysqldata/mysql
socket=/mysqldata/mysql/mysql.sock
```
Agrega al final una sección `[client]` (evita "Can't connect to local MySQL server through socket" al usar el cliente `mysql` de consola):
```ini
[client]
socket=/mysqldata/mysql/mysql.sock
```

**[SELinux]** Si `getenforce` da `Enforcing`, ajusta el contexto del volumen nuevo — es la causa más común de que MySQL falle al arrancar con "permission denied" aunque el `chown` esté bien:
```bash
sudo semanage fcontext -a -t mysqld_db_t "/mysqldata(/.*)?"
sudo restorecon -R -v /mysqldata
# si semanage no existe:
sudo dnf install -y policycoreutils-python-utils
```

Inicializar y arrancar:
```bash
sudo mysqld --initialize --datadir=/mysqldata/mysql --user=mysql
sudo systemctl enable --now mysqld
sudo systemctl status mysqld
sudo grep 'temporary password' /var/log/mysqld.log
```

Corre `mysql_secure_installation` y contesta `Y` a todo (remove test database, disallow remote root, remove anonymous users, reload privilege tables) — importante en un ambiente bancario incluso en dev.

**Importante:** cualquier cambio en `/etc/my.cnf` requiere `sudo systemctl restart mysqld` para aplicarse. Editar el archivo no reinicia el servicio solo, y poner `sql_mode`/`innodb_file_per_table` como variable de bash en la terminal no tiene ningún efecto sobre MySQL — el cambio va siempre en el archivo de configuración.

### 3.5 `sql_mode`, `innodb_file_per_table` y `mysql_native_password` — requisitos de IdentityIQ

MySQL 8 trae `ONLY_FULL_GROUP_BY` activado por default, incompatible con IdentityIQ. Además, **MySQL 8.4 deshabilita por default el plugin `mysql_native_password`** — el script `create_identityiq_tables-8.5.mysql` de IdentityIQ crea sus usuarios con `IDENTIFIED WITH mysql_native_password`, así que si no activas el plugin **antes** de correr ese script, los `CREATE USER` fallan uno por uno **sin detener el script ni marcar error visible en el resumen final** — las tablas sí se crean, pero ningún usuario de aplicación llega a existir, y solo lo descubres horas después al intentar conectar. Actívalo desde ahora para evitar ese problema:

Dentro de `[mysqld]`:
```ini
sql_mode=STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION
innodb_file_per_table=1
mysql_native_password=ON
```
> Nota (19/10/2026): estos comandos con `root` funcionaron solo durante la instalación inicial; hoy el password de root ya no es válido. Para SQL y respaldos posteriores usar el usuario `identityiq` (ver 0.1).

```bash
sudo systemctl restart mysqld
mysql -u root -p -e "SHOW VARIABLES WHERE variable_name='sql_mode';"
mysql -u root -p -e "SHOW VARIABLES WHERE variable_name='innodb_file_per_table';"
mysql -u root -p -e "SELECT PLUGIN_NAME, PLUGIN_STATUS FROM information_schema.PLUGINS WHERE PLUGIN_NAME LIKE '%native%';"
```
La última consulta debe regresar `ENABLED`. Los tres ajustes deben quedar activos **antes** de crear las tablas de IIQ (sección 6.2), no después.

**Nota sobre el flag `-p` en cualquier comando `mysql` de aquí en adelante:** si vas a pasar el password en la misma línea (`-p'TuPassword'`), va **pegado, sin espacio** después de `-p`. Con espacio (`-p 'TuPassword'`), `mysql` no lo toma como password — te pide uno interactivo y trata el texto como el nombre de la base de datos a la que te quieres conectar, dando errores confusos tipo `Unknown database` o `Access denied` que no tienen nada que ver con que el password esté mal.

**[firewalld]**
```bash
sudo firewall-cmd --permanent --add-port=3306/tcp
sudo firewall-cmd --reload
```

---

## 4. Instalar Apache Tomcat 9

IdentityIQ 8.5 requiere Tomcat 9.0.x reciente (cualquier build actual corre bien sobre Java 17).

### 4.1 Crear el usuario de servicio `tomcat`

En servidores con hardening de seguridad (común en banca), el `sudoers` del usuario de instalación suele **bloquear explícitamente `useradd`, `su` y `visudo`** aunque tenga `sudo` para casi todo lo demás. Antes de intentar `useradd`, confirma qué tienes permitido:
```bash
sudo -l
```
Si `useradd` aparece con `!` (negado) en la lista, crea el usuario del servicio manualmente en vez de depender del binario — es el método usado en este ambiente y no depende de ningún permiso adicional:

**a) Confirma el rango de UID/GID de sistema**
```bash
grep SYS_UID_MIN /etc/login.defs
grep SYS_UID_MAX /etc/login.defs
grep SYS_GID_MIN /etc/login.defs
grep SYS_GID_MAX /etc/login.defs
```
(Típicamente 201–999 en RHEL/CentOS.)

**b) Busca un UID/GID libre dentro de ese rango**
```bash
getent passwd <numero>
getent group <numero>
```
Prueba números hacia abajo desde el tope hasta que ambos comandos regresen vacío — varias cuentas de servicio del sistema (`sssd`, `chrony`, `sgx`, etc.) suelen ocupar buena parte del rango alto. En este ambiente, el UID/GID libre fue **982**.

**c) Crea el grupo, el usuario y la entrada de shadow editando los archivos directamente con `nano`** (más seguro que `echo ... | sudo tee`, que es propenso a errores de comillas):

```bash
sudo nano /etc/group
```
Agrega al final (usa tu UID/GID libre):
```
tomcat:x:982:
```

```bash
sudo nano /etc/passwd
```
Agrega al final:
```
tomcat:x:982:982::/opt/tomcat:/sbin/nologin
```

```bash
sudo nano /etc/shadow
```
Agrega al final — nota los **9 campos exactos** separados por `:`:
```
tomcat:!!:::::::
```
Verifica el número de campos automáticamente en vez de contarlos a ojo:
```bash
sudo awk -F: '$1=="tomcat"{print NF}' /etc/shadow
```
Debe regresar **9**.

**d) Valida consistencia**
```bash
sudo pwck -qr
sudo grpck -qr
```
`pwck` debe terminar sin preguntar nada ("no changes"). `grpck` puede preguntar si agregar `tomcat` a `/etc/gshadow` — responde `No`; ese archivo solo maneja contraseñas de grupo y no afecta el funcionamiento de la cuenta.

Confirma el resultado final:
```bash
id tomcat
```
Debe mostrar:
```
uid=982(tomcat) gid=982(tomcat) groups=982(tomcat)
```

**e) Crea el home directory**
```bash
sudo mkdir -p /opt/tomcat
sudo chown tomcat:tomcat /opt/tomcat
sudo chmod 750 /opt/tomcat
```

### 4.2 Descargar e instalar Tomcat

Si el servidor no tiene salida directa a internet (común en la red interna del banco), descarga el `.tar.gz` de https://tomcat.apache.org/download-90.cgi en tu máquina local y súbelo por WinSCP en vez de usar `wget`.

```bash
cd /tmp
# sube apache-tomcat-9.0.XX.tar.gz vía WinSCP
sudo tar xzvf apache-tomcat-9.0.XX.tar.gz -C /opt/tomcat --strip-components=1
sudo chown -R tomcat:tomcat /opt/tomcat
sudo bash -c 'chmod +x /opt/tomcat/bin/*.sh'
```
El `sudo bash -c '...'` en el `chmod` es necesario porque el comodín `*.sh` lo expande tu propia shell **antes** de que `sudo` entre en acción — sin el `bash -c`, si tu usuario no tiene permiso de lectura sobre esa carpeta, el comodín no expande nada y `chmod` termina buscando un archivo llamado literalmente `*.sh`.

**Verifica que quedó bien antes de seguir** (mismo truco del comodín, aplica también a `ls`):
```bash
sudo bash -c 'ls -la /opt/tomcat/bin/*.sh'
```
Deben verse con permisos `-rwxr-xr-x` y dueño `tomcat`.

### 4.3 Crear el servicio systemd

```bash
sudo tee /etc/systemd/system/tomcat.service <<EOF
[Unit]
Description=Apache Tomcat 9 (IdentityIQ)
After=network.target mysqld.service

[Service]
Type=forking
Environment=JAVA_HOME=$JAVA_HOME
Environment=CATALINA_PID=/opt/tomcat/temp/tomcat.pid
Environment=CATALINA_HOME=/opt/tomcat
Environment=CATALINA_BASE=/opt/tomcat
Environment="CATALINA_OPTS=-Xms1024M -Xmx2048M -server -XX:+UseG1GC --add-exports=java.naming/com.sun.jndi.ldap=ALL-UNNAMED"
ExecStart=/opt/tomcat/bin/startup.sh
ExecStop=/opt/tomcat/bin/shutdown.sh
User=tomcat
Group=tomcat
RestartSec=10
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
```
**Las comillas dobles alrededor de todo el valor de `CATALINA_OPTS` son obligatorias.** Sin ellas, `systemd` interpreta cada palabra separada por espacio como una asignación de variable aparte — solo toma `-Xms1024M` como valor real y descarta el resto (`-Xmx2048M`, `-server`, `-XX:+UseG1GC`, y el `--add-exports` que necesitas para JDK 17) con mensajes tipo `Invalid environment assignment, ignoring: -Xmx2048M` en el log, sin que el servicio falle — Tomcat arranca igual, pero con memoria default y sin el flag de LDAP/JNDI.

El `--add-exports=java.naming/com.sun.jndi.ldap=ALL-UNNAMED` es obligatorio para JDK 17+ — sin esto habrá errores de LDAP/JNDI al configurar el conector de Active Directory más adelante. Ajusta `-Xms`/`-Xmx` según la RAM real disponible.

Como el servicio arranca con `User=tomcat`/`Group=tomcat` directamente en el unit file, systemd cambia de usuario internamente al iniciar Tomcat — esto evita depender del binario `su`, que en este tipo de servidores suele estar bloqueado igual que `useradd`.

**[firewalld]**
```bash
sudo firewall-cmd --permanent --add-port=8080/tcp
sudo firewall-cmd --reload
```
No arranques Tomcat todavía — falta poner el WAR de IdentityIQ adentro (sección 6).

---

## 5. Expandir el instalador base (GA)

### 5.1 Expandir el zip
```bash
cd ~/iiq_install
unzip identityiq-8.5.zip -d identityiq_staging
ls identityiq_staging
# deberías ver: identityiq.war  database/  doc/  integration/
```
Usa `unzip -d` (no `jar -xvf`) — `jar` no tiene forma de elegir carpeta destino, siempre extrae en la carpeta donde estás parado, y es fácil terminar con todo regado en el lugar equivocado si olvidas el `cd` antes.

**Confirma que trae el script de creación completo** (no solo `upgrade_*`, que es la firma de un patch, no de un instalador base):
```bash
find identityiq_staging -iname "create_identityiq_tables*.mysql"
```
Debe regresar `identityiq_staging/database/create_identityiq_tables-8.5.mysql`. Si no aparece, lo que tienes es un patch, no el instalador base — revisa el nombre del archivo que descargaste.

El `IQService.zip` para Windows **no hace falta sacarlo aparte** — queda incluido dentro del WAR y aparece automáticamente en `/opt/tomcat/webapps/identityiq/WEB-INF/bin/win/IQService.zip` una vez que despliegues en la sección 6.1. Lo subes a Windows desde ahí cuando llegues a la sección 8.

**Corrección:** a diferencia del IQService, el **Cloud Gateway NO viene incluido** dentro de `identityiq-8.5.zip` — es un paquete aparte (`identityiq-CloudGateway-<versión>.zip`) que se descarga del mismo portal donde bajaste el GA y el patch p1, y su versión debe coincidir con la de IdentityIQ (8.5). Ver sección 7.

---

## 6. Desplegar IdentityIQ en Tomcat

### 6.1 Copiar el WAR expandido a webapps
```bash
sudo mkdir -p /opt/tomcat/webapps/identityiq
cd /opt/tomcat/webapps/identityiq
pwd
```
Confirma que el `pwd` te regresa exactamente `/opt/tomcat/webapps/identityiq` antes de seguir — `jar` no tiene opción `-C`, siempre extrae en la carpeta actual, así que si el `cd` falló o quedaste en otro lado, todo se va a extraer en el lugar equivocado sin avisarte.
```bash
sudo jar -xvf ~/iiq_install/identityiq_staging/identityiq.war
sudo chown -R tomcat:tomcat /opt/tomcat/webapps/identityiq
sudo chmod +x /opt/tomcat/webapps/identityiq/WEB-INF/bin/iiq
```
El `chmod +x` en `WEB-INF/bin/iiq` es obligatorio — sin esto el script `iiq` no ejecuta.

**Importante para todos los pasos que siguen:** una vez que corres el `chown -R tomcat:tomcat`, tu usuario ya **no puede** hacer `cd` a esa carpeta ni con `sudo` delante (`sudo cd` no funciona — `cd` es un comando interno de bash, no un programa, así que `sudo` no tiene nada que elevar). A partir de aquí, todos los comandos dentro de `webapps/identityiq` se corren con su ruta completa y `sudo -u tomcat`, sin entrar a la carpeta — así están escritos los pasos 6.3 y 6.4 de abajo.

### 6.2 Crear las bases de datos de IdentityIQ
```bash
cd ~/iiq_install/identityiq_staging/database
ls *.mysql   # busca: create_identityiq_tables-8.5.mysql
```
El script trae **6 líneas `CREATE USER`** (una por `%` y una por `localhost`, para cada uno de los 3 usuarios: `identityiq`, `identityiqah`, `identityiqPlugin`), cada una con su propio password default de fábrica (igual al nombre de usuario). Ábrelo y cámbialas **las 6**, no solo el primer par — usa el mismo password real en todas para simplificar el resto de la instalación (una sola conexión que probar, un solo valor que encriptar más adelante):
```bash
vim create_identityiq_tables-8.5.mysql
```
Busca `IDENTIFIED WITH mysql_native_password BY '` con `/IDENTIFIED WITH` y Enter para saltar entre las 6 ocurrencias, y reemplaza el texto entre las últimas comillas simples de cada una por tu password real — el mismo en las 6 líneas.

Ejecútalo:
```bash
mysql -u root -p
```
```sql
source ~/iiq_install/identityiq_staging/database/create_identityiq_tables-8.5.mysql;
SHOW DATABASES;
quit
```

**Verifica que las 6 cuentas sí se crearon** (el script no avisa con un error visible si algún `CREATE USER` falla, como pasa si el plugin de la sección 3.5 no quedó activo):
```bash
mysql -u root -p'TuPasswordDeRoot' -e "SELECT user,host FROM mysql.user WHERE user LIKE '%identityiq%';"
```
Deben aparecer exactamente 6 filas. Si aparecen menos, revisa que `mysql_native_password` haya quedado `ENABLED` (sección 3.5) antes de volver a intentar.

**Prueba las tres conexiones de aplicación antes de seguir** (con tu password real, sin espacio después de `-p`):
```bash
mysql -h 127.0.0.1 -P 3306 -u identityiq -p'TuPasswordReal' identityiq -e "SELECT 1;"
mysql -h 127.0.0.1 -P 3306 -u identityiqah -p'TuPasswordReal' identityiqah -e "SELECT 1;"
mysql -h 127.0.0.1 -P 3306 -u identityiqPlugin -p'TuPasswordReal' identityiqPlugin -e "SELECT 1;"
```
Las tres deben regresar `1`. Confirmar esto aquí, antes de tocar `iiq.properties`, ahorra tener que diagnosticar a ciegas si algo falla más adelante en el `import init.xml`.

### 6.3 Configurar iiq.properties
Con el mismo password real en las tres cuentas (sección 6.2), solo necesitas **un** valor encriptado para las tres líneas:
```bash
sudo -u tomcat /opt/tomcat/webapps/identityiq/WEB-INF/bin/iiq encrypt 'TuPasswordReal'
```
Te regresa un string tipo `1:ACP:xxxxxxxxxxxxxxxxxxxxxxxxxxxxx=` — cópialo completo.

Reemplaza las tres líneas de golpe con `sed` (más confiable que pegar dentro de `vim`, sobre todo si el password tiene caracteres especiales):
```bash
ENC='1:ACP:PEGA_AQUI_EL_RESULTADO'
sudo sed -i "s|^dataSource.password=.*|dataSource.password=${ENC}|" /opt/tomcat/webapps/identityiq/WEB-INF/classes/iiq.properties
sudo sed -i "s|^pluginsDataSource.password=.*|pluginsDataSource.password=${ENC}|" /opt/tomcat/webapps/identityiq/WEB-INF/classes/iiq.properties
sudo sed -i "s|^dataSourceAccessHistory.password=.*|dataSourceAccessHistory.password=${ENC}|" /opt/tomcat/webapps/identityiq/WEB-INF/classes/iiq.properties
```

Verifica que las tres líneas quedaron con el mismo valor y que ninguna se quedó con el default de fábrica:
```bash
sudo grep -E '^(dataSource|pluginsDataSource|dataSourceAccessHistory)\.password=' /opt/tomcat/webapps/identityiq/WEB-INF/classes/iiq.properties
```

De paso, confirma que el `.username=` de cada bloque coincide exactamente con los usuarios creados en 6.2, y no toques las líneas `.url=jdbc:mysql://localhost/...` — `localhost` está bien porque Tomcat y MySQL corren en el mismo servidor.

**Recordatorio:** tu usuario ya **no puede** hacer `cd` a `/opt/tomcat/webapps/identityiq` ni con `sudo` delante (`sudo cd` no funciona — `cd` es un comando interno de bash, no un programa; ver nota en 6.1). Todos los comandos de aquí en adelante usan ruta completa y `sudo -u tomcat`, sin entrar a la carpeta.

### 6.4 Importar la configuración inicial (solo una vez)
```bash
sudo -u tomcat /opt/tomcat/webapps/identityiq/WEB-INF/bin/iiq console
```
Ya dentro del console:
```
import init.xml
quit
```

### 6.5 Arrancar Tomcat
```bash
sudo systemctl enable --now tomcat
sudo journalctl -u tomcat -f
```
Espera `Server startup in [XXXX] milliseconds` (puede tardar 1–3 min la primera vez). `Ctrl+C` para salir del log. Si ves líneas `Invalid environment assignment, ignoring: ...`, la sección 4.3 no quedó con las comillas en `CATALINA_OPTS` — corrígela y reinicia (`sudo systemctl daemon-reload && sudo systemctl restart tomcat`) antes de seguir.

**Verifica localmente antes de abrir el navegador** (aísla si el problema, si lo hay, es de la app o de la red):
```bash
curl -I http://localhost:8080/identityiq
```
Debe regresar `HTTP/1.1 302` con `Location: /identityiq/`. Si esto funciona pero el navegador desde tu laptop da timeout, el problema es de red entre tu laptop y el servidor (firewall perimetral, VLAN separada — común en redes bancarias segmentadas), no de la instalación. Confírmalo comparando un puerto que ya sabes que funciona (22, el de SSH) contra el 8080, desde PowerShell en tu laptop:
```powershell
Test-NetConnection -ComputerName 10.50.54.147 -Port 22
Test-NetConnection -ComputerName 10.50.54.147 -Port 8080
```
Si el 22 pasa y el 8080 no, hay que pedir al equipo de redes que abra `TCP 8080` entre tu subred/VPN y el servidor. Mientras tanto, puedes seguir trabajando con un túnel SSH (en PuTTY: `Connection → SSH → Tunnels`, `Source port: 8080`, `Destination: 127.0.0.1:8080`, `Add`, y reconecta) y navegar a `http://localhost:8080/identityiq` desde tu laptop — el tráfico va dentro del túnel SSH, que sí está permitido.

### 6.6 Verificar acceso

**Estado confirmado:** la aplicación arranca y responde bien — validado con `curl` local y con la pantalla de login cargando en el navegador vía el túnel SSH.

```
http://10.50.54.147:8080/identityiq
```
Si accedes vía el túnel SSH (`localhost:8080` en vez de la IP directa), escribe la URL con **`http://` explícito**:
```
http://localhost:8080/identityiq
```
Sin el `http://` explícito, algunos navegadores autocompletan `https://` para `localhost` y da `ERR_SSL_PROTOCOL_ERROR` — Tomcat en este puerto solo habla HTTP plano, sin certificado.

**Login default:**
```
Usuario: spadmin
Password: admin
```
**Cámbialo de inmediato** (Identities → Identity Warehouse → `spadmin` → Change Password) — no depende de nada de red, ya se puede hacer ahora mismo vía el túnel.

### 6.7 Acceso de red formal — en progreso vía Okta

Se decidió resolver el acceso general (fuera de tu laptop) vía una integración con **OKTA** en vez de la ruta original de reverse proxy/firewall. El detalle completo de esta integración (configuración SAML en IIQ, regla de correlación, configuración del lado Okta, y el bloqueo de acceso actual) está en la **sección 10**. Mientras el acceso real no esté resuelto, el único acceso funcional directo sigue siendo el túnel SSH (sección 6.5) desde una máquina con acceso SSH al servidor.

---

## 7. Cloud Gateway — decisión tomada

Trae su propio Tomcat empaquetado y corre como servicio aparte, no "dentro" del Tomcat de IdentityIQ. Da acceso a IdentityIQ hacia aplicaciones en otra zona de red — con solo un puerto perimetral abierto, IdentityIQ puede llegar a todas las apps que el Cloud Gateway intermedie.

**Decisiones ya tomadas:**
- **Servidor:** el mismo nodo Linux (`QVL-M0SLPOMYS00`, 10.50.54.147). No hay un tercer servidor en este ambiente.
- **Alcance:** se va a conectar a **todas las aplicaciones del banco** — no es un conector puntual hacia una sola app remota, sino un intermediario de alcance amplio. Implicación directa para la solicitud de reglas de firewall: en vez de una regla puntual hacia una zona de red específica (como con el nodo Windows), hay que coordinar con el equipo de red qué zonas/segmentos concretos necesitan alcanzar realmente las apps objetivo — vale la pena armar ese inventario antes de pedir reglas una por una.

### 7.1 Conseguir el paquete correcto

El Cloud Gateway **no viene incluido** en `identityiq-8.5.zip` — es un descargable aparte: `identityiq-CloudGateway-<versión>.zip`. Su versión debe coincidir exactamente con la de IdentityIQ (8.5); si no coinciden, la conexión falla. Bájalo del mismo portal donde conseguiste el GA y el patch p1.

**Transfiérelo directo a `/opt`, no a tu home (`~`).** En este servidor, `/home` es una partición separada y chica (5G) — se llena rápido con instaladores/zips. `/` tiene 15G libres y es donde de todos modos va a vivir el Cloud Gateway (sección 7.3), así que evita el problema desde la transferencia:
```bash
sudo mkdir -p /opt/cloudgateway_staging
sudo chown $(whoami):$(whoami) /opt/cloudgateway_staging
```
Transfiere el zip (WinSCP o `scp`) a `/opt/cloudgateway_staging/`.

### 7.2 Extraer e identificar la estructura interna

```bash
cd /opt/cloudgateway_staging
unzip identityiq-CloudGateway-8.5.zip
ls
```
Trae un Tomcat propio empaquetado adentro (ej. `apache-tomcat-7.0.32/` o similar — el número de versión exacto puede variar). Confirma el nombre real de esa carpeta antes de seguir, porque las rutas de las secciones 7.3–7.6 dependen de ella:
```bash
find . -maxdepth 2 -iname "apache-tomcat*"
```
Usa esa ruta (ya sustituida como `apache-tomcat-9.0.104` en los comandos de abajo, confirmada por tu `find`).

### 7.3 Mover a su ubicación final y dar permisos

```bash
sudo mkdir -p /opt/cloudgateway
sudo mv /opt/cloudgateway_staging/* /opt/cloudgateway/
sudo rmdir /opt/cloudgateway_staging
sudo chown -R tomcat:tomcat /opt/cloudgateway
sudo chmod +x /opt/cloudgateway/apache-tomcat-9.0.104/bin/*.sh
sudo chmod +x /opt/cloudgateway/apache-tomcat-9.0.104/webapps/CloudGateway/WEB-INF/bin/*
```
Los permisos de ejecución en esas dos carpetas son obligatorios en Linux — sin esto ni arranca ni corren los comandos de configuración de 7.4.

**El zip no trae las carpetas vacías que Tomcat necesita para arrancar** (`logs/`, `temp/`, `work/`) — créalas ahora para no toparte con el error hasta el arranque en 7.6:
```bash
sudo mkdir -p /opt/cloudgateway/apache-tomcat-9.0.104/logs
sudo mkdir -p /opt/cloudgateway/apache-tomcat-9.0.104/temp
sudo mkdir -p /opt/cloudgateway/apache-tomcat-9.0.104/work
sudo chown -R tomcat:tomcat /opt/cloudgateway/apache-tomcat-9.0.104/logs /opt/cloudgateway/apache-tomcat-9.0.104/temp /opt/cloudgateway/apache-tomcat-9.0.104/work
```

### 7.4 Generar la llave secreta y reemplazar la que viene por default

El zip trae un certificado autofirmado y una llave secreta de fábrica que **sí funcionan tal cual** (podrías arrancar ya con eso), pero en un ambiente bancario conviene reemplazar la llave desde ahora, no después:

```bash
cd /opt/cloudgateway/apache-tomcat-9.0.104
sudo -u tomcat keytool -keystore cibkeystore.jck -storetype jceks -genseckey -alias 2 -keysize 128 -keyAlg AES
```
Te va a pedir dos passwords (keystore y alias) — **deben ser el mismo valor exacto**; si no coinciden, luego truena con `Given final block not properly padded`. El `alias` debe ser un número mayor a 1 (`2` es el que usa el ejemplo oficial de SailPoint, úsalo tal cual salvo que ya tengas otro esquema).

Encripta el password del keystore con la herramienta `cib` que trae el propio Cloud Gateway:
```bash
cd /opt/cloudgateway/apache-tomcat-9.0.104/webapps/CloudGateway/WEB-INF/bin
sudo -u tomcat ./cib.sh encrypt keystorePassword
```
(Te pedirá el password del keystore que definiste arriba, y te regresa el valor ya encriptado — cópialo completo.)

Edita `iiq.properties` **del Cloud Gateway** — ⚠️ es un archivo distinto al `iiq.properties` de IdentityIQ de la sección 6.3, aunque se llame igual:
```bash
sudo vim /opt/cloudgateway/apache-tomcat-9.0.104/webapps/CloudGateway/WEB-INF/classes/iiq.properties
```
Descomenta (quita el `#`) y llena estas dos líneas con la ruta completa del keystore de 7.4 y el password encriptado que acabas de generar:
```
keyStore.file=/opt/cloudgateway/apache-tomcat-9.0.104/cibkeystore.jck
keyStore.password=PEGA_AQUI_EL_VALOR_ENCRIPTADO
```

### 7.5 Usuario/password de autenticación — se deja el default (ambiente QA/temporal)

Por default el Cloud Gateway acepta usuario `cibadmin` / password `admin` para cada request que le llega desde IdentityIQ. SailPoint recomienda cambiarlo antes de producción, pero como este ambiente es QA y temporal, **se deja el default tal cual** — no se ejecuta el `cib.sh encrypt RequestPassword`, y `cib.username`/`cib.password` en `iiq.properties` quedan sin tocar (con el valor de fábrica que ya viste en la captura: `cib.username=cibadmin`, `cib.password=1:ACP:...` ya encriptado por default).

⚠️ Si este ambiente llega a promoverse a producción o a manejar datos reales, este es el primer punto a revisar — no dejar credenciales default expuestas de forma permanente.

### 7.6 Puerto y arranque

El puerto **HTTPS** default del Cloud Gateway es **8443** — distinto al 8080 de IdentityIQ, no hay conflicto ahí. Como corre en el mismo servidor, tampoco necesitas abrir una regla de firewall entre servidores para que IdentityIQ lo alcance (solo `localhost`).

**El puerto de apagado (shutdown, 8005) sí choca** — el `server.xml` de este Tomcat empaquetado trae el mismo default que el Tomcat de IdentityIQ (`/opt/tomcat`), que nunca se tocó. Con los dos corriendo en el mismo servidor, van a competir por el 8005. Cámbiaselo al del Cloud Gateway antes del primer arranque:
```bash
sudo sed -i 's/<Server port="8005" shutdown="SHUTDOWN">/<Server port="8006" shutdown="SHUTDOWN">/' /opt/cloudgateway/apache-tomcat-9.0.104/conf/server.xml
```

**Deja `JAVA_HOME` permanente** en vez de tener que especificarlo cada vez — Tomcat lee automáticamente `bin/setenv.sh` si existe:
```bash
sudo tee /opt/cloudgateway/apache-tomcat-9.0.104/bin/setenv.sh <<'EOF'
export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-17.0.19.0.10-2.el9.x86_64
EOF
sudo chown tomcat:tomcat /opt/cloudgateway/apache-tomcat-9.0.104/bin/setenv.sh
sudo chmod +x /opt/cloudgateway/apache-tomcat-9.0.104/bin/setenv.sh
```
Sin este archivo, `catalina.sh` no siempre resuelve bien `JRE_HOME` bajo `sudo -u tomcat` (lo vas a ver como `Using JRE_HOME: /` en el log, y el arranque falla por no encontrar java).

Arráncalo:
```bash
sudo -u tomcat /opt/cloudgateway/apache-tomcat-9.0.104/bin/startup.sh
sleep 3
ps -ef | grep -i cloudgateway
sudo tail -20 /opt/cloudgateway/apache-tomcat-9.0.104/logs/catalina.out
```
Debe mostrar `Using JRE_HOME:` con la ruta real del JDK, un proceso `java` corriendo en el `ps`, y `Server startup in [XXXX] milliseconds` sin ningún `SEVERE` después. Confirma que responde:
```bash
curl -k -I https://localhost:8443
```

### 7.7 Crear la aplicación Cloud Gateway en IdentityIQ

En IIQ: **Applications → Application Definition → Add New Application → Type: Cloud Gateway**.

**Pestaña Details:** `Name` (ej. `Cloud Gateway`) y `Owner` (`spadmin`) son los únicos campos obligatorios — `Revoker`, `Proxy Application` y `Profile Class` se dejan vacíos, y los 4 checkboxes (Authoritative Application, Case Insensitive, Native Change Detection, Maintenance Enabled) sin marcar; ninguno aplica al Cloud Gateway en sí.

**Pestaña Configuration:**
| Campo | Valor |
|---|---|
| IdentityIQ Cloud Gateway Host | `localhost` |
| IdentityIQ Cloud Gateway Port | `8443` |
| Username | `cibadmin` |
| Password | `admin` (default de fábrica — se dejó así en 7.5 por ser ambiente QA/temporal) |
| SSL Certificate (si aparece) | `Trust All` |

Guarda y corre **Test Connection**.

**Si el Test Connection falla con `(unsupported_certificate) Certificates do not conform to algorithm constraints`:** el certificado autofirmado que trae el zip de fábrica (`keystore/mykeystore.keystore`, alias `tomcat`, password `trustno1`) fue generado con parámetros que Java 17 ya rechaza. Regénéralo con el mismo archivo/alias/password para no tener que tocar `server.xml`:
```bash
cd /opt/cloudgateway/apache-tomcat-9.0.104/keystore
sudo mv mykeystore.keystore mykeystore.keystore.bak
sudo -u tomcat keytool -genkeypair -alias tomcat -keyalg RSA -keysize 2048 -sigalg SHA256withRSA -validity 3650 \
  -keystore mykeystore.keystore -storepass trustno1 -keypass trustno1 \
  -dname "CN=localhost, OU=IGA, O=BancoBase, L=CDMX, ST=CDMX, C=MX"
sudo -u tomcat /opt/cloudgateway/apache-tomcat-9.0.104/bin/shutdown.sh
sleep 2
sudo -u tomcat /opt/cloudgateway/apache-tomcat-9.0.104/bin/startup.sh
```
Confirma con `curl -k -I https://localhost:8443` (debe regresar `200`) y reintenta **Test Connection** en IIQ.

Después, por cada app real del banco que vaya a intermediar, se crea una aplicación aparte en IIQ configurada como proxy a través de esta.

---

## 8. Instalar el IQService en Windows

### 8.1 Prerrequisito: .NET Framework 4.5+
```powershell
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full\" -Name Release -ErrorAction SilentlyContinue | Select Release
```
Si es menor a 4.5, instala .NET Framework 4.8 antes de continuar.

### 8.2 Transferir el IQService.zip (CyberArk)
Ya está listo en el servidor Linux en `/opt/tomcat/webapps/identityiq/WEB-INF/bin/win/IQService.zip` (quedó incluido al desplegar el WAR, sección 6.1).

**Esa carpeta es de `tomcat:tomcat`** — tu usuario normal no tiene permiso de entrar ahí vía WinSCP y da `Permission denied`. Cópialo primero a tu home con `sudo` (por SSH/PuTTY, no WinSCP):
```bash
sudo cp /opt/tomcat/webapps/identityiq/WEB-INF/bin/win/IQService.zip ~/IQService.zip
sudo chown $(whoami):$(whoami) ~/IQService.zip
```
Ahora sí bájalo por WinSCP desde tu home, y súbelo a Windows vía CyberArk, a `C:\iqservice\IQService.zip`.

### 8.3 Decidir la cuenta de servicio antes de instalar
En el nodo Windows ya existe la cuenta `Sailpoint.qa`, con password gestionado (rotado) por CyberArk. Si el servicio del IQService va a correr bajo esa cuenta ("Log On As"), confirma primero con quien administra CyberArk si tiene activo el plugin de gestión de cuentas de servicio de Windows — sin eso, cuando CyberArk rote el password, el servicio se queda con la credencial vieja y falla al reiniciar. Si no está ese plugin activo, es más seguro usar una cuenta dedicada sin rotación automática, o la cuenta local del sistema.

**Decisión tomada:** se usa `usr_qasailpoint`, una cuenta dedicada sin rotación automática — distinta de `Sailpoint.qa` — para correr el servicio.

**Si ya habías avanzado con otra cuenta y necesitas empezar limpio con `usr_qasailpoint`:**
1. Confirma que `usr_qasailpoint` es admin local (lo necesitas para los pasos siguientes): `net localgroup Administrators`.
2. Ubica los archivos/carpeta de la instalación anterior, sin importar de qué cuenta son: `dir C:\ /s /b | findstr /i iqservice`.
3. Revisa si ya se llegó a instalar el servicio: `sc query IQService`. Si dice que no existe, solo hay archivos sueltos que limpiar (ve al punto 5). Si regresa un estado, sigue al punto 4.
4. Desinstálalo desde su carpeta original: `sc qc IQService` (para ver `BINARY_PATH_NAME`), `cd` a esa ruta, y `IQService.exe -u`. Si `sc query IQService` lo sigue mostrando después, fuerza `sc delete IQService`.
5. Limpia la carpeta vieja: `takeown /f "<ruta_vieja>" /r /d y`, `icacls "<ruta_vieja>" /grant Administrators:F /t`, `rmdir /s /q "<ruta_vieja>"`.
6. Retransfiere el zip (8.2) ya logueado con `usr_qasailpoint`, a una carpeta fija nueva (`C:\iqservice\IQService.zip`), y continúa con 8.4 desde ahí.

### 8.4 Instalar y arrancar el servicio
```cmd
tar -xf IQService.zip
IQService.exe -i
IQService.exe -s
```
**El nombre real del servicio no es `IQService` — es `IQService-Instance1`** (default cuando no se usa `-n`). Verifica con ese nombre, no con "IQService" a secas:
```cmd
sc query IQService-Instance1
```
También lo puedes confirmar en `services.msc`, buscando "SailPoint IQService-Instance1".

**Si `-i` da `ERROR: Please install from another location as this location already exists in registry!`:** es rastro de un intento de instalación anterior desde esa misma ruta (`C:\iqservice`) que si sí alcanzó a registrar el servicio (con el nombre real `IQService-Instance1`, por eso un `sc query IQService` a secas engaña diciendo "no existe"). Desinstálalo con el mismo binario antes de reintentar — no hace falta pelear con el registro a mano:
```cmd
cd C:\iqservice
IQService.exe -u
sc query IQService-Instance1
```
Confirmado que ya no existe, reinstala normal (`IQService.exe -i` y `-s` de arriba).

**Configura el "Log On As" del servicio** — el `-i` lo deja corriendo con la cuenta con la que abriste la sesión (ej. la de administrador de CyberArk), no con la cuenta de servicio decidida en 8.3:
1. `services.msc` → **SailPoint IQService-Instance1** → pestaña **Log On** → **This account**.
2. Captura `usr_qasailpoint` y su password. Si es cuenta de **dominio** (lo normal), el picker de Windows puede buscar por default solo en la máquina local y decir "cannot be found" — en ese caso, clic en **Locations...** y selecciona el dominio (no el nombre de la máquina) antes de volver a escribir el usuario y darle **Check Names**.
3. Aplica y reinicia el servicio (clic derecho → Restart).
4. Confirma que la columna **Log On As** ya diga `usr_qasailpoint@bancobase.com` (no `Local System`) y que **Status** siga en `Running`. ✅ Confirmado — servicio corriendo bajo la cuenta correcta.

**⚠️ TLS por default:** el instalador de esta versión deja el puerto 5050 configurado directo en **TLS**, no en plano — el propio log lo advierte ("please ensure to enable TLS configuration flag from source/application"). Cuando configures en IIQ la aplicación que usa este IQService (8.5, AD, etc.), marca el checkbox de **Enable TLS**, o la conexión falla por protocolo aunque el puerto y el firewall estén bien.

**[Windows Firewall]** Abre el puerto usado (5050) para conexiones entrantes desde `10.50.54.147`.

### 8.5 Conectar IdentityIQ con el IQService — hecho

Se creó la aplicación **`Active Directory - QA`** (tipo `Active Directory - Direct`) apuntando al **mismo forest real de producción** usado por la app `BancoBase-Application-DirectorioActivo` — no es un AD aislado de prueba, QA lee identidades reales del banco:

| Campo | Valor |
|---|---|
| IQService Host | `10.50.53.86` |
| IQService Port | `5050` |
| Use TLS | ✅ (obligatorio, ver 8.6). **Verificar en el XML vivo:** el 19/10/2026 estaba vacío (8.7) |
| Forest Name | `dombase` |
| Global Catalog Server | `MTY-ALE-PMDC003.dombase.net:3268` |
| Domain DN | `DC=dombase,DC=net` |
| Domain Server | `MTY-ALE-PMDC002.dombase.net` |
| User Search Scope | `OU=Usuarios,DC=dombase,DC=net` y `OU=Disabled_Users,OU=Disabled,OU=Banco...` (copiado de la app de prod), filtro `(&(objectClass=User)(objectCategory=Person))` |

**Test Connection: ✅ exitoso.**

### 8.6 Troubleshooting real de 8.5 — por si se repite en otro ambiente

Cuatro problemas distintos, en cascada, antes de que el Test Connection pasara:

**1. Connection refused (Linux → Windows, puerto 5050) — firewall de red entre subredes**
Mismo patrón que ya se vivió con el puerto 8080 (sección 6.5). Windows Firewall local ya estaba bien configurado desde el inicio (`Get-NetFirewallRule` confirmó regla `Allow`, `RemoteAddress: 10.50.54.147` exacto) — el bloqueo estaba en el firewall perimetral entre los segmentos/VLANs de los dos servidores. Se resolvió con un ticket a redes pidiendo TCP 5050, origen `10.50.54.147` → destino `10.50.53.86`, mismo formato que el ticket del 8080.
Diagnóstico usado: `nc -zv 10.50.53.86 5050` desde Linux (refused, repetible) vs `Test-NetConnection -ComputerName localhost -Port 5050` en el propio Windows (exitoso) — confirma que el servicio sí escuchaba y el problema estaba en la red intermedia.

**2. TLS: `PKIX path building failed` — certificado del IQService no confiado por Java**
El Tomcat de Linux no confiaba en el certificado que presenta el IQService al hacer el handshake TLS. Se resolvió exportando el certificado e importándolo al truststore de Java que usa Tomcat:
```bash
openssl s_client -connect 10.50.53.86:5050 -showcerts
# confirmar que muestra el certificado, luego:
echo | openssl s_client -connect 10.50.53.86:5050 -showcerts 2>/dev/null | openssl x509 -outform PEM > /home/<usuario>/certs/iqservice.pem
sudo $JAVA_HOME/bin/keytool -import -trustcacerts -alias iqservice -file /home/<usuario>/certs/iqservice.pem -keystore $JAVA_HOME/lib/security/cacerts -storepass changeit
sudo systemctl restart tomcat
```
Para verificar que quedó importado sin pelear con rutas de `$JAVA_HOME` concatenadas por accidente (ver nota de copy/paste abajo), usar la bandera `-cacerts` en vez de escribir la ruta a mano:
```bash
sudo $JAVA_HOME/bin/keytool -list -alias iqservice -cacerts -storepass changeit
```

**3. `Client Authentication Failed` — IQService User/Password son obligatorios con TLS**
Confirmado en documentación oficial de SailPoint: cuando **Use TLS** está activado en la app, el **Client Authentication es obligatorio** — los campos `IQService User` / `IQService Password` dejan de ser opcionales. No es la cuenta de servicio de Windows (`usr_qasailpoint` como "Log On As"); es una identidad aparte que hay que registrar explícitamente en el propio IQService:
```cmd
cd C:\iqservice
IQService.exe -a dombase\usr_qasailpoint
sc stop IQService-Instance1
sc start IQService-Instance1
```
Y en IIQ, llenar **IQService User** = `dombase\usr_qasailpoint` (mismo formato `dominio\usuario`) y **IQService Password** = password real de esa cuenta. El password no se guarda en el IQService — se valida contra Windows en cada request.

**4. Dominio NetBIOS incorrecto — `BANCOBASE` no es el dominio real**
Primer intento usó `BANCOBASE\usr_qasailpoint` en el campo IQService User, pero el dominio NetBIOS real es `dombase` (confirmado con `whoami` en el servidor Windows, coincide con el Forest Name ya usado en 8.5). Corregido registrando la identidad de nuevo con `dombase\usr_qasailpoint` y actualizando el campo en IIQ. **El 19/10/2026 el XML vivo volvió a traer `BANCOBASE\usr_qasailpoint` y `useTLSForIQService` vacío**; ver 8.7.

**Nota sobre copy/paste vía RDP:** durante todo este proceso, el copy/paste hacia las sesiones RDP corrompió caracteres de forma repetida y silenciosa — `$` perdidos antes de `JAVA_HOME`, guiones pegados a la ruta siguiente (`-keystore -/usr/lib/...`), líneas completas concatenadas sin salto de línea, "trustcacerts" convertido en "trustcerts". Cuando un comando de `keytool` truena con errores que no tienen sentido a simple vista, **revisar carácter por carácter antes de re-ejecutar**, o mejor, escribir el bloque completo dentro de `nano` primero (donde el pegado solo inserta texto sin ejecutar nada) y correrlo como script con `bash archivo.sh`.

### 8.7 IQService en provisioning: tres fallas en cascada (19/10/2026, al probar Unlock)

El Test Connection y la agregación pasaron desde 8.5, pero **el primer provisioning real (Unlock) falló**. La razón: el conector de AD **lee por LDAP directo** y solo usa el IQService para escribir (Unlock, SetPassword, Enable/Disable, Create). Que la agregación funcione no prueba que el canal con el IQService funcione. (Esto corrige la suposición de 18.6, que daba por buena la credencial porque la agregación traía cuentas.)

| # | Síntoma en Tomcat (`catalina.out`) | Síntoma en Windows (`C:\iqservice\IQTrace.log`) | Causa | Arreglo |
|---|---|---|---|---|
| 1 | `GeneralException: Connection reset` (`SocketException` en `RPCService.execute`) | `RpcHandler ... IOException: The handshake failed due to an unexpected packet format` | `useTLSForIQService` vacío en el XML vivo de la app (`<Boolean></Boolean>` = falso): el conector hablaba en claro con un IQService que exige TLS | Poner `true` (Debug → Object Browser → Application → `Active Directory - QA`) |
| 2 | `Error(s) reported back from the IQService - Client Authentication Failed: Please validate your credentials and IQService Configuration` | `Client authentication failed with error - The user name or password is incorrect` (`Impersonator.validateClient`) | `IQServiceUser` venía como `BANCOBASE\usr_qasailpoint`; el NetBIOS real es `DOMBASE` (`whoami` en el Windows → `dombase\usr_qasailpoint`; `$env:USERDOMAIN` → `DOMBASE`) y/o el password guardado no coincidía | `IQServiceUser` = `dombase\usr_qasailpoint` y re-escribir `IQServicePassword`. Se cambiaron juntos, no se aisló cuál de los dos fallaba |
| 3 | `Error(s) reported back from the IQService - Error occurred while unlocking the account CN=...  Access is denied. HRESULT:[0x80070005]` | `ADConnectorServices ERROR: Error occurred while unlocking the account ... Access is denied` | Canal y credenciales correctos; **AD rechaza la escritura**: `dombase\usr_qasailpoint` no tiene permiso sobre `lockoutTime` | Delegación en AD (16.14) |

**Notas**
- Lo de la falla 1 contradice 8.5/8.6, que decían "Use TLS ✅" y usuario `dombase`. **No se sabe cuándo se perdió** (por confirmar: algún import de la app, 18.5/18.9, pudo reintroducir el XML sin esos valores). **Después de cualquier import de `Active Directory - QA`, verificar los cuatro valores:** `IQServiceHost` (`10.50.53.86`), `IQServicePort` (`5050`), `IQServiceUser` (`dombase\usr_qasailpoint`) y `useTLSForIQService` (`true`).
- **Descartado:** que `iiq console` use otra JVM. Tomcat y la consola usan el mismo Java 17.0.19 (`/usr/lib/jvm/java-17-openjdk-17.0.19.0.10-2.el9.x86_64`), y la regla corrida como tarea dentro de Tomcat falló igual.
- Al editar `IQServicePassword` en Debug se teclea en claro y IIQ lo cifra al guardar. Por confirmar que quedó como `1:ACP:...` reabriendo el objeto; si sigue legible, cambiarlo desde Applications → Application Definition → Configuration (campo enmascarado).
- En `iiq console`, `export /tmp/ad-qa.xml Application "Active Directory - QA"` dio `Unknown class` (sintaxis por confirmar). Un `/tmp/ad-qa.xml` viejo hizo que `grep`/`sed` mostraran valores desactualizados aunque el cambio ya estaba guardado: confiar en la UI.
- Ya con el canal bueno, el IQService contesta con el error real del AD en vez de cortar la conexión. Un `forcibly closed` en `IQTrace.log` a la misma hora que ese error es solo el cierre posterior de la conexión.
- **La falla 3 persistió el 20/10/2026** (12:02:14) después de que AD delegara Read/Write `lockoutTime` a `usr_qasailpoint`. Se resolvió el 21/10/2026 sin cambios en SailPoint, tras delegar también a `usrsailqa`. **Causa no confirmada**; lo más probable es propagación de la herencia a `slunam`. Ver 16.14.

---

## 9. Aplicar el patch 8.5p1 (después de validar el GA)

> **Nota 21/12/2026:** con el upgrade de QA a 9.0 (sección 19.B) este parche probablemente ya no se aplique. Solo si SailPoint confirma que la ruta 8.5 GA → 9.0 exige un parche intermedio.

Solo hasta que confirmes login exitoso en la sección 6.6 con el GA corriendo bien:

1. Verifica el contenido del patch — trae solo scripts `upgrade_*`, no `create_*`:
   ```bash
   find ~/iiq_install -iname "identityiq-8.5p1.jar"
   mkdir ~/iiq_install/identityiq_staging_p1
   cd ~/iiq_install/identityiq_staging_p1
   jar -xvf ~/iiq_install/identityiq-8.5p1.jar
   ls doc/   # revisa si trae instrucciones específicas de este patch
   ```
2. Para el patch generalmente hay que: parar Tomcat, sobreponer el `WEB-INF` del patch sobre el desplegado en `/opt/tomcat/webapps/identityiq/`, correr `upgrade_identityiq_tables-8.5p1.mysql` contra la base ya creada, y reiniciar Tomcat. Los pasos exactos varían por versión — el `doc/` del patch (si trae README o release notes) es la fuente más confiable para esto.
3. Después del patch, verifica la versión desde la UI (Configuración del sistema → About, o el pie de página) para confirmar que el parche aplicó.

## 10. Integración SSO con Okta (resuelve la sección 6.7)

### 10.1 Valores enviados al equipo de Okta (lado SP)

| Campo | Valor |
|---|---|
| **Entity ID** (Audience URI / SP Entity ID) | `https://iga-qa.bancobase.net/identityiq` |
| **ACS URL** (Single sign on URL) | `https://iga-qa.bancobase.net/identityiq/home.jsf` |
| SAML Binding | HTTP-POST |
| Name ID Format | `emailAddress` |

### 10.2 Metadata recibida de Okta (lado IdP)

- **SSO URL:** `https://secure.bancobase.com/app/bancobase_sailpointqa_1/exk26kbz4jdxOIcVU1d8/sso/saml`
- **Entity ID / Issuer:** `http://www.okta.com/exk26kbz4jdxOIcVU1d8`
- **Certificado X.509:** vigente hasta 2036

### 10.3 Configuración en IIQ

Ícono de engrane → **Global Settings → Login Configuration → SSO Configuration**:

1. Marca **"Enable SAML Based Single Sign-On (SSO)"**.
2. Pega la SSO URL y el Entity ID/Issuer de Okta (sección 10.2).
3. Pega el certificado X.509 de Okta.
4. Configura los valores del SP (sección 10.1): Entity ID, ACS URL, binding HTTP-POST, NameID format `emailAddress`.
5. **Guarda a mano, antes de seguir:** `http://localhost:8080/identityiq/login.jsf?prompt=true` — login directo que evita el SSO, para no quedarte fuera si algo queda mal configurado. **Nota:** una vez habilitado SAML SSO, el logout normal de la UI se deshabilita.

### 10.4 Regla de correlación por email — ✅ Hecho

La regla de ejemplo de SailPoint (`IdentityNowSAML`) correlaciona por **username**, pero el NameID Format que configuramos es `emailAddress` — con la regla default, el lookup casi seguro falla. Se creó una regla nueva que busca el Identity por el atributo `email` en vez de por username:

```xml
<?xml version='1.0' encoding='UTF-8'?>
<!DOCTYPE Rule PUBLIC "sailpoint.dtd" "sailpoint.dtd">
<Rule language="beanshell" name="Okta Email Correlation" type="SAMLCorrelation">
  <Signature>
    <Inputs>
      <Argument name="log">
        <Description>Logger to take care of logging.</Description>
      </Argument>
      <Argument name="context">
        <Description>SailPointContext</Description>
      </Argument>
      <Argument name="assertionAttributes">
        <Description>Map of attributes taken from the SAML assertion</Description>
      </Argument>
    </Inputs>
    <Returns>
      <Argument name="ident">
        <Description>Matching identity based on the nameId (email) taken from assertionAttributes</Description>
      </Argument>
    </Returns>
  </Signature>
  <Source><![CDATA[
        import sailpoint.object.Identity;
        import sailpoint.object.Filter;
        import sailpoint.object.QueryOptions;
        import java.util.List;

        // Okta SAML Name ID Format is set to emailAddress, so nameId
        // arrives here as the user's email, not their IIQ username.
        String nameId = (String) assertionAttributes.get("nameId");
        Identity ident = null;

        if (nameId != null) {
            QueryOptions qo = new QueryOptions();
            qo.addFilter(Filter.ignoreCase(Filter.eq("email", nameId)));
            List identities = context.getObjects(Identity.class, qo);

            if (identities != null && identities.size() == 1) {
                ident = (Identity) identities.get(0);
            } else if (identities != null && identities.size() > 1) {
                log.error("Multiple identities found with email: " + nameId);
            } else {
                log.warn("No identity found with email: " + nameId);
            }
        }

        return ident;
    ]]></Source>
</Rule>
```

**Importar y seleccionar:**
1. **Global Settings → Import from File** → sube este XML como `OktaEmailCorrelation.xml`.
2. Regresa a **SSO Configuration** → dropdown **SAML Correlation Rule** → cambia de `IdentityNowSAML` a **`Okta Email Correlation`**.
3. Guarda.

⚠️ **Gotcha real al importar — error de XML, no de SailPoint:** el primer intento de import falló con `Line: 38 Column:37: The entity name must immediately follow the '&' in the entity reference`. Causa: el código Beanshell dentro de `<Source>` tiene un `&&` (AND lógico), y XML interpreta cualquier `&` suelto como inicio de una entidad (`&amp;` etc.) — sin `CDATA`, el parser truena ahí. **Fix:** envolver todo el contenido de `<Source>` en `<![CDATA[ ... ]]>`. El XML de arriba ya viene con ese fix aplicado — si se necesita regenerar esta regla desde cero, no quitar el CDATA.

**✅ Confirmado:** import exitoso con el XML corregido (CDATA), regla seleccionada en el dropdown, guardada, y persistencia confirmada tras refrescar la página.

### 10.5 Validar sin identidades agregadas todavía

Como aún no se ha corrido ninguna agregación real (AD sigue pendiente del IQService, sección 8), hay dos formas de validar sin datos reales:

- **Opción 1 (solo lectura):** revisa `catalina.out` buscando el warning `No identity found with email:` — confirma que el mecanismo SAML llega hasta el lookup, sin necesidad de que exista una identidad real.
- **Opción 2 (prueba end-to-end real):** edita la identidad `spadmin` (Identities → Identity Warehouse → `spadmin` → atributos) y agrégale tu propio correo en el atributo `email`. Si el login vía Okta te deja entrar como `spadmin`, el flujo completo (SAML + correlación) está confirmado.

No le confirmes al equipo de Okta que "ya quedó" hasta pasar por la Opción 2 con éxito.

### 10.6 Corregir el "Application username format" en Okta — 🔄 en progreso con el equipo de Okta

Se asignó la app en Okta usando tu correo, pero el **formato de Application username quedó en su valor por default (ID interno)**, no en Email — eso significa que el NameID real que llega a IIQ no es tu correo, así que la regla de correlación de 10.4 no va a matchear nada aunque esté bien seleccionada.

1. Okta Admin → **Applications** → la app de SailPoint (`bancobase_sailpointqa_1`).
2. Pestaña **Sign On** → baja hasta **Credentials Details**.
3. Cambia **Application username format** a **Email**.
4. En **Update application username on**, deja "Create and update" para que corrija también tu asignación ya existente (o quítate y vuelve a asignarte la app si no se refresca solo).
5. En **Edit SAML Integration**, confirma también que el campo **Name ID** (Attribute Statements / General) esté mapeado a `user.email` y no solo el *formato* — puede estar declarado como `emailAddress` en formato pero seguir tomando `user.login` como valor real.
6. Guarda.

Para confirmar qué NameID se está mandando sin depender de que el front end de IIQ esté accesible (ver 10.7), instala la extensión **SAML-tracer** (Chrome/Firefox) antes de intentar el login — captura el SAMLResponse completo en Base64 aunque la página final no cargue.

**Estado:** el equipo de Okta está aplicando directamente este cambio (pasos 1–6). **Pendiente al retomar:** confirmar con ellos que ya quedó, y correr la verificación con SAML-tracer.

### 10.7 Bloqueo de acceso: DNS activo, reverse proxy 443 aún no existe

Con el registro DNS de `iga-qa.bancobase.net` ya activo, **el flujo SAML siempre termina ahí** (POST al ACS URL registrado en Okta), sin importar si entras desde el dashboard de Okta, desde `localhost`, o directo — el túnel SSH solo mapea `localhost:8080` a Tomcat, no hace que `iga-qa.bancobase.net` resuelva a eso ni hable HTTPS. Como el reverse proxy en el 443 (la sección de red pendiente, ver 10.9) nunca se implementó, nada escucha ahí — de ahí el `ERR_CONNECTION_TIMED_OUT` / "no se puede mostrar la página".

**Workaround local temporal** (solo para seguir probando la lógica de correlación mientras el proxy real avanza — no reemplaza la prueba real ni sirve para decirle a Okta que "ya quedó"):

1. Confirma que tu túnel SSH sigue vivo (`localhost:8080` → `10.50.54.147:8080`).
2. Edita el archivo hosts de tu máquina (`C:\Windows\System32\drivers\etc\hosts`) y agrega:
   ```
   127.0.0.1   iga-qa.bancobase.net
   ```
   Esto hace que *solo en tu máquina* ese hostname resuelva a localhost en vez del DNS real.
3. Tomcat habla HTTP plano en el 8080 — necesitas algo que reciba HTTPS en el 443 local y reenvíe a tu túnel. Opciones ligeras:
   - **stunnel** en Windows: escucha `443` con un certificado autofirmado y reenvía a `127.0.0.1:8080`.
   - O un **nginx local** con `listen 443 ssl; proxy_pass http://127.0.0.1:8080;`.
4. Intenta el login otra vez. El navegador va a marcar el certificado como no confiable — es esperado (self-signed), acepta la excepción.
5. Si 10.4 y 10.6 ya están corregidos, deberías caer al home de IdentityIQ autenticado.

### 10.7b SSO validado en QA con el atajo local (21/10/2026) ✅
Cadena usada: navegador → `https://iga-qa.bancobase.net` (hosts → `127.0.0.1`) → stunnel (443, certificado autofirmado con CN `iga-qa.bancobase.net`) → túnel SSH de PuTTY (`L8080 → 10.50.54.147:8080`, con keepalive de 30 s) → Tomcat. Los tres elementos hacen falta: el túnel lleva el puerto, hosts hace que el nombre apunte a la PC, stunnel pone el HTTPS.

**Reglas aprendidas**
- IIQ 8.5 solo hace SSO iniciado desde Okta (clic en el ícono de la app). Entrar directo a `/identityiq` muestra el login local, no redirige a Okta.
- Error `Credential certificate cannot be null` (con `DerValue`/`X509CertImpl` antes en el log): IIQ no pudo leer el certificado de Okta pegado en SSO Configuration. Se corrigió descargando de nuevo el certificado Active de Okta (Sign On → SAML Signing Certificates → Actions → Download certificate) y pegándolo completo.
- Tras el SSO, IIQ redirige a `http://iga-qa.bancobase.net/...` porque Tomcat no sabe que hay HTTPS delante. Workaround: cambiar a `https` a mano en la barra. Definitivo: el nginx real debe mandar `X-Forwarded-Proto` (o el conector de Tomcat con `scheme="https"` y `proxyPort="443"`).
- Si "This site can't be reached": primero `Test-NetConnection 127.0.0.1 -Port 8080` (túnel caído) y `netstat -ano | findstr :443` (stunnel).
- El NameID correlacionó con la identidad `26634` (correo `slunam@bancobase.com`).

### 10.8 Login directo de emergencia

Mientras el SSO no esté 100% validado, ten a la mano el login que evita SAML por completo (vía el túnel SSH):
```
http://localhost:8080/identityiq/login.jsf?prompt=true
```
⚠️ La documentación oficial de SailPoint (varias versiones, 8.3–8.4) trae esta URL mal escrita como `/identityiq/spt/login.jsf` — es un typo que arrastran ellos mismos y da 404. La ruta real, confirmada, es sin el `spt/`.

### 10.9 Acceso interno por nginx en 443 — ✅ HECHO (04/11/2026)

**Decisión (vigente):** acceso **solo interno**, sin exposición a internet; **ya no se usa Imperva** (ni LB externo, NAT ni DMZ). Un nginx propio en el nodo Linux (`10.50.54.147`) termina TLS en el **443** y reenvía a Tomcat (`127.0.0.1:8080`). Se conserva el 443 estándar para que `https://iga-qa.bancobase.net/identityiq` y `.../home.jsf` (Entity ID / ACS URL ya enviados a Okta) sigan válidos sin volver a coordinar con Okta.

**Resultado:** desde el navegador se entra directo a `https://iga-qa.bancobase.net/identityiq/`, el candado sale válido y Okta autentica y deja pasar a IIQ. El CSR a Gilberto Ruiz Camarillo (plan anterior) ya no hizo falta: se usó el wildcard de 10.10.

**Procedimiento ejecutado (para repetir o replicar):**

1. **Instalar nginx.** `sudo dnf install -y nginx` **falla** en este servidor con `No available modular metadata for modular package` (dnf elige la 1.26, que es modular, y el repo no publica los metadatos del módulo). Se resolvió instalando la versión **no modular** de la lista de `sudo dnf --showduplicates list nginx` (las de época `2:1.20.1-...`, no las `1:1.22/1.24` ni `2:1.26`):
   ```bash
   sudo dnf install -y nginx-2:1.20.1-28.el9_8.2
   nginx -v        # nginx/1.20.1
   ```
2. **Fullchain** (certificado + intermedio; el root no se manda):
   ```bash
   cd ~/certs
   awk '/BEGIN CERTIFICATE/{n++} n==1' gd_bundle-g2.crt > gd_intermedio-g2.crt
   ( cat 7a8846ba23e677ee.crt; echo; cat gd_intermedio-g2.crt ) > bancobase2026net-fullchain.crt
   openssl verify -untrusted gd_intermedio-g2.crt 7a8846ba23e677ee.crt   # OK
   ```
3. **Copiar cert y llave** (con `cp`, no `mv`, para que tomen el contexto SELinux correcto; `private` queda 700 de root, así que listarlo requiere `sudo`):
   ```bash
   sudo mkdir -p /etc/pki/nginx/private
   sudo cp ~/certs/bancobase2026net-fullchain.crt /etc/pki/nginx/
   sudo cp ~/certs/bancobase2026net.key /etc/pki/nginx/private/
   sudo chown -R root:root /etc/pki/nginx
   sudo chmod 644 /etc/pki/nginx/bancobase2026net-fullchain.crt
   sudo chmod 700 /etc/pki/nginx/private
   sudo chmod 600 /etc/pki/nginx/private/bancobase2026net.key
   sudo restorecon -Rv /etc/pki/nginx
   ```
4. **`/etc/nginx/conf.d/iga-qa.conf`** (crear con heredoc `sudo tee ... <<'EOF'`; ⚠️ al pegar en `nano` se coló una línea `nginx` antes de `server {` y `nginx -t` dio `unknown directive "nginx"`: la primera línea debe ser `server {`):
   ```nginx
   server {
       listen 443 ssl;
       server_name iga-qa.bancobase.net;

       ssl_certificate     /etc/pki/nginx/bancobase2026net-fullchain.crt;
       ssl_certificate_key /etc/pki/nginx/private/bancobase2026net.key;
       ssl_protocols TLSv1.2 TLSv1.3;
       ssl_prefer_server_ciphers on;
       ssl_session_cache shared:SSL:10m;

       add_header Strict-Transport-Security "max-age=31536000" always;

       client_max_body_size 50m;
       proxy_buffer_size 16k;
       proxy_buffers 8 16k;
       large_client_header_buffers 4 16k;

       location = / { return 302 /identityiq/; }

       location /identityiq {
           proxy_pass http://127.0.0.1:8080;
           proxy_set_header Host              $host;
           proxy_set_header X-Real-IP         $remote_addr;
           proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
           proxy_set_header X-Forwarded-Proto https;
           proxy_read_timeout 300s;
       }
   }
   ```
5. **Validar y arrancar:**
   ```bash
   sudo nginx -t
   sudo setsebool -P httpd_can_network_connect 1     # sin esto SELinux bloquea nginx -> 8080 (502)
   sudo firewall-cmd --permanent --add-service=https && sudo firewall-cmd --reload
   sudo systemctl enable --now nginx
   ```
6. **Tomcat detrás de HTTPS.** Respaldo en `/var/tmp/server.xml.antes-nginx-<fecha>` y, dentro de `<Host name="localhost">` (antes del `AccessLogValve`), esta Valve; valida con `xmllint --noout` y reinicia Tomcat. Corrige el redirect a `http://` tras el SSO (10.7b) y deja la IP real en el access log. Se usa `RemoteIpValve` y **no** `proxyName/scheme` en el conector para que el túnel SSH a `localhost:8080` siga sirviendo de acceso de emergencia (10.8):
   ```xml
   <Valve className="org.apache.catalina.valves.RemoteIpValve"
          remoteIpHeader="X-Forwarded-For"
          protocolHeader="X-Forwarded-Proto"
          internalProxies="127\.0\.0\.1" />
   ```
7. **Prueba local:** `curl -sI --resolve iga-qa.bancobase.net:443:127.0.0.1 https://iga-qa.bancobase.net/identityiq/` → `HTTP/1.1 200`, `Server: nginx/1.20.1`, `Strict-Transport-Security`, y sin error de certificado (el `curl` no usa `-k`). Sale 200 y no 302 porque `/identityiq/` ya es la página de login; el 302 es de `/identityiq` sin diagonal.
8. **Prueba real:** ventana privada → `https://iga-qa.bancobase.net/identityiq/` → desde Okta, ícono de `bancobase_sailpointqa_1` → llega a IIQ en https. ✅

**Pendientes de este hilo:**
- **Cerrar el 8080 hacia la red** (`address="127.0.0.1"` en el conector de Tomcat) cuando se confirme que nada externo lo usa; el túnel SSH sigue funcionando porque apunta a `127.0.0.1:8080`. Respaldar `server.xml` antes.
- **Por confirmar:** si el registro DNS interno de `iga-qa.bancobase.net` ya resuelve a `10.50.54.147` para todas las subredes de usuarios y si el 443 está abierto desde ellas (la prueba del 04/11 fue desde la red del usuario). Verificarlo con `nslookup` y `Test-NetConnection -Port 443` desde la subred de los futuros pilotos antes de ampliar el piloto.
- **Limpieza en la laptop:** quitar la línea de `iga-qa` del archivo hosts y detener/desinstalar stunnel (ya no hacen falta).
- **Renovación del wildcard:** vence el **19/02/2027**. Al renovar, reemplazar `bancobase2026net-fullchain.crt` y la llave en `/etc/pki/nginx/` (mismos permisos y `restorecon`) y `sudo systemctl reload nginx`.

### 10.10 Certificado wildcard `*.bancobase.net` — identificado y en uso (04/11/2026)

**Archivos** (en `/home/slunam/certs/`): `7a8846ba23e677ee.crt` (certificado; el `.pem` tiene el mismo fingerprint, es el mismo certificado), `gd_bundle-g2.crt` (intermedio + root de GoDaddy) y `bancobase2026net.key` (llave, **no** viene de GoDaddy: sale de donde se generó el CSR). Los zips de GoDaddy traen variantes por plataforma (IIS, Apache, "otros"); se usó el de "otros".

**Verificado con OpenSSL:**
- Subject `CN=*.bancobase.net`; SAN `DNS:*.bancobase.net, DNS:bancobase.net`.
- Issuer `Go Daddy Secure Certificate Authority - G2` (CA **pública**: los navegadores ya confían, no hizo falta la CA interna).
- Vigencia: **10/02/2026 a 19/02/2027**.
- La llave corresponde al certificado (el md5 del módulo coincide en ambos) y **no** tiene passphrase.
- `openssl verify -untrusted gd_intermedio-g2.crt 7a8846ba23e677ee.crt` → `OK`.

**Comandos de verificación** (si se vuelve a recibir un certificado nuevo):
```bash
openssl x509 -in <cert>.crt -noout -subject -issuer -dates -ext subjectAltName
openssl x509 -noout -modulus -in <cert>.crt | openssl md5
openssl rsa  -noout -modulus -in <llave>.key | openssl md5      # los dos hashes deben ser idénticos
```
Si `openssl rsa` pide contraseña, la llave está cifrada: descifrarla una vez (`openssl rsa -in <llave>.key -out <llave>-sin-pass.key`) porque nginx no puede pedirla al arrancar.

**Nota de contexto:** el `ERR_CONNECTION_TIMED_OUT` del 25/09/2026 era de red (nada escuchaba en el 443), no de certificado; se resolvió con el nginx de 10.9. En ese entonces `iga-qa.bancobase.net` ya resolvía por DNS.

---

### 10.11 Diagnóstico: Okta abre solo para el administrador (05/11/2026)

**Síntoma:** desde la liga directa y desde el ícono de Okta entra el administrador; el resto de usuarios no. Dos causas posibles, que se separan viendo si la petición llega al servidor:
- **No llega nada a nginx** → red: DNS interno o el 443 no abierto desde la subred de esos usuarios (el wildcard y nginx ya están bien; ver 10.9, pendiente "por confirmar").
- **Sí llega** → IIQ o Okta: la identidad no correlaciona por email, el *Application username format* de la app en Okta sigue en ID en vez de Email (10.6), o el usuario no está asignado a la app.

**Prueba en el servidor** mientras otro usuario intenta entrar:
```bash
sudo tail -f /var/log/nginx/access.log /var/log/nginx/error.log
sudo tail -f /opt/tomcat/logs/localhost_access_log.$(date +%F).txt
```
**Resultado:** _pendiente de registrar._

## 13. Cargar identidades de AD en QA (Account Aggregation)

**Verificado primero:** la app `BancoBase-Application-DirectorioActivo` en producción **no es Authoritative** → se dejó igual (sin marcar) en `Active Directory - QA`, para replicar el comportamiento real.

**Importante — qué esperar:** como AD no es authoritative, las cuentas solo se convierten en identidad completa si correlacionan con una identidad **que ya exista** en el warehouse (normalmente creada por otra fuente authoritative, como HR o Intelexion, que en este QA probablemente todavía no está cargada). Es muy probable que la primera corrida deje las cuentas como **"Unmatched Accounts"** en vez de identidades pobladas — no es un error, es records sin fuente authoritative que las cree. Sirve igual para validar que la lectura de AD funciona de punta a punta.

**Menú Lifecycle Events no aparece bajo Setup:** confirmado que esto es normal si Lifecycle Manager no está habilitado/licenciado en este ambiente — significa que ningún workflow tipo Joiner/Mover/Leaver puede dispararse automáticamente, sin importar qué traiga la aggregation.

**Pasos:**
1. **Setup → Tasks → New Task → Account Aggregation**
2. **Application:** `Active Directory - QA`
3. Ejecución manual la primera vez (no programada)
4. **Execute Now**
5. Revisar **Task Results**: cuentas leídas, identidades creadas/actualizadas, cuentas sin correlacionar
6. Confirmar en **Identities → Identity Warehouse** (o el reporte de cuentas sin correlacionar) qué tanto quedó poblado

**✅/⚠️ Resultado real (actualizado 05/10/2026):** la tarea se ejecutó y la lectura de AD funciona de punta a punta. **Pero la expectativa de arriba ("quedan como Unmatched, no es error") resultó incompleta:** en este ambiente las cuentas de AD que no correlacionaron **sí crearon identidades nuevas** — al revisar el Identity Warehouse, QA tenía **8,869 identidades vs. 4,068 en producción** (~4,800 de más). Causa confirmada: la app `Active Directory - QA` no tenía ningún **Account Correlation Config** seleccionado (la de prod sí), y además a su Account Schema le faltaban los atributos `employeeID` y `userAccountControl` en los que se apoya esa correlación. Todo el diagnóstico, la corrección ya importada y lo pendiente (verificar, re-agregar, limpiar huérfanas) está en la **sección 18**.

**Nota de manejo de datos:** esto trae PII real de empleados del banco hacia la base de datos de este ambiente de QA — ya asumido desde que se conectó contra el AD real, pero vale la pena confirmar con el equipo si hay algún requisito de alcance/retención para datos reales en QA antes de dejarlo como tarea recurrente.

---

## 14. Google Workspace en QA

> **✅ Actualización 05/10/2026 — conectividad resuelta.** El usuario confirmó que Google Workspace "ya quedó" y que ya hay conexión. **No quedó registrado cómo se resolvió** el `Connection reset` de 14.3 (¿proxy de salida? ¿ticket a redes?) — **completar aquí cuando se recuerde**, para no perder la receta. El contenido de 14.1–14.2 (llave P12 → PEM tradicional) sigue vigente; 14.3 se conserva solo como historial/diagnóstico. **Lo que falta con Google** es lo mismo que se hizo con AD: confirmar que la app de QA tenga el mismo Account Correlation y las mismas reglas/schema que la de prod (ver 18.8 punto 5).

**Decisión tomada:** QA va a **reutilizar el service account de producción** (mismo tenant real `bancobase.com` — no existe "un Google Workspace de QA" separado, igual que con AD).

**Configuración de referencia en producción** (`BancoBase-Application-GoogleWorkspace`, tipo `G Suite`):

| Campo | Valor en producción |
|---|---|
| Authentication Method | OAuth 2.0 |
| Grant Type | Service Account |
| Email Address of Service Account | `sailpoint-identityiq@integracion-gws-sailpoint.iam.gserviceaccount.com` (project GCP: `integracion-gws-sailpoint`) |
| Email Address of User to Impersonate | `usrsailpointprd@bancobase.com` |
| Scopes | lista larga de scopes `googleapis.com/auth/admin.directory.*`, `gmail.settings.*`, `mail.google.com/`, etc. — copiar exacta de prod, carácter por carácter |
| Private Key | ver receta completa abajo — **no** es tan simple como pegar el P12 |
| Private Key Password | `notasecret` (ver nota abajo) |
| Read Group Details | `Y` |
| Page Size | `100` |

### 14.1 Consiguiendo la Private Key

**Google nunca permite volver a descargar una llave ya existente** — ni desde la consola con super admin, ni de ninguna forma. Si no tienes el `.p12`/`.json` original guardado en algún vault, la única opción es generar una llave **nueva** para el mismo service account (esto NO requiere volver a autorizar Domain-Wide Delegation, porque esa autorización está ligada al **Client ID** del service account, no a la llave individual):

1. https://console.cloud.google.com → selecciona el proyecto **`integracion-gws-sailpoint`**
2. **IAM & Admin → Service Accounts** → abre `sailpoint-identityiq@...`
3. Pestaña **Keys → Add Key → Create new key**
4. Tipo **P12** (no JSON — el conector on-prem de IIQ espera este formato)
5. **Create** → se descarga el `.p12`. Password fijo siempre: **`notasecret`** (constante de Google para toda llave P12, no algo que Banco Base haya definido)

⚠️ Cada llave P12 nueva generada queda como **credencial viva adicional** sobre un service account con permisos admin amplios sobre todo el Workspace real — vale la pena, como práctica de seguridad, llevar registro de cuántas llaves activas tiene este service account y eventualmente limpiar las que ya no se usen.

**Si aparece una llave "vieja" guardada en algún lado (JSON o P12):** antes de usarla, validar dos cosas:
- **Pertenece al service account correcto:** en el JSON, el campo `client_email` debe decir exactamente `sailpoint-identityiq@integracion-gws-sailpoint.iam.gserviceaccount.com`. En el P12 no hay forma directa de ver esto en el archivo.
- **Sigue activa en GCP (no fue revocada):** compara el `private_key_id` (JSON) o el nombre del archivo `.p12` descargado (normalmente ES el key ID) contra la lista real en **Service Accounts → Keys** en GCP — si no aparece ahí, la llave fue borrada y no sirve aunque el archivo exista localmente.

### 14.2 Convertir la llave a un formato que el conector acepte (la parte que costó más trabajo)

El campo "Private Key" de IIQ es de texto — un `.p12` es binario, no se puede pegar tal cual. Y aquí viene el detalle importante que costó dos intentos fallidos: **el conector espera el formato PEM "tradicional" (PKCS#1, `-----BEGIN RSA PRIVATE KEY-----`)**, no el formato moderno PKCS#8 (`-----BEGIN ENCRYPTED PRIVATE KEY-----`) que OpenSSL genera por default desde la versión 3.x. Si le das el formato equivocado, el error es:
```
Failed to generate access token with service account: class org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo cannot be cast to class org.bouncycastle.openssl.PEMKeyPair
```
(bug/comportamiento documentado de la librería BouncyCastle que usa el conector — no es un problema del certificado en sí).

**Receta correcta, paso a paso** (todo en el servidor Linux, con `openssl`):

```bash
# 1. Extraer la llave sin encriptar del P12
openssl pkcs12 -in <archivo>.p12 -nocerts -nodes -passin pass:notasecret -out privatekey_plain.pem

# 2. Convertir a formato tradicional PKCS#1, encriptada con el método viejo de OpenSSL
#    (el flag -traditional es OBLIGATORIO en OpenSSL 3.x — sin él, sigue dando PKCS#8
#    aunque uses "openssl rsa" en vez de "openssl pkcs8")
openssl rsa -in privatekey_plain.pem -des3 -traditional -passout pass:notasecret -out privatekey_legacy_encrypted.pem

# 3. Verificar el resultado
cat privatekey_legacy_encrypted.pem
```

El resultado correcto debe verse así:
```
-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: DES-EDE3-CBC,XXXXXXXXXXXXXXXX

<base64>
-----END RSA PRIVATE KEY-----
```

**Qué copiar a IIQ:** todo el bloque de arriba, **incluyendo** las líneas `Proc-Type:` y `DEK-Info:` (son parte necesaria de la llave, no metadata a descartar). Password en IIQ: `notasecret`.

**Nota aparte — si conviertes directo desde `openssl pkcs12` sin pasar por el paso 2:** el output trae unas líneas de comentario al inicio (`Bag Attributes`, `friendlyName`, `localKeyID`, `Key Attributes: <No Attributes>`) — **esas sí hay que excluirlas**, no son parte de la llave. Solo se copia desde `-----BEGIN...-----` hasta `-----END...-----`. (Es un caso distinto al de arriba: ahí el header con Proc-Type/DEK-Info sí se incluye porque es parte del formato legacy; estas líneas de "Bag Attributes" nunca se incluyen, sea cual sea el formato final.)

### 14.3 Historial del bloqueante de conectividad (ya resuelto — ver nota al inicio de la sección 14)

Con la llave ya en el formato correcto, el error de parsing desapareció. Ahora falla un paso más adelante:
```
[InvalidConfigurationException] Failed to generate access token with service account. Unable to generate access token. 
Response returned: java.net.SocketException: Connection reset
```

Esto **ya no es de la llave ni de la configuración de la app** — es de red, pero hacia **internet** (los servidores OAuth de Google), no hacia un host interno del banco como los bloqueos anteriores. Hipótesis principal: producción tiene un **proxy de salida corporativo** configurado para el Tomcat que sale a internet, y el Tomcat de QA no lo tiene.

**Diagnóstico pendiente al retomar:**
```bash
# ¿Hay variables de proxy ya configuradas?
env | grep -i proxy
grep -ri proxy /opt/tomcat/bin/setenv.sh 2>/dev/null
grep -ri proxy /opt/tomcat/bin/catalina.sh 2>/dev/null

# ¿Hay salida directa a internet desde este segmento?
curl -v https://oauth2.googleapis.com/token
curl -v https://www.googleapis.com
```
Si en producción existe algo como `-Dhttps.proxyHost=... -Dhttps.proxyPort=...` en el arranque de Tomcat y en QA no, esa es la diferencia — replicarlo y reiniciar Tomcat. Si de plano no hay salida a internet desde ningún lado en este segmento, es ticket a redes: origen `10.50.54.147`, destino `oauth2.googleapis.com` / `www.googleapis.com` (dominios de Google, IP dinámica), TCP 443 saliente.

**Recomendación de seguridad (vigente):** este conector, a diferencia de AD, si tiene Provisioning Policies activas puede **escribir** cambios reales en cuentas de Google Workspace de producción. Mientras la app en QA sea solo para pruebas de lectura, dejar las Provisioning Policies vacías y sin conectar a certificaciones o lifecycle events.

> **Actualización 05/10/2026:** se decidió igualar las Provisioning Policies de Google con prod (ver 14.4), así que ya **no** están vacías. Lo que sigue vigente es la restricción: sin certificaciones ni lifecycle events y sin provisioning de prueba sobre usuarios reales.


### 14.4 Paridad con producción: correlación, After Rule y Provisioning Policies (05/10/2026)

**Objetivo:** dejar `GoogleWorkspace QA` (id `0a323693a0b5123d81a0c52e2ff03352`) igual que `BancoBase-Application-GoogleWorkspace` (prod, id `0a32315395cf1fac8195cff3199301df`) en las secciones comparadas con capturas y XML. Esta decisión **reemplaza** la recomendación de 14.3 de dejar las Provisioning Policies vacías; se mantienen las mismas precauciones de seguridad (abajo).

| Sección | Prod | QA (antes) | Qué se hizo |
|---|---|---|---|
| Account Correlation | `BancoBase-Application-GoogleWorkspace Correlation Config (2)`: `primaryEmail` → `email` (un solo `Filter EQ`) | Ninguna seleccionada | Se importó la CorrelationConfig tal cual (con su `id` de prod) y la Application la referencia |
| After Provisioning Rule | `BancoBase-GW-AfterProvisioningRule` | Vacía | Se importó la Rule con `applicationName = application.getName()` (en prod está fijo a `"BancoBase-Application-GoogleWorkspace"`, mismo problema que 17.3) |
| Provisioning Policies | Forms `Create` y `Update` (objectType account) | `Account`, `group`, `role`, `iamRole` (plantilla del conector) | Reemplazados por `Create` y `Update` de prod; el `application=` de cada campo se reescribió a `GoogleWorkspace QA` (39 campos) |
| Manager Correlation, Before Rule, Aggregation Rules, Schema Rules | Vacíos | Vacíos | Sin cambios |

El Account Schema de QA ya traía `primaryEmail`, así que a diferencia de AD (18.3) **no hizo falta corregir el schema**.

**Archivos y orden de importación** (nombres idénticos en laptop, `/home/<usuario>`, `/tmp` y en el `import`; procedimiento de 18.2):

1. `GW_1_CorrelationConfig.xml` — export de prod sin cambios → imprime `CorrelationConfig:BancoBase-Application-GoogleWorkspace Correlation Config (2)`.
2. `GW_2_AfterProvisioningRule.xml` — sin `id`/`created`/`modified` y con el fix del nombre de la app → `Rule:BancoBase-GW-AfterProvisioningRule`.
3. `GW_3_Application_GoogleWorkspace_QA.xml` — XML vivo de QA + `AccountCorrelationConfig`, `afterProvisioningRule` y los forms de prod → `Application:GoogleWorkspace QA`. La Application va al final porque referencia a las otras dos.

Plan B si el paso 3 falla por la referencia a `SP Dynamic Field Value Rule` (17.1): `GW_3_Application_GoogleWorkspace_QA_sin-RuleRef.xml`, idéntico pero sin los 19 `RuleRef` rotos. Se conservó todo lo propio de QA: `id`, Owner, Private Key y demás credenciales cifradas, scopes y `jwt_subject`.

**Estado:** importado — el usuario confirmó "listo" el 05/10/2026; **no se verificaron la salida de la consola ni la UI**. Verificar en la app: pestaña Correlation (Config "(2)" con `primaryEmail` → `email`), pestaña Rules (After Rule) y Provisioning Policies (`Create` y `Update` en account, nada en group).

**Antes de re-agregar Google:** la app agregó sin correlación hasta ahora, así que probablemente ya hay identidades huérfanas creadas por Google (igual que AD, 18.3). **No re-agregar** hasta contarlas y limpiarlas (18.7/18.8). Verificar además que el atributo `email` de las identidades de QA esté poblado desde Intelexion; si no, la correlación `primaryEmail` → `email` tampoco va a ligar nada.

**Precauciones de seguridad (vigentes):** QA reutiliza el service account de prod con alcance admin sobre el tenant real `bancobase.com` (`jwt_subject` = `usrsailpointprd@bancobase.com`). Con policies y After Rule activas, un Create/Update desde QA **escribiría en cuentas reales**. No conectar la app a certificaciones ni a eventos de ciclo de vida, y no probar provisioning sobre usuarios reales. **Correos:** el Custom `BancoBase-Active Directory_Extra_Email_Notifications` y las plantillas `gw*templateemailpais` **no existen en QA**, así que la After Rule hoy no envía nada (sin destinatarios no manda correo) — es el estado seguro. **No importarlos** hasta querer probar notificaciones a propósito, porque llegarían a los destinatarios reales de prod.

**Atributos de prod NO igualados** (fuera del alcance de esta comparación): `groupProvisioning`, `operations`, `noPermissions`, `noGroupPermissions`, `schemaProvisioningMap`, `maxRetryCount`, `retryWaitTime`, `retryableErrors`, `timeoutInSeconds`. Ver 17.9.

---

## 15. Intelexion en QA (`Intelexion - QA`)

App de tipo **Web Services** que replica la de producción (`BancoBase-Application-IntelexionWebService`) — maneja el alta de nuevos usuarios (onboarding) en Banco Base.

**Configuración** (idéntica a producción, confirmado campo por campo en Details y Configuration):
- **Base URL:** `https://api.bancobase.com`
- **Authentication Method:** No / Custom Authentication
- **Schema Attribute for Account Enable status:** `Status=Candidato`
- **Request Timeout:** 60 segundos
- **Connector Operations:** `Custom Authentication` (Obtener token) → `Test Connection` (Probar conexión) → `Account Aggregation` (Agregar cuentas) → `Get Object` (Obtener cuenta), en ese orden

### 15.1 Bloqueante de red — resuelto (ticket a redes)

Primer bloqueante, mismo patrón que 8080 (Cloud Gateway) y 5050 (IQService):
```
Exception occurred in Test Connection. Url: https://identity.bancobase.com/connect/token, 
Message: 0 : org.apache.http.conn.HttpHostConnectException: Connect to identity.bancobase.com:443 
[identity.bancobase.com/10.48.17.85] failed: Connection refused, HTTP Error Code: 0
```
`10.48.17.85` es IP privada (RFC1918) → `identity.bancobase.com` es un servicio interno del banco. Se mandó ticket a redes (origen `10.50.54.147`, destino `identity.bancobase.com`/`10.48.17.85`, TCP 443) — **✅ resuelto**, la comunicación ya quedó habilitada.

### 15.2 Bloqueante de TLS — resuelto (certificado GoDaddy)

Al habilitarse la red, el error cambió a un problema de confianza TLS:
```
javax.net.ssl.SSLHandshakeException: (certificate_unknown) PKIX path building failed:
unable to find valid certification path to requested target
```
Diagnóstico con `openssl s_client -connect identity.bancobase.com:443 -servername identity.bancobase.com -showcerts`: la cadena es de una CA **pública** (GoDaddy TLS Intermediate CA DV - R1v1 → GoDaddy TLS Root CA - R1), no una CA interna del banco — el JDK 17.0.19 de este ambiente simplemente no traía todavía esa jerarquía. Se resolvió importando el certificado intermedio al truststore de Java, igual que se hizo con el IQService en 8.6:
```bash
sudo $JAVA_HOME/bin/keytool -import -trustcacerts -alias godaddy-tls-intermediate-r1v1 \
  -file /home/<usuario>/certs/godaddy-intermediate-r1v1.pem \
  -keystore $JAVA_HOME/lib/security/cacerts -storepass changeit
sudo systemctl restart tomcat
```
**✅ resuelto** — no fue necesario tocar el firewall ni salir a internet, el certificado completo venía en el propio handshake.

### 15.3 Bloqueante de autenticación — resuelto (client_id/secret)

Con TLS resuelto, el error avanzó a la capa OAuth:
```
Exception occurred in Test Connection. Url: https://identity.bancobase.com/connect/token,
Message: 400 : Bad Request : {"error":"invalid_client"}, HTTP Error Code: 400
```
Causa: al copiar la operación **Custom Authentication (Obtener token)** de prod a QA, algún carácter del client_id/client_secret no quedó exactamente igual. **✅ resuelto** al re-copiar esos campos carácter por carácter desde la app de producción.

### 15.4 Correlation — Account/Manager Correlation configuradas

El wizard de **Attribute Based Correlation** (pestaña Correlation) mostraba el dropdown de "Application Attribute" completamente vacío. La causa real **no** era el Account Schema de la app, sino el **`ObjectConfig:Identity`** (atributos extendidos de Identity a nivel global de IIQ) — en prod tiene ~50 atributos extendidos (`idPersona`, `idempleado`, `NIPJefe`, etc., con `AttributeSource` apuntando a `BancoBase-Application-IntelexionWebService` y `BancoBase-Application-DirectorioActivo`), y en QA ese `ObjectConfig` estaba prácticamente vacío por ser una instalación nueva.

**Solución:** exportar el `ObjectConfig:Identity` completo de prod (Debug page → Class `ObjectConfig` → `Identity`), remapear las referencias de aplicación (`id`/`name`) a las apps reales de QA (`Intelexion - QA`, `Active Directory - QA`), conservar el `id` original del `ObjectConfig` de QA, e importarlo con `iiq console` (más confiable que pegarlo en el editor web de Debug, que dio varios errores de sincronización de sesión — `Duplicate entry`, `checkIllegalRename`):
```bash
sudo cp /home/<usuario>/identity_objectconfig_prod.xml /tmp/identity_objectconfig_prod.xml
sudo chmod 644 /tmp/identity_objectconfig_prod.xml
sudo -u tomcat /opt/tomcat/webapps/identityiq/WEB-INF/bin/iiq console
> import /tmp/identity_objectconfig_prod.xml
```
**Script de remapeo usado (PowerShell en Windows, sobre el XML exportado de prod).** Referencia de ids: `ObjectConfig:Identity` de QA `0a32315395c816138195c8ed2659011e` · `Intelexion - QA` `0a323693a0b5123d81a0c51dc43f3334` (prod: `0a32315395cf1fac8195d031ebe30254`) · `Active Directory - QA` `0a323693a068141d81a0b54d3b0b0650` (prod: `0a32315395ca16b58195ceda3f73069c`). Ojo: el XML exportado de prod ya trae `created=`/`modified=` antes del `id=` en la etiqueta `<ObjectConfig>` — en este caso el `id` de QA ya coincidía tal cual; verificar en la línea 3 antes de importar (si no está el `id` correcto de QA, el import intenta crear un objeto nuevo y choca contra la restricción UNIQUE del `name`):
```powershell
$file = "C:\ruta\identity_objectconfig_prod.xml"
$content = Get-Content -Path $file -Raw
$content = $content.Replace('id="0a32315395cf1fac8195d031ebe30254" name="BancoBase-Application-IntelexionWebService"', 'id="0a323693a0b5123d81a0c51dc43f3334" name="Intelexion - QA"')
$content = $content.Replace('id="0a32315395ca16b58195ceda3f73069c" name="BancoBase-Application-DirectorioActivo"', 'id="0a323693a068141d81a0b54d3b0b0650" name="Active Directory - QA"')
# Textos descriptivos de AttributeSource/@name (no son referencias reales, solo evitan que la UI diga "prod"):
$content = $content.Replace('AppRule: BancoBase-identityMap-type BancoBase-Application-IntelexionWebService', 'AppRule: BancoBase-identityMap-type Intelexion - QA')
$content = $content.Replace('AppRule: BancoBase-IdentityMap-MX BancoBase-Application-IntelexionWebService', 'AppRule: BancoBase-IdentityMap-MX Intelexion - QA')
[System.IO.File]::WriteAllText($file, $content, (New-Object System.Text.UTF8Encoding($false)))   # sin BOM
```
Verificación esperada: 0 ocurrencias de `BancoBase-Application-IntelexionWebService` y `BancoBase-Application-DirectorioActivo`; ~62 de `Intelexion - QA`; 1 de `Active Directory - QA`.

**Gotcha de permisos:** el usuario `tomcat` no puede leer archivos dentro de `/home/<usuario>/` (home en `700`) → `Permission denied` en el `import`. Por eso el archivo se copia a `/tmp` con `chmod 644` antes de importar.

**⚠️ Pendiente de verificar:** el `ObjectConfig` importado referencia 3 Rules de prod: `BancoBase-IdentityMap-Inactive`, `BancoBase-identityMap-type` y `BancoBase-IdentityMap-MX` (alimentan los atributos `inactive`, `type` y `pais`). El import pasó, pero **no se confirmó que esos Rules existan en QA** — si no existen, esos tres atributos no se calcularán al agregar. Verificar en el Object Browser (Class `Rule`) o con `list Rule` en `iiq console`; si faltan, se exportan de prod y se importan igual que el ObjectConfig.

**✅ resuelto** — los atributos ya aparecen en los dropdowns de Correlation. Con eso se configuró:
- **Account Correlation:** `idPersona` (Application Attribute) → `displayName` (Identity Attribute)
- **Manager Correlation:** `NIPJefe` (Application Attribute) → `idempleado` (Identity Attribute)

**Nota cosmética (no bloqueante):** los atributos aparecen en los dropdowns con su `displayName` crudo (ej. `att_idempleado`) en vez de una etiqueta traducida, porque el catálogo de mensajes/idioma personalizado de prod (que traduce esas claves `att_*` a español legible) no se importó — es solo estético, no afecta la correlación real. Pendiente si se quiere replicar más adelante.

### 15.5 Error 500 del backend real (`api.bancobase.com`) — ✅ ya no aplica (historial)

> **Actualización 05/10/2026:** el usuario confirmó que ya hay conectividad con Intelexion y la agregación ya corre (trae cuentas). **No quedó registrado qué lo resolvió** (¿ticket al equipo dueño de la API? ¿ajuste a "Probar conexion"?). Lo siguiente se conserva como historial.

Con TLS, auth y Correlation resueltos, el Test Connection avanza hasta el endpoint real de negocio y falla ahí:
```
Exception occurred in Test Connection. Url: https://api.bancobase.com/api/integration/adm/empleados,
Message: 500 : "Object reference not set to an instance of an object.", HTTP Error Code: 500
```
Ese mensaje es el texto clásico de una excepción de referencia nula en .NET/C# — **ya no es un problema de configuración de IIQ**, es una excepción del lado del servidor de `api.bancobase.com`. Como la configuración se copió campo por campo de prod (donde sí funciona), la sospecha es algún parámetro/header que la operación **"Probar conexion"** manda vacío en QA y que en prod trae un valor válido.

**Diagnóstico pendiente al retomar:** abrir la operación "Probar conexion" (ícono de lápiz) y comparar método, path, headers y query params contra la misma operación en `BancoBase-Application-IntelexionWebService` de producción. Si están idénticas, es ticket al equipo dueño de `api.bancobase.com` con la evidencia (URL, método, hora del intento, el 500 completo) para que revisen sus logs de servidor.

### 15.6 Por qué QA traía solo 5 cuentas: `estatus=Dia` vs. `estatus=Todos` (28/09/2026)

**Síntoma:** la primera agregación dio `Accounts scanned = 5`, `Identities created = 4` (prod tiene miles).

**Causa (no era un error de configuración):** la operación **Account Aggregation ("Agregar cuentas")** llama a `/api/integration/adm/empleados` con un parámetro `estatus` en el body: **`Dia` = solo las altas del día** (sincronización incremental diaria, por diseño) y **`Todos` = toda la población histórica**. Se comparó el XML de prod contra el de QA línea por línea y ambos traen `estatus="Dia"` idéntico. Producción tiene años de corridas diarias acumuladas; QA, al ser nuevo, **nunca hizo una carga inicial completa**.

**Solución:** una sola carga histórica con `estatus=Todos` y después regresar a `Dia`. Archivos usados (copias del XML de QA; el `id` `0a323693a0b5123d81a0c51dc43f3334` y los secretos cifrados propios de QA se conservan): `Intelexion-QA-estatus-TODOS-carga-inicial.xml` (solo cambia `<entry key="estatus" value="Dia"/>` → `"Todos"` dentro de la operación de agregación, `sequenceNumberForEndpoint="3"`) e `Intelexion-QA-estatus-Dia-ORIGINAL.xml` (copia exacta para volver atrás). Resultado: el Identity Warehouse de QA subió a **8,869 identidades** (ver 18 para por qué es de más). **⚠️ Por confirmar: que `estatus` ya se haya regresado a `Dia`** — si se quedó en `Todos`, cada agregación diaria vuelve a traer a todo el mundo.

**Gotcha de la UI (costó tiempo):** en el conector Web Services, el panel de edición de cada operación (p. ej. "Agregar cuentas") tiene **su propio botón Save/Update interno que hay que presionar ANTES del Save de la página**; si solo se guarda la página, el cambio se revierte en silencio. Alternativa más confiable: importar el XML corregido con el procedimiento de 18.2.

**`BancoBase-CustomizationRule` (Rule tipo `ResourceObjectCustomization`):** Intelexion la referencia y no existía en QA; se exportó de prod y se importó (se le quitaron `id`/`created`/`modified` para que QA genere los suyos). Filtra cuentas con `Etiqueta3` = "CASA DE BOLSA"/"ARRENDADORA", fija `IIQDisabled` según `ProcesoBaja` y deja `UsuarioRed` nulo si contiene "@". Tiene un riesgo latente de NullPointerException heredado de prod (ver 17.5).

**Manager vacío en las identidades de QA:** la app de Intelexion trae `managerCorrelationFilter` = `idempleado` EQ `NIPJefe`; el Manager se calcula en el **Identity Refresh** (vía `Identitizer`), no en la Account Aggregation sola, y necesita que la identidad del jefe ya exista (una carga masiva puede perder referencias a jefes aún no creados). **Producción tiene 5 tareas de tipo Identity Refresh; QA no tiene ninguna.** Pendiente en 18.8.

**Visto en `catalina.out` y sin investigar:** avisos `Ignoring older style global rule for attribute: pais` — probablemente inofensivos, pero **no se confirmó**; revisar cuando se importen las Rules `IdentityMap-*` (18.8 punto 6).

---

## 16. 🚨 PRIORIDAD #1 — desbloqueo y rotación de credenciales con SailPoint (Okta solo verifica identidad)

**Estado (05/10/2026): diseño propuesto, nada construido ni verificado todavía.** Es la prioridad de negocio #1. Reemplaza el plan anterior de esta sección (que asumía que Okta podía verificar con flujos propios y que el link iría en Okta Preview).

### 16.1 Objetivo y decisiones ya tomadas

- Autoservicio para **desbloquear la cuenta** (AD) y **rotar/cambiar la contraseña** (AD y, en una fase posterior, Google Workspace), **ejecutado por SailPoint**.
- **Okta NO ejecuta el unlock ni la rotación** (por licenciamiento). **Okta solo verifica que el usuario es legítimo**, con autenticación de dos factores.
- El punto de entrada es un **link en la página de login de Okta** ("Desbloquear cuenta"), en el **Okta PROD** — el único con conexión a AD. Es el mismo `secure.bancobase.com` donde ya vive la app SAML de QA (10.2).
- Alcance por conector: la app de AD soporta `UNLOCK` y `PASSWORD` en su `featuresString` (y prod declara `operations="Create, Modify, Delete, Enable, Disable, Unlock, SetPassword"`, ver 17.8 punto 7). Google Workspace soporta `PASSWORD` pero **no `UNLOCK`** (`featuresString`: PROVISIONING, SYNC_PROVISIONING, PASSWORD, ENABLE, SEARCH): el unlock aplica solo a AD; la rotación puede cubrir ambos.

### 16.2 El problema de fondo (huevo y gallina)

SailPoint está detrás de Okta (SSO SAML, sección 10). Un usuario con la cuenta bloqueada normalmente no puede autenticarse en Okta, así que no llega a SailPoint. El diseño tiene que dejar que el usuario **demuestre quién es sin usar la contraseña** (que es justo lo que está bloqueado). Por eso el link vive en la página de login de Okta, que sí es alcanzable estando bloqueado, y lleva a un flujo de **solo segundo/múltiple factor**.

### 16.3 Arquitectura propuesta ("Opción B-1") — por validar

1. El usuario bloqueado entra a la página de login de Okta y da click en el link **"Desbloquear cuenta"**.
2. El link abre una **app SAML dedicada de Okta** (por ejemplo "SailPoint — Desbloqueo") con su **propia authentication policy**: **"Any 2 factor types"** sin exigir contraseña. Según la documentación de Okta, esto funciona con **Okta Verify push con verificación de usuario** (cuenta como posesión + biometría) o con **passkey FIDO2 con user verification**; **Okta Verify con TOTP solo no cumple** como 2FA por sí solo (Okta doc: "Configure MFA for passwordless users").
3. Okta emite la aserción SAML a IIQ; IIQ correlaciona por email con la regla de 10.4 (por eso la identidad debe estar bien correlacionada — sección 18).
4. IIQ ejecuta un **workflow propio de unlock** (lanzado desde un Quicklink) que arma un `ProvisioningPlan` con `Operation.Unlock` sobre la cuenta de AD **de la identidad autenticada** — nunca sobre un identificador que mande el usuario — vía IQService.
5. El usuario recibe confirmación y queda registrada la auditoría.

**Fase 2 (rotación):** mismo punto de entrada y la misma verificación MFA; el workflow pide la nueva contraseña (o la genera) y ejecuta `SetPassword` en AD (y opcionalmente en Google). El `Password Policy` de la app de AD es no-op igual que en prod (18.3), así que **la política real la aplica AD**: el workflow debe mostrar bien el error cuando AD rechace una contraseña.

**Alternativas consideradas:**
- **A — Flujo nativo de IIQ** (ícono de engrane → Global Settings → Login Configuration → User Reset: *Enable Forgot Password*, *Enable Account Unlock*): verifica con preguntas de seguridad o SMS (Twilio), **no con Okta**. Sirve de plan de contingencia, no cumple "Okta verifica". Con SSO activo, la pantalla nativa de IIQ solo se ve con `login.jsf?prompt=true` (10.8).
- **C — Okta verifica y llama a un servicio intermedio / REST de IIQ:** más piezas por construir y mantener; no se recomienda como primer intento.

*Fuentes consultadas (05/10/2026):* Okta — "Configure MFA for passwordless users" (help.okta.com), "Customize your sign-in page" (help.okta.com), "Okta End User Self-Service Account Unlock Process" (support.okta.com); SailPoint — "User Reset" y "Password Recovery" (documentation.sailpoint.com, IIQ 8.4).

### 16.4 Preguntas abiertas — verificar ANTES de construir

| # | Pregunta | Por qué importa | Cómo verificarla |
|---|---|---|---|
| 1 | ¿Está **Lifecycle Manager (LCM)** licenciado en IIQ? ¿Se puede crear un **Quicklink que lance un workflow propio** sin LCM? | La documentación de IIQ ata *Manage Passwords* al workflow de LCM, y en la sección 13 el menú *Lifecycle Events* no aparecía. Si no hay LCM, el unlock/reset hay que construirlo como workflow propio. **Por confirmar.** | Confirmar con quien lleva la licencia de SailPoint; `list QuickLink` y `list Workflow` en `iiq console` (18.2) muestran qué objetos existen, pero **no prueban** que estén licenciados; probar crear un Quicklink de prueba |
| 2 | ¿La org de Okta PROD es **Identity Engine** y permite una regla de authentication policy con **"Any 2 factor types"** (Okta Verify con user verification o passkey)? ¿Están licenciados/habilitados esos autenticadores? | Es lo que permite verificar al usuario sin contraseña | 16.5, puntos 1, 3 y 4 |
| 3 | ¿Cómo autentica Okta a los usuarios (**delegated auth contra AD** o contraseña de Okta) y qué pasa con un usuario **bloqueado en AD** frente a uno **bloqueado en Okta** (por las fallas de login)? | Si Okta también bloquea al usuario por intentos fallidos, ni el flujo MFA-only lo deja pasar. Un bloqueo de AD y uno de Okta son cosas distintas (Okta documenta que desbloquear en AD no desbloquea en Okta) | 16.5, puntos 2 y 6; probar con una cuenta de prueba |
| 4 | ¿La app dedicada de Okta puede reutilizar el Entity ID/ACS de 10.1, o IIQ necesita otros valores? ¿Se puede aterrizar directo en la pantalla de unlock (RelayState / deep link) o el usuario llega al home de IIQ y ahí da click al Quicklink? | Define cuánto cambia en IIQ y qué ve el usuario | Probar con la app de prueba; **por confirmar** |
| 5 | ¿Dónde se puede poner el link en el login de Okta? | La documentación de Okta indica Customizations → Brands → (brand) → Pages → Sign-in page, con campos "Custom link text/URL" en la pestaña Labels, y un editor de código HTML/CSS/JS que exige dominio personalizado (ya hay: `secure.bancobase.com`). **No quedó confirmado** si el campo de link aparece en la pantalla inicial o solo en la pantalla de verificación del autenticador | 16.5, punto 5 |
| 6 | ¿La cuenta que ejecuta las operaciones en AD tiene permisos delegados de **reset de contraseña** y **desbloqueo** (`lockoutTime`)? El IQService corre como `dombase\usr_qasailpoint` y los `domainSettings` usan `dombase\usrsailqa`. **(20/10/2026: se delegó a `usr_qasailpoint` y siguió el `Access is denied`; probablemente opera `usrsailqa`, por confirmar, 16.14)** | Sin esos permisos el conector no puede ejecutar ninguna de las dos operaciones | Equipo de AD/Windows; probar con una cuenta de prueba |
| 7 | ¿QA necesita el atributo `operations` de prod (17.8 punto 7) para que Unlock/SetPassword funcionen? | QA no lo tiene | Probar un unlock desde IIQ sobre la cuenta de prueba antes de armar nada con Okta; si falla, igualar el atributo |
| 8 | ¿Hay **cuentas de prueba** en AD, en una OU separada, correlacionadas a identidades de Intelexion y con email poblado? | QA opera sobre el AD real: sin cuenta de prueba, el primer unlock sería sobre un usuario real | Equipo de AD; verificar la identidad en IIQ |

### 16.5 Qué necesito de tu Okta (admin del Okta PROD)

Los nombres de menú son los de **Okta Identity Engine**; si tu org es Classic o algún nombre cambia, dime qué ves. Capturas de pantalla bastan; **no me pases tokens, claves ni contraseñas**.

1. **Menú lateral completo del Admin Console**, con todo expandido (Dashboard, Directory, Customizations, Applications, Security, Workflow, Reports, Settings…). Con eso se infiere qué módulos están licenciados y si la org es Identity Engine o Classic (la versión aparece en el pie de la página).
2. **Directory → Directory Integrations →** la integración de Active Directory: captura de sus ajustes donde se vea cómo se autentican y se masterizan los usuarios (delegated authentication) y cuántos agentes tiene.
3. **Applications → Applications →** la app `bancobase_sailpointqa_1` → pestaña **Sign On**: captura de "Credentials Details" (formato de username, 10.6) y de la **authentication policy** asignada. Luego **Security → Authentication Policies →** esa política: captura de sus reglas, y si al **crear/editar una regla** aparece la opción **"Any 2 factor types"** con la restricción de posesión y **user verification**.
4. **Security → Authenticators:** captura de la lista (Password, Okta Verify, Email, Phone, Security Key o Passkey/FIDO2…) y, al editar Okta Verify, si están habilitados el push y **User verification**.
5. **Customizations → Brands →** el brand de `secure.bancobase.com` → **Pages** → Sign-in page → **Configure**: captura de lo que aparezca (pestañas Labels, Code editor/JSON editor) y si hay campos **"Custom link text / Custom link URL"** o "Help links".
6. **Política de lockout de Okta:** Security → Authenticators → **Password** → editar su política → sección de **Lock out** (si Okta bloquea al usuario tras N intentos fallidos y cuántos).

**Licenciamiento:** no hace falta que busques el contrato. Con las capturas 1, 3 y 4 sé qué módulos y autenticadores tienes (por ejemplo si existe el menú **Workflow**, si el autenticador de Okta Verify con user verification está disponible y si puedes crear la regla "Any 2 factor types"). Si algo aparece bloqueado o con un aviso de licencia, captura ese aviso.

**Lado IIQ (lo reviso yo contigo, no es Okta):** gear → Global Settings → Login Configuration → User Reset (¿aparecen *Enable Forgot Password*/*Enable Account Unlock*?); si existe algún menú de Quicklinks/Lifecycle Manager (dónde se administra en 8.5 **por confirmar**); y `list QuickLink` y `list Workflow` en `iiq console`.

### 16.6 Riesgos y controles

- **Alcance en producción:** la página de login de Okta PROD la ve todo el banco. **No publicar el link para todos** hasta probar el flujo completo. Primero se prueba con el link directo de la app dedicada y un **grupo piloto** de Okta; el link en la página de login va hasta el final.
- **QA contra AD real:** QA lee y escribe en el AD de producción (18.3). Las pruebas se hacen **solo con cuentas de prueba**, y mientras esté en QA el workflow debe **rechazar a cualquier identidad que no pertenezca a un grupo de prueba**.
- **Qué cuenta se afecta:** el workflow actúa **solo sobre la identidad que se autenticó** vía SAML; nunca recibe como parámetro la cuenta a desbloquear.
- **Fuerza del segundo factor:** exigir factores que cumplan 2FA por sí solos (Okta Verify push con user verification, passkey). TOTP solo no es suficiente para este uso.
- **Bloqueo en Okta vs AD:** si un usuario queda bloqueado también en Okta, este flujo no lo desbloquea (la acción de Okta no se licenció). Hay que saber cómo se ve y quién lo resuelve (16.4 punto 3).
- **Auditoría y avisos:** registrar cada unlock/reset en IIQ y notificar al usuario por un canal que no sea la cuenta que se está desbloqueando. **Cuidado:** hoy la After Rule de AD y la de Google no envían correos en QA porque faltan los Custom/plantillas (14.4); si se importan, los correos llegan a destinatarios reales de prod.
- **Tráfico a IQService:** el `SetPassword` pasa por IQService. QA usa TLS y client authentication (8.5/8.6); en prod no se ve TLS ni client auth (17.8 punto 6) — revisar antes de llevar esto a producción.
- **El acceso al link depende del nginx + certificado** (10.9/10.10): sin algo escuchando en el 443 de `iga-qa.bancobase.net`, la aserción SAML no llega. Para el piloto, quienes prueben pueden usar el workaround de hosts + stunnel de 10.7.

### 16.7 Orden de trabajo propuesto

1. **Verificaciones (16.4 y 16.5):** reunir las capturas de Okta y revisar el lado IIQ. Son rápidas y pueden cambiar el enfoque (sobre todo las preguntas 1, 2 y 3).
2. **Prerrequisitos mínimos:** una **cuenta de prueba** en AD (en su OU) correlacionada a su identidad de Intelexion con email poblado; confirmar con el equipo de Okta que el *Application username format* ya quedó en Email (10.6); tener el nginx + certificado (10.9/10.10) o el workaround de 10.7 para los probadores.
3. **Lado IIQ primero, sin Okta:** crear el workflow de unlock y su Quicklink; probarlo entrando por el login directo (`login.jsf?prompt=true`, 10.8) con la cuenta de prueba **bloqueada a propósito** en AD. Validar permisos de AD (16.4 punto 6) y el atributo `operations` (punto 7).
4. **Okta:** crear la app dedicada con la authentication policy MFA-only y asignarla a un **grupo piloto**; probar el flujo completo con el link directo de la app.
5. **Okta:** agregar el link en la página de login del brand (16.4 punto 5), **solo después de que el paso 4 funcione**, y primero visible o probado únicamente con el piloto.
6. **Fase 2:** workflow de rotación/cambio de contraseña (AD y luego Google) con la misma verificación y las mismas restricciones.
7. **Prueba completa:** cuenta de prueba bloqueada → link en Okta → MFA → unlock → login normal → cambio de contraseña. Documentar el resultado aquí.
---

## 11. Siguientes pasos inmediatos

*(Reescrita el 05/10/2026 — la versión anterior listaba como bloqueados a Google Workspace e Intelexion, que ya se resolvieron.)*

**Ya resuelto por completo:**
- Cloud Gateway (sección 7) — Tomcat propio en 8443, Test Connection exitoso.
- IQService en Windows (sección 8) — `IQService-Instance1` corriendo bajo `dombase\usr_qasailpoint`, TLS en 5050.
- AD conectado (8.5/8.6) — Test Connection exitoso y la agregación ya trae cuentas reales.
- Regla de correlación de Okta (10.4) — importada, seleccionada, guardada y confirmada.
- Google Workspace (sección 14) — conectividad resuelta (falta documentar cómo).
- Intelexion (sección 15) — conectada, con carga histórica hecha (15.6).
- Fix de correlación de AD en QA — 8 objetos importados el 28/09/2026 (sección 18).
- **05/10/2026:** Provisioning Policies de AD igualadas a prod (18.9) y paridad de Google Workspace con prod: correlación, After Rule y Provisioning Policies (14.4). Reportadas como hechas; **verificar en la UI**.

**🚨 Camino crítico actual (en este orden):**
1. **Sección 16 — desbloqueo y rotación de credenciales con SailPoint (Okta solo verifica).** Reunir lo de 16.5 (menús de Okta), resolver 16.4 y seguir el orden de 16.7: primero el lado IIQ con una cuenta de prueba, después la app y la política MFA-only en Okta, y al final el link en la página de login.
2. **Verificar en la UI** las importaciones del 05/10 (AD, 18.9; Google, 14.4).
4. **Sección 19 (nuevo, 21/12/2026):** upgrade de QA a 9.0 (19.B) y después instalación de 9.0 en producción nueva (19.A). Antes: confirmaciones con SailPoint y pre-check.
3. **En paralelo (no bloquea 16):** igualar las tareas de QA con las de prod, importar las Rules `IdentityMap-*` y las tareas Identity Refresh (16.12, 18.8). *La limpieza de las ~4,800 huérfanas ya se hizo el 19/10/2026 (16.13).*

**Hilo abierto en paralelo — Okta/SSO (10.6 y 10.9), en progreso con otros equipos:**
- **10.6:** el equipo de Okta está corrigiendo el Application username format directamente — falta confirmar con ellos que ya quedó, y validar con SAML-tracer.
- **10.9:** decisión de arquitectura cambiada (ya NO Imperva — acceso interno vía nginx propio). CSR para `iga-qa.bancobase.net` con pasos listos en 10.9, no confirmado si ya se generó/mandó a Gilberto Ruiz Camarillo.
- Mientras tanto, login directo de emergencia sigue disponible (10.8) y el workaround local hosts+stunnel (10.7) para seguir probando.
- **10.10:** ya existe un certificado wildcard de `bancobase.net` (con llave) usado en varios sitios. Falta identificar quién lo emitió y verificar que cert y llave coinciden (comandos en 10.10). El `ERR_CONNECTION_TIMED_OUT` actual es de red (nada escucha en el 443), no de certificado. Este hilo es **prerrequisito de la Fase 1 de la sección 16**.

**En pausa, retomar cuando se decida:**
- Sección 7.1 en adelante — ir creando en IIQ una aplicación por cada sistema real del banco que se vaya a intermediar a través del Cloud Gateway, conforme el equipo de red vaya confirmando zonas/reglas.
- Inventario completo de qué Rules y Custom objects de prod faltan en QA (17.6) — hoy QA solo tiene los que se han importado a mano.

**Pendiente, al final de todo lo anterior:**
- Aplicar el patch 8.5p1 sobre el GA ya validado (sección 9).

---

### 16.8 Hallazgos del Okta PROD (capturas del 05/10/2026) — respuestas a 16.4 #2, #3, #5

**Confirmado con las capturas**

- **Okta Identity Engine** (Authentication Policies muestra "App sign-in" y "Okta account management"; hay Identity Threat Protection, Device Assurance, Workflows console, Automations). Versión 2026.09.1 E, celda OK3 US. 447 usuarios, 48 apps SSO.
- **Autenticadores activos: solo Email, Okta Verify y Password.** No hay FIDO2/passkey, SMS ni voz. Email está configurado como **"Recovery in password policy rules"** (no sirve como factor de autenticación). Por tanto, el "2FA" posible es **Okta Verify** (push, TOTP o FastPass). La tabla marca Okta Verify como "Possession + Knowledge / Possession + Biometric" (user verification): **una sola verificación con Okta Verify + user verification puede cumplir "dos factores" sin contraseña** (por confirmar al armar la regla).
- Okta Verify: **[CORREGIDO 04/11/2026: la nota anterior decía que user verification estaba en "Preferred"; el usuario aclaró que no es así. Valor exacto por registrar al revisar el autenticador.]** El number challenge queda **para una fase futura** (no se activa ahora).
- App `bancobase_sailpointqa_1`: SAML 2.0, metadata en `secure.bancobase.com`, **Application username = Email**, **sin Attribute Statements** (solo NameID), sin Default Relay State, cert SHA-2 activo (vence 31/08/2036), política **"Global Any two factors"**.
- Directory Integrations: **un AD activo, `dombase.net`**. Hay password policy **"Active Directory Policy"** (delegated authentication) y **"Default Policy"**, ambas asignadas a Everyone.
- Lockout: **[CORREGIDO 2026-10: este dato fue una lectura errónea de las capturas. El usuario verificó en Okta que NO hay bloqueo tras 10 intentos; no usar este punto.]** Sí se observó la opción **"Unlock users in Okta and Active Directory"** en una de las policies, por confirmar en vivo. Ambas tienen **Breached credentials protection** activo (expira la contraseña a 0 días y cierra sesión), con el aviso de Okta de que la Default Rule tiene el cambio de contraseña deshabilitado.
- Brands: dos, **Banco Base** (`bancobase.okta.com`) y **secure.bancobase.com**. La sign-in page de secure ya usa **código personalizado** y ya tiene un link "¿Necesitas ayuda?" (línea 53, Google Doc) después del widget. La página tiene **"Drafted changes" sin publicar** (puntos amarillos en Page Design y Settings).
- Dashboard: tarea pendiente **"Renew your custom URL domain certificate before it expires"** (afecta `secure.bancobase.com`, de la que depende todo este flujo).

**Consecuencias para el diseño**

1. **Huevo y gallina con la contraseña.** La política actual "Any two factors" incluye la contraseña, y con delegated authentication la valida AD: un usuario **bloqueado en AD no puede pasarla**. La app dedicada necesita una regla en su authentication policy que **no pida contraseña**: Okta Verify con user verification (o FastPass). No reutilizar `bancobase_sailpointqa_1` ni la política Global.
2. **Quién queda fuera.** Solo entran los usuarios con Okta Verify enrolado y con user verification (huella/PIN) activo. [CORREGIDO 04/11/2026: ya no se trata como "Preferred"; el usuario indica que la configuración actual ya lo cubre.] Para el piloto, medir cuántos cumplen.
3. **Number challenge:** se deja para una fase futura; no es parte de este piloto. La regla exige user verification (huella/PIN).
4. **Lockout de Okta ≠ lockout de AD.** [CORREGIDO: se verificó que Okta no bloquea tras 10 intentos.] Lo que sigue pendiente de probar es otra cosa: con el usuario bloqueado en AD, ¿el widget de Okta deja llegar a Okta Verify? Probar con una cuenta de prueba: bloquear en AD, intentar entrar a la app dedicada y ver qué ocurre.
5. **Breached credentials protection** puede dejar al usuario sin poder cambiar su contraseña desde Okta; ese caso no lo arregla SailPoint (solo el lado AD). Documentarlo en el procedimiento de soporte.
6. **Licenciamiento.** Con lo visible (Identity Engine, Okta Verify, authentication policies, apps SAML propias) alcanza para la app dedicada y la regla MFA. No hace falta contrato. Lo único por confirmar es que el Okta Verify con user verification cuente como 2 factores en la regla.

**Link en la página de login** (se agrega **al final**, tras el piloto). Hay que ponerlo en **los dos brands** si los usuarios entran por ambos dominios. Ejemplo, junto al link de ayuda existente (corrige también la comilla suelta `" "` que hoy tiene el `<a>`):

```html
<div style="text-align:center; margin-top:8px;">
  <a href="URL_DEL_LINK_DE_LA_APP_DEDICADA" style="color:#007dc1; text-decoration:none;" target="_blank" rel="noopener noreferrer">Desbloquear cuenta</a>
  &nbsp;|&nbsp;
  <a href="https://docs.google.com/document/d/1LSUaEz1l6Amdhfpj6NhAh8PdGcmY7PBqsovfKcD2z-4/edit?tab=t.0" style="color:#007dc1; text-decoration:none;" target="_blank" rel="noopener noreferrer">¿Necesitas ayuda?</a>
</div>
```

Antes de publicar: usar **"Compare with published version"** para ver qué contiene el draft pendiente (si no, **Publish** también publica los cambios de otra persona) y **no apagar el interruptor "Code editor"** (puede descartar el código personalizado; por confirmar).

**Falta enviar (siguiente ronda)**

1. Security → Authentication Policies → App sign-in → política **"Any two factors"** → sus reglas (nombre, condiciones, factores exigidos, "re-authentication").
2. Security → Authenticators → pestaña **Enrollment** (a quién se le exige enrolar Okta Verify).
3. Directory → People → una persona de prueba → pestaña de autenticadores/seguridad (¿tiene Okta Verify enrolado?). Y cuántos usuarios lo tienen (Reports → el reporte de autenticadores/MFA, si existe).
4. Security → **Delegated Authentication** y Directory Integrations → Active Directory → Settings.
5. Del lado AD (PowerShell o `net accounts /domain`): `Get-ADDefaultDomainPasswordPolicy` y `Get-ADFineGrainedPasswordPolicy -Filter *` (umbral y duración de bloqueo, ventana de observación).
6. Los checks de IIQ de 16.5: `list QuickLink`, `list Workflow` y Login Configuration → User Reset.

### 16.9 Hallazgos de la segunda ronda (07/10/2026): Okta, AD e IIQ QA

**Okta PROD**

- **Authenticator enrollment policies:** 3 (Superadmins → grupo SuperAdmin; General → Everyone; Default). En todas, **Okta Verify y Password están "Required"**, así que todo usuario debe enrolar Okta Verify. [CORREGIDO 04/11/2026: se había anotado user verification como "Preferred"; no es correcto, ver 16.8.]
- **App sign-in policy "Any two factors":** una sola regla *Catch-all* (Any request → any 2 factor types). Categoría Knowledge/Biometric: Password **o** Okta Verify FastPass **o** Push; factor adicional: FastPass, Push **o** TOTP. "Possession factor constraints: Require user interaction", re-autenticación "Every time". Okta avisa: *"Your org allows users to verify their identity with a knowledge factor (Password) before the possession factor"* (Security → General, "protect against password-based attacks").
- **Delegated Authentication:** AD `dombase.net` con **1 de 1 agente conectado y advertencia** (Okta recomienda ≥2 por alta disponibilidad). Hoy, si ese agente cae, nadie entra a Okta con contraseña. Desktop SSO en Off y Agentless DSSO deshabilitado.
- Usuario admin `sluna`: perfil sourced by Active Directory, con un dispositivo Android activo (Okta Verify), sin YubiKey. Device Integrations: solo Android Device Trust y la Okta CA para endpoint management (no relevantes).

**AD (`dombase.net`)**

| | Default Domain Policy | PSO "PSO Admins" |
|---|---|---|
| Aplica a | Todos | **Solo** `CN=Psotest Psotest,OU=QA,OU=Service_Accounts,OU=Banco_Base,DC=dombase,DC=net` |
| Lockout threshold | 5 | 3 |
| Lockout duration | **0 (no se desbloquea solo)** | **0 (no se desbloquea solo)** |
| Observation window | 1 día | 30 min |
| Longitud mínima / historial | 8 / 5 | 12 / 24 |
| Edad máxima / mínima | 42 d / 1 d | 30 d / 1 d |

Consecuencias:

1. Con duration 0, una cuenta bloqueada **se queda bloqueada hasta que alguien la desbloquee**: el servicio de autoservicio tiene valor real.
2. AD bloquea a los 5 intentos y Okta a los 10 (policy de AD). Los intentos 6 a 10 sobre una cuenta ya bloqueada siguen contando en Okta, así que un usuario insistente puede quedar bloqueado en los dos. Confirma la recomendación de 16.8 (que AD sea la única fuente de bloqueo).
3. **Edad mínima de 1 día** (rotación, fase 2): un reset administrativo la ignora, un cambio hecho por el usuario no. El historial (5, o 24 con PSO) y la complejidad también aplican.
4. `Psotest Psotest` es candidata a cuenta de prueba **solo para IIQ** (PSO con threshold 3, fácil de bloquear a propósito). Está en `Service_Accounts`, probablemente fuera del alcance del import de Okta; para la prueba de punta a punta con Okta se necesita **otro usuario de prueba** (dentro del import de AD, con Okta Verify enrolado). No usar la cuenta del admin.

**IIQ QA**

- Object Browser → QuickLink: **solo los 8 base** (Access Reviews, Approvals, Forms, Mobile Access Reviews, Mobile Approvals, Policy Violations, Signoffs, Work Items). No hay QuickLinks de LCM (Manage Passwords, Request Access, etc.).
- Login Configuration está en blanco y sin pestaña **User Reset**, y no existe el menú System Setup. Todo indica que **LCM no está inicializado en QA**.
- Hipótesis: (a) LCM está licenciado e instalado en prod y a QA solo le falta su inicialización (`init-lcm.xml` en `WEB-INF/config`), o (b) LCM no está licenciado.
- **Verificación decisiva (solo lectura):** en el IIQ de **PROD**, Debug → Object Browser → QuickLink (¿hay Manage Passwords / Request Access?) y Workflow (filtrar por "LCM"), más si existe System Setup en el engranaje.
- Decisión: si prod tiene LCM → **respaldo de la BD de QA** e importar `init-lcm.xml` en QA (confirmar el procedimiento exacto contra la guía de instalación 8.5); eso habilita User Reset y las alternativas de 16.3. Si prod no lo tiene → workflow + QuickLink propios, y probar que un QuickLink de tipo workflow funcione sin LCM (16.4 #1); si no funciona, plan B: un punto de entrada propio que lance el workflow por REST.

**Riesgo nuevo, a probar primero con un usuario piloto:** el widget de Okta pide la contraseña antes del factor de posesión. Un usuario **bloqueado en AD** no puede pasarla, así que podría no llegar nunca al paso de Okta Verify. Hay que ver qué pantalla recibe y si Okta Verify (push con user verification o FastPass) puede ser el primer factor. Si no, las opciones son org-wide y se deciden con tus jefes: el botón "Sign in with Okta FastPass" (hoy apagado) o el ajuste de Security → General. La regla de la app dedicada (16.8) no depende del agente de AD.

**Orden inmediato en QA**

1. Resolver LCM (verificación en prod, arriba).
2. Confirmar que `Psotest Psotest` está correlacionada en QA a una identidad con email.
3. Prueba solo IIQ: bloquear a Psotest a propósito (3 intentos) y desbloquearla con un `ProvisioningPlan` de Unlock desde IIQ. Esto prueba permisos de `usr_qasailpoint` y el atributo `operations` (16.4 #6 y #7) sin tocar Okta.
4. Workflow y QuickLink propios.
5. App y política de Okta para un piloto, y al final el link en el login.

### 16.10 LCM: resultado de la verificación en PROD e inicialización en QA (07/10/2026)

**Resultado:** el Object Browser de PROD muestra los QuickLinks de LCM (**Manage Passwords, Manage Accounts, Request Access, Track Requests, Create Identity, Edit Identity, View Identity**) más uno propio (**SP Terminate Identity**), creados el 24/03/2025. Por tanto, **LCM está instalado en prod**. En QA solo se hizo `import init.xml` (6.4), nunca `init-lcm.xml`: por eso QA tiene solo los 8 QuickLinks base, ni User Reset ni System Setup. Que LCM esté instalado no prueba por sí solo que la licencia lo cubra; el contrato se confirma con quien administre el licenciamiento de SailPoint, pero el hecho de que prod ya lo opere es evidencia fuerte.

**Procedimiento (solo QA; antes de empezar, que nadie esté usando QA):**

1. Respaldo de la BD con el **usuario de aplicación** (ver 0.1; con `root` de MySQL da `ERROR 1045`). El password se teclea en el prompt. `/var/tmp` en vez de `/home` (que es de 5G):

```
umask 077
mysqldump -h 127.0.0.1 -P 3306 -u identityiq -p --single-transaction --no-tablespaces identityiq | gzip > /var/tmp/identityiq_pre-lcm_2026-10-19.sql.gz
ls -lh /var/tmp/identityiq_pre-lcm_2026-10-19.sql.gz
gzip -t /var/tmp/identityiq_pre-lcm_2026-10-19.sql.gz && echo OK
```
   Debe pesar varios MB y decir `OK`; si no, **no continuar**.

2. Confirmar que el archivo existe y luego importarlo con la consola:

```
ls -l /opt/tomcat/webapps/identityiq/WEB-INF/config/init-lcm.xml
sudo -u tomcat /opt/tomcat/webapps/identityiq/WEB-INF/bin/iiq console
import init-lcm.xml
quit
```

   Si la consola no encuentra el archivo por nombre corto, usar la ruta completa del `ls` anterior. Revisar que la salida no tenga errores (`Exception`, `not found`).

3. Reiniciar Tomcat de IIQ (en este ambiente solo el nodo Linux corre Tomcat; el Windows solo tiene IQService, y el Cloud Gateway es otro servicio que no se toca): `sudo systemctl restart tomcat`, y esperar `Server startup in [...] milliseconds` con `sudo journalctl -u tomcat -f`.
4. Verificar en la UI: Object Browser → QuickLink (deben aparecer Manage Passwords, Request Access, etc.), el engranaje con **System Setup / Lifecycle Manager**, y Global Settings → **Login Configuration → User Reset**.

**Resultado en QA (19/10/2026):** respaldo previo con el usuario `identityiq` (pesó unos MB, `gzip -t` dio OK), `init-lcm.xml` importado y Tomcat reiniciado. Ya existen los QuickLinks de LCM. **Ruta real de Manage Accounts: menú hamburguesa → Manage Identity → Manage Accounts** (no aparece en Home → Quicklinks). Global Settings → Login Configuration → **User Reset** existe, pero **Forgot Password y Account Unlock quedan desactivados**: el flujo nativo usa preguntas de seguridad o SMS, no Okta (queda solo como contingencia).

**Notas:**
- `init-lcm.xml` agrega QuickLinks, workflows, reglas y fusiona entradas en la configuración del sistema. Si algún objeto importado antes desde prod tiene el mismo nombre que uno de LCM, se reemplaza. Por eso el respaldo.
- Rollback: restaurar el dump (`gunzip -c /var/tmp/identityiq_pre-lcm_2026-10-19.sql.gz | mysql -h 127.0.0.1 -P 3306 -u identityiq -p identityiq`) con Tomcat detenido.
- Con LCM, vuelven a estar sobre la mesa la opción A (User Reset nativo) y los QuickLinks Manage Passwords / Unlock de 16.3; la decisión de arquitectura se retoma una vez verificado.
- Copiar de prod, como plantilla de la casa, el XML del QuickLink **SP Terminate Identity** y del workflow que lanza (Object Browser → abrir el objeto → copiar el XML).

**Prueba con Psotest (en cuanto llegue el acceso):** buscar `psotest` en Identity Warehouse de QA. Si no aparece, revisar los **Search DNs** de la app `Active Directory - QA` (Applications → Application Definition → Configuration) para ver si el OU `OU=QA,OU=Service_Accounts,OU=Banco_Base` está dentro del alcance. **No modificar los Search DNs de la app existente** para esto (con la detección de cuentas borradas activa podrían marcarse como eliminadas las cuentas que queden fuera): usar una agregación de una sola cuenta o una app de prueba aparte.

### 16.11 Procedimiento paso a paso con clics: del IIQ de QA al link en Okta (12/10/2026, versión detallada)

**Supuestos:** la cuenta de servicio ya existe y está en un grupo (p. ej. `GG_IIQ_Unlock_Reset`); el usuario que se bloquea de prueba eres tú; AD y un segundo SuperAdmin de Okta están disponibles durante la prueba real. Las rutas de menú marcadas "(por confirmar)" no pude verificarlas contra tu UI.

**Tres correcciones a lo dicho antes (16.3, 16.8 y la versión anterior de esta sección):**

1. **No se crea una app SAML nueva en Okta.** La configuración de SSO de IIQ (10.3: Global Settings → Login Configuration → SSO Configuration) guarda **un solo IdP** (SSO URL, Issuer y certificado de `bancobase_sailpointqa_1`), y una app nueva de Okta tendría otro Issuer y otro certificado. En su lugar: **política nueva de Okta con dos reglas, asignada a la app existente `bancobase_sailpointqa_1`**. No editar la política "Global Any two factors": la comparten 20+ apps.
2. **El Unlock de "Manage Accounts" depende de que IIQ vea la cuenta como bloqueada** (atributo `IIQLocked` del link, que llega con la agregación) y de que `UNLOCK` esté en `featuresString` de la app. Si el bloqueo ocurrió hace minutos y no hubo agregación, la acción Unlock probablemente **no aparezca**. Los pasos B3 a B5 lo comprueban. Si es así, el plan es un **workflow propio que desbloquea en tiempo real** (lo construyo yo); no es plan B de último momento.
3. **User verification (PIN/biometría).** La regla de la política exige *Require PIN or biometric user verification*. [CORREGIDO 04/11/2026: la versión anterior decía que el autenticador estaba en "Preferred" y que habría que cambiarlo de forma global; el usuario confirmó que no es así.] Si Okta no deja guardar la regla, capturar la pantalla de Security → Authenticators → Okta Verify → Edit.

---

**A. Preparación (antes de bloquear a nadie)**

**A1. Segundo SuperAdmin de Okta.** Admin Console → **Security → Administrators** → pestaña **Admins**: confirma que otra persona con rol *Super Administrator* puede entrar a la consola y avísale que estará de respaldo. Si tu cuenta se bloquea en AD, tú no podrás entrar a revertir nada.

**A2. Que tu cuenta de AD no sea "protegida".** En el Windows que ya usaste para los `Get-AD...`, PowerShell como Administrador:

```
Get-ADUser <tu_sAMAccountName> -Properties adminCount,MemberOf,LockedOut,badPwdCount,mail |
  Select-Object SamAccountName,adminCount,mail,LockedOut,badPwdCount,MemberOf
```

Esperado: `adminCount` vacío o 0, `mail` = tu email de Okta, y sin grupos como Domain Admins, Enterprise Admins, Schema Admins, Account Operators, Server Operators, Backup Operators o Print Operators. Si `adminCount = 1`, AD revierte cada hora los permisos delegados (AdminSDHolder) y el reset por delegación no funciona: **usa otro usuario de prueba**.

**A3. Delegación a la cuenta de servicio (esto lo hace AD; pásales estos clics).**

> **Actualización 19/10/2026:** la Fase 1 (unlock) solo necesita **Read/Write `lockoutTime`**; Reset Password y Write pwdLastSet se piden en la Fase 2. Se pidió directo a `dombase\usr_qasailpoint` (no a un grupo `GG_IIQ_Unlock_Reset`) sobre `OU=Usuarios,DC=dombase,DC=net`. Detalle y justificación en 16.14. Los pasos de abajo siguen siendo válidos para el asistente de AD.

1. En el servidor con "Active Directory Users and Computers" (`dsa.msc`): menú **View → Advanced Features**.
2. Clic derecho sobre el **OU que contiene tu usuario** (o sobre el usuario) → **Delegate Control…** → **Next**.
3. **Add…** → el grupo `GG_IIQ_Unlock_Reset` → **Next**.
4. Elegir **Create a custom task to delegate** → **Next** → **Only the following objects in the folder** → marcar **User objects** → **Next**.
5. En Permissions marcar **General** y dentro de la lista **Reset Password**. Marcar también **Property-specific** y dentro de la lista **Read lockoutTime**, **Write lockoutTime**, **Read pwdLastSet** y **Write pwdLastSet**. → **Next → Finish**.
6. No agregar la cuenta a grupos privilegiados.

**A4. IIQ QA: que tu identidad esté lista.**
1. Entra a IIQ QA con una cuenta admin y busca "Identity Warehouse" en el menú superior (la ruta exacta puede variar, por confirmar). Busca tu nombre y ábrelo.
2. Pestaña **Application Accounts**: debe aparecer tu cuenta de `Active Directory - QA`. Si no aparece, la identidad no está correlacionada y hay que arreglarlo antes (correlación por email, 10.4).
3. Pestaña **Attributes** (o la vista de identidad): el email debe ser el mismo que usa Okta (Application username format = Email).

**A5. Verificar que la app de AD soporte Unlock y Password.** Menú Debug (`https://<tu-iiq>/identityiq/debug`) → **Object Browser** → en el selector elige **Application** → clic en **Active Directory - QA** → en el XML busca `featuresString` y confirma que contiene `UNLOCK` y `PASSWORD`. **No edites nada aquí.**

**A6. IQService arriba.** En el Windows donde corre: `Get-Service IQService` debe decir `Running`.

---

**B. Prueba solo de IIQ, sin Okta**

**B1. Bloquear tu cuenta sin pasar por Okta.** Desde cualquier Windows unido al dominio abre `cmd`:

```
nltest /dsgetdc:dombase.net
net use \\<nombre-del-DC-que-regresó>\IPC$ /user:dombase\<tu_sAMAccountName> ClaveMala1!
```

Repite el segundo comando **5 veces** (umbral del dominio = 5). Los primeros intentos dan "error 1326" (contraseña incorrecta); al llegar al umbral aparece "error 1909" (cuenta bloqueada). No hagas los intentos desde el login de Okta: la delegación de autenticación contra AD también cuenta intentos en AD. Confirma:

```
Get-ADUser <tu_sAMAccountName> -Properties LockedOut | Select-Object SamAccountName,LockedOut
```

Debe decir `LockedOut : True`.

**B2. Prueba inmediata (sin agregar).** En IIQ, con otra cuenta admin: menú hamburguesa → **Manage Identity → Manage Accounts** (ruta real en QA, ver 16.10) → selecciona tu identidad → mira las acciones de tu cuenta de AD. **Anota si aparece "Unlock".**

**B3. Prueba después de refrescar.** Si Manage Accounts ofrece "Refresh", úsalo sobre tu cuenta de AD; si no, corre la tarea de agregación de AD de QA (**Setup → Tasks**, buscar la tarea de Account Aggregation de `Active Directory - QA`, **Run Now**; si tarda demasiado, avísame y buscamos una alternativa). Vuelve a abrir Manage Accounts y anota si ahora sí aparece "Unlock".

**B4. Desbloquear.** Si aparece, clic en **Unlock → Submit**, y sigue la solicitud en **Quicklinks → Track Requests**. Confirma en AD que `LockedOut` pasó a `False`.

**B5. Qué hacer con el resultado.**
- "Unlock" aparece en B2 (sin agregar): el camino nativo funciona. Seguir a C.
- Solo aparece en B3: funciona pero depende de la agregación, que no cubre a quien se acaba de bloquear. Se construye el workflow propio (me pasas el resultado).
- No aparece nunca: revisar `UNLOCK` en `featuresString` (A5) y que `IQService` esté bien; si todo está bien, también workflow propio.
- Falla al ejecutar (error de permisos): revisar la delegación (A3).

**Si algo sale mal:** AD desbloquea a mano en `dsa.msc` → clic derecho en el usuario → **Properties → pestaña Account → Unlock account → OK**.

---

**C. Okta (solo cuando la parte IIQ funcione)**

**C1. Grupo piloto.** Admin Console → **Directory → Groups → Add group** → nombre `IIQ-Unlock-Piloto` → **Save**. Abre el grupo → **Assign people** → agrega solo tu usuario.

**C2. Política nueva con dos reglas.**
1. **Security → Authentication Policies → App sign-in → Add a policy** → nombre `SailPoint QA - Desbloqueo` → **Save**.
2. Dentro de la política, pestaña **Rules → Add rule** y llena:
   - **Rule name:** `Piloto - solo Okta Verify`.
   - **IF → User's group membership includes:** *At least one of the following groups* → `IIQ-Unlock-Piloto`.
   - **THEN Access is:** *Allowed after successful authentication*.
   - **AND User must authenticate with:** *Any 2 factor types*.
   - **AND Possession factor constraints are:** marca **Require user interaction** y, al aparecer, marca **Require PIN or biometric user verification**.
   - **AND Authentication methods:** *Allow any method that can be used to meet the requirement*.
   - **Prompt for authentication:** *Every time user signs in to resource*.
   - **Save.**
3. Si Okta no te deja guardar con "Require PIN or biometric user verification": **Security → Authenticators → pestaña Setup → Okta Verify → Actions → Edit** → **User verification = Required**. Es el ajuste global (correcto 3 arriba); **no lo cambies sin avisar a tus jefes**.
4. Edita la **Catch-all Rule** de esta misma política para que quede igual que la de "Global Any two factors": *Allowed after successful authentication*, *Any 2 factor types*, *Require user interaction* (sin exigir PIN o biometría), *Every time user signs in to resource*. Comprueba que quede **de prioridad 2**, debajo de la regla del piloto.

**C3. Asignar la política a la app existente.** **Applications → Applications → `bancobase_sailpointqa_1` → pestaña Sign On →** sección **User authentication → Edit** → **Authentication policy:** `SailPoint QA - Desbloqueo` → **Save**. A partir de este momento aplica a todos los que entran a ese IIQ; la Catch-all los trata igual que antes. **Rollback:** repetir este paso y elegir *Global Any two factors*.

**C4. Prueba sin estar bloqueado.** Ventana privada → `https://secure.bancobase.com` → usuario → debe pedir Okta Verify; abre el tile de `bancobase_sailpointqa_1` y confirma que llegas a IIQ. En **Reports → System Log** (buscando tu usuario) deben verse los eventos de evaluación de la política y qué regla se aplicó (por confirmar los nombres exactos del evento).

---

**D. Prueba real con AD presente (ventana avisada)**

**D1.** AD en llamada con permiso de desbloquear a mano (`dsa.msc`, ver arriba); el segundo SuperAdmin de Okta, disponible.

**D2.** Bloquea tu cuenta con B1 (`net use`, no por Okta).

**D3.** Ventana privada → abre la URL de acceso directo (iniciada en Okta) de la app, la de 10.2:
`https://secure.bancobase.com/app/bancobase_sailpointqa_1/exk26kbz4jdxOIcVU1d8/sso/saml`
Escribe tu usuario y **anota qué pantalla ve Okta**:
- Pide solo Okta Verify y luego te lleva a IIQ: correcto.
- Pide contraseña y no te deja avanzar porque la cuenta está bloqueada: es el riesgo abierto (16.9). Captura la pantalla y el texto exacto.

**D4.** Si llegaste a IIQ: **Home → Quicklinks → Manage Accounts** (o el QuickLink propio, según B5) → **Unlock → Submit**.

**D5.** Confirma `LockedOut : False` y entra a Okta con tu contraseña normal.

**D6.** Si falla: AD desbloquea a mano y se hace el rollback de C3. Si Okta te detuvo en la contraseña, se decide con tus jefes entre habilitar el botón "Sign in with Okta FastPass" (Security → Authenticators → Okta Verify → Edit) o ajustar la configuración de contraseña de Security → General; **ambos afectan a toda la organización**.

---

**E. El link en la página de login (solo si D funcionó)**

**E1. URL del link:** la de D3. Para pasar de piloto a producción, el grupo `IIQ-Unlock-Piloto` se sustituye por el grupo real de usuarios.

**E2. Editar la página.** **Customizations → Brands →** clic en **secure.bancobase.com → pestaña Pages → Sign-in page → Configure** (por confirmar el nombre del botón).
1. En el editor de código marca **Compare with published version** (checkbox arriba a la derecha) y revisa qué contiene el draft pendiente. Si no es tuyo, pregunta a quien lo creó antes de publicar: **Publish** publica todo el draft.
2. **No apagues el interruptor "Code editor"** (puede descartar el código personalizado, por confirmar).
3. Clic en el botón azul **Edit**; baja a la línea 53 (el `<a>` de "¿Necesitas ayuda?") y reemplázala por el bloque de 16.8 con la URL de E1.
4. **Save to draft** → **Preview** → revisar → **Publish**.
5. Abre `https://secure.bancobase.com` en ventana privada y prueba el link. **Rollback:** volver a editar y quitar el bloque, o **Revert** si el draft previo era solo tuyo.

**E3.** Repetir en el brand `Banco Base` (`bancobase.okta.com`) solo si los usuarios entran por ese dominio.

**E4.** Primera semana: **Reports → System Log** (eventos de la app) y el log de IQService.

---

**Fase 2 (rotación):** QuickLink Manage Passwords con una Password Policy de IIQ alineada a AD (mínimo 8, complejidad, historial 5; el PSO exige 12 y 24 para sus usuarios). El reset administrativo ignora la edad mínima de 1 día.

---

### 16.12 Datos de QA alineados con prod: diagnóstico, corrección y resultado (19/10/2026) ✅

**Estado final (consulta de panorama, 19/10/2026):** las tres aplicaciones tienen **0 cuentas en identidades huérfanas**.

| Aplicación | Cuentas | En identidad buena (nombre numérico) | En huérfana |
|---|---|---|---|
| Active Directory - QA | 1,717 | 1,717 | 0 |
| GoogleWorkspace QA | 1,705 | 1,705 | 0 |
| Intelexion - QA | 4,097 | 4,097 | 0 |

Antes de la limpieza había 8,875 identidades (en prod ~4,068) con una cuenta por identidad: 740 cuentas de AD y 1,267 de Google colgaban de identidades huérfanas (`DOMBASE\usuario`, o nombradas por correo), más 3,279 identidades vacías. Se borraron **4,819 huérfanas** con la regla de 16.13. Lo que quedó fuera son cuentas de AD/Google de personas que **no existen en Intelexion QA**; en prod tampoco tendrían identidad ("Only create links if they can be correlated" marcado).

**Causas encontradas (en el orden en que se descubrieron):**

1. **Atributos con nombre sin columna.** El Identity ObjectConfig de QA declaraba `idempleado` y `correoelectronico` como `namedColumn="true"`, pero el `IdentityExtended.hbm.xml` de QA es el de fábrica (solo `extended1`–`extended10`, los primeros 5 con índice) y `spt_identity` no tiene esas columnas. La agregación de AD fallaba por cuenta con `could not resolve property: correoelectronico of: sailpoint.object.Identity`. `iiq extendedSchema` **no** las crea por sí solo: el `.hbm.xml` tiene que declararlas antes.
2. **Corrección elegida (sin acceso a la instalación de prod):** usar ranuras extendidas, que ya están mapeadas. En Debug → Object Browser → ObjectConfig → Identity: `idempleado` → `extendedNumber="1"` y `correoelectronico` → `extendedNumber="2"` (sin `namedColumn`, mismo nombre y mismo `AttributeSource`). Los demás atributos con nombre de prod quedan sin mapear en QA; no impiden correlación, desbloqueo ni SSO.
3. **La correlación de AD ya era correcta.** `BancoBase-Application-DirectorioActivo Correlation Config (2)`: `employeeID → name`, `mail → correoelectronico`, `employeeID → idempleado`. La collation de `extended2` es `utf8mb4_0900_ai_ci` (insensible a mayúsculas), así que `aandrade@bancobase.com` (AD) sí coincide con `AANDRADE@BANCOBASE.COM` (Intelexion). No hacía falta tocar la regla.
4. **Observado (mecanismo no confirmado): un enlace que ya cuelga de una identidad huérfana NO se mueve** al re-agregar, aunque la tarea tenga "Correlate Reassign" y "Disable optimization of unchanged accounts" marcadas (el enlace de `aandrade` se tocó ese mismo día y siguió en `DOMBASE\aandrade`). En cambio, una cuenta **nueva** sí correlaciona con la misma regla: se borró la huérfana, se re-agregó AD y la cuenta quedó en la identidad `15877`. Conclusión práctica: para corregir, hay que **borrar las huérfanas y volver a agregar**.
5. **El botón Delete de Application Accounts en la UI no borró** los enlaces (no se investigó por qué). Borrar con la regla de 16.13, que usa `Terminator` (el borrado interno de IIQ).
6. AD tiene 2,198 cuentas antes de la limpieza y solo 993 traían `employeeID`; el resto depende de la regla por `mail`. Las cuentas sin `employeeID` y sin correo en Intelexion no correlacionan nunca (ruido de datos de QA).

**Orden de corrida que se usó (igual al de prod):** Intelexion → AD → Identity Refresh (el `email` de la identidad sale del `mail` de AD) → Google (`primaryEmail → email`) → Identity Refresh. **No se corrió Prune Identity Cubes** a propósito: podía borrar `spadmin`, `AttributeSyncWorkGroup` o el segundo SuperAdmin.

**Cómo se trabaja con MySQL y la consola (confusión que costó varios turnos):**
- Hay tres prompts distintos y los comandos **no** son intercambiables: `[usuario@host]$` o `#` es la shell de Linux; `>` es la consola de IIQ (`import`, `rule`, `list`); `mysql>` es SQL. Pegar SQL en la consola de IIQ da `Unknown command`.
- MySQL se abre así (la contraseña se teclea en el prompt, nunca en el comando): `mysql -h 10.50.54.147 -P 3306 -u identityiq -p identityiq`.
- Consola de IIQ como root (funciona para `import` desde `/tmp` y para `rule`): `sudo -i` → `cd /opt/tomcat/webapps/identityiq/WEB-INF/bin` → `./iiq console`. `slunam` por sí solo **no** puede entrar a esa carpeta (Permission denied) y `sudo cd` no sirve. El procedimiento de 18.2 (`sudo -u tomcat .../iiq console`) sigue siendo válido.
- Respaldos hechos: `~/identityiq_antes_extended_2026-10-19.sql.gz` (antes del cambio de ranuras) y uno antes del borrado masivo (`identityiq_antes_limpieza_<fecha>.sql.gz`).

**Pendiente de verificar después de esta corrida (solo lectura, `mysql>`):**
```sql
-- Email / manager / total de identidades
SELECT COUNT(*) AS total, SUM(email IS NOT NULL) AS con_email, SUM(manager IS NOT NULL) AS con_manager FROM spt_identity;

-- Distribución de cuentas por identidad (deben dominar las de 3: Intelexion + AD + Google)
SELECT n_cuentas, COUNT(*) AS identidades FROM
  (SELECT identity_id, COUNT(*) AS n_cuentas FROM spt_link GROUP BY identity_id) t
GROUP BY n_cuentas ORDER BY n_cuentas;

-- Tu identidad de prueba (aaceves = 4102) y aandrade (15877)
SELECT i.name, a.name AS app FROM spt_link l
JOIN spt_identity i ON i.id = l.identity_id JOIN spt_application a ON a.id = l.application
WHERE i.name IN ('4102','15877') ORDER BY i.name, a.name;
```
Confirmar también que quedó marcada **Only create links if they can be correlated** en las tareas de AD y Google, y que `aandrade` ya tiene su cuenta de Google en `15877` (necesita refresh + agregación de Google).

**Pendientes de esta línea (no bloquean el unlock):**
- Igualar las tareas de QA con las de prod: AD con "Only create links if they can be correlated", "Detect deleted accounts", "Disable marking the identity as needing a refresh", **sin** "Disable optimization of unchanged accounts", Previous Result Action = Rename New. Crear/importar las TaskDefinition de prod (aggregation ×3 de cuentas, group aggregation ×3, IdentityRefresh daily / daily-2nd / daily-3rd / manual, secuenciales; excluir Salesforce) con los nombres de app cambiados a los de QA. Falta un export de prod (hay acceso limitado).
- Confirmar que existen en QA las reglas `BancoBase-identityMap-type`, `BancoBase-IdentityMap-Inactive` y `BancoBase-IdentityMap-MX` (se vio que la identidad de prueba mostraba Type vacío antes del refresh).
- Dudas menores sin resolver: el `employeeID` de `aaceves` en prod se había reportado como 1281 y en QA `extended1` salió 1381 (puede ser un error de transcripción; no afecta nada hoy).

### 16.13 Regla de limpieza de identidades huérfanas (`BancoBase-Limpieza-Huerfanas`)

Se usa cuando haya que repetir la limpieza (por ejemplo, si se vuelven a crear huérfanas por una agregación sin "Only create links…"). Borra con `Terminator`, que quita la identidad **junto con sus enlaces**; no usar SQL `DELETE`.

**Seguridad integrada:** solo considera identidades cuyo nombre empieza con `DOMBASE\` o parece un correo; **nunca** toca una identidad con enlace de Intelexion, con capabilities, workgroups ni `spadmin`, `AttributeSyncWorkGroup`, `Everyone`. Tiene `DRY_RUN` (simulacro, por defecto) y un filtro `SOLO` para probar con un usuario.

**Antes de correrla:** respaldo con `mysqldump` y esta revisión (debe salir vacía):
```sql
SELECT i.name, a.name AS app FROM spt_application a
JOIN spt_identity i ON i.id = a.owner
WHERE i.name LIKE 'DOMBASE%' OR i.name LIKE '%@%';
```

**Archivo `/tmp/limpieza.xml`** (nota: la regla **no lleva atributo `type`**; con `type="Standard"` el import falla con "must have a value from the list"):
```xml
<?xml version='1.0' encoding='UTF-8'?>
<!DOCTYPE Rule PUBLIC "sailpoint.dtd" "sailpoint.dtd">
<Rule name="BancoBase-Limpieza-Huerfanas">
  <Source><![CDATA[
import sailpoint.object.*;
import sailpoint.api.*;
import sailpoint.tools.*;
import java.util.*;

boolean DRY_RUN = true;     // true = simulacro. Cambiar a false para borrar de verdad
String SOLO = "";           // "aandrade" = solo ese usuario. "" = todas las huérfanas

Set protegidos = new HashSet(Arrays.asList("spadmin", "AttributeSyncWorkGroup", "Everyone"));
List candidatos = new ArrayList();
int revisadas = 0, saltadas = 0, borradas = 0;

Iterator it = context.search(Identity.class, new QueryOptions(), "id, name");
List pares = new ArrayList();
while (it.hasNext()) { pares.add((Object[]) it.next()); }
Util.flushIterator(it);

for (Object[] r : pares) {
  String id = (String) r[0];
  String nombre = (String) r[1];
  revisadas++;
  if (nombre == null || protegidos.contains(nombre)) { saltadas++; continue; }
  boolean estiloAD = nombre.startsWith("DOMBASE\\");
  boolean estiloCorreo = nombre.indexOf("@") > 0 && nombre.indexOf("\\") < 0;
  if (!estiloAD && !estiloCorreo) { continue; }
  if (SOLO.length() > 0 && nombre.toLowerCase().indexOf(SOLO.toLowerCase()) < 0) { continue; }

  Identity i = context.getObjectById(Identity.class, id);
  if (i == null) continue;

  boolean tieneIntelexion = false;
  List links = i.getLinks();
  if (links != null) {
    for (Object o : links) {
      Link l = (Link) o;
      String app = l.getApplicationName();
      if (app != null && app.toLowerCase().indexOf("intelexion") >= 0) { tieneIntelexion = true; }
    }
  }
  boolean sinCaps = (i.getCapabilities() == null || i.getCapabilities().isEmpty());

  if (!tieneIntelexion && sinCaps && !i.isWorkgroup()) {
    int nLinks = (links == null) ? 0 : links.size();
    candidatos.add(nombre + "  (cuentas: " + nLinks + ")");
    if (!DRY_RUN) {
      new Terminator(context).deleteObject(i);
      context.commitTransaction();
      borradas++;
    }
  } else { saltadas++; }
  context.decache();
}

StringBuilder sb = new StringBuilder();
sb.append("MODO: ").append(DRY_RUN ? "SIMULACRO (no borra)" : "BORRADO REAL").append("\n");
sb.append("Filtro: ").append(SOLO.length() > 0 ? SOLO : "(todas)").append("\n");
sb.append("Revisadas: ").append(revisadas).append(" | Candidatas: ").append(candidatos.size())
  .append(" | Borradas: ").append(borradas).append(" | Saltadas: ").append(saltadas).append("\n");
int n = 0;
for (Object c : candidatos) { if (n++ < 20) sb.append("  ").append(c).append("\n"); }
return sb.toString();
  ]]></Source>
</Rule>
```

**Uso:**
```bash
# 1) Simulacro (DRY_RUN = true). Debe listar solo DOMBASE\... y correos; nunca identidades numéricas
sudo -i
cd /opt/tomcat/webapps/identityiq/WEB-INF/bin
./iiq console
> import /tmp/limpieza.xml
> rule BancoBase-Limpieza-Huerfanas
> quit

# 2) Borrado real: cambiar el modo y repetir
sed -i 's/boolean DRY_RUN = true;/boolean DRY_RUN = false;/' /tmp/limpieza.xml
grep -n 'DRY_RUN =\|SOLO =' /tmp/limpieza.xml
./iiq console
> import /tmp/limpieza.xml
> rule BancoBase-Limpieza-Huerfanas
> quit
```
Resultado del 19/10/2026: simulacro con `SOLO="aandrade"` → 2 candidatas (`DOMBASE\aandrade` con 2 cuentas y `aandrade@bancobase.com` con 0); simulacro de todas → 4,819 candidatas y 1 saltada; borrado real y re-agregación → panorama de 16.12 con 0 huérfanas. Después del borrado: **Intelexion → AD → Identity Refresh → Google → Identity Refresh**.

### 16.14 Prueba de Unlock con una regla de un solo uso: bitácora y estado (19/10/2026)

**Por qué una regla y no Manage Accounts:** Manage Accounts no ofreció Unlock para la cuenta de AD de `slunam` (ver "Manage Accounts" más abajo), así que se probó el Unlock directo desde SailPoint con una regla que arma un plan de provisioning `Unlock` y lo ejecuta con `Provisioner`. Eso prueba lo que importa: IIQ → IQService → AD.

**Regla `BancoBase-Test-Unlock`** (archivo `BancoBase-Test-Unlock.xml`, se importa con 18.2; es de un solo uso, borrarla de Debug al terminar). Aborta con un mensaje `ABORTADO: ...` si no coincide el email de la identidad o si la identidad no tiene exactamente esa cuenta en `Active Directory - QA`:

```java
String IDENTITY = "26634";
String APP = "Active Directory - QA";
String NI = "CN=slunam,OU=Aguascalientes,OU=Foraneos,OU=Usuarios,DC=dombase,DC=net";
String EMAIL = "slunam@bancobase.com";
// guardas: la identidad existe, el email coincide y tiene un link con ese NI en APP
ProvisioningPlan plan = new ProvisioningPlan();
plan.setIdentity(ident);
ProvisioningPlan.AccountRequest ar = new ProvisioningPlan.AccountRequest();
ar.setApplication(APP);
ar.setNativeIdentity(NI);
ar.setOperation(ProvisioningPlan.AccountRequest.Operation.Unlock);
plan.add(ar);
Provisioner p = new Provisioner(context);
p.compile(plan);
p.execute();
// imprime p.getProject().toXml()
```
- **Cómo correrla:** Setup → Tasks → New Task → **Run Rule**, nombre `Test Unlock slunam`, Rule `BancoBase-Test-Unlock`, Run Now. Corre dentro de Tomcat (hilo `QuartzScheduler_Worker`). También sirve `rule BancoBase-Test-Unlock` en `iiq console`.
- **La regla escribe "Unlock enviado" aunque falle.** El resultado real está en `ProvisioningResult` del XML impreso y en los dos logs (8.7). Si la tarea termina "sin errores" pero `catalina.out` trae `ERROR ... ADLDAPConnector`, falló.
- Como `slunam` no estaba bloqueada en las últimas pruebas (AD la había desbloqueado a mano), el Unlock se lanzó igual: sirve para probar el permiso (falla con `Access is denied` si falta), pero **solo con la cuenta realmente bloqueada se prueba el éxito**.

**Bitácora (19/10/2026)**

| Hora | Qué pasó | Resultado |
|---|---|---|
| Antes de las 17:00 | Se bloqueó `slunam` con `net use` (salió `1909` al cuarto intento). Manage Accounts no mostró Unlock ni con F5 ni con el ícono de refrescar; el ícono de info no tenía ningún atributo de bloqueo | Se pasó a la regla |
| 17:1x | Primer corrido de la regla (consola) | `NullPointerException` en la Before Rule por `pais` nulo → 17.10, reimportada |
| 17:17 | Segundo corrido (consola) | `Connection reset`; `IQTrace.log`: `handshake failed ... unexpected packet format` → falla 1 de 8.7 |
| 17:44 | Mismo corrido como tarea dentro de Tomcat | Mismo error: se descarta la JVM de la consola (8.7) |
| ~18:00 | `useTLSForIQService` = `true` en la app | Pasó el handshake |
| 18:06 | Reintento | `Client authentication failed ... user name or password is incorrect` → falla 2 de 8.7 |
| 18:16 | `IQServiceUser` = `dombase\usr_qasailpoint` + password re-escrito | **`Access is denied` (`0x80070005`)** → falla 3: falta delegación |

**Estado:** el canal IIQ → IQService (TLS + autenticación de cliente) **funciona**. El IQService llegó a pedir el Unlock al AD y AD lo rechazó por permisos. El Unlock real no se había probado a esa fecha (**probado y funcionando el 21/10/2026, ver más abajo**).

**Delegación solicitada a AD** (correo redactado, falta confirmar que se envió y la respuesta):
- A: `dombase\usr_qasailpoint` (cuenta directa). **Posiblemente la cuenta equivocada; ver la actualización del 20/10/2026 más abajo.**
- Dónde: `OU=Usuarios,DC=dombase,DC=net` (padre de `Foraneos`), objetos User descendientes.
- Qué: **Read `lockoutTime`** y **Write `lockoutTime`** (por propiedad: Delegate Control → Create a custom task → Only the following objects → User objects → Property-specific).
- **Decisión:** no a nivel dominio. `usr_qasailpoint` es la cuenta de QA y ya opera contra el AD real; a nivel dominio caerían también las OUs de administradores y cuentas de servicio (solo se salvan las de `adminCount=1`, que no heredan por AdminSDHolder). Se subió de `OU=Aguascalientes,OU=Foraneos` a `OU=Usuarios` para no pedir dos veces el mismo permiso para usuarios finales. La cuenta de producción, cuando exista, se solicita aparte.
- Fase 2 (rotación): pedir después **Reset Password** y **Write pwdLastSet**.
- Verificación que AD puede correr: `dsacls "OU=Usuarios,DC=dombase,DC=net" | findstr /i usr_qasailpoint` (formato de salida por confirmar).

**Actualización del 20/10/2026: la delegación no resolvió el error**

AD aplicó Read/Write `lockoutTime` sobre `OU=Usuarios` (se vio en la pantalla de permisos). La prueba de las 12:02:14, con `slunam` desbloqueada, volvió a dar `Access is denied` (`0x80070005`) en `catalina.out` e `IQTrace.log`. El `forcibly closed` a esa misma hora es solo el cierre de la conexión.

- **Lo que se sabe:** el bloque `domainSettings` de la app trae `user` = `dombase\usrsailqa`, servidor `MTY-ALE-PMDC002.dombase.net`, puerto `389`, `useSSL` vacío. La delegación se hizo a `usr_qasailpoint`, la cuenta del servicio del IQService.
- **Lo que NO se sabe:** con qué cuenta ejecuta el IQService el Unlock en el AD. Es **por confirmar** que sea `usrsailqa`; es la hipótesis principal porque la delegación a `usr_qasailpoint` no cambió nada.
- **Otras causas posibles:** (a) herencia desactivada en el usuario `slunam` (si alguna vez fue privilegiado, AD apaga la herencia y no se reactiva sola al limpiar `adminCount`); (b) "Applies to" distinto de `Descendant User objects`; (c) replicación hacia el DC que usa el conector.
- **`usrsvcpso` queda descartada** (se creó por error): no es candidata.
- **Hallazgo aparte:** `useSSL` vacío y puerto 389 significan LDAP con bind simple sin cifrar entre Linux y el DC (el password de `usrsailqa` viaja en claro). Por confirmar si prod hace lo mismo; revisar sin urgencia.
- **Permisos según la documentación de SailPoint** (Active Directory connector, Required Permissions): Unlock = Read/Write `lockoutTime`; Enable/Disable = Read/Write `userAccountControl`; Change/Reset password = Change Password, Reset Password, Read/Write `pwdLastSet`. La página también dice que la cuenta de servicio debería estar en Account Operators: **no se adopta** (grupo privilegiado; se prefiere la delegación por propiedad). Fuente: documentation.sailpoint.com/connectors/active_directory/help/integrating_active_directory/required_permissions.html

**Mensaje para AD (una sola ronda)**

> 1. En `CN=slunam,OU=Aguascalientes,OU=Foraneos,OU=Usuarios,DC=dombase,DC=net` → Properties → Security → Advanced → **Effective Access**: ¿tienen Read/Write `lockoutTime` `dombase\usr_qasailpoint` y `dombase\usrsailqa`? Y en esa misma pantalla: ¿está marcada "Include inheritable permissions from this object's parent"?
> 2. ¿A qué hora aplicaron la delegación en `OU=Usuarios`, y con "Applies to: Descendant User objects"?
> 3. Si `usrsailqa` no lo tiene, ¿pueden delegarle Read/Write `lockoutTime` en `OU=Usuarios` (User objects, descendientes)?
> 4. ¿Con qué cuenta se ejecuta hoy el desbloqueo en producción?
> 5. La cuenta `usrsvcpso` se creó por error: ¿pueden confirmar que no tiene delegaciones ni membresías y deshabilitarla o eliminarla?

**Cómo se resuelve según la respuesta**

| Resultado | Qué hacer |
|---|---|
| `usr_qasailpoint` tiene el permiso y `usrsailqa` no | La operación corre como `usrsailqa`: delegar a `usrsailqa`, o cambiar la Domain Configuration de QA a una cuenta que ya tenga el permiso. Después pedir a AD que **retire** la delegación de `usr_qasailpoint` (mínimo privilegio) |
| Ninguna lo tiene | Herencia desactivada en el usuario o "Applies to" mal puesto: AD lo corrige |
| Ambas lo tienen | Fue replicación u hora de aplicación: repetir la prueba pasados unos minutos |

**Reglas para esta etapa:** pedir **solo `lockoutTime`**. La app de QA tiene Provisioning Policies de Create/Update activas sobre el AD real (18.9), así que cada permiso extra amplía lo que QA puede escribir en producción. Los de la Fase 2 se piden aparte y solo con el unlock validado. Las cuentas de QA (`usrsailqa`, `usr_qasailpoint`) nunca se reutilizan en prod.

**Resultado del 21/10/2026: el Unlock funciona de punta a punta ✅**

AD dejó Read/Write `lockoutTime` heredable en `OU=Usuarios` a **las dos** cuentas (`usr_qasailpoint` y `usrsailqa`, esta última no lo tenía). Se comprobó así:

1. **Prueba directa contra AD, sin SailPoint** (desde el servidor del IQService, PowerShell como `usr_qasailpoint`; escribe `lockoutTime = 0` en una cuenta ya desbloqueada, inocuo). Salió `OK` para las dos cuentas en `MTY-ALE-PMDC002` y `MTY-ALE-PMDC003`. Sirve para repetirla si vuelve a fallar:
```powershell
$dn = "CN=slunam,OU=Aguascalientes,OU=Foraneos,OU=Usuarios,DC=dombase,DC=net"
foreach ($dc in "MTY-ALE-PMDC002.dombase.net","MTY-ALE-PMDC003.dombase.net") {
  try { $e = [ADSI]"LDAP://$dc/$dn"; $e.Put("lockoutTime",0); $e.SetInfo(); "OK     usr_qasailpoint en $dc" }
  catch { "ERROR  usr_qasailpoint en $dc : " + $_.Exception.Message }
}
# Para usrsailqa: $c = Get-Credential dombase\usrsailqa y New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dc/$dn", $c.UserName, $c.GetNetworkCredential().Password)
```
   Solo un error de acceso denegado cuenta como señal; un error de tipo o formato no prueba nada. En PowerShell, `Put()` y `SetInfo()` no imprimen nada cuando funcionan.
2. **`Test Unlock slunam` con la cuenta desbloqueada:** sin errores nuevos en ninguno de los dos logs. En `catalina.out` una salida en blanco es normal: un Unlock exitoso no deja líneas de `ERROR` ni `WARN`. El `forcibly closed` en `IQTrace.log` es solo el cierre de la conexión.
3. **Prueba real:** bloqueo con `net use \\MTY-ALE-PMDC002.dombase.net\IPC$ /user:dombase\slunam ClaveMala1!` hasta el error `1909`, **ejecutado en el `cmd` de Windows** (en Linux da `net: command not found` y no bloquea nada). Luego `Test Unlock slunam` como `spadmin`, y verificación con `net use ... /user:dombase\slunam *` tecleando el password real: **"The command completed successfully"**.

**Causa del `Access is denied` previo:** no confirmada. Lo más probable es propagación de la herencia de la ACL hacia `slunam` (la OU tiene miles de usuarios) y/o que faltaba el permiso de `usrsailqa`. No se aisló cuál de las dos cuentas hace la escritura; el usuario decidió mantener ambas.

**Manage Accounts nativo: por qué no ofrece Unlock (confirmado)**
- El atributo `IIQLocked` **no existe en el schema de cuentas de AD ni en QA ni en prod** (revisado el 21/10/2026 en Debug → Object Browser). Sin él, IIQ no ve nunca la cuenta como bloqueada y la acción Unlock no se muestra.
- Aun agregándolo, el estado de bloqueo solo se actualizaría con una agregación o un refresh, y quien acaba de bloquearse no estaría reflejado. Por eso **no se toca el schema** y se construye un flujo propio que desbloquea en tiempo real. Tampoco se altera la paridad con prod.

**Workflow y QuickLink propio "Desbloquear mi cuenta" (por construir)**
- **Plantilla:** el QuickLink `SP Terminate Identity` de prod y el workflow que lanza (Object Browser en prod; ver 16.10). Hay que exportarlos, adaptar y regresar XML listo para importar con 18.2.
- **Qué hace:** para la identidad que entró por SSO (Okta), ejecuta `Provisioner` con un plan `Unlock` sobre su propia cuenta de `Active Directory - QA`, igual que la regla de prueba que ya funcionó.
- **Controles previstos:** solo la identidad que lanza el QuickLink (nunca otra); solo con un link existente en la app de AD; solo cuentas cuyo DN esté bajo `OU=Usuarios,DC=dombase,DC=net` (el mismo alcance de la delegación); excluir cuentas privilegiadas; límite de intentos por hora por identidad; registro de auditoría de cada ejecución (identidad, cuenta, resultado); mensaje claro al usuario si falla. Los detalles exactos (por ejemplo, cómo detectar cuentas privilegiadas) se afinan al construirlo y se marcan "por confirmar" hasta probarlos.
- **Prueba:** con `slunam`, bloqueando con `net use` como en el punto 3.

**Datos del AD útiles para la prueba:** umbral de bloqueo 5 (Default Domain Policy), duración 0 (la cuenta queda bloqueada hasta que alguien la desbloquee), DC `MTY-ALE-PMDC002.dombase.net`. Desbloqueo manual de emergencia: `dsa.msc` → usuario → Properties → Account → Unlock account.

**Manage Accounts (pendiente de explicar)**
- Hipótesis, **por confirmar**: IIQ no ve la cuenta como bloqueada porque el schema de cuentas de `Active Directory - QA` no trae el atributo de bloqueo (`lockoutTime` o `IIQLocked`). Revisar en Debug → Object Browser → Application → `Active Directory - QA` → schema `account`, y comparar con la app de prod.
- Las Provisioning Policies de la app solo tienen `Create` y `Update` (igual que prod). Unlock, Enable, Disable, Delete y Change Password no necesitan policy; el cambio de password usa la pestaña Password Policy.
- Si el Unlock no aparece aun con el atributo, el camino es un workflow/QuickLink propio que ejecute el Unlock en tiempo real (16.11 B5).

**Pendiente después de la delegación — cumplido el 21/10/2026 (ver resultado más abajo)**
0. Que AD conteste el mensaje de arriba y la delegación quede en la cuenta correcta. Prueba sin riesgo antes de bloquear a nadie: `Test Unlock slunam` con la cuenta desbloqueada ya no debe dar `Access is denied`.
1. Bloquear a `slunam` de nuevo (AD y un segundo SuperAdmin de Okta avisados; 16.11 B1).
2. Correr `Test Unlock slunam` **una vez** y mirar los dos logs.
3. Confirmar con `net use \\MTY-ALE-PMDC002.dombase.net\IPC$ /user:dombase\slunam` tecleando el password real en el prompt.
4. Si funciona: workflow/QuickLink propio de unlock y luego Okta (16.11 C–E).
5. Actualizar esta sección con el resultado.

### 16.15 Workflow y QuickLink "Desbloquear mi cuenta": construcción y pruebas (21/10/2026)

**Archivos** (mismo nombre en todos lados): `BancoBase-Unlock-Self-Workflow.xml` y `BancoBase-Unlock-Self-QuickLink.xml`.

**QuickLink** `BancoBase-Unlock-Self`: acción `workflow`, atributo `workflowName=BancoBase-Unlock-Self`, `allowSelf=true`, DynamicScope `Self Service` (id `0a323693a15610b581a15650ea93000d`, allowAll). Mismo patrón que el `SP Terminate Identity` de prod. Importado OK.

**Workflow** `BancoBase-Unlock-Self` (Start → Desbloquear → Stop). Variables `identityName` y `launcher`. Controles, en orden:
1. Solo la propia cuenta (`launcher` = `identityName`).
2. La identidad existe y está activa.
3. Exactamente una cuenta en `Active Directory - QA`.
4. DN bajo `OU=Usuarios,DC=dombase,DC=net` y fuera de `OU=DISABLED`.
5. `adminCount` distinto de 1 (cuentas protegidas excluidas).
6. Máximo 5 desbloqueos por hora por identidad (Custom `BancoBase-Unlock-RateLimit`).
7. Unlock con `Provisioner`; revisa en el XML del proyecto `status="failed"`, `<errors>` y `status="retry"`.
8. Cada resultado deja una línea `[BancoBase-Unlock-Self]` en el log (logger `sailpoint.bancobase.UnlockSelf`) y un `AuditEvent` con acción `BancoBaseSelfUnlock`.

**Para producción:** cambiar `APP` y revisar `BASE_DN` en el bloque de parámetros del script.

**Cómo probar desde la consola** (sin UI ni SSO). Los argumentos van en un archivo, no en la línea:
```
cat > /tmp/unlock-args.xml <<'X'
<Attributes><Map><entry key="launcher" value="26634"/><entry key="identityName" value="26634"/></Map></Attributes>
X
sudo -u tomcat /opt/tomcat/webapps/identityiq/WEB-INF/bin/iiq console
> workflow BancoBase-Unlock-Self /tmp/unlock-args.xml
```
Para reiniciar el contador: `> delete Custom BancoBase-Unlock-RateLimit`.

**Dónde sale el log:** al correr desde la consola, la línea `[BancoBase-Unlock-Self]` se imprime en la propia consola, **no** en `catalina.out` (el grep ahí sale vacío y es normal). Cuando lo lance el QuickLink desde la UI sí quedará en `catalina.out`.

**Error encontrado y corregido:** `Auditor.log(ev)` daba `Attempt to resolve method: log() on undefined variable or class name: Auditor`. En BeanShell esa clase no se resuelve; se sustituyó por `context.saveObject(ev); context.commitTransaction();`.

**Resultado de la prueba del 21/10/2026 (14:02), cuenta desbloqueada, inocuo (con el límite en 3; el 21/10 se subió a 5 por hora):**
| Corrida | Resultado |
|---|---|
| 1, 2 y 3 | `ENVIADO | Unlock enviado sin errores reportados` |
| 4, 5 y 6 | `RECHAZADO | limite de 3 desbloqueos por hora` |

Auditoría confirmada en MySQL:
```
mysql -h 127.0.0.1 -P 3306 -u identityiq -p identityiq -e "select created,source,target,string1,string2 from spt_audit_event where action='BancoBaseSelfUnlock' order by created desc limit 6"
```
Salieron 3 filas `ENVIADO` y 3 `RECHAZADO`. `IQTrace.log` sin ningún `Access is denied` posterior al 20/10 12:02; solo los `forcibly closed` normales de cierre de conexión.

**Prueba desde el QuickLink en la UI (21/10/2026 16:12): ✅** Desde el menú de hamburguesa se hizo clic en "Desbloquear mi cuenta" con la cuenta desbloqueada. La página recargó sin mensaje (v1 sin pantalla de resultado). Log y auditoría: `ENVIADO | usuario=26634 | objetivo=26634`, `source` y `target` = `26634`. El QuickLink pasa bien `launcher` e `identityName`.

**Prueba con cuenta realmente bloqueada vía QuickLink (21/10/2026): ✅** La cuenta de `slunam` quedó bloqueada de verdad con el `net use` (el usuario no podía entrar a ningún sistema). Se entró por el ícono de Okta, se hizo clic en "Desbloquear mi cuenta" y la cuenta se desbloqueó. **Nota:** los primeros nueve intentos mostraban error 1326 y `badPwdCount=0` en PMDC002, y el bloqueo se reflejó después: el contador se lleva en el DC que atiende y en el PDC emulator, no se replica, y la cuenta puede tardar en verse bloqueada. Para verificar siempre con `lockoutTime` decodificado (script ADSI con `FromFileTime`) en PDC, PMDC002 y PMDC003.

**Todavía por probar / por confirmar**
- Pantalla de resultado para el usuario (v2): hoy el workflow solo devuelve el texto en la variable `resultado`.
- Detección de cuentas privilegiadas (`adminCount`) y detección de fallo por texto del XML: por confirmar con casos reales.
- Prueba con una cuenta realmente bloqueada vía QuickLink, ya con el piloto de Okta.

#### Hueco crítico: cómo entra el usuario final a IIQ para ver el QuickLink
- El login nativo (`login.jsf?prompt=true`) **no** acepta la contraseña de red: el usuario es el nombre de identidad (`26634`, no el nombre para mostrar) y la contraseña es la local de IIQ (como `spadmin`). No hay pass-through a AD configurado.
- Los usuarios normales deben entrar por **SSO con Okta**, lo que depende de nginx en 443 y el certificado (secciones 10.9 y 10.10) o del workaround local con hosts + stunnel (10.7); NameID = correo (10.6).
- Sin eso, el QuickLink existe pero nadie puede abrirlo. Es ruta crítica: resolver antes del piloto con Okta.

## 17. 🐛 Hallazgos en PRODUCCIÓN a corregir a futuro (detectados durante la corrección de correlación de AD en QA, 28/09/2026)

**Estado: solo documentado — nada de esto se ha tocado en producción.** Se descubrieron revisando en detalle el Application, las Provisioning Rules y los Custom objects de `BancoBase-Application-DirectorioActivo` (AD prod) para poder replicarlos correctamente en `Active Directory - QA`. Ninguno de estos bloquea el trabajo en QA — para QA ya se corrigieron en las copias que se importan ahí — pero **en producción siguen tal cual** y conviene revisarlos cuando haya ventana.

### 17.1 "SP Dynamic Field Value Rule" — referencia rota en los ProvisioningForms de AD prod

Los formularios `Create` y `Update` (objectType=account) de `BancoBase-Application-DirectorioActivo` referencian, en prácticamente cada campo, un `RuleRef` a un Rule llamado **"SP Dynamic Field Value Rule"** (id `0a32315395c816138195c902a2f603a7`). Al buscarlo en Debug → Object Browser → Class `Rule` en producción, **el objeto no existe** — fue borrado o renombrado en algún momento y nadie corrigió las referencias.

**Impacto:** cualquier campo de esos formularios que dependa de ese Rule para calcular su valor (casi todos: distinguishedName, password, givenName, sn, displayName, department, manager, employeeID, etc.) no obtiene el valor dinámico esperado cuando alguien pasa por esos forms manualmente (por ejemplo, LCM o "Create Account" directo desde la consola de administración). Si el aprovisionamiento real de AD no pasa por ahí (p. ej. corre por Intelexion → AD sin usar estos forms), puede que nunca se haya notado.

**Acción sugerida:** ubicar si el Rule fue renombrado (buscar algo similar por contenido/función) o si de verdad se perdió; si se perdió, reconstruirlo o quitar las referencias rotas de los forms.

### 17.2 `BancoBase-AD-BeforeProvisioningRule` — inicialización del logger acoplada al nombre de la app

El Rule solo inicializa el objeto `log` si `applicationName.equalsIgnoreCase("BancoBase-Application-DirectorioActivo")`. Hoy no truena en prod porque el nombre siempre matchea, pero es frágil: si el Application se renombra alguna vez, o si este mismo Rule se reutiliza en otra app (como se hizo en QA), la condición deja de cumplirse, `log` queda `null`, y la regla completa truena con `NullPointerException` en la primera línea que loguea.

**Acción sugerida (no urgente):** quitar el `if` y dejar `log = LogFactory.getLog(...)` incondicional — así quedó corregido en la copia que se importa a QA.

### 17.3 `BancoBase-AD-AfterProvisioningRule` — nombre de aplicación fijo como string literal

La línea `String applicationName = "BancoBase-Application-DirectorioActivo";` está hardcodeada en vez de tomar `application.getName()`. Ese valor se usa para filtrar `plan.getAccountRequests(applicationName)` — si el Application se renombrara, el filtro dejaría de encontrar nada y toda la lógica de notificaciones por correo (create/disable/enable/delete) se ejecutaría en silencio sin hacer nada, sin ningún error visible.

**Acción sugerida (no urgente):** cambiar a `String applicationName = application.getName();` — así quedó corregido en la copia que se importa a QA.

### 17.4 `BancoBase-Application-DirectorioActivo_Valid_Domains` — typo `bancobase` en vez de `dombase`

El Custom object tiene como único valor `order:00001|DC=bancobase,DC=net`. El método `getValueFromADAccount()` de `BancoBase-AD-BeforeProvisioningRule` usa este valor para encontrar la entrada correspondiente en `domainSettings` del Application (comparando contra `domainDN`), y **el `domainDN` real configurado en el Application es `DC=dombase,DC=net`** (sin "banco"), tanto en prod como en QA. Como los dos strings nunca matchean, la búsqueda del DN del manager en AD (usada para poblar el atributo `manager` al crear una cuenta) probablemente **nunca encuentra el dominio** y falla en silencio — `val` se queda vacío.

**Impacto probable:** el campo `manager` no se está poblando correctamente en las cuentas de AD nuevas en producción vía este mecanismo (puede que sí se llene por otra vía, como el propio Create form, pero esta ruta específica de búsqueda por LDAP está rota).

**Acción sugerida:** confirmar revisando cuentas de AD recién creadas si el campo manager quedó vacío, y si es así, corregir el valor a `order:00001|DC=dombase,DC=net` en el Custom object de producción.

**Nota para QA:** se importó una copia idéntica (con el mismo typo, `DC=bancobase,DC=net`) para no divergir de prod sin confirmarlo contigo primero. Si quieres que la copia de QA ya traiga el valor corregido (`dombase`) para que esta función sí trabaje en QA aunque en prod siga rota, avísame y te regreso el archivo actualizado — es un cambio de una sola línea.

### 17.5 `BancoBase-CustomizationRule` — riesgo latente de NullPointerException

Detectado en una sesión anterior, sigue sin corregirse en prod: la regla hace `object.get("ProcesoBaja").toString()` sin validar que el campo no sea `null` antes de llamar `.toString()`. Si alguna cuenta de Intelexion llega sin `ProcesoBaja`, la regla truena. Bajo riesgo mientras el campo venga siempre poblado desde el origen, pero vale la pena blindarlo con una validación de null.

### 17.6 QA no tenía ningún Custom object propio

Al pedir `BancoBase-Custom-CountryData` para QA se confirmó que **QA no tenía ningún Custom object dado de alta** — ni siquiera los genéricos no ligados a ninguna app. Se importaron a QA únicamente los tres necesarios para la corrección de correlación de AD y para lo que requiere la sección 16 (`BancoBase-Custom-CountryData`, `Active Directory - QA_Valid_Countries`, `Active Directory - QA_Valid_Domains`). **Falta un inventario completo** de qué otros Custom objects/Rules existen en prod y cuáles hacen falta en QA conforme se vayan necesitando (por ejemplo, los Custom objects de mapeo de OU y las plantillas de email que aparecen referenciados dentro de `BancoBase-Custom-CountryData`, como `BancoBase-Active Directory_OU_Mapping_MX`, `BancoBase-AD-AccountCreationSuccess`, etc. — ninguno de estos se ha verificado ni importado todavía, solo se documentan aquí porque aparecieron referenciados).


### 17.7 Fragilidades (NullPointerException) en las Provisioning Rules de AD

Detectadas al leer el código completo de `BancoBase-AD-BeforeProvisioningRule` y `BancoBase-AD-AfterProvisioningRule`. No son problema hoy en prod si los datos vienen completos, pero truenan con datos incompletos:

- **`pais` nulo:** ambas Rules hacen `identity.getStringAttribute("pais")` y luego `.equalsIgnoreCase("MX")` sin validar null. **Confirmado el 19/10/2026: hizo fallar hasta el Unlock en QA; corregido solo en la copia de QA de la Before Rule, ver 17.10.** Si la identidad no tiene `pais` (lo calculan las Rules `BancoBase-IdentityMap-*`, que **aún no existen en QA**, ver 18.8 punto 6), la Rule truena.
- **Custom `<app>_Valid_Countries` inexistente:** en `generateStandarOUByCountry` solo se loguea "no existe", pero el `for` siguiente recorre la lista nula → NPE.
- **After Rule, operación Create:** hace `log.debug(... attrmail.getValue())` *antes* de validar `null != attrmail` → NPE si el request no trae `mail`.
- **Before Rule, rama Enable:** compara contra `newOU.toLowerCase()` sin validar null (la rama Modify sí lo valida) → NPE si la OU no se pudo calcular.


### 17.8 Provisioning Forms y atributos de `BancoBase-Application-DirectorioActivo` (revisados el 05/10/2026 al igualar QA)

1. **El form `Create` no pide `sAMAccountName`, `mail` ni `userPrincipalName`** (confirmado en el XML). Puede que la `BeforeProvisioningRule` los calcule, pero no se leyó completa para esto: **por confirmar**. Si no los calcula, un Create vía form saldría incompleto. QA, que antes traía la plantilla estándar (con `sAMAccountName`), hereda este comportamiento.
2. **Seis campos de los forms no existen en el Account Schema:** `company`, `co`, `c`, `countryCode`, `info` y `wWWHomePage`. Se pueden escribir al provisionar, pero la agregación no los lee de vuelta. Por confirmar si importa. (`password`, `pwdLastSet`, `IIQDisabled` y `primaryGroupDN` también están fuera del schema, pero son campos especiales del conector y no son un problema.)
3. **El nombre de la app está fijo en cada `Field`** (`application="BancoBase-Application-DirectorioActivo"`), el mismo patrón que 17.2 y 17.3. En el XML de QA se reescribió a `Active Directory - QA`.
4. **`groupProvisioning=true` y `schemaProvisioningMap.group=true` sin forms de group.** Prod tiene habilitado el provisioning de grupos pero ninguna policy Create/Update de group. Por confirmar si crear o modificar grupos desde IIQ falla ahí. QA no tiene `groupProvisioning`.
5. **`timeoutInSeconds=60000000`** (~694 días): prácticamente sin timeout; una llamada colgada al DC o al IQService puede detener un hilo sin que nada la corte.
6. **IQService de prod sin TLS ni autenticación de cliente** (`IQServiceUser`/`IQServicePassword` vacíos, `useTLSForIQService` como `<Boolean>` vacío). Por confirmar si eso significa tráfico en claro al 5050. Para un banco conviene revisarlo con quien administra prod; es relevante para la sección 16 (`SetPassword` pasa por IQService).
7. **Diferencias de `Attributes` no igualadas en QA:** `workflowPasswordIntercept="Password Intercept"` (solo prod; relacionado con cambios de password, ver 16), `operations="Create, Modify, Delete, Enable, Disable, Unlock, SetPassword"` (solo prod; **por confirmar** si QA lo necesita para que Unlock/SetPassword funcionen — verificar antes de probar la sección 16), `noPermissions`, `moverProcess`/`rehireProcess`/`terminationProcess`, `apAfterMoverJoiner` y similares, `renameLDAPaccount`. `caseInsensitive="true"` existe solo en QA.
8. **Nunca copiar credenciales entre ambientes:** las de prod (`usrsailpointprd`, cifrado `2:ACP:`) son distintas a las de QA (`usrsailqa`, `1:ACP:`) por diseño.

### 17.9 `BancoBase-Application-GoogleWorkspace` y su After Rule (revisados el 05/10/2026)

1. **El form `Update` trae valores fijos peligrosos:** `changePasswordAtNextLogin="true"`, `suspended="false"` y `orgUnitPath="/"`. Si el plan de un Update incluye esos campos, podría reactivar una cuenta suspendida, mandarla a la OU raíz o forzar el cambio de password. **Por confirmar** si el plan los incluye. `Create` también fija `orgUnitPath="/"` (las cuentas nuevas caen en la raíz).
2. **`license` en `Create` pero `licenses` en `Update`** (mismo valor `1010020020`): uno de los dos nombres probablemente es incorrecto. Por confirmar cuál espera el conector.
3. **`serviceAccountId` con un espacio al final** (`"usrsailpoint@bancobase.com "`) en ambos forms.
4. **Campos de los forms fuera del Account Schema:** `costCenter`, `country`, `department`, `externalIdsType`, `externalIdsValue`, `license`/`licenses`, `organizationCustomType`, `organizationName`, `organizationTitle`, `phoneNumber`, `phoneType`, `relation`, `relationType` (nombres del plan de aprovisionamiento del conector; por confirmar que no sea un problema).
5. **`BancoBase-GW-AfterProvisioningRule` — `pais` nulo:** hace `identity.getStringAttribute("pais").equalsIgnoreCase("MX")` sin validar null (en `obtainCustomEmail` y en `obtainTemplateEmail`), igual que 17.7. Como en QA aún no existen las Rules `IdentityMap-*` que calculan `pais`, un Create/Disable en QA lanzaría NPE **después** de que Google ya ejecutó el cambio.
6. **Nombre de la app fijo** (`applicationName = "BancoBase-Application-GoogleWorkspace"`), igual que 17.3; corregido en la copia de QA.
7. **La After Rule de Google lee la llave `adextraemailpais`**, que es la de AD: los destinatarios extra de Google salen del Custom `BancoBase-Active Directory_Extra_Email_Notifications`. Por confirmar si es intencional.
8. **Menores en la After Rule:** `identity.getName()` en el log final sin validar que `identity` no sea null, y bloque grande de código comentado.
9. **Mismas observaciones que AD (17.8):** `groupProvisioning=true` y `schemaProvisioningMap` (group, Role, iamRole) sin forms de group/role/iamRole; `timeoutInSeconds=60000000`; `noPermissions=true` (por confirmar si es intencional).

---

### 17.10 `BancoBase-AD-BeforeProvisioningRule` falla con `pais` nulo, incluso en Unlock (19/10/2026)

La Before Rule corre **antes de toda operación de provisioning**, y la rama Unlock solo escribe un `log.debug`. Aun así, antes de llegar ahí la regla calcula el país con `identity.getStringAttribute("pais")` y llama `.equalsIgnoreCase("MX")` sobre un valor que en QA es `null` (las reglas `BancoBase-IdentityMap-*` que lo calculan no existen en QA, 18.8 punto 7). Resultado: `NullPointerException` en las líneas 83–85 y el Unlock ni siquiera salía hacia el IQService.

**Corrección aplicada solo en la copia de QA** (archivo `BancoBase-AD-BeforeProvisioningRule.xml`, 3,349 líneas, conserva el id `0a323693a0eb131e81a0ebb3cadd0003`, se importa con 18.2). Se cambió:

```java
tempPais = identity.getStringAttribute("pais");
if(tempPais.equalsIgnoreCase("MX")){ tempPais="mexico"; }
```
por:
```java
String paisIdentidad = identity.getStringAttribute("pais");
if(paisIdentidad != null){
  tempPais = paisIdentidad;
  if(tempPais.equalsIgnoreCase("MX")){ tempPais = "mexico"; }
}
```
El valor por omisión `tempPais = "mexico"` se conserva.

**Límite:** Create, Modify y Enable/Disable todavía pueden fallar con `pais` nulo en `generateDN`, `generateEmail` y `generateStandarOUByCountry` hasta que se importen las `IdentityMap` (17.7). **Acción sugerida para prod (no urgente):** la misma validación de null, junto con el resto de 17.7.

### 17.11 Prod: el QuickLink `SP Terminate Identity` apunta a un workflow que no existe (21/10/2026)
El QuickLink de prod `SP Terminate Identity` tiene `workflowName=SP LCM Terminate Identity WF`, pero ese workflow **no aparece** en la clase Workflow del debug de prod (solo `LCM Create and Update`, `LCM Manage Passwords`, `LCM Provisioning`, `LCM Registration`). Sí existe en prod el DynamicScope `SP LCM Terminate Identity Scope`. **Acción sugerida:** confirmar con el equipo si el QuickLink está roto o si el workflow se llama distinto; no copiar ese nombre como referencia.

### 17.12 Hallazgo: LDAP sin cifrar hacia AD (21/10/2026)
La Domain Configuration de QA usa `dombase\usrsailqa` contra `MTY-ALE-PMDC002.dombase.net` puerto 389 con `useSSL` vacío (sin cifrado). Revisar con el equipo si debe pasar a LDAPS (636) en QA y en prod; en prod aún no se ha comprobado.

---

## 18. 🔄 Fuente de verdad: Intelexion → correlación de AD y Google (sesión del 28/09/2026)

### 18.1 Objetivo y estado

**Objetivo:** que **Intelexion** (authoritative, la única fuente que *crea* identidades) sea la base, y que **AD** y **Google Workspace** (no authoritative) solo **correlacionen** contra esas identidades — igual que en producción. Esto es prerrequisito de la sección 16.

**Estado al 19/10/2026:** objetivo cumplido para los datos: la correlación funciona y las huérfanas de AD y Google se eliminaron (ver 16.12 y 16.13; **18.8 puntos 3 a 6 quedaron superados** por esa corrección). Siguen pendientes las Rules `IdentityMap-*` y las tareas Identity Refresh/aggregation de prod. Orden original de lo que sigue: **18.8**.

### 18.2 ⭐ Procedimiento estándar para importar XML en QA (el único que funciona)

```bash
# 1) Copiar a /tmp y dar lectura a todos (tomcat NO puede leer /home/<usuario>)
sudo cp /home/<usuario>/<archivo>.xml /tmp/<archivo>.xml
sudo chmod 644 /tmp/<archivo>.xml

# 2) Abrir la consola de iiq COMO el usuario tomcat
sudo -u tomcat /opt/tomcat/webapps/identityiq/WEB-INF/bin/iiq console
```
Dentro del prompt `>`:
```
import /tmp/<archivo>.xml
import /tmp/<otro-archivo>.xml
quit
```
- Se puede hacer **varios `import` en una sola sesión** de consola; esperar el resultado de cada uno antes de escribir el siguiente.
- **La confirmación de éxito NO dice "import successful"**: la consola imprime **`Clase:Nombre`** del objeto procesado (p. ej. `Rule:BancoBase-AD-BeforeProvisioningRule`). Si aparece esa línea y ningún stack trace, quedó. Si un import *actualiza* un objeto existente (p. ej. la Application), imprime lo mismo.
- Para varios archivos con dependencias, importar primero las **dependencias** y al final el objeto que las referencia (la Application va al último).

**Qué NO funciona (todo probado el 28/09/2026 en este servidor):**

| Intento | Resultado |
|---|---|
| `sudo bash -c 'cd .../WEB-INF/bin && ./iiq console import <archivo>'` (como root, parado en `bin`) | `BeanDefinitionStoreException ... class path resource [importBeans.xml] cannot be opened because it does not exist` |
| `sudo .../iiq console import /ruta/archivo.xml` (como root, desde otra carpeta) | El mismo error de `importBeans.xml` |
| `cd /opt/tomcat/webapps/identityiq/WEB-INF/bin` como tu usuario | `Permission denied` — la carpeta no es accesible para tu usuario; **mover ahí los XML con `sudo mv` no sirve** (no es problema de dónde estén los archivos) |
| Dejar los XML en `/home/<usuario>` y que `tomcat` los lea | `Permission denied` (home en 700) → siempre copiar a `/tmp` |
| `mv /tmp/*.xml ...` sin `sudo` | `Operation not permitted` sobre archivos viejos en `/tmp` que pertenecen a otro usuario — usar `cp`, no `mv`, y rutas/nombres explícitos |

Causa real del error de `importBeans.xml` **no confirmada** (hipótesis: `iiq console` debe correr como `tomcat`, no como root); lo que está comprobado es que con `sudo -u tomcat` + consola interactiva funciona (misma receta ya usada en 6.4 y 15.4). No se llegó a probar `sudo -E` (se sugirió como alternativa, pero no hizo falta). **Nota:** `su` está bloqueado por sudoers (4.1), pero `sudo -u tomcat <comando>` sí está permitido.

**Cómo exportar un objeto de prod:** Debug → Object Browser → elegir **Class** (Application, CorrelationConfig, Rule, Custom, PasswordPolicy, ObjectConfig, TaskDefinition…) → buscar por nombre exacto → copiar el XML completo. En ambientes con dos objetos de nombre casi igual (pasó con `CorrelationConfig`), pedir los dos y decidir cuál usa realmente la Application leyendo su `<AccountCorrelationConfig>`.

**Regla de oro para ids al adaptar XML de prod a QA:**
- Objeto **nuevo** en QA (que no existe): quitar `id`, `created` y `modified` de la etiqueta raíz → QA genera los suyos.
- Objeto **que ya existe** en QA y se va a actualizar (p. ej. la Application): **conservar el `id` de QA** y sus valores propios (Owner, IQService, credenciales cifradas, cookies de dirsync) para que el import actualice en lugar de duplicar o romper credenciales.
- Objeto standalone sin colisión posible (se importó la `CorrelationConfig` y la `PasswordPolicy` con su `id` original de prod): funciona porque los ids de prod (`0a32315395…`) y los de QA (`0a323693…`) no chocan.

### 18.3 Diagnóstico: por qué QA tenía ~4,800 identidades de más

Se comparó la app de AD de prod (`BancoBase-Application-DirectorioActivo`) contra la de QA (`Active Directory - QA`) con capturas de pantalla (pestañas Correlation / Rules / Password Policy) y luego con los XML completos. Diferencias reales:

| # | Diferencia | Prod | QA (antes del fix) |
|---|---|---|---|
| 1 | **Account Correlation Config** | `BancoBase-Application-DirectorioActivo Correlation Config (2)` con 3 reglas: `employeeID`→`name`, `mail`→`correoelectronico`, `employeeID`→`idempleado` | **Ninguna seleccionada** → las cuentas de AD no podían correlacionar con las identidades de Intelexion y creaban identidades nuevas. **Causa principal** (confirmada por comparación con prod; el efecto del fix se verifica en 18.8) |
| 2 | **Account Schema** | Incluye atributos `employeeID` y `userAccountControl` | **Faltaban ambos.** Las reglas de correlación de la #1 usan `employeeID`; sin ese atributo en el schema probablemente no hay contra qué comparar (*inferencia razonable, aún no comprobada con una re-agregación*). Tan importante como la #1 |
| 3 | **Provisioning Rules** | Before: `BancoBase-AD-BeforeProvisioningRule`; After: `BancoBase-AD-AfterProvisioningRule` | Ninguna |
| 4 | **Password Policy** | `BancoBase-Application-DirectorioActivo-PasswordPolicy` (todo vacío = no-op) | Ninguna |
| — | Manager Correlation de la app de AD | Vacía | Vacía (**no** es una diferencia; el Manager se llena por Intelexion + Identity Refresh, ver 15.6) |

Observaciones adicionales:
- En prod existen **dos** `CorrelationConfig` de nombre casi igual; **solo se usa el "(2)"**. El otro (sin "(2)") no tiene ni `AttributeAssignments` y ninguna app lo referencia: es sobrante, no se importó.
- Las dos Provisioning Rules de prod tenían el nombre de la app **fijo en el código**: la Before solo inicializaba `log` si `applicationName` era exactamente `"BancoBase-Application-DirectorioActivo"` (contra `Active Directory - QA` el `log` quedaba nulo y la Rule truena en su primera línea); la After tenía `String applicationName = "BancoBase-Application-DirectorioActivo"` fijo y lo usa para filtrar `plan.getAccountRequests(...)` (contra QA no encuentra nada y las notificaciones por correo no se enviarían, sin error visible). Ambas se corrigieron para QA tomando `application.getName()` (ver 17.2 y 17.3 para prod).

### 18.4 Cambios hechos a los XML antes de importar

- **`CorrelationConfig (2)` y `PasswordPolicy`:** sin cambios (se importan tal cual, con su `id` de prod).
- **`BancoBase-Custom-CountryData`:** quitar `id`/`created`/`modified`. Nombre sin cambios (las Rules lo buscan con ese nombre fijo).
- **`Valid_Countries` / `Valid_Domains`:** el Custom de prod se llama `<nombre de la app>_Valid_Countries` / `_Valid_Domains` y la Before Rule lo busca con `applicationName + "_Valid_..."`. Como en QA la app se llama `Active Directory - QA`, se **renombraron** a `Active Directory - QA_Valid_Countries` y `Active Directory - QA_Valid_Domains` (mismo contenido, solo cambia `name`; sin `id`/`created`/`modified`).
- **`BancoBase-AD-BeforeProvisioningRule`:** quitar `id`/`created`/`modified`; la inicialización del logger (`log = LogFactory.getLog("rule.bancobase.activedirectory")`) se hizo **incondicional** (se eliminó el `if` por nombre de app).
- **`BancoBase-AD-AfterProvisioningRule`:** quitar `id`/`created`/`modified`; `String applicationName = application.getName();` en vez del literal de prod.
- **`Active Directory - QA` (Application):** se tomó el XML **de QA** como base (conserva `id` `0a323693a068141d81a0b54d3b0b0650`, Owner `spadmin`, `IQServiceConfiguration`, `domainSettings`/`forestSettings` con sus passwords cifrados, `searchDNs`, cookies de dirsync, ProvisioningForms) y solo se agregó: (a) `<AccountCorrelationConfig>` apuntando a la Config "(2)" justo antes de `<Attributes>`; (b) valores de `beforeProvisioningRule` y `afterProvisioningRule` (por **nombre** de Rule); (c) bloque `<PasswordPolicies>` después de `</Owner>`; (d) las `AttributeDefinition` `employeeID` y `userAccountControl` al final del schema de cuentas.

### 18.5 Qué quedó importado (28/09/2026, en este orden)

Salida real de la consola de `iiq`, sin errores:

| # | Salida (`Clase:Nombre`) | Nota |
|---|---|---|
| 1 | `CorrelationConfig:BancoBase-Application-DirectorioActivo Correlation Config (2)` | |
| 2 | `PasswordPolicy:BancoBase-Application-DirectorioActivo-PasswordPolicy` | |
| 3 | `Custom:BancoBase-Custom-CountryData` | QA no tenía **ningún** Custom object |
| 4 | `Custom:Active Directory - QA_Valid_Countries` | |
| 5 | `Custom:Active Directory - QA_Valid_Domains` | Conserva el typo de prod (18.6) |
| 6 | `Rule:BancoBase-AD-BeforeProvisioningRule` | |
| 7 | `Rule:BancoBase-AD-AfterProvisioningRule` | |
| 8 | `Application:Active Directory - QA` | Actualizó la app existente (no duplicó) |

Archivos generados en la sesión (el usuario los conserva localmente; si se pierden, se regeneran aplicando exactamente las reglas de 18.4 sobre un export nuevo de prod): `BancoBase-Application-DirectorioActivo-Correlation-Config-2.xml`, `BancoBase-Application-DirectorioActivo-PasswordPolicy.xml`, `BancoBase-Custom-CountryData.xml`, `Active_Directory_-_QA_Valid_Countries.xml`, `Active_Directory_-_QA_Valid_Domains.xml`, `BancoBase-AD-BeforeProvisioningRule.xml`, `BancoBase-AD-AfterProvisioningRule.xml`, `Active_Directory_-_QA.xml`, `BancoBase-CustomizationRule.xml`, `Intelexion-QA-estatus-TODOS-carga-inicial.xml`, `Intelexion-QA-estatus-Dia-ORIGINAL.xml`.

### 18.6 Decisiones y notas (para no volver a discutirlas)

- **ProvisioningForms (Create/Update) de prod NO se importaron.** Casi todos sus campos referencian un Rule llamado `SP Dynamic Field Value Rule` (id `0a32315395c816138195c902a2f603a7`) que **no existe en prod** (referencia rota, ver 17.1). Se dejaron los forms propios de QA (plantilla estándar del conector), que funcionan. **⚠️ Decisión revertida el 05/10/2026:** ahora sí se importaron los forms `Create` y `Update` de prod (con las referencias rotas incluidas, o sin ellas con el plan B), ver 18.9.
- **`IQServiceUser`: resuelto el 19/10/2026 (8.7).** El XML vivo traía `BANCOBASE\usr_qasailpoint` y `useTLSForIQService` vacío; la suposición de que "el IQService funciona porque la agregación trae cuentas" era falsa (el conector de AD lee por LDAP directo). Se corrigió a `dombase\usr_qasailpoint` con el password re-escrito y TLS en `true`. (Los campos `domainSettings`/`forestSettings` usan `dombase\usrsailqa`, otro usuario distinto.)
- **`Valid_Domains` conserva el typo de prod** `order:00001|DC=bancobase,DC=net` (el `domainDN` real de la app es `DC=dombase,DC=net`, así que la búsqueda LDAP del manager nunca encuentra el dominio — ver 17.4). Se copió idéntico para no divergir de prod sin avisar; **decisión pendiente del usuario:** corregirlo a `dombase` solo en QA.
- **QA no tiene Rules custom de ningún tipo** (dicho por el usuario) más allá de las que se han importado a mano; la estrategia acordada es **agregar las faltantes a futuro, y por ahora solo las necesarias** para esta etapa y la sección 16.
- **Dependencias aún sin importar** (solo se necesitan para *aprovisionar*, no para agregar/correlacionar): `BancoBase-Custom-CountryData` referencia por nombre Custom objects y EmailTemplates que **no existen en QA**, p. ej. `BancoBase-AD-AccountCreationSuccess`/`DeleteSuccess`/`DisableSuccess`/`EnableSuccess` (plantillas de correo), `BancoBase-Active Directory_Extra_Email_Notifications`, `BancoBase-Active Directory_OU_Mapping_MX`, `..._PostalCode_Mapping_MX`, `..._StreetAddress_Mapping_MX`, `..._PhoneNumber_Mapping_MX`, `..._st_Mapping`, `..._extensionAttribute4/5_Mapping`, entre otros. Importarlos conforme se vayan necesitando (sección 16 / provisioning real).
- **Cuidado de seguridad (vigente):** las Provisioning Rules importadas **pueden escribir/mover/deshabilitar cuentas reales** del AD real. Mientras no se esté probando provisioning a propósito, no conectar la app a certificaciones ni a eventos de ciclo de vida.

### 18.7 ⚠️ Lo que NO está confirmado sobre cómo se corrigen las identidades ya duplicadas

Corregir el Correlation Config afecta cómo se correlacionan las cuentas **que lleguen a partir de ahora**. Las ~4,800 cuentas de AD que **ya tienen su Link pegado a una identidad huérfana** **no se re-correlacionan solas** de forma garantizada con solo volver a agregar (**por confirmar** en esta versión: puede depender de opciones de la tarea de agregación). Hipótesis de trabajo, a validar con pocas identidades antes de hacerlo en masa: **(1)** borrar las identidades huérfanas (lo que borra sus Links de AD), **(2)** re-agregar AD para que esas cuentas se vuelvan a leer y ahora sí correlacionen con la identidad de Intelexion. Lo mismo aplica a Google si ya se agregó antes de arreglar su correlación.

### 18.8 ✅ Pendientes — en este orden

1. **Verificar el fix en la UI:** Applications → `Active Directory - QA` → pestaña **Correlation** (debe mostrar `…Correlation Config (2)`), **Rules** (Before/After) y **Password Policy**. Además, en Debug → Object Browser → Class `Rule` confirmar que las dos Rules nuevas tienen id con prefijo de QA (`0a3236…`). Y confirmar que el **Account Schema** de la app ya lista `employeeID` y `userAccountControl`.
2. **Tomar la línea base (solo lectura)** con MySQL (`mysql -h 127.0.0.1 -P 3306 -u identityiq -p identityiq`, ver 0.1). Confirmar nombres de columnas con `DESCRIBE spt_link;` antes de correr (se esperan `identity_id` y `application`):
   ```sql
   SELECT COUNT(*) FROM spt_identity;
   SELECT a.name AS app, COUNT(DISTINCT l.identity_id) AS identidades
     FROM spt_link l JOIN spt_application a ON a.id = l.application
    GROUP BY a.name;
   SELECT COUNT(*) FROM spt_identity i
    WHERE NOT EXISTS (SELECT 1 FROM spt_link l JOIN spt_application a ON a.id = l.application
                       WHERE l.identity_id = i.id AND a.name = 'Intelexion - QA');
   ```
   El último conteo son las candidatas a huérfanas (incluye identidades de sistema como `spadmin`, que no son huérfanas reales). **Solo `SELECT` — nunca `DELETE` directo.**
3. **Respaldo antes de borrar nada:** `mysqldump` de la base `identityiq` (con el usuario `identityiq`, ver 0.1). Luego **probar con 5–10 identidades huérfanas** (confirmando que no tienen Link de Intelexion) antes de cualquier borrado masivo.
4. **Limpiar las huérfanas con herramientas de IIQ, no con SQL.** Opciones **por confirmar que existan/funcionen así en 8.5p1** (no se han probado): (a) Identity Warehouse → filtrar → seleccionar → *Delete*; (b) tarea **Identity Refresh** con la opción de eliminar identidades sin cuentas, si la UI la ofrece (nombre exacto sin verificar); (c) borrado por `iiq console`. Ver 18.7 sobre por qué esto va *antes* de re-agregar.
5. **Re-agregar AD** (Task Result: cuentas leídas / correlacionadas / sin correlacionar) y repetir el conteo de la línea base. **Meta:** acercarse a las 4,068 identidades de prod.
6. **Google Workspace:** la comparación contra prod ya se hizo y la paridad de **Account Correlation, After Rule y Provisioning Policies** quedó importada el 05/10/2026 (ver 14.4; el schema no necesitó cambios). **Pendiente:** verificar en UI, contar y limpiar las identidades huérfanas creadas por Google **antes** de re-agregar, y confirmar que `email` esté poblado en las identidades.
7. **Importar las 3 Rules que referencia el `ObjectConfig:Identity`** (pendiente desde 15.4): `BancoBase-IdentityMap-Inactive`, `BancoBase-identityMap-type`, `BancoBase-IdentityMap-MX` (alimentan `inactive`, `type` y `pais`; **`pais` es obligatorio para que las Provisioning Rules de AD no truenen**, ver 17.7 y 17.10). Verificar primero con `list Rule` en `iiq console` que de verdad no existan.
8. **Tareas Identity Refresh:** exportar las 5 `TaskDefinition` de tipo Identity Refresh de prod, decidir cuáles necesita QA, adaptar e importar; luego correr una para ver si se puebla **Manager** (15.6).
9. **Confirmar que `estatus` de Intelexion ya regresó a `Dia`** (15.6) y decidir con el usuario si el typo de `Valid_Domains` se corrige en QA (18.6).
10. **Volver a la sección 16** con las identidades ya limpias.

### 18.9 Provisioning Policies de AD igualadas a prod (05/10/2026)

Revierte la decisión de 18.6 ("los forms de prod no se importaron"): se pidió paridad completa con prod.

- **Qué cambió en `Active Directory - QA`** (a partir del XML vivo de QA): `Account`, `Create Group` y `Update Group` se reemplazaron por `Create` y `Update` de prod (objectType account), con `application="Active Directory - QA"` en los 48 campos. Prod no tiene forms de group, así que QA tampoco. Todo lo demás quedó idéntico (id, Owner, IQService, credenciales cifradas, cookies de dirsync, correlación, rules, password policy y schemas).
- **Archivos** (mismo flujo de 18.2): `Active_Directory_-_QA_forms-prod.xml` y, como plan B si el import falla por la referencia a `SP Dynamic Field Value Rule` (17.1), `Active_Directory_-_QA_forms-prod_sin-RuleRef.xml` (sin los 44 `RuleRef`). Salida esperada del import: `Application:Active Directory - QA`.
- **Estado:** reportado como hecho (el usuario pasó al siguiente punto); **no se confirmó explícitamente la salida de la consola ni la UI**. Verificar en Applications → Active Directory - QA → Provisioning Policies: `Create` y `Update` en account, nada en group.
- **Seguridad:** con `Create`/`Update` activos y las Provisioning Rules importadas, la app **puede escribir en el AD real**. Sin certificaciones ni lifecycle events (18.6).
- **Hallazgos nuevos** al revisar los forms y los atributos de prod: ver 17.8.

---

## 19. 🆕 IdentityIQ 9.0: instalación en producción nueva y upgrade de QA (agregado el 21/12/2026)

**Estado: planeado, nada ejecutado.** El procedimiento paso a paso está en la guía aparte **"IdentityIQ 9.0: instalación en producción nueva y upgrade de QA"** (doc del 21/12/2026). Aquí queda el resumen para retomar.

### 19.1 Qué cambia en 9.0 y por qué afecta a esta instalación

| Tema | 8.5 (QA hoy) | 9.0 | Impacto |
|---|---|---|---|
| Framework | Java EE 8 (`javax.*`) | Jakarta EE 10 (`jakarta.*`) | Reglas, workflows y JAR propios con `javax.servlet`, `javax.faces`, `javax.ws`, `javax.mail` o `javax.persistence` hay que ajustarlos |
| Servidor de aplicación | Tomcat 9.0 | Tomcat 10.1 u 11, JBoss EAP 8, WebSphere Liberty 25/26 | QA cambia `/opt/tomcat` (9) por Tomcat 10.1. Prod nueva va en Tomcat 10.1 (prod actual corre en JBoss) |
| Java | JDK 17 | JDK 17 o 21 | El 17.0.19 de QA sirve |
| MySQL | 8.0 y 8.4 | 8.4 | QA y la BD nueva ya están en 8.4 |
| Cloud Gateway | Tomcat 9 empaquetado | Tomcat 10.1 empaquetado | Reemplazar el paquete de QA (7) por el de 9.0 |

Datos públicos de SailPoint (9.0 anunciado el 06/10/2026, "IdentityIQ 9.0 is here" el 23/10/2026). **Por confirmar en las Release Notes oficiales (requieren login):** versiones exactas de Tomcat, JDK, MySQL y RHEL 9.4, ruta de upgrade desde **8.5 GA** (QA nunca recibió el 8.5p1, sección 9), parche vigente de 9.0 y versión de IQService/Cloud Gateway.

Tomcat 9.0.x deja de tener soporte el **31/03/2027**: es la fecha límite práctica para QA.

### 19.2 Actividad B — upgrade de QA (va primero, como ensayo)

1. **Pre-check** (`iiq-precheck`, corre en 8.5) y revisión del código propio: `BancoBase-Unlock-Self`, `Okta Email Correlation`, Before/After Rules de AD y de Google, `BancoBase-CustomizationRule`. Borrar `BancoBase-Test-Unlock` y `BancoBase-Limpieza-Huerfanas` en lugar de migrarlas.
2. **Respaldos** con Tomcat detenido: las tres bases con su propio usuario (0.1), tar del webapp, `server.xml` y `tomcat.service`, todo en `/var/tmp`.
3. **Tomcat 10.1 en paralelo** en `/opt/tomcat10`; `/opt/tomcat` queda intacto para rollback. Solo se agrega la `RemoteIpValve` de 10.9. nginx no cambia (sigue `127.0.0.1:8080`).
4. **WAR de 9.0** en `/opt/tomcat10/webapps/identityiq` + `iiq.properties` de 8.5 (llave de fábrica `1:ACP:`, sigue sirviendo). Comparar `WEB-INF/lib` y `IdentityExtended.hbm.xml`.
5. **BD:** revisar el script `upgrade_identityiq_tables*` de 9.0 antes de correrlo. Si toca otras bases o pide `GRANT`, el usuario `identityiq` no alcanza y hay que resetear root (0.1). Luego `iiq upgrade` (por confirmar en la Upgrade Guide 9.0) y el parche.
6. **Servicio** apuntando a `/opt/tomcat10`, arranque, pruebas (SSO, Test Connection, agregaciones, desbloqueo con `slunam`).
7. **IQService** en Windows con el zip del WAR de 9.0 (respaldo de `C:\iqservice` antes); si se reinstala, rehacer Log On As y `-a dombase\usr_qasailpoint`, y revisar los cuatro valores de 8.7.
8. **Rollback:** unit file viejo + restaurar dumps + reiniciar; en Windows, regresar el respaldo del IQService.

### 19.3 Actividad A — instalación de 9.0 en producción nueva

Servidores definitivos (21/12/2026; reemplazan a los `PVL-QRINFRIGA-*`/`PVL-QRSQLIGA-00` del diagrama del 3/12):

| Servidor | IP | Rol | Software |
|---|---|---|---|
| `PVL-Q2IGASINF00` | 10.52.4.116 | Front/Infra 00 (UI y SSO) | RHEL 9.4, JDK 17, Tomcat 10.1, IIQ 9.0 |
| `PVL-Q2IGASINF01` | 10.52.4.117 | Front/Infra 01 (UI + tareas y provisioning, propuesta) | RHEL 9.4, JDK 17, Tomcat 10.1, IIQ 9.0 |
| `PVW-Q2IGASINF02` | 10.52.4.118 | IQService | Windows Server 2022, .NET 4.8 |
| `PVL-Q2IGASPGS00` | 10.52.4.119 | Base de datos | RHEL 9.4; **motor por confirmar**: "PGS" sugiere PostgreSQL, la guía asume MySQL 8.4 como QA |

Diferencias contra QA que no hay que olvidar:
- MySQL escucha en red; los usuarios de IIQ se crean con las IPs 10.52.4.116 y 10.52.4.117, no con `'%'`. El password de root va al gestor de contraseñas del banco desde el día uno (no repetir 0.1).
- **Keystore de cifrado compartido** entre Front y Back antes de cifrar cualquier password.
- `init.xml` e `init-lcm.xml` solo una vez, desde el Back.
- Servicios `Task` y `Request` (`ServiceDefinition`) solo en `PVL-Q2IGASINF01` (propuesta: los dos nodos están etiquetados Front/Infra).
- Front detrás del balanceador: `RemoteIpValve` con las IPs del balanceador; certificado `*.bancobase.com` (no el wildcard `.net` de QA).
- Cuenta de servicio de AD propia de prod con su delegación `lockoutTime`; nunca `usrsailqa` ni `usr_qasailpoint`.
- App SAML nueva en Okta (`bancobase_sailpointprod`, Entity ID `https://selfservice-iga.bancobase.com/identityiq`).
- Primera carga: Intelexion (`estatus=Todos`, luego `Dia`) → AD → Identity Refresh → Google → Identity Refresh; Rules `IdentityMap-*` antes de cualquier provisioning.

### 19.4 Decisiones pendientes

- Datos de prod: instalación limpia + importar configuración (propuesta) o migrar la base de prod actual (falta saber qué 8.x corre hoy en JBoss).
- Dónde vive el Cloud Gateway en prod (no está en el diagrama).
- TLS: termina en el balanceador o se recifra hasta el Front.
- Motor de BD de `PVL-Q2IGASPGS00`: MySQL 8.4 o PostgreSQL (si es PostgreSQL cambian puerto 5432, script de creación y driver JDBC).
- Qué nodo corre las tareas (propuesta: `INF01`).
- Guía para Infraestructura del 15/12/2026: actualizada a 9.0 y a estos servidores el 21/12/2026.

