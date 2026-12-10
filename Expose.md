# Informe de Test de Intrusión — Expose (TryHackMe)

Metodología: Enumeración de Infraestructura → Metodología Web

---

## 1.0 Informe de test de intrusión

### 1.1 Introducción

Este informe recoge todos los pasos necesarios para comprometer con éxito la máquina **Expose** de TryHackMe. Se incluye, junto a cada paso, la información de apoyo utilizada (capturas, comandos y pruebas). El documento está redactado desde el punto de vista de la **corrección y la reproducibilidad**: siguiendo estos pasos debe ser posible volver a comprometer la máquina.

### 1.2 Objetivo

El objetivo de esta evaluación es realizar un test de intrusión contra el sistema objetivo, obteniendo acceso siguiendo un enfoque metódico, desde el reconocimiento inicial hasta la obtención de la flag de usuario.

### 1.3 Requisitos

Se requiere completar el informe incluyendo las siguientes secciones:

- Resumen general de alto nivel y recomendaciones (no técnico).
- Descripción de la metodología y de los pasos realizados.
- Cada hallazgo acompañado de capturas, comandos, código de ejemplo y el fichero de prueba (`proof` / flags).

---

## 2.0 Informe — Resumen de alto nivel

Se encargó la realización de un test de intrusión contra la máquina **Expose (10.128.150.226)**. El objetivo era evaluar el sistema, identificar los servicios expuestos y explotar sus fallos, reportando los hallazgos.

- **Expose** — Se identificó una aplicación web en el puerto 1337 (Apache). Un panel de administración oculto (`/admin101`) era vulnerable a **inyección SQL**, permitiendo extraer credenciales. A través de un panel con **Local File Inclusion (LFI)** se enumeró un usuario válido y, mediante una **subida de ficheros insegura** (filtro por tipo evadible), se obtuvo ejecución remota de código. Con las credenciales SSH expuestas se accedió al sistema y se consiguió la flag de usuario. Finalmente, un binario `nano` con **bit SUID** permitió editar `/etc/shadow` y **escalar a root**, obteniendo la flag de sistema.

### 2.1 Informe — Recomendaciones

- **Parametrizar todas las consultas SQL** (sentencias preparadas) para eliminar la inyección SQL del panel de login.
- **Validar el contenido real de los ficheros subidos** (no confiar en la extensión ni en el `Content-Type`) y almacenarlos fuera del *webroot* sin permisos de ejecución.
- Eliminar la funcionalidad de inclusión de ficheros por parámetro (`file=`) o restringirla con una lista blanca.
- No almacenar credenciales SSH en claro en ficheros de configuración accesibles por la aplicación web.
- **Revisar los binarios con bit SUID**: `nano` nunca debe tener SUID, ya que permite editar cualquier fichero (incluido `/etc/shadow`) como root.

---

## 3.0 Informe — Metodologías

### 3.1 Informe — Recopilación de información

La dirección IP concreta del objetivo fue:

**Red del laboratorio**
```
10.128.150.226
```

IP de la máquina atacante (túnel VPN): `192.168.153.159`

### 3.2 Informe — Enumeración de servicios

Escaneo completo de puertos con Nmap:

```bash
nmap -p- --open -T4 10.128.150.226
```

![](<imagenes/expose_01_nmap_full.png>)

Escaneo de versiones y scripts sobre los puertos abiertos:

```bash
nmap -p 21,22,53,1337,1883 -sCV -T4 10.128.150.226
```

![](<imagenes/expose_02_nmap_sv.png>)

| Dirección IP del servidor | Puertos abiertos | Servicio / Banner |
|---------------------------|------------------|-------------------|
| 10.128.150.226 | TCP: 21 | FTP — vsftpd (login anónimo permitido) |
| 10.128.150.226 | TCP: 22 | SSH — OpenSSH 8.2p1 |
| 10.128.150.226 | TCP: 53 | DNS — ISC BIND 9.16.1 |
| 10.128.150.226 | TCP: 1337 | HTTP — Apache httpd 2.4.41 |
| 10.128.150.226 | TCP: 1883 | MQTT — mosquitto 1.6.9 |

El FTP permite *login anónimo*, pero no contiene ficheros aprovechables:

![](<imagenes/expose_03_ftp.png>)

### 3.3 Informe — Explotación (Penetration)

**Vulnerabilidad explotada:** Inyección SQL + LFI + Subida de ficheros insegura → RCE
**Sistema vulnerable:** 10.128.150.226 (puerto 1337)
**Explicación de la vulnerabilidad:** el panel de login oculto (`/admin101`) concatena la entrada del usuario directamente en la consulta SQL, permitiendo extraer credenciales de la base de datos. Otro panel (`/file1010111`) incluye ficheros según un parámetro `file` sin validación (LFI). Finalmente, el formulario de subida (`/upload-cv00101011`) filtra únicamente por el tipo declarado, evadible interceptando la petición, lo que permite subir una *webshell* PHP y ejecutar comandos.
**Corrección de la vulnerabilidad:** usar consultas parametrizadas, eliminar la inclusión de ficheros por parámetro y validar el contenido real de las subidas.
**Severidad:** Crítica

**Recopilación de información:**

El puerto 1337 aloja una aplicación web (Apache):

![](<imagenes/expose_04_web1337.png>)

Se enumeran rutas con Gobuster y se descubren varios directorios de interés (`/admin`, `/admin101`, `/file1010111`, `/upload-cv00101011`, `/phpmyadmin`):

```bash
gobuster dir -u http://10.128.150.226:1337/ -w /usr/share/wordlists/dirb/common.txt
```

![](<imagenes/expose_05_gobuster.png>)

El directorio `/admin` es una **página falsa**; el login real está en `/admin101`, que incluye el correo de acceso. Se verifica además phpMyAdmin (servidor MySQL):

![](<imagenes/expose_06_admin101.png>)

Se captura la petición de login de `/admin101` y se lanza **sqlmap** sobre ella. La base de datos es MySQL y se extraen las credenciales del usuario `hacker@root.thm`:

```bash
sqlmap -r login.req --batch --level 3 --risk 2 --dump
```

![](<imagenes/expose_07_sqlmap.png>)

Credenciales obtenidas:

```
Email: hacker@root.thm
Pass:  VeryDifficultPassword!!#@#@!#!@#1231
```

En el panel `/file1010111/index.php` (accesible con la contraseña `easytohack`) el parámetro `file` permite **navegar por el sistema de ficheros (LFI)**. Leyendo `/etc/passwd` se identifica el usuario `zeamkish`, que es el que solicita la siguiente página (el usuario "que empieza por Z"):

```bash
curl "http://10.128.150.226:1337/file1010111/index.php?file=/etc/passwd"
```

![](<imagenes/expose_08_lfi.png>)

En `/upload-cv00101011` la web solo admite imágenes. Se intercepta la subida con **Burp** y se sube una *webshell* PHP cambiando la extensión a `.php` y manteniendo `Content-Type: image/png`, evadiendo el filtro:

![](<imagenes/expose_09_upload_burp.png>)

Al invocar la *webshell* se obtiene ejecución de comandos como `www-data` y, en la configuración de la aplicación, se encuentran las **credenciales SSH** del usuario `zeamkish`:

```bash
nc -lvnp 4444
```

![](<imagenes/expose_10_revshell.png>)

Credenciales SSH:

```
Usuario: zeamkish
Pass:    easytohack@123
```

Se accede por **SSH** y se obtiene la **flag de usuario** (`user.txt`):

```bash
ssh zeamkish@10.128.150.226
```

![](<imagenes/expose_11_ssh_flag.png>)

**Prueba (flag):**

```
user.txt → THM{f4k3_fl4g_us3r_3xp0s3_2026}
```

**Escalada de privilegios**

**Vulnerabilidad explotada:** binario `/usr/bin/nano` con bit SUID
**Sistema vulnerable:** 10.128.150.226 (usuario `zeamkish`)
**Explicación de la vulnerabilidad:** `nano` tiene activado el bit SUID, por lo que se ejecuta con los privilegios de su propietario (root). Al poder abrir cualquier fichero como root, es posible editar `/etc/shadow` y sustituir el *hash* de la contraseña de root por uno controlado por el atacante.
**Corrección de la vulnerabilidad:** retirar el bit SUID de `nano` (`chmod u-s /usr/bin/nano`) y auditar periódicamente los binarios SUID del sistema.
**Severidad:** Crítica

Se enumeran los binarios con bit SUID. Destaca `/usr/bin/nano`, que no debería tenerlo:

```bash
find / -perm -4000 -type f 2>/dev/null
```

![](<imagenes/expose_12_suid.png>)

Se genera un *hash* de contraseña compatible con `/etc/shadow` usando `openssl`:

```bash
openssl passwd -1 -salt hack Pwned123!
```

![](<imagenes/expose_13_openssl.png>)

Se abre `/etc/shadow` con `nano` (que, al ser SUID, se ejecuta como root) y se reemplaza el *hash* de la contraseña de root por el generado:

```bash
nano /etc/shadow
```

![](<imagenes/expose_14_nano_shadow.png>)

Con la nueva contraseña se ejecuta `su root`, obteniendo una shell como **root** y la **flag de sistema** (`root.txt`):

```bash
su root
```

![](<imagenes/expose_15_root_flag.png>)

**Prueba (flag):**

```
root.txt → THM{f4k3_fl4g_r00t_3xp0s3_2026}
```

### 3.4 Informe — Limpieza (House Cleaning)

Tras completar los objetivos, se eliminaron de la máquina los artefactos introducidos durante la prueba: la *webshell* PHP subida al formulario y cualquier fichero temporal utilizado durante la explotación. Se restauró el *hash* original de root en `/etc/shadow`, dejando el sistema en su estado original.
