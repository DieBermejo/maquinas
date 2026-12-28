# Informe de Test de Intrusión — Injections (DockerLabs)

Metodología: Enumeración de Infraestructura → Metodología Web

---

## 1.0 Informe de test de intrusión

### 1.1 Introducción

Este informe recoge todos los pasos necesarios para comprometer con éxito la máquina **Injections** de DockerLabs. Se incluye, junto a cada paso, la información de apoyo utilizada (capturas, comandos y pruebas). El documento está redactado desde el punto de vista de la **corrección y la reproducibilidad**: siguiendo estos pasos debe ser posible volver a comprometer la máquina.

### 1.2 Objetivo

El objetivo de esta evaluación es realizar un test de intrusión contra el sistema objetivo, obteniendo acceso siguiendo un enfoque metódico, desde el reconocimiento inicial hasta la obtención de la flag de root.

### 1.3 Requisitos

Se requiere completar el informe incluyendo las siguientes secciones:

- Resumen general de alto nivel y recomendaciones (no técnico).
- Descripción de la metodología y de los pasos realizados.
- Cada hallazgo acompañado de capturas, comandos, código de ejemplo y el fichero de prueba (`proof` / flags).

---

## 2.0 Informe — Resumen de alto nivel

Se encargó la realización de un test de intrusión contra la máquina **Injections (172.17.0.2)**, un contenedor Docker. El objetivo era evaluar el sistema, identificar los servicios expuestos y explotar sus fallos, reportando los hallazgos.

- **Injections** — El panel de login del puerto 80 era vulnerable a un **bypass de autenticación por inyección SQL**, que dio acceso como el usuario `Dylan` y expuso su contraseña de sistema directamente en la página. Con ella se accedió por **SSH**, obteniendo la flag de usuario. El binario `/usr/bin/env`, con **bit SUID**, permitió escalar directamente a **root**.

### 2.1 Informe — Recomendaciones

- **Parametrizar la consulta SQL** del formulario de login (sentencias preparadas) para eliminar el bypass de autenticación.
- **No mostrar contraseñas en texto plano** en ninguna pantalla de la aplicación, ni siquiera tras un inicio de sesión legítimo.
- **Revisar los binarios con bit SUID**: `/usr/bin/env` nunca debe tener SUID, ya que permite ejecutar cualquier programa (incluida una shell) con los privilegios de su propietario (root). Ver GTFOBins.
- Aplicar el principio de **mínimo privilegio** en los binarios del sistema.

---

## 3.0 Informe — Metodologías

### 3.1 Informe — Recopilación de información

La máquina es un contenedor Docker. La dirección IP concreta del objetivo fue:

**Red Docker**
```
172.17.0.2
```

IP de la máquina atacante (interfaz `docker0`): `172.17.0.1`

### 3.2 Informe — Enumeración de servicios

Escaneo completo de puertos con Nmap:

```bash
nmap -p- --open -T4 172.17.0.2
```

![](<imagenes/injections_01_nmap.png>)

Escaneo de versiones y scripts:

```bash
nmap -p 22,80,3306 -sCV 172.17.0.2
```

![](<imagenes/injections_02_nmap_sv.png>)

| Dirección IP del servidor | Puertos abiertos | Servicio / Banner |
|---------------------------|------------------|-------------------|
| 172.17.0.2 | TCP: 22 | SSH — OpenSSH 8.9p1 |
| 172.17.0.2 | TCP: 80 | HTTP — Apache 2.4.52 (Login Panel) |
| 172.17.0.2 | TCP: 3306 | MySQL — MariaDB 10.3.23 |

### 3.3 Informe — Explotación (Penetration)

**Vulnerabilidad explotada:** Bypass de autenticación por inyección SQL + binario SUID (`/usr/bin/env`)
**Sistema vulnerable:** 172.17.0.2 (puerto 80 y sistema operativo)
**Explicación de la vulnerabilidad:** el formulario de login concatena la entrada del usuario directamente en la consulta SQL, permitiendo autenticarse sin conocer ninguna credencial mediante una condición siempre verdadera (`' or '1'='1'-- -`). Tras el acceso, la propia aplicación muestra en claro la contraseña del sistema operativo del usuario autenticado. Una vez dentro por SSH, el binario `/usr/bin/env` tiene activado el **bit SUID**, lo que permite invocar un intérprete de comandos heredando los privilegios de root (técnica documentada en GTFOBins).
**Corrección de la vulnerabilidad:** parametrizar la consulta SQL, no exponer contraseñas en la interfaz y retirar el bit SUID de `/usr/bin/env`.
**Severidad:** Crítica

**Recopilación de información:**

El puerto 80 presenta un panel de login:

![](<imagenes/injections_03_login.png>)

Interceptando la petición con **Burp** y probando una inyección SQL clásica en el campo de usuario (`admin' or '1'='1'-- -`), se evade la autenticación:

![](<imagenes/injections_04_sqli_bypass.png>)

Al acceder, la aplicación saluda con **"Bienvenido, Dylan"** y muestra lo que parece ser su contraseña de acceso al sistema:

![](<imagenes/injections_05_bienvenido_dylan.png>)

Con el usuario `dylan` y la contraseña obtenida se accede por **SSH**, consiguiendo la **flag de usuario** (`user.txt`):

```bash
ssh dylan@172.17.0.2
```

![](<imagenes/injections_06_ssh_userflag.png>)

**Prueba (flag de usuario):**

```
user.txt → f4k3_fl4g_us3r_1nj3ct10ns_2026
```

**Escalada de privilegios**

Ya dentro por SSH, se buscan binarios con el **bit SUID** activado. Destaca `/usr/bin/env`, un binario incluido en **GTFOBins** como vector de escalada:

```bash
find / -perm -4000 -type f 2>/dev/null
```

![](<imagenes/injections_07_suid_env.png>)

Al tener bit SUID, `env` puede invocar un intérprete heredando los privilegios de su propietario. Se obtiene una shell como **root** y se lee la **flag de sistema** (`root.txt`):

```bash
/usr/bin/env /bin/sh -p
```

![](<imagenes/injections_08_env_root_flag.png>)

**Prueba (flag de root):**

```
root.txt → f4k3_fl4g_r00t_1nj3ct10ns_2026
```

### 3.4 Informe — Limpieza (House Cleaning)

El ataque se realizó íntegramente a través de la sesión SSH legítima obtenida, sin introducir ficheros adicionales en el sistema, por lo que no fue necesaria ninguna acción de limpieza adicional más allá de cerrar la sesión abierta.
