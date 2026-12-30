# Informe de Test de Intrusión — Inclusion (DockerLabs)

Metodología: Enumeración de Infraestructura → Metodología Web

---

## 1.0 Informe de test de intrusión

### 1.1 Introducción

Este informe recoge todos los pasos necesarios para comprometer con éxito la máquina **Inclusion** de DockerLabs. Se incluye, junto a cada paso, la información de apoyo utilizada (capturas, comandos y pruebas). El documento está redactado desde el punto de vista de la **corrección y la reproducibilidad**: siguiendo estos pasos debe ser posible volver a comprometer la máquina.

### 1.2 Objetivo

El objetivo de esta evaluación es realizar un test de intrusión contra el sistema objetivo, obteniendo acceso siguiendo un enfoque metódico, desde el reconocimiento inicial hasta la obtención de acceso como root.

### 1.3 Requisitos

Se requiere completar el informe incluyendo las siguientes secciones:

- Resumen general de alto nivel y recomendaciones (no técnico).
- Descripción de la metodología y de los pasos realizados.
- Cada hallazgo acompañado de capturas, comandos y código de ejemplo que evidencian la explotación.

---

## 2.0 Informe — Resumen de alto nivel

Se encargó la realización de un test de intrusión contra la máquina **Inclusion (172.17.0.2)**, un contenedor Docker. El objetivo era evaluar el sistema, identificar los servicios expuestos y explotar sus fallos, reportando los hallazgos.

- **Inclusion** — La aplicación web del directorio `/shop` era vulnerable a **Local File Inclusion (LFI)** a través del parámetro `archivo`, lo que permitió leer `/etc/passwd` y enumerar los usuarios del sistema (`manchi`, `seller`). Ambas cuentas se comprometieron por **fuerza bruta** sobre SSH. El usuario `seller` tenía permiso para ejecutar `/usr/bin/php` mediante `sudo` sin restricciones, lo que permitió **escalar directamente a root**.

### 2.1 Informe — Recomendaciones

- **Eliminar la inclusión de ficheros por parámetro** (`archivo=`) o restringirla con una lista blanca de ficheros permitidos, sin aceptar rutas relativas ni absolutas controladas por el usuario.
- Aplicar **políticas de contraseñas robustas** para todas las cuentas del sistema operativo y bloquear intentos fallidos de SSH (p. ej. `fail2ban`).
- Revisar las reglas de **`sudo`**: nunca permitir `NOPASSWD` sobre binarios como `php`, `python`, `perl`, etc., que permiten ejecutar comandos arbitrarios (ver GTFOBins).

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

![](<imagenes/inclusion_01_nmap.png>)

Escaneo de versiones y scripts:

```bash
nmap -p 22,80 -sCV 172.17.0.2
```

![](<imagenes/inclusion_02_nmap_sv.png>)

| Dirección IP del servidor | Puertos abiertos | Servicio / Banner |
|---------------------------|------------------|-------------------|
| 172.17.0.2 | TCP: 22 | SSH — OpenSSH 8.9p1 |
| 172.17.0.2 | TCP: 80 | HTTP — Apache 2.4.52 |

### 3.3 Informe — Explotación (Penetration)

**Vulnerabilidad explotada:** Local File Inclusion (LFI) en el parámetro `archivo`
**Sistema vulnerable:** 172.17.0.2 (puerto 80, `/shop/index.php`)
**Explicación de la vulnerabilidad:** la aplicación incluye el fichero indicado en el parámetro `archivo` sin validar ni sanear la entrada, lo que permite usar secuencias `../` para salir del directorio esperado y leer ficheros arbitrarios del sistema, como `/etc/passwd`.
**Corrección de la vulnerabilidad:** eliminar la inclusión dinámica por parámetro o restringirla a una lista blanca fija de ficheros.
**Severidad:** Alta

**Recopilación de información:**

El puerto 80 muestra la página por defecto de Apache; no hay nada aprovechable en la raíz:

![](<imagenes/inclusion_03_web_root.png>)

Enumerando directorios con **dirb** se descubre `/shop`:

```bash
dirb http://172.17.0.2/ -r
```

![](<imagenes/inclusion_04_dirb_shop.png>)

`/shop/index.php` carga su contenido dinámicamente mediante el parámetro `archivo`:

![](<imagenes/inclusion_05_shop_archivo.png>)

Añadiendo `?archivo=../../../../../etc/passwd` se confirma la **LFI**, obteniendo el listado de usuarios del sistema, entre ellos `manchi` y `seller`:

```
http://172.17.0.2/shop/index.php?archivo=../../../../../etc/passwd
```

![](<imagenes/inclusion_06_lfi_passwd.png>)

Se realiza **fuerza bruta** sobre el usuario `manchi` vía SSH, obteniendo su contraseña:

```bash
hydra -l manchi -P /usr/share/wordlists/rockyou.txt 172.17.0.2 -t 4 ssh
```

![](<imagenes/inclusion_07_hydra_manchi.png>)

Se accede por **SSH** como `manchi`, pero su directorio personal está vacío, sin nada aprovechable:

```bash
ssh manchi@172.17.0.2
```

![](<imagenes/inclusion_08_ssh_manchi.png>)

Se realiza **fuerza bruta** también sobre el usuario `seller`, obteniendo su contraseña:

```bash
hydra -l seller -P /usr/share/wordlists/rockyou.txt 172.17.0.2 -t 4 ssh
```

![](<imagenes/inclusion_09_hydra_seller.png>)

**Escalada de privilegios**

**Vulnerabilidad explotada:** regla de `sudo` NOPASSWD sobre `/usr/bin/php`
**Sistema vulnerable:** 172.17.0.2 (usuario `seller` → root)
**Explicación de la vulnerabilidad:** el usuario `seller` puede ejecutar `/usr/bin/php` como root sin contraseña a través de `sudo`. El intérprete PHP permite ejecutar comandos del sistema operativo (`system()`), por lo que, al poder invocarlo con privilegios de root, es trivial obtener una shell como root (técnica documentada en GTFOBins).
**Corrección de la vulnerabilidad:** retirar el permiso `sudo` sobre `/usr/bin/php` o restringirlo a argumentos concretos sin posibilidad de ejecutar código arbitrario.
**Severidad:** Crítica

Desde la cuenta `manchi` se cambia al usuario `seller` con la contraseña obtenida y se comprueban sus permisos de `sudo`, confirmando que puede ejecutar `/usr/bin/php` sin contraseña:

```bash
su seller
sudo -l
```

![](<imagenes/inclusion_10_sudo_l.png>)

Siguiendo la técnica documentada en **GTFOBins** para `php`, se ejecuta `sudo php` invocando `system()` para obtener una shell, confirmando el acceso como **root**:

```bash
sudo /usr/bin/php -r "system('/bin/sh');"
```

![](<imagenes/inclusion_11_php_root.png>)

### 3.4 Informe — Limpieza (House Cleaning)

El ataque se realizó íntegramente a través de las sesiones SSH legítimas obtenidas, sin introducir ficheros adicionales en el sistema, por lo que no fue necesaria ninguna acción de limpieza adicional más allá de cerrar las sesiones abiertas.
