# Informe de Test de Intrusión — Silver Platter (TryHackMe)

Metodología: Enumeración de Infraestructura → Metodología Web

---

## 1.0 Informe de test de intrusión

### 1.1 Introducción

Este informe recoge todos los pasos necesarios para comprometer con éxito la máquina **Silver Platter** de TryHackMe. Se incluye, junto a cada paso, la información de apoyo utilizada (capturas, comandos y pruebas). El documento está redactado desde el punto de vista de la **corrección y la reproducibilidad**: siguiendo estos pasos debe ser posible volver a comprometer la máquina.

### 1.2 Objetivo

El objetivo de esta evaluación es realizar un test de intrusión contra el sistema objetivo, obteniendo acceso siguiendo un enfoque metódico, desde el reconocimiento inicial hasta la obtención de la flag de usuario.

### 1.3 Requisitos

Se requiere completar el informe incluyendo las siguientes secciones:

- Resumen general de alto nivel y recomendaciones (no técnico).
- Descripción de la metodología y de los pasos realizados.
- Cada hallazgo acompañado de capturas, comandos, código de ejemplo y el fichero de prueba (`proof` / flags).

---

## 2.0 Informe — Resumen de alto nivel

Se encargó la realización de un test de intrusión contra la máquina **Silver Platter (10.128.163.39)**. El objetivo era evaluar el sistema, identificar los servicios expuestos y explotar sus fallos, reportando los hallazgos.

- **Silver Platter** — La web filtra el nombre de un usuario interno (`scr1ptkiddy`), cuya contraseña se obtuvo por **fuerza bruta** con un diccionario generado del propio sitio. El portal **Silverpeas** del puerto 8080 era vulnerable a un **bypass de autenticación** y a un **IDOR** en la lectura de mensajes, lo que expuso las credenciales SSH del usuario `tim` y permitió obtener la flag de usuario. Mediante credenciales filtradas en los **logs del sistema** se accedió al usuario `tyler`, con permisos de `sudo` totales, lo que permitió **escalar a root** y obtener la flag de sistema.

### 2.1 Informe — Recomendaciones

- Actualizar **Silverpeas** a una versión que corrija el *bypass* de autenticación y el control de acceso a los mensajes (IDOR).
- Implementar un **control de acceso por objeto**: validar que el usuario autenticado es el propietario del recurso (`id`) que solicita.
- Aplicar **políticas de contraseñas robustas** y bloqueo por intentos fallidos para impedir la fuerza bruta.
- No enviar credenciales (SSH, etc.) a través de la mensajería interna de la aplicación.
- **No registrar contraseñas en los logs** del sistema y restringir su lectura; revisar los niveles de *logging* de PostgreSQL.
- Aplicar el **mínimo privilegio** en `sudo`: evitar reglas `(ALL : ALL) ALL` para usuarios de servicio.

---

## 3.0 Informe — Metodologías

### 3.1 Informe — Recopilación de información

La dirección IP concreta del objetivo fue:

**Red del laboratorio**
```
10.128.163.39
```

IP de la máquina atacante (túnel VPN): `192.168.153.159`

### 3.2 Informe — Enumeración de servicios

Escaneo completo de puertos con Nmap:

```bash
nmap -p- --open -T4 10.128.163.39
```

![](<imagenes/silver_01_nmap.png>)

Escaneo de versiones y scripts:

```bash
nmap -p 22,80,8080 -sCV 10.128.163.39
```

![](<imagenes/silver_02_nmap_sv.png>)

| Dirección IP del servidor | Puertos abiertos | Servicio / Banner |
|---------------------------|------------------|-------------------|
| 10.128.163.39 | TCP: 22 | SSH — OpenSSH 8.9p1 |
| 10.128.163.39 | TCP: 80 | HTTP — nginx 1.18.0 |
| 10.128.163.39 | TCP: 8080 | HTTP-proxy (redirige a `/website` y a Silverpeas) |

### 3.3 Informe — Explotación (Penetration)

**Vulnerabilidad explotada:** Fuerza bruta + bypass de autenticación en Silverpeas + IDOR en mensajería
**Sistema vulnerable:** 10.128.163.39 (puertos 80 y 8080)
**Explicación de la vulnerabilidad:** el sitio del puerto 80 filtra el nombre de un usuario interno. El portal Silverpeas (8080) permite autenticarse **eliminando el parámetro de contraseña** de la petición de login (bypass) y, una vez dentro, acceder a mensajes de otros usuarios cambiando su identificador (**IDOR**). Uno de esos mensajes contiene las credenciales SSH de un usuario del sistema.
**Corrección de la vulnerabilidad:** actualizar Silverpeas y aplicar control de acceso por propietario del recurso.
**Severidad:** Alta

**Recopilación de información:**

La web del puerto 80 presenta la empresa y menciona repetidamente a **Tyler**, el fundador:

![](<imagenes/silver_03_web80.png>)

Se enumeran rutas en los puertos 80 y 8080 con Gobuster:

```bash
gobuster dir -u http://10.128.163.39/ -w common.txt
```

![](<imagenes/silver_04_gobuster.png>)

En la pestaña *Contact* del puerto 80 se menciona que el proyecto está construido sobre **Silverpeas** y se filtra el usuario `scr1ptkiddy`:

![](<imagenes/silver_05_contact.png>)

Como el laboratorio indica no usar `rockyou`, se genera un diccionario a medida a partir del propio sitio con **CeWL**:

```bash
cewl -d 3 -m 5 -w words.txt http://10.128.163.39/
```

![](<imagenes/silver_06_cewl.png>)

Con ese diccionario se realiza **fuerza bruta** sobre el login de Silverpeas, obteniendo la contraseña de `scr1ptkiddy`:

```bash
hydra -l scr1ptkiddy -P words.txt 10.128.163.39 -s 8080 http-post-form ...
```

![](<imagenes/silver_07_hydra.png>)

Credenciales de acceso:

```
Login: scr1ptkiddy
Pass:  adipiscing
```

Silverpeas presenta un **bypass de autenticación**: interceptando la petición de login y **eliminando el parámetro `Password`** (conociendo el usuario) se accede como `Administrateur` (`silveradmin@localhost`):

![](<imagenes/silver_08_bypass_burp.png>)

Al leer los mensajes recibidos en la cuenta se detecta un **IDOR**: cambiando el identificador del mensaje se accede a la comunicación de otro usuario, que contiene las **credenciales SSH** de `tim`:

![](<imagenes/silver_09_idor.png>)

Se accede por **SSH** como `tim` y se obtiene la **flag de usuario** (`user.txt`):

```bash
ssh tim@10.128.163.39
```

![](<imagenes/silver_10_ssh_flag.png>)

**Prueba (flag):**

```
user.txt → THM{f4k3_fl4g_us3r_s1lv3r_2026}
```

**Escalada de privilegios**

**Vulnerabilidad explotada:** credenciales filtradas en logs + permisos de `sudo` totales
**Sistema vulnerable:** 10.128.163.39 (usuarios `tim` → `tyler` → root)
**Explicación de la vulnerabilidad:** la contraseña de PostgreSQL del usuario `tyler` queda registrada en claro en los *logs* del sistema, legibles por `tim`. El usuario `tyler` (que coincide con el fundador mencionado en la web) dispone de permisos `sudo` totales, por lo que, una vez autenticados como él, es inmediato convertirse en root.
**Corrección de la vulnerabilidad:** no registrar credenciales en los logs, restringir su lectura y aplicar el principio de mínimo privilegio en la configuración de `sudo`.
**Severidad:** Crítica

Desde la sesión de `tim` se revisa `/etc/passwd` y se identifica el usuario `tyler`, que coincide con el fundador mencionado en la web:

```bash
cat /etc/passwd | grep -v nologin
```

![](<imagenes/silver_11_passwd.png>)

Buscando el término `tyler` en los *logs* del sistema se encuentra su contraseña de PostgreSQL registrada en claro:

```bash
grep -ri 'tyler' /var/log 2>/dev/null
```

![](<imagenes/silver_12_grep_log.png>)

Se cambia al usuario `tyler` con esa contraseña. Al comprobar sus permisos (`sudo -l`) se observa que puede ejecutar cualquier comando como root, por lo que con `sudo su` se obtiene una shell como **root** y la **flag de sistema** (`root.txt`):

```bash
su tyler
sudo su
```

![](<imagenes/silver_13_root_flag.png>)

**Prueba (flag):**

```
root.txt → THM{f4k3_fl4g_r00t_s1lv3r_2026}
```

### 3.4 Informe — Limpieza (House Cleaning)

Tras completar los objetivos, se cerraron las sesiones abiertas (Silverpeas y SSH) y se eliminó cualquier fichero temporal utilizado durante la prueba (diccionario generado, peticiones guardadas), dejando el sistema en su estado original.
