# Informe de Test de Intrusión — Apolos (DockerLabs)

Metodología: Enumeración de Infraestructura → Metodología Web

---

## 1.0 Informe de test de intrusión

### 1.1 Introducción

Este informe recoge todos los pasos necesarios para comprometer con éxito la máquina **Apolos** de DockerLabs. Se incluye, junto a cada paso, la información de apoyo utilizada (capturas, comandos y pruebas). El documento está redactado desde el punto de vista de la **corrección y la reproducibilidad**: siguiendo estos pasos debe ser posible volver a comprometer la máquina.

### 1.2 Objetivo

El objetivo de esta evaluación es realizar un test de intrusión contra el sistema objetivo, obteniendo acceso siguiendo un enfoque metódico, desde el reconocimiento inicial hasta la obtención de la flag de root.

### 1.3 Requisitos

Se requiere completar el informe incluyendo las siguientes secciones:

- Resumen general de alto nivel y recomendaciones (no técnico).
- Descripción de la metodología y de los pasos realizados.
- Cada hallazgo acompañado de capturas, comandos, código de ejemplo y el fichero de prueba (`proof` / flags).

---

## 2.0 Informe — Resumen de alto nivel

Se encargó la realización de un test de intrusión contra la máquina **Apolos (172.17.0.2)**, un contenedor Docker. El objetivo era evaluar el sistema, identificar los servicios expuestos y explotar sus fallos, reportando los hallazgos.

- **Apolos** — Tras registrar una cuenta en la tienda web, se identificó una **inyección SQL** en el buscador de productos, que permitió extraer la tabla de usuarios (hashes MD5). Al crackearlos se obtuvo la contraseña del administrador, con la que se accedió a un panel que permitía **subir ficheros `.phtml`**, logrando ejecución remota de código como `www-data`. Un segundo usuario del sistema (`luisillo_o`), con una contraseña distinta a la de la base de datos, se comprometió por **fuerza bruta**. Desde esa cuenta se leyó `/etc/shadow` y, al crackear el hash de root, se **escaló a root**, obteniendo la flag.

### 2.1 Informe — Recomendaciones

- **Parametrizar todas las consultas SQL** del buscador de productos (sentencias preparadas).
- Almacenar las contraseñas con un algoritmo de *hash* fuerte y con *salt* (bcrypt/Argon2), nunca MD5.
- **Restringir los tipos de fichero subidos** en el panel de administración mediante lista blanca real (validación de contenido, no de extensión) y servirlos sin permisos de ejecución.
- Aplicar **políticas de contraseñas robustas** para todas las cuentas del sistema operativo y bloquear intentos fallidos de SSH.
- Restringir los permisos de lectura de `/etc/shadow` a usuarios estrictamente necesarios y usar contraseñas de root no presentes en diccionarios.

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

![](<imagenes/apolos_01_nmap.png>)

Escaneo de versiones y scripts:

```bash
nmap -p 80 -sCV 172.17.0.2
```

![](<imagenes/apolos_02_nmap_sv.png>)

| Dirección IP del servidor | Puertos abiertos | Servicio / Banner |
|---------------------------|------------------|-------------------|
| 172.17.0.2 | TCP: 80 | HTTP — Apache 2.4.54 (Apolos Store) |

### 3.3 Informe — Explotación (Penetration)

**Vulnerabilidad explotada:** Inyección SQL (UNION-based) en el buscador de productos → subida de ficheros insegura
**Sistema vulnerable:** 172.17.0.2 (puerto 80)
**Explicación de la vulnerabilidad:** el parámetro de búsqueda de productos se concatena directamente en la consulta SQL, permitiendo una inyección UNION que expone cualquier tabla de la base de datos, incluida la de usuarios. Además, el panel de administración acepta la subida de ficheros `.phtml`, una extensión ejecutable por Apache no filtrada correctamente, lo que permite subir una *webshell*.
**Corrección de la vulnerabilidad:** usar consultas parametrizadas y validar el contenido real de los ficheros subidos.
**Severidad:** Crítica

**Recopilación de información:**

La web es una tienda online ("Apolos Store"):

![](<imagenes/apolos_03_web.png>)

Tras registrar una cuenta, se accede al buscador de productos:

![](<imagenes/apolos_04_registro.png>)

Probando el parámetro de búsqueda se confirma una **inyección SQL UNION-based**, que permite enumerar la tabla `usuarios` (donde aparecen el usuario propio, `luisillo` y `admin`):

![](<imagenes/apolos_05_sqli_busqueda.png>)

Se enumera y extrae la tabla de usuarios **manualmente**, inyectando `UNION SELECT` directamente en el parámetro `q` del buscador (sin herramientas automatizadas): primero se obtiene el nombre de la tabla desde `information_schema.tables`, después sus columnas desde `information_schema.columns`, y por último se vuelcan los valores de `username` y `password`. Las contraseñas están almacenadas en **MD5**:

```sql
' UNION SELECT table_name,2,3,4 FROM information_schema.tables WHERE table_schema=database()-- -
' UNION SELECT column_name,2,3,4 FROM information_schema.columns WHERE table_name='usuarios'-- -
' UNION SELECT username,password,3,4 FROM usuarios-- -
```

![](<imagenes/apolos_06_union_dump.png>)

Se crackean los hashes con **hashcat**, obteniendo las contraseñas de `admin` y `luisillo`:

```bash
hashcat -m 0 hashes.txt /usr/share/wordlists/rockyou.txt
```

![](<imagenes/apolos_07_hashcat.png>)

Credenciales obtenidas:

```
admin    : 0844575632
luisillo : mundodecaramelo
```

Se inicia sesión como **admin**, accediendo a un panel de administración:

![](<imagenes/apolos_08_login_admin.png>)

El panel permite **subir distintos tipos de ficheros** en su sección de configuración, entre ellos `.phtml`:

![](<imagenes/apolos_09_panel_admin.png>)

Se sube un fichero `shell.phtml` con una *webshell* PHP, interceptando la petición con **Burp**:

![](<imagenes/apolos_10_upload_phtml.png>)

Al invocar la *webshell* con un *listener* a la escucha se obtiene una shell como **`www-data`**:

```bash
nc -lvnp 4444
```

![](<imagenes/apolos_11_revshell_www.png>)

En `/home` se encuentra el usuario `luisillo_o`. La contraseña de la base de datos (`mundodecaramelo`) **no es válida** para esta cuenta del sistema:

![](<imagenes/apolos_12_luisillo_o.png>)

Se realiza **fuerza bruta** sobre `luisillo_o`, obteniendo su contraseña real del sistema:

```bash
hydra -l luisillo_o -P /usr/share/wordlists/rockyou.txt 172.17.0.2 -t 4 ssh
```

![](<imagenes/apolos_13_hydra_luisillo.png>)

Con `luisillo_o` (contraseña `19831983`) se lee `/etc/shadow`, obteniendo el hash de **root**:

```bash
su luisillo_o
cat /etc/shadow
```

![](<imagenes/apolos_14_cat_shadow.png>)

**Escalada de privilegios**

**Vulnerabilidad explotada:** contraseña de root débil (crackeable por diccionario)
**Sistema vulnerable:** 172.17.0.2 (usuario `luisillo_o` → root)
**Explicación de la vulnerabilidad:** el hash de la contraseña de root en `/etc/shadow`, legible desde la cuenta `luisillo_o`, corresponde a una contraseña débil presente en diccionarios comunes, lo que permite recuperarla con un ataque offline.
**Corrección de la vulnerabilidad:** establecer una contraseña de root robusta y restringir los permisos de lectura de `/etc/shadow`.
**Severidad:** Crítica

Se crackea el hash de root extraído con **John the Ripper**:

```bash
john --wordlist=/usr/share/wordlists/rockyou.txt shadow_root.hash
```

![](<imagenes/apolos_15_john_root.png>)

Con la contraseña obtenida se ejecuta `su root`, obteniendo una shell como **root** y la **flag**:

```bash
su root
```

![](<imagenes/apolos_16_root_flag.png>)

**Prueba (flag):**

```
root.txt → f4k3_fl4g_r00t_4p0l0s_2026
```

### 3.4 Informe — Limpieza (House Cleaning)

Tras completar los objetivos, se eliminaron de la máquina los artefactos introducidos durante la prueba: la *webshell* `.phtml` subida al panel y cualquier fichero temporal utilizado durante la explotación, dejando el sistema en su estado original.
