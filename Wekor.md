# Informe de Test de Intrusión — Wekor (TryHackMe)

Metodología: Enumeración de Infraestructura → Metodología Web

---

## 1.0 Informe de test de intrusión

### 1.1 Introducción

Este informe recoge todos los pasos necesarios para comprometer con éxito la máquina **Wekor** de TryHackMe. Se incluye, junto a cada paso, la información de apoyo utilizada (capturas, comandos y pruebas). El documento está redactado desde el punto de vista de la **corrección y la reproducibilidad**: siguiendo estos pasos debe ser posible volver a comprometer la máquina.

### 1.2 Objetivo

El objetivo de esta evaluación es realizar un test de intrusión contra el sistema objetivo, obteniendo acceso siguiendo un enfoque metódico, desde el reconocimiento inicial hasta la obtención de la flag de usuario.

### 1.3 Requisitos

Se requiere completar el informe incluyendo las siguientes secciones:

- Resumen general de alto nivel y recomendaciones (no técnico).
- Descripción de la metodología y de los pasos realizados.
- Cada hallazgo acompañado de capturas, comandos, código de ejemplo y el fichero de prueba (`proof` / flags).

---

## 2.0 Informe — Resumen de alto nivel

Se encargó la realización de un test de intrusión contra la máquina **Wekor (10.130.159.191)**. El objetivo era evaluar el sistema, identificar los servicios expuestos y explotar sus fallos, reportando los hallazgos.

- **Wekor** — Se obtuvo una shell a través de una **inyección SQL (UNION-based)** en la tienda `/it-next`, con la que se volcaron los usuarios y hashes del WordPress alojado en el vhost `site.wekor.thm`. Tras crackear el hash de `wp_yura` (`soccer13`) se accedió al panel de administración y se editó la plantilla `404.php` para obtener ejecución como `www-data`. Después, con credenciales almacenadas en un **Memcached** interno se obtuvo acceso al usuario `Orka` y su flag.

### 2.1 Informe — Recomendaciones

- **Parametrizar todas las consultas SQL** (consultas preparadas) para eliminar la inyección en el aplicativo de cupones.
- No almacenar **credenciales en Memcached** y restringir el servicio a `localhost` con autenticación; nunca guardar secretos en texto claro.
- Usar **contraseñas robustas** en WordPress y restringir la edición de temas/plugins desde el panel (`DISALLOW_FILE_EDIT`).
- No exponer información sensible en `robots.txt`.

---

## 3.0 Informe — Metodologías

### 3.1 Informe — Recopilación de información

La dirección IP concreta del objetivo fue:

**Red del laboratorio**
```
10.130.159.191
```

IP de la máquina atacante (túnel VPN): `192.168.153.159`

Se añade `wekor.thm` a `/etc/hosts` y se comprueba conectividad:

![](<imagenes/Pasted image 20261208101815.png>)

> Más adelante se descubre el vhost `site.wekor.thm`, que también debe añadirse a `/etc/hosts`.

### 3.2 Informe — Enumeración de servicios

| Dirección IP del servidor | Puertos abiertos | Servicio / Versión |
|---------------------------|------------------|--------------------|
| 10.130.159.191 | TCP: 22 | OpenSSH 7.2p2 (Ubuntu) |
| 10.130.159.191 | TCP: 80 | Apache httpd 2.4.18 (Ubuntu) |

### 3.3 Informe — Explotación (Penetration)

**Vulnerabilidad explotada:** Inyección SQL (UNION-based) → acceso a WordPress → RCE
**Sistema vulnerable:** 10.130.159.191 — `http://wekor.thm/it-next/it_cart.php` (parámetro `coupon_code`) y `http://site.wekor.thm/wordpress`
**Explicación de la vulnerabilidad:** el formulario de cupón del carrito concatena la entrada del usuario directamente en una consulta SQL, permitiendo extraer datos mediante `UNION SELECT`. Con las credenciales obtenidas se accede a WordPress, donde la edición de temas permite ejecutar código PHP.
**Corrección de la vulnerabilidad:** usar consultas preparadas; contraseñas robustas y `DISALLOW_FILE_EDIT` en WordPress; no almacenar secretos en Memcached.
**Severidad:** Crítica

**Recopilación de información:**

Escaneo completo de puertos y, a continuación, de versiones y scripts:

```bash
nmap -p- -T4 10.130.159.191
nmap -p 22,80 -sCV -O -T4 10.130.159.191
```

![](<imagenes/Pasted image 20261208101926.png>)
![](<imagenes/Pasted image 20261208102042.png>)

La página principal no muestra nada relevante ("Welcome Internet User!"):

![](<imagenes/Pasted image 20261208102120.png>)

El fichero `robots.txt` contiene varias rutas *disallowed*:

![](<imagenes/Pasted image 20261208102138.png>)

```
/workshop/   /root/   /lol/   /agent/   /feed
/crawler   /boot   /comingreallysoon   /interesting
```

La ruta `/comingreallysoon` da la pista clave: la última web está en **`/it-next`**:

![](<imagenes/Pasted image 20261208103223.png>)

En `/it-next` encontramos la web real: **It.Next**, con una tienda:

![](<imagenes/Captura de pantalla 2026-12-08 103238.png>)

En el carrito hay productos y un campo para **aplicar un cupón de descuento**:

![](<imagenes/Captura de pantalla 2026-12-08 104920.png>)

Interceptando con Burp e inyectando `' OR '1'='1-- -` la respuesta no cambia, indicando que la consulta se valida contra la base de datos (campo inyectable):

![](<imagenes/Pasted image 20261208104711.png>)

**Número de columnas.** Con `UNION SELECT NULL-- -` responde *"The used SELECT statements have a different number of columns"*:

![](<imagenes/Captura de pantalla 2026-12-08 104741.png>)

Con **tres** `NULL` la consulta es válida (3 columnas):

![](<imagenes/Captura de pantalla 2026-12-08 104858.png>)

Probando texto en cada columna se comprueba que **las tres devuelven texto** y se reflejan:

![](<imagenes/Captura de pantalla 2026-12-08 105737.png>)
![](<imagenes/Captura de pantalla 2026-12-08 110035.png>)

**Versión.** Se confirma que es **MySQL** y con `@@version` se obtiene `5.7.32-0ubuntu0.16.04.1`:

![](<imagenes/Captura de pantalla 2026-12-08 110223.png>)

**Tablas** (`information_schema.tables`): aparecen `users` y `wp_users`:

![](<imagenes/Captura de pantalla 2026-12-08 110925.png>)
![](<imagenes/Captura de pantalla 2026-12-08 111153 1.png>)

**Columnas de `wp_users`**: `user_login`, `user_pass`, `user_nicename`, `user_email`, `user_url`, etc.:

![](<imagenes/Captura de pantalla 2026-12-08 111331.png>)

La tabla no existe en la BDD activa (`coupons`): *"Table 'coupons.wp_users' doesn't exist"*:

![](<imagenes/Captura de pantalla 2026-12-08 112122.png>)

**Bases de datos** (`information_schema.schemata`): la tabla está en **`wordpress`**:

![](<imagenes/Captura de pantalla 2026-12-08 112352.png>)

**Volcado de credenciales** (`wordpress.wp_users`):

![](<imagenes/Captura de pantalla 2026-12-08 112539.png>)

| Usuario | Hash (`$P$` — phpass) |
|---------|----------------------|
| admin | `$P$BoyfR2QzhNjRNmQZpva6TuuD0EE31B.` |
| wp_jeffrey | `$P$BU8QpWD.kHZv3Vd1r52ibmO913hmj10` |
| wp_yura | `$P$B6jSC3m7WdMLLi1/NDb3OFhqv536SV/` |
| wp_eagle | `$P$BpyTRbmvfcKyTrbDzaK1zSPgM7J6QY/` |

Con la columna `user_url` se descubre la ruta de WordPress: **`http://site.wekor.thm/wordpress`**:

![](<imagenes/Pasted image 20261208120104.png>)

Se añade `site.wekor.thm` a `/etc/hosts` y se enumera con gobuster (instalación WordPress completa):

```bash
gobuster dir -u http://site.wekor.thm/wordpress -w /usr/share/wordlists/seclists/Discovery/Web-Content/common.txt
```

![](<imagenes/Pasted image 20261208120307.png>)

**Crackeo del hash.** Rompiendo los hashes con John the Ripper, el de `wp_yura` resulta ser:

```
wp_yura : soccer13
```

Se accede al panel por `wp-login.php`:

![](<imagenes/Pasted image 20261208120432.png>)

Sesión iniciada como **`wp_yura`**:

![](<imagenes/Pasted image 20261208120518.png>)

En *Appearance → Theme Editor* se puede editar la plantilla **`404.php`**:

![](<imagenes/Captura de pantalla 2026-12-08 120721.png>)

Se reemplaza su contenido por la **reverse shell PHP de pentestmonkey** (IP `192.168.153.159`, puerto `1234`):

![](<imagenes/Captura de pantalla 2026-12-08 121046.png>)

Con un *listener* a la escucha, al navegar a `404.php` se recibe la conexión como **`www-data`**:

```bash
nc -lnvp 1234
```

![](<imagenes/Captura de pantalla 2026-12-08 121457.png>)

Se estabiliza la shell con una TTY interactiva:

```bash
python3 -c 'import pty; pty.spawn("/bin/bash")'
```

![](<imagenes/Pasted image 20261208121614.png>)

En `/home` existe el usuario `Orka`, pero `www-data` no puede entrar en su directorio:

![](<imagenes/Pasted image 20261208121748.png>)

Revisando los servicios locales (`netstat -l`) destaca el puerto **`11211`**:

![](<imagenes/Captura de pantalla 2026-12-08 122055.png>)

El puerto 11211 corresponde a **Memcached**:

![](<imagenes/Captura de pantalla 2026-12-08 122152.png>)

Conectando por telnet se recuperan credenciales en texto claro:

```bash
telnet localhost 11211
get password      # → OrkAiSC00L24/7$
get username      # → Orka
```

![](<imagenes/Captura de pantalla 2026-12-08 122412.png>)

Con esas credenciales se accede al usuario **`Orka`** y se obtiene la **flag de usuario**:

![](<imagenes/Captura de pantalla 2026-12-08 122648.png>)

**Prueba (flag):**

```
user.txt → 1a26a6d51c0172400add0e297608dec6
```

### 3.4 Informe — Limpieza (House Cleaning)

Tras completar los objetivos, se eliminaron de la máquina los artefactos introducidos durante la prueba: la *reverse shell* escrita en `404.php` (restaurando la plantilla original del tema) y los ficheros temporales utilizados, dejando el sistema en su estado original.
