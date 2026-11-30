"""
TiendaSegura - Aplicación web REMEDIADA
OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3 - Duoc UC
"""
import base64
import json
import logging
import os
import re
import sqlite3
import subprocess
from urllib.parse import urlparse

import requests
from flask import Flask, abort, g, make_response, redirect, render_template_string, request, session
from markupsafe import escape
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Configuración segura
# ---------------------------------------------------------------------------
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", os.urandom(32).hex())
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["DEBUG"] = False

DB_PATH = os.path.join(os.path.dirname(__file__), "data", "tienda.db")
FACTURAS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "data", "facturas"))

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "Admin#Segura2026!")
API_KEY_PAGOS = os.environ.get("API_KEY_PAGOS", "")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("tiendasegura")

# Métricas para Prometheus / Grafana (endpoint /metrics)
metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Información de la aplicación", version="2.0.0")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")


# ---------------------------------------------------------------------------
# Cabeceras de seguridad HTTP (Mitigación DAST - OWASP ZAP)
# ---------------------------------------------------------------------------
@app.after_request
def aplicar_cabeceras_seguridad(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cache-Control"] = "no-store"
    return response


# ---------------------------------------------------------------------------
# Base de datos
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(FACTURAS_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript(
        """
        DROP TABLE IF EXISTS usuarios;
        DROP TABLE IF EXISTS productos;
        DROP TABLE IF EXISTS comentarios;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT, password TEXT,
                               email TEXT, rut TEXT, tarjeta TEXT, rol TEXT);
        CREATE TABLE productos (id INTEGER PRIMARY KEY, nombre TEXT, precio INTEGER);
        CREATE TABLE comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
        """
    )
    usuarios = [
        (1, ADMIN_USER, generate_password_hash(ADMIN_PASS), "admin@tiendasegura.cl", "11.111.111-1", "****-1111", "admin"),
        (2, "jperez", generate_password_hash("Jperez#2026!"), "jperez@correo.cl", "12.345.678-9", "****-0004", "cliente"),
        (3, "mgonzalez", generate_password_hash("Mgonzalez#2026!"), "mgonzalez@correo.cl", "9.876.543-2", "****-0009", "cliente"),
    ]
    c.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?,?,?)", usuarios)
    productos = [
        (1, "Zapatilla Running", 49990),
        (2, "Zapato Formal", 59990),
        (3, "Sandalia Verano", 19990),
        (4, "Bota Trekking", 89990),
    ]
    c.executemany("INSERT INTO productos VALUES (?,?,?)", productos)
    conn.commit()
    conn.close()
    for i in (1, 2, 3):
        with open(os.path.join(FACTURAS_DIR, f"factura_{i}.txt"), "w", encoding="utf-8") as f:
            f.write(f"Factura N° {1000 + i} - TiendaSegura\n")


# ---------------------------------------------------------------------------
# Plantillas
# ---------------------------------------------------------------------------
BASE = """
<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TiendaSegura</title></head>
<body>
<h1>TiendaSegura</h1>
<nav><a href="/">Inicio</a> | <a href="/buscar">Buscar</a> | <a href="/comentarios">Comentarios</a> |
<a href="/diagnostico">Diagnóstico</a> | <a href="/preferencias">Preferencias</a> |
<a href="/vista-previa">Vista previa</a> | <a href="/login">Login</a> | <a href="/logout">Salir</a></nav>
<hr>
{{ contenido | safe }}
</body></html>
"""


def pagina(html):
    return render_template_string(BASE, contenido=html)


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------
@app.route("/")
def inicio():
    usuario = escape(session.get("usuario", "visitante"))
    return pagina(f"<p>Bienvenido, {usuario}.</p><p>Tu tienda de calzado favorita.</p>")


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return pagina(
            """<form method="post">
            Usuario: <input name="usuario"><br>
            Contraseña: <input name="password" type="password"><br>
            <button>Ingresar</button></form>"""
        )

    usuario = request.form.get("usuario", "").strip()
    password = request.form.get("password", "")
    log.info("Intento de login para usuario=%s", usuario)

    fila = get_db().execute("SELECT * FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()

    if fila and check_password_hash(fila["password"], password):
        LOGIN_OK.inc()
        session["usuario"] = fila["usuario"]
        session["id"] = fila["id"]
        session["rol"] = fila["rol"]
        resp = make_response(redirect(f"/perfil/{fila['id']}"))
        resp.set_cookie("recordar_usuario", fila["usuario"], httponly=True, samesite="Lax")
        return resp

    LOGIN_FAIL.inc()
    return pagina(f"<p>Usuario {escape(usuario)} o contraseña incorrecta.</p>"), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/perfil/<int:user_id>")
def perfil(user_id):
    if "id" not in session:
        return redirect("/login")
    if session["id"] != user_id and session.get("rol") != "admin":
        abort(403)

    fila = get_db().execute("SELECT * FROM usuarios WHERE id = ?", (user_id,)).fetchone()
    if not fila:
        return pagina("<p>No existe.</p>"), 404
    return pagina(
        f"<h2>Perfil de {escape(fila['usuario'])}</h2>"
        f"<p>Email: {escape(fila['email'])}</p><p>RUT: {escape(fila['rut'])}</p>"
        f"<p>Tarjeta: {escape(fila['tarjeta'])}</p><p>Rol: {escape(fila['rol'])}</p>"
        f"<p><a href='/factura?archivo=factura_{fila['id']}.txt'>Ver factura</a></p>"
    )


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "").strip()
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE ?",
        (f"%{q}%",),
    ).fetchall()
    items = "".join(f"<li>{escape(f['nombre'])} - ${f['precio']}</li>" for f in filas)
    q_seguro = escape(q)
    return pagina(
        f"""<form><input name="q" value="{q_seguro}"><button>Buscar</button></form>
        <p>Resultados para: {q_seguro}</p><ul>{items}</ul>"""
    )


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        autor = request.form.get("autor", "anónimo").strip() or "anónimo"
        texto = request.form.get("texto", "").strip()
        if texto:
            db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
            db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios").fetchall()
    lista = "".join(f"<li><b>{escape(f['autor'])}</b>: {escape(f['texto'])}</li>" for f in filas)
    return pagina(
        f"""<form method="post">Nombre: <input name="autor"><br>
        Comentario: <textarea name="texto"></textarea><br><button>Publicar</button></form>
        <ul>{lista}</ul>"""
    )


@app.route("/diagnostico")
def diagnostico():
    if session.get("rol") != "admin":
        return pagina("<p>Acceso restringido a administradores.</p>"), 403

    host = request.args.get("host", "").strip()
    if not host:
        return pagina('<form>Host a verificar: <input name="host"><button>Ping</button></form>')

    if not re.match(r"^[a-zA-Z0-9.-]{1,100}$", host):
        return pagina("<p>Host inválido.</p>"), 400

    opcion = "-n" if os.name == "nt" else "-c"
    try:
        salida = subprocess.check_output(
            ["ping", opcion, "1", host],
            shell=False,
            stderr=subprocess.STDOUT,
            timeout=10,
        ).decode(errors="ignore")
    except subprocess.SubprocessError:
        salida = "No se pudo completar el diagnóstico."
    return pagina(f"<pre>{escape(salida)}</pre>")


@app.route("/factura")
def factura():
    if "id" not in session:
        return redirect("/login")

    archivo = request.args.get("archivo", "")
    if not re.match(r"^factura_\d+\.txt$", archivo):
        return pagina("<p>Nombre de factura inválido.</p>"), 400

    if session.get("rol") != "admin" and archivo != f"factura_{session['id']}.txt":
        abort(403)

    ruta = os.path.abspath(os.path.join(FACTURAS_DIR, archivo))
    if not ruta.startswith(FACTURAS_DIR + os.sep) or not os.path.isfile(ruta):
        return pagina("<p>Factura no encontrada.</p>"), 404

    with open(ruta, encoding="utf-8") as f:
        return pagina(f"<pre>{escape(f.read())}</pre>")


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    if request.method == "POST":
        datos = request.form.get("datos", "")
        try:
            prefs = json.loads(base64.b64decode(datos).decode("utf-8"))
            if not isinstance(prefs, dict):
                raise ValueError("Formato inválido")
            return pagina(f"<p>Preferencias importadas: {escape(str(prefs))}</p>")
        except Exception:
            return pagina("<p>Datos de preferencias inválidos.</p>"), 400

    ejemplo = base64.b64encode(json.dumps({"tema": "oscuro", "idioma": "es"}).encode("utf-8")).decode("utf-8")
    return pagina(
        f"""<form method="post">Pega tus preferencias exportadas:<br>
        <textarea name="datos" cols="60">{ejemplo}</textarea><br><button>Importar</button></form>"""
    )


@app.route("/vista-previa")
def vista_previa():
    url = request.args.get("url", "").strip()
    if not url:
        return pagina('<form>URL de imagen del producto: <input name="url"><button>Ver</button></form>')

    parsed = urlparse(url)
    dominios_permitidos = {"images.unsplash.com", "via.placeholder.com"}
    if parsed.scheme != "https" or parsed.hostname not in dominios_permitidos:
        return pagina("<p>Dominio o protocolo no permitido.</p>"), 400

    r = requests.get(url, timeout=5, allow_redirects=False)
    return pagina(f"<p>Código {r.status_code}</p><pre>{escape(r.text[:2000])}</pre>")


@app.route("/admin/usuarios")
def admin_usuarios():
    if session.get("rol") == "admin":
        filas = get_db().execute("SELECT id, usuario, email, rol FROM usuarios").fetchall()
        lista = "".join(f"<li>{escape(str(dict(f)))}</li>" for f in filas)
        return pagina(f"<h2>Usuarios</h2><ul>{lista}</ul>")
    return pagina("<p>Acceso denegado</p>"), 403


@app.route("/api/pagos/config")
def config_pagos():
    if session.get("rol") != "admin":
        abort(403)
    return {"api_key_configurada": bool(API_KEY_PAGOS), "ambiente": "produccion"}


if __name__ == "__main__":
    init_db()
    host = os.environ.get("FLASK_HOST", "0.0.0.0")
    app.run(host=host, port=5000, debug=False)