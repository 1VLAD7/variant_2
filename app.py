import argparse
import csv
from datetime import date, timedelta
from html import escape
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
import re
import secrets
from urllib.parse import parse_qs, quote, unquote, urlsplit

import inventory


ROLE_NAMES = {"admin": "Администратор", "employee": "Сотрудник"}
EQUIPMENT_ROUTE = re.compile(r"/equipment/([A-ZА-ЯЁ0-9-]{1,24})/(edit|retire)")


def attr(value):
    return escape(str(value), quote=True)


def csrf_field(token):
    return f'<input type="hidden" name="csrf" value="{attr(token)}">'


def display_date(value):
    return date.fromisoformat(value).strftime("%d.%m.%Y")


def options(rows, selected, title):
    return f'<option value="">{escape(title)}</option>' + "".join(
        f'<option value="{attr(value)}" {"selected" if str(value) == str(selected) else ""}>'
        f'{escape(label)}</option>'
        for value, label in rows
    )


def field(label, key, values, field_type="text", limit=None):
    length = f' maxlength="{limit}"' if limit else ""
    value = attr(values.get(key, ""))
    return (
        f'<label>{escape(label)}<input name="{key}" type="{field_type}" '
        f'value="{value}" required{length}></label>'
    )


def table(headings, rows):
    header = "".join(f"<th scope='col'>{escape(label)}</th>" for label in headings)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    if not body:
        body = f'<tr><td class="empty" colspan="{len(headings)}">Записи не найдены</td></tr>'
    return f'<div class="table-wrap"><table><thead><tr>{header}</tr></thead><tbody>{body}</tbody></table></div>'


def layout(title, body, session=None, message="", error=""):
    nav = ""
    if session:
        role, token = session
        nav = f'''
          <nav aria-label="Разделы"><a href="/">Оборудование</a><a href="/licenses">Лицензии</a>
          <a href="/report">Отчёт</a></nav>
          <div class="account"><span>{ROLE_NAMES[role]}</span>
          <form action="/logout" method="post">{csrf_field(token)}<button class="plain">Выйти</button></form></div>'''
    feedback = ""
    if message:
        feedback = f'<p class="feedback" role="status">{escape(message)}</p>'
    if error:
        feedback = f'<p class="feedback error" role="alert">{escape(error)}</p>'
    return f"""<!doctype html>
    <html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{escape(title)} · ИТ-инвентаризация</title><link rel="stylesheet" href="/styles.css"></head>
    <body><header><div class="top"><a class="brand" href="/">ИТ-инвентаризация</a>{nav}</div></header>
    <main><h1>{escape(title)}</h1>{feedback}{body}</main></body></html>"""


def login_page(error=""):
    body = '''
    <form class="editor login" method="post" action="/login">
      <label>Логин<input name="username" required maxlength="40" autocomplete="username"></label>
      <label>Пароль<input name="password" type="password" required maxlength="128"
                          autocomplete="current-password"></label>
      <button>Войти</button>
    </form>'''
    return layout("Вход в систему", body, error=error)


def equipment_list(db, session, query, type_id, message):
    admin = session[0] == "admin"
    types = options(((row["id"], row["name"]) for row in inventory.equipment_types(db)), type_id, "Все типы")
    add_button = '<a class="button" href="/equipment/new">Добавить оборудование</a>' if admin else ""
    body = f'''
    <form class="toolbar" action="/" method="get">
      <label>Поиск по номеру или названию<input name="q" value="{attr(query)}" maxlength="100"></label>
      <label>Тип<select name="type">{types}</select></label>
      <button>Найти</button><a class="text-link" href="/">Сбросить</a>{add_button}
    </form>'''
    headings = ["Инв. номер", "Название", "Тип", "Ответственный", "Гарантия до", "Статус"]
    if admin:
        headings.append("Действие")
    rows = []
    for row in inventory.find_equipment(db, query, type_id):
        state = "Списано" if row["retired"] else "В учёте"
        row_cells = [
            escape(row["inventory_no"]), escape(row["name"]), escape(row["type_name"]),
            escape(row["responsible"]), display_date(row["warranty_until"]), state,
        ]
        if admin:
            path = quote(row["inventory_no"], safe="")
            row_cells.append(f'<a href="/equipment/{path}/edit">Редактировать</a>')
        rows.append(row_cells)
    body += table(headings, rows)
    return layout("Оборудование", body, session, message=message)


def equipment_editor(db, session, values=None, old_number=None, retired=False, error=""):
    values = values or {}
    title = "Редактирование оборудования" if old_number else "Добавление оборудования"
    path = quote(old_number, safe="") if old_number else ""
    action = f"/equipment/{path}/edit" if old_number else "/equipment/new"
    types = options(
        ((row["id"], row["name"]) for row in inventory.equipment_types(db)),
        values.get("type_id", ""), "Выберите тип",
    )
    hidden = csrf_field(session[1])
    body = f'''
    <form class="editor" action="{action}" method="post">{hidden}
      {field("Название", "name", values, limit=100)}
      {field("Инвентарный номер", "inventory_no", values, limit=24)}
      <label>Тип<select name="type_id" required>{types}</select></label>
      {field("Ответственный", "responsible", values, limit=80)}
      {field("Гарантия до", "warranty_until", values, "date")}
      <div class="form-actions"><button>Сохранить</button><a href="/">К списку</a></div>
    </form>'''
    if old_number and not retired:
        body += (f'<form class="retire" action="/equipment/{path}/retire" method="post">'
                 f'{hidden}<button class="danger">Отметить списание</button></form>')
    if old_number and retired:
        body += '<p>Статус оборудования: списано.</p>'
    return layout(title, body, session, error=error)


def licenses_page(db, session, report=False, message=""):
    today = date.today()
    admin = session[0] == "admin"
    title = "Лицензии с истечением в течение 30 дней" if report else "Лицензии"
    if report:
        end = today + timedelta(days=30)
        body = (f'<div class="report-actions"><p>С {display_date(today.isoformat())} '
                f'по {display_date(end.isoformat())} включительно</p>')
        if admin:
            body += '<a class="button" href="/report.csv">Выгрузить CSV</a>'
        body += "</div>"
    else:
        body = '<p><a class="button" href="/licenses/new">Добавить лицензию</a></p>' if admin else ""
    rows = [
        (escape(row["name"]), escape(row["masked_key"]), display_date(row["expires_on"]),
         f'{escape(row["computer_no"])} · {escape(row["computer_name"])}')
        for row in inventory.list_licenses(db, today if report else None)
    ]
    body += table(["Лицензия", "Маска ключа", "Действует до", "Компьютер"], rows)
    return layout(title, body, session, message=message)


def license_editor(db, session, values=None, error=""):
    values = values or {}
    computers = options(
        ((row["inventory_no"], f'{row["inventory_no"]} · {row["name"]}')
         for row in inventory.available_computers(db)), values.get("computer_no", ""), "Выберите компьютер",
    )
    body = f'''
    <form class="editor" action="/licenses/new" method="post">{csrf_field(session[1])}
      {field("Название лицензии", "name", values, limit=100)}
      {field("Ключ лицензии", "key", {}, limit=64)}
      {field("Действует до", "expires_on", values, "date")}
      <label>Компьютер<select name="computer_no" required>{computers}</select></label>
      <div class="form-actions"><button>Сохранить</button><a href="/licenses">К списку</a></div>
    </form>'''
    return layout("Добавление лицензии", body, session, error=error)


def csv_cell(text):
    if text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


class InventoryServer(ThreadingHTTPServer):
    def __init__(self, address):
        self.sessions = {}
        super().__init__(address, InventoryHandler)


class InventoryHandler(BaseHTTPRequestHandler):
    def respond(self, status, content, content_type="text/html; charset=utf-8", headers=()):
        if isinstance(content, str):
            content = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(content)

    def redirect(self, location, cookie=None):
        headers = [("Location", location)]
        if cookie:
            headers.append(("Set-Cookie", cookie))
        self.respond(HTTPStatus.SEE_OTHER, "", headers=headers)

    def cookie_token(self):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            return cookie["inventory_session"].value if "inventory_session" in cookie else ""
        except CookieError:
            return ""

    def form(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 <= size <= 8192:
                raise ValueError()
            return self.parameters(self.rfile.read(size).decode("utf-8"))
        except ValueError:
            raise inventory.ValidationError("Некорректные данные формы.") from None

    @staticmethod
    def parameters(value):
        return {key: items[-1] for key, items in parse_qs(value, keep_blank_values=True).items()}

    def problem(self, status, session, message):
        title = "Доступ запрещён" if status == 403 else "Ошибка"
        self.respond(status, layout(title, '<p><a href="/">К оборудованию</a></p>', session, error=message))

    def do_GET(self):
        url = urlsplit(self.path)
        path = unquote(url.path)
        if path == "/styles.css":
            css = Path(__file__).with_name("styles.css").read_bytes()
            self.respond(200, css, "text/css; charset=utf-8")
            return
        if path == "/favicon.ico":
            self.respond(204, "")
            return
        session = self.server.sessions.get(self.cookie_token())
        if not session:
            if path == "/login":
                self.respond(200, login_page())
            else:
                self.redirect("/login")
            return
        if path == "/login":
            self.redirect("/")
            return
        values = self.parameters(url.query)
        message = {
            "saved": "Карточка сохранена.", "retired": "Оборудование списано.",
            "license": "Лицензия сохранена.",
        }.get(values.get("done"), "")
        match = EQUIPMENT_ROUTE.fullmatch(path)
        restricted = path in {"/equipment/new", "/licenses/new", "/report.csv"} or match
        if restricted and session[0] != "admin":
            self.problem(403, session, "Эта операция доступна только администратору.")
            return
        with inventory.connection() as db:
            if path == "/":
                page = equipment_list(db, session, values.get("q", "")[:100], values.get("type", ""), message)
            elif path == "/equipment/new":
                page = equipment_editor(db, session)
            elif match and match[2] == "edit" and (row := inventory.equipment_by_number(db, match[1])):
                page = equipment_editor(db, session, dict(row), match[1], row["retired"])
            elif path in {"/licenses", "/report"}:
                page = licenses_page(db, session, path == "/report", message)
            elif path == "/licenses/new":
                page = license_editor(db, session)
            elif path == "/report.csv":
                self.download_report(db)
                return
            else:
                self.problem(404, session, "Страница не найдена.")
                return
        self.respond(200, page)

    def download_report(self, db):
        stream = StringIO(newline="")
        writer = csv.writer(stream, delimiter=";")
        writer.writerow(["Лицензия", "Маска ключа", "Действует до", "Инвентарный номер", "Компьютер"])
        for row in inventory.list_licenses(db, date.today()):
            writer.writerow(
                csv_cell(row[key]) for key in ("name", "masked_key", "expires_on", "computer_no", "computer_name")
            )
        self.respond(
            200, stream.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8",
            headers=(("Content-Disposition", 'attachment; filename="expiring-licenses.csv"'),),
        )

    def do_POST(self):
        path = unquote(urlsplit(self.path).path)
        sid = self.cookie_token()
        session = self.server.sessions.get(sid)
        try:
            values = self.form()
        except inventory.ValidationError as error:
            self.problem(400, session, str(error))
            return
        if path == "/login":
            self.sign_in(values, sid)
            return
        if not session:
            self.redirect("/login")
            return
        if not secrets.compare_digest(values.get("csrf", "").encode("utf-8"), session[1].encode("ascii")):
            self.problem(403, session, "Сеанс формы недействителен. Откройте страницу заново.")
            return
        if path == "/logout":
            self.server.sessions.pop(sid, None)
            self.redirect("/login", "inventory_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")
            return
        if session[0] != "admin":
            self.problem(403, session, "Эта операция доступна только администратору.")
            return
        self.change_inventory(path, values, session)

    def sign_in(self, values, old_sid):
        username = values.get("username", "").strip()
        password = values.get("password", "")
        with inventory.connection() as db:
            role = inventory.authenticate(db, username, password) if len(password) <= 128 else None
        if not role:
            self.respond(401, login_page("Неверный логин или пароль."))
            return
        self.server.sessions.pop(old_sid, None)
        sid = secrets.token_urlsafe(32)
        self.server.sessions[sid] = (role, secrets.token_urlsafe(24))
        self.redirect("/", f"inventory_session={sid}; Path=/; HttpOnly; SameSite=Strict")

    def change_inventory(self, path, values, session):
        match = EQUIPMENT_ROUTE.fullmatch(path)
        number = match[1] if match else None
        row = None
        with inventory.connection() as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                if match:
                    row = inventory.equipment_by_number(db, number)
                    if row is None:
                        self.problem(404, session, "Карточка не найдена.")
                        return
                if path == "/licenses/new":
                    inventory.save_license(db, values)
                    destination = "/licenses?done=license"
                elif match and match[2] == "retire":
                    inventory.retire_equipment(db, number)
                    destination = "/?done=retired"
                elif path == "/equipment/new" or match:
                    inventory.save_equipment(db, values, number)
                    destination = "/?done=saved"
                else:
                    self.problem(404, session, "Операция не найдена.")
                    return
            except inventory.ValidationError as error:
                db.rollback()
                if path == "/licenses/new":
                    page = license_editor(db, session, values, str(error))
                else:
                    page = equipment_editor(db, session, values, number, bool(row and row["retired"]), str(error))
                self.respond(422, page)
                return
        self.redirect(destination)


def main():
    parser = argparse.ArgumentParser(description="Система инвентаризации ИТ-оборудования")
    parser.add_argument("--port", type=int, default=8000, help="порт локального сервера")
    args = parser.parse_args()
    inventory.initialize()
    with InventoryServer(("127.0.0.1", args.port)) as server:
        print(f"Откройте http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
