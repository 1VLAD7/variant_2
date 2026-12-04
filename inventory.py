from contextlib import contextmanager
from datetime import date, timedelta
import hashlib
import hmac
from pathlib import Path
import re
import secrets
import sqlite3


DATABASE = Path(__file__).resolve().parent / "data" / "inventory.sqlite3"
PASSWORD_ROUNDS = 260_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash BLOB NOT NULL,
    salt BLOB NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'employee'))
);
CREATE TABLE IF NOT EXISTS equipment_types (
    id INTEGER PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE,
    allows_licenses INTEGER NOT NULL CHECK (allows_licenses IN (0, 1))
);
CREATE TABLE IF NOT EXISTS equipment (
    inventory_no TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    type_id INTEGER NOT NULL REFERENCES equipment_types(id),
    responsible TEXT NOT NULL,
    warranty_until TEXT NOT NULL,
    retired INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1))
);
CREATE TABLE IF NOT EXISTS licenses (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    masked_key TEXT NOT NULL,
    expires_on TEXT NOT NULL,
    computer_no TEXT NOT NULL REFERENCES equipment(inventory_no) ON UPDATE CASCADE
);
"""

EQUIPMENT_DEMO = (
    ("PC-001", "Рабочая станция Lenovo M70", 1, "Анна Белова", 300, 0),
    ("PC-002", "Компьютер Dell OptiPlex 7010", 1, "Павел Власов", 440, 0),
    ("PC-003", "Компьютер HP ProDesk 400", 1, "Ирина Соколова", 160, 0),
    ("PR-001", "Принтер HP LaserJet M404", 2, "Олег Смирнов", 240, 0),
    ("PR-002", "Принтер Brother HL-L2350", 2, "Анна Белова", 530, 0),
    ("PR-003", "Принтер Canon LBP6030", 2, "Павел Власов", -40, 1),
)

LICENSES_DEMO = (
    ("Офисный пакет", "DEMO-OFFICE-A721", 8, "PC-001"),
    ("Антивирус", "DEMO-ANTIVIRUS-B384", 30, "PC-002"),
    ("Редактор PDF", "DEMO-PDF-C205", 31, "PC-003"),
    ("Архиватор", "DEMO-ARCHIVE-D607", -1, "PC-001"),
)


class ValidationError(ValueError):
    pass


@contextmanager
def connection(path=DATABASE):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.create_function("casefold", 1, str.casefold, deterministic=True)
    db.execute("PRAGMA foreign_keys = ON")
    try:
        with db:
            yield db
    finally:
        db.close()


def password_digest(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ROUNDS)


def mask_key(key):
    return "••••-" + key[-4:]


def initialize(path=DATABASE, today=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    today = today or date.today()
    with connection(path) as db:
        db.executescript(SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return
        for username, password, role in (
            ("admin", "Admin-2026!", "admin"),
            ("employee", "Employee-2026!", "employee"),
        ):
            salt = secrets.token_bytes(16)
            db.execute(
                "INSERT INTO users (username, password_hash, salt, role) VALUES (?, ?, ?, ?)",
                (username, password_digest(password, salt), salt, role),
            )
        db.executemany(
            "INSERT INTO equipment_types VALUES (?, ?, ?, ?)",
            ((1, "computer", "Компьютер", 1), (2, "printer", "Принтер", 0)),
        )
        db.executemany(
            "INSERT INTO equipment VALUES (?, ?, ?, ?, ?, ?)",
            (
                (number, name, type_id, responsible, (today + timedelta(days=days)).isoformat(), retired)
                for number, name, type_id, responsible, days, retired in EQUIPMENT_DEMO
            ),
        )
        db.executemany(
            "INSERT INTO licenses (name, masked_key, expires_on, computer_no) VALUES (?, ?, ?, ?)",
            (
                (name, mask_key(key), (today + timedelta(days=days)).isoformat(), number)
                for name, key, days, number in LICENSES_DEMO
            ),
        )


def authenticate(db, username, password):
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if user and hmac.compare_digest(user["password_hash"], password_digest(password, user["salt"])):
        return user["role"]
    return None


def equipment_types(db):
    return db.execute("SELECT id, name FROM equipment_types ORDER BY id").fetchall()


def find_equipment(db, query="", type_id=""):
    needle = query.strip().casefold()
    return db.execute(
        """
        SELECT e.*, t.name AS type_name
        FROM equipment AS e JOIN equipment_types AS t ON t.id = e.type_id
        WHERE (? = '' OR e.type_id = ?)
          AND (instr(casefold(e.inventory_no), ?) > 0 OR instr(casefold(e.name), ?) > 0)
        ORDER BY e.inventory_no
        """,
        (type_id, type_id, needle, needle),
    ).fetchall()


def equipment_by_number(db, inventory_no):
    return db.execute("SELECT * FROM equipment WHERE inventory_no = ?", (inventory_no,)).fetchone()


def required_text(value, label, limit):
    value = value.strip()
    if not value or len(value) > limit:
        raise ValidationError(f"Поле «{label}» должно содержать от 1 до {limit} символов.")
    return value


def iso_date(value, label):
    try:
        result = date.fromisoformat(value)
        if result.isoformat() == value:
            return value
    except ValueError:
        pass
    raise ValidationError(f"Укажите корректную дату в поле «{label}».")


def save_equipment(db, form, old_number=None):
    number = form.get("inventory_no", "").strip().upper()
    if not re.fullmatch(r"[A-ZА-ЯЁ0-9][A-ZА-ЯЁ0-9-]{0,23}", number):
        raise ValidationError("Инвентарный номер: до 24 букв, цифр или дефисов, первый символ — буква или цифра.")
    name = required_text(form.get("name", ""), "Название", 100)
    responsible = required_text(form.get("responsible", ""), "Ответственный", 80)
    warranty = iso_date(form.get("warranty_until", ""), "Гарантия до")
    type_row = db.execute(
        "SELECT id, allows_licenses FROM equipment_types WHERE id = ?", (form.get("type_id", ""),)
    ).fetchone()
    if not type_row:
        raise ValidationError("Выберите тип оборудования.")
    if old_number and not type_row["allows_licenses"] and db.execute(
        "SELECT 1 FROM licenses WHERE computer_no = ? LIMIT 1", (old_number,)
    ).fetchone():
        raise ValidationError("У компьютера есть лицензии. Сменить его тип нельзя.")
    data = (number, name, type_row["id"], responsible, warranty)
    try:
        if old_number is None:
            db.execute(
                "INSERT INTO equipment (inventory_no, name, type_id, responsible, warranty_until) VALUES (?, ?, ?, ?, ?)",
                data,
            )
        else:
            db.execute(
                """
                UPDATE equipment
                SET inventory_no = ?, name = ?, type_id = ?, responsible = ?, warranty_until = ?
                WHERE inventory_no = ?
                """,
                (*data, old_number),
            )
    except sqlite3.IntegrityError as error:
        if error.sqlite_errorcode != sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY:
            raise
        raise ValidationError("Этот инвентарный номер уже используется.") from error


def retire_equipment(db, number):
    db.execute("UPDATE equipment SET retired = 1 WHERE inventory_no = ?", (number,))


def available_computers(db):
    return db.execute(
        """
        SELECT e.inventory_no, e.name FROM equipment AS e
        JOIN equipment_types AS t ON t.id = e.type_id
        WHERE t.allows_licenses = 1 AND e.retired = 0 ORDER BY e.inventory_no
        """
    ).fetchall()


def save_license(db, form):
    name = required_text(form.get("name", ""), "Название лицензии", 100)
    key = form.get("key", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9-]{5,64}", key) or not re.search(r"[A-Za-z0-9]", key):
        raise ValidationError("Введите ключ из 5–64 латинских букв, цифр или дефисов.")
    expires_on = iso_date(form.get("expires_on", ""), "Действует до")
    number = form.get("computer_no", "")
    if not any(row["inventory_no"] == number for row in available_computers(db)):
        raise ValidationError("Выберите компьютер в учёте.")
    db.execute(
        "INSERT INTO licenses (name, masked_key, expires_on, computer_no) VALUES (?, ?, ?, ?)",
        (name, mask_key(key), expires_on, number),
    )


def list_licenses(db, today=None):
    sql = """
        SELECT l.*, e.name AS computer_name FROM licenses AS l
        JOIN equipment AS e ON e.inventory_no = l.computer_no
    """
    params = ()
    if today is not None:
        sql += " WHERE l.expires_on BETWEEN ? AND ?"
        params = (today.isoformat(), (today + timedelta(days=30)).isoformat())
    return db.execute(sql + " ORDER BY l.expires_on, l.id", params).fetchall()
