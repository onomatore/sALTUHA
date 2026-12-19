"""
CyberDev — учебный HR-портал (доведение идеи из prilojenit.html до ума).

Приложение обрабатывает ВЫМЫШЛЕННЫЕ конфиденциальные данные сотрудников
и намеренно содержит три актуальные угрозы ИБ:

  1. Stored XSS          — отзыв публикуется без санитизации (POST /feedback)
  2. IDOR                — профиль по ID без проверки прав (GET /profile/<id>)
  3. Directory Traversal — скачивание документа по пути (GET /download?file=)

Переменная окружения SECURE=1 включает защищённый режим (исправления
показаны в README.md). По умолчанию — уязвимый режим.

Запуск:  python app.py   →  http://127.0.0.1:5000
"""

import json
import os
from pathlib import Path

from flask import (Flask, abort, redirect, render_template, request,
                   send_file, url_for)

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DOCS_DIR = DATA_DIR / "documents"
FEEDBACK_FILE = DATA_DIR / "feedback.json"
EMPLOYEES_FILE = DATA_DIR / "employees.json"

SECURE = os.environ.get("SECURE", "0") == "1"

app = Flask(__name__)
app.secret_key = "demo-secret-key-change-me"

# Демонстрационный «вошедший» пользователь: обычный сотрудник CD-001.
CURRENT_USER = {"id": "1", "role": "employee"}


# ----------------------------------------------------------------------
# Хранилище (вымышленные данные)
# ----------------------------------------------------------------------

def load_employees() -> dict:
    with open(EMPLOYEES_FILE, encoding="utf-8") as f:
        return json.load(f)


def load_feedback() -> list:
    if not FEEDBACK_FILE.exists():
        return []
    with open(FEEDBACK_FILE, encoding="utf-8") as f:
        return json.load(f)


def save_feedback(items: list) -> None:
    with open(FEEDBACK_FILE, "w", encoding="utf-8") as f:
        json.dump(items, f, ensure_ascii=False, indent=2)


# ----------------------------------------------------------------------
# Угроза №1: Stored XSS — отзывы
# ----------------------------------------------------------------------

@app.route("/feedback", methods=["GET", "POST"])
def feedback():
    if request.method == "POST":
        author = request.form.get("author", "Аноним")
        text = request.form.get("text", "")
        items = load_feedback()
        items.append({"author": author, "text": text})
        save_feedback(items)
        return redirect(url_for("feedback_list"))
    return render_template("feedback.html", secure=SECURE)


@app.route("/feedback/list")
def feedback_list():
    return render_template("feedback_list.html",
                           items=load_feedback(),
                           secure=SECURE)


# ----------------------------------------------------------------------
# Угроза №2: IDOR — профили сотрудников
# ----------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html", secure=SECURE,
                           employees=load_employees())


@app.route("/profile/<emp_id>")
def profile(emp_id):
    employees = load_employees()
    emp = employees.get(emp_id)
    if emp is None:
        abort(404)

    if SECURE:
        # Исправление: сверяем ID запрашиваемого профиля с вошедшим
        # пользователем (или требуем роль admin).
        if emp_id != CURRENT_USER["id"] and CURRENT_USER["role"] != "admin":
            abort(403)
    # В уязвимом режиме проверка отсутствует — любой ID открывает
    # конфиденциальные данные любого сотрудника.
    return render_template("profile.html", emp=emp, emp_id=emp_id,
                           secure=SECURE)


# ----------------------------------------------------------------------
# Угроза №3: Directory Traversal — скачивание документов
# ----------------------------------------------------------------------

@app.route("/documents")
def documents():
    files = sorted(p.name for p in DOCS_DIR.iterdir() if p.is_file())
    return render_template("documents.html", files=files, secure=SECURE)


@app.route("/download")
def download():
    name = request.args.get("file", "")
    if not name:
        abort(400)

    if SECURE:
        # Исправление: нормализуем путь и проверяем, что результат
        # остаётся внутри разрешённого каталога.
        target = (DOCS_DIR / name).resolve()
        if not target.is_relative_to(DOCS_DIR.resolve()):
            abort(403)
    else:
        # Уязвимо: путь склеивается с вводом пользователя без проверок,
        # поэтому "../secret/admin_credentials.txt" читается наружу.
        target = DOCS_DIR / name

    if not target.is_file():
        abort(404)
    return send_file(str(target), as_attachment=True,
                     download_name=target.name)


# ----------------------------------------------------------------------

if __name__ == "__main__":
    app.run(debug=False, port=5000)