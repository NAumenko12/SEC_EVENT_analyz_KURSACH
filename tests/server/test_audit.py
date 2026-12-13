import os
import sys

from api_client import ApiClient, check

api = ApiClient(int(sys.argv[1]))
password = "audit-only-long-password"


def journal():
    with open(os.environ["TEST_SERVER_LOG"], encoding="utf-8") as file:
        return [line.rstrip("\n") for line in file if line.startswith("ДЕЙСТВИЕ ")]


def new_lines(before):
    return journal()[len(before):]


def fields(line):
    return [part.strip() for part in line.split("|")]


before = journal()
status, body, _ = api.call("POST", "/auth/register", data={"username": "auditor", "email": "auditor@example.test", "password": password})
check(status == 201, "регистрация auditor")
token = body["token"]
lines = new_lines(before)
check(len(lines) == 1 and fields(lines[0])[2:] == ["auditor", "POST /api/auth/register", "201"],
      "регистрация записана с именем пользователя", lines)
check(fields(lines[0])[1] == "127.0.0.1", "без nginx пишется адрес соединения", lines)

before = journal()
api.call("POST", "/auth/login", data={"login": "auditor", "password": "wrong-password-123"}, headers={"X-Real-IP": "203.0.113.42"})
lines = new_lines(before)
check(len(lines) == 1 and fields(lines[0])[1:] == ["203.0.113.42", "-", "POST /api/auth/login", "401"],
      "неверный пароль: адрес из X-Real-IP, имени нет, код 401", lines)

before = journal()
status, _, _ = api.call("POST", "/auth/login", data={"login": "auditor", "password": password}, headers={"X-Real-IP": "198.51.100.7"})
lines = new_lines(before)
check(status == 200 and len(lines) == 1 and fields(lines[0])[1:] == ["198.51.100.7", "auditor", "POST /api/auth/login", "200"],
      "успешный вход записан с именем", lines)

before = journal()
api.call("GET", "/jobs", token)
api.call("GET", "/auth/me", token)
api.call("GET", "/source-types")
check(new_lines(before) == [], "обычные просмотры (история, профиль, справочник) не пишутся")

before = journal()
status, _, _ = api.call("GET", "/jobs/1", token)
api.call("GET", "/jobs", "f" * 64)
lines = new_lines(before)
check(status == 404 and len(lines) == 2, "ошибки чтения пишутся", lines)
check(fields(lines[0])[2:] == ["auditor", "GET /api/jobs/1", "404"], "попытка открыть несуществующее или чужое задание", lines)
check(fields(lines[1])[2:] == ["-", "GET /api/jobs", "401"], "запрос с неверной сессией", lines)

before = journal()
status, _, _ = api.upload(token, {"source_type": "auth_log"}, [("file", "audit.log", b"Dec  5 10:00:01 host sshd[1]: test\n")])
api.call("POST", "/auth/logout", token)
lines = new_lines(before)
check(status == 201 and [fields(line)[2:] for line in lines] == [["auditor", "POST /api/uploads", "201"], ["auditor", "POST /api/auth/logout", "204"]],
      "загрузка файла и выход записаны", lines)

check(fields(lines[0])[0].startswith("ДЕЙСТВИЕ 20") and fields(lines[0])[0].endswith(" UTC"), "у записи есть время UTC", lines[0])
with open(os.environ["TEST_SERVER_LOG"], encoding="utf-8") as file:
    text = file.read()
check(password not in text and "wrong-password-123" not in text, "пароли в журнал не попадают")
