import sys
from concurrent.futures import ThreadPoolExecutor

from api_client import ApiClient, check

api = ApiClient(int(sys.argv[1]))
password = "test-only-long-password"

status, body, headers = api.call("GET", "/health")
check(status == 200 and body["status"] == "ok", "GET /health отвечает ok")
check(headers["Cache-Control"] == "no-store", "ответы API не кэшируются браузером")

status, body, _ = api.call("GET", "/source-types")
codes = [item["code"] for item in body]
check(status == 200 and codes == ["auth_log", "nginx_access", "pcap", "suricata_eve"], "4 типа источников", codes)
check(all(item["name"] and item["description"] for item in body), "у типов есть название и описание")

status, body, _ = api.call("POST", "/auth/register", data={"username": "Alice", "email": "Alice@Example.test", "password": password})
check(status == 201 and len(body["token"]) == 64, "регистрация: 201 и токен из 64 символов", body)
check(body["user"]["username"] == "alice" and body["user"]["email"] == "alice@example.test", "имя и почта приведены к нижнему регистру")
check(body["user"]["role"] == "user" and set(body["user"]) == {"username", "email", "role"}, "роль user, внутреннего id в ответе нет", body["user"])
first_token = body["token"]

status, body, _ = api.call("POST", "/auth/register", data={"username": "alice", "email": "other@example.test", "password": password})
check(status == 409 and body["message"], "повторное имя: 409", body)

bad_inputs = [
    ({"username": "al", "email": "a@b.test", "password": password}, "короткое имя"),
    ({"username": "al ice", "email": "a@b.test", "password": password}, "пробел в имени"),
    ({"username": "bob", "email": "bob-at-mail", "password": password}, "почта без @"),
    ({"username": "bob", "email": "bob@mail.test", "password": "short"}, "короткий пароль"),
    ({"username": "bob", "email": "bob@mail.test"}, "нет поля password"),
]
for data, name in bad_inputs:
    status, body, _ = api.call("POST", "/auth/register", data=data)
    check(status == 400 and body["message"], f"регистрация отклонена: {name}", body)

status, body, _ = api.call("POST", "/auth/register", data=b"{not json", headers={"Content-Type": "application/json"})
check(status == 400 and body["message"] == "Ожидался корректный JSON", "сломанный JSON: 400", body)

status, body, _ = api.call("POST", "/auth/login", data={"login": "ALICE@example.test", "password": password})
check(status == 200 and body["user"]["username"] == "alice", "вход по почте в любом регистре", body)
token = body["token"]
check(token != first_token, "каждый вход выдаёт новый токен")

status, body, _ = api.call("POST", "/auth/login", data={"login": "alice", "password": password + "x"})
check(status == 401 and body["message"] == "Неверное имя пользователя или пароль", "неверный пароль: 401", body)
status, body, _ = api.call("POST", "/auth/login", data={"login": "nobody", "password": password})
check(status == 401 and body["message"] == "Неверное имя пользователя или пароль", "неизвестный логин: тот же ответ 401", body)

status, body, _ = api.call("GET", "/auth/me", token)
check(status == 200 and body["user"]["username"] == "alice", "GET /auth/me с токеном", body)
status, body, _ = api.call("GET", "/auth/me")
check(status == 401 and body["message"] == "Требуется авторизация", "без токена: 401", body)
status, body, _ = api.call("GET", "/auth/me", "0" * 64)
check(status == 401, "чужой токен: 401", body)
status, body, _ = api.call("GET", "/auth/me", "' OR '1'='1")
check(status == 401, "токен с инъекцией: 401", body)

status, body, _ = api.call("POST", "/auth/logout", token)
check(status == 204 and body is None, "выход: 204 без тела")
status, body, _ = api.call("GET", "/auth/me", token)
check(status == 401, "после выхода токен не действует")
status, body, _ = api.call("GET", "/auth/me", first_token)
check(status == 200, "другая сессия того же пользователя жива")

cors_answers = [api.call(method, path, headers={"Origin": origin})
                for method, path in [("GET", "/health"), ("GET", "/auth/me"), ("OPTIONS", "/auth/login")]
                for origin in ["http://evil.test", "http://127.0.0.1:5173"]]
check(all(headers["Access-Control-Allow-Origin"] is None for _, _, headers in cors_answers),
      "CORS не выдаётся ни одному сайту: API доступен только со своего адреса")

status, body, _ = api.call("GET", "/no-such-path")
check(status == 404 and body["message"] == "Адрес не найден", "неизвестный адрес: 404 в JSON", body)


def me(_):
    return api.call("GET", "/auth/me", first_token)[0]


with ThreadPoolExecutor(max_workers=20) as pool:
    answers = list(pool.map(me, range(200)))
check(answers.count(200) == 200, "200 одновременных запросов от 20 клиентов, все 200 OK")


def login(_):
    return api.call("POST", "/auth/login", data={"login": "alice", "password": password})[0]


with ThreadPoolExecutor(max_workers=10) as pool:
    answers = list(pool.map(login, range(20)))
check(answers.count(200) == 20, "20 входов одновременно (пароль считается в 8 потоках)")
