import hashlib
import os
import re
import stat
import sys
from concurrent.futures import ThreadPoolExecutor

from api_client import ApiClient, app_sql_denied, check, sql

api = ApiClient(int(sys.argv[1]))
password = "test-only-long-password"
pcap = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
log = b"Dec  5 10:00:01 host sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2\n"


def register(name):
    status, body, _ = api.call("POST", "/auth/register", data={
        "username": name, "email": name + "@example.test", "password": password})
    return body["token"]


def job_row(username, number):
    return f"fk_user_id = (SELECT id FROM users WHERE username = '{username}') AND user_job_number = {number}"


def upload(token, source, filename, content):
    return api.upload(token, {"source_type": source}, [("file", filename, content)])


owner = register("owner")
other = register("other")

status, body, _ = upload(None, "auth_log", "auth.log", log)
check(status == 401, "загрузка без входа: 401", body)

status, created, _ = upload(owner, "auth_log", "auth.log", log)
check(status == 201 and created["status"] == "queued", "загрузка SSH-журнала: 201 и queued", created)
check(created["number"] == 1 and set(created) == {"number", "status"}, "в ответе только номер задания №1 и состояние", created)
log_id = created["number"]

status, again, _ = upload(owner, "auth_log", "auth.log", log)
check(status == 201 and again["number"] == 2, "файл с тем же именем: новое задание №2", again)
stored = sql(f"SELECT stored_filename FROM analysis_jobs WHERE ({job_row('owner', log_id)}) OR ({job_row('owner', again['number'])}) ORDER BY user_job_number").split("\n")
check(len(set(stored)) == 2 and all(re.fullmatch(r"[0-9a-f]{32}\.log", name) for name in stored),
      "на диске два разных случайных имени", stored)
directory = os.environ["TEST_UPLOAD_DIRECTORY"]
check(all(open(os.path.join(directory, name), "rb").read() == log for name in stored), "файлы сохранены без изменений")
modes = [stat.S_IMODE(os.stat(os.path.join(directory, name)).st_mode) for name in stored]
check(stat.S_IMODE(os.stat(directory).st_mode) == 0o700 and modes == [0o600, 0o600],
      "каталог загрузок 0700, файлы 0600: доступ только у владельца", [oct(stat.S_IMODE(os.stat(directory).st_mode))] + [oct(m) for m in modes])
digest = sql(f"SELECT sha256 FROM analysis_jobs WHERE {job_row('owner', log_id)}")
check(digest == hashlib.sha256(log).hexdigest(), "SHA-256 в базе совпадает")

status, body, _ = upload(owner, "nginx_access", "access.log", b'10.0.0.5 - - [05/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 5\n')
check(status == 201, "загрузка журнала Nginx", body)
status, body, _ = upload(owner, "suricata_eve", "eve.json", b'{"event_type":"alert"}\n')
check(status == 201, "загрузка журнала Suricata", body)
status, body, _ = upload(owner, "pcap", "Capture.PCAP", pcap)
check(status == 201, "загрузка PCAP (расширение в любом регистре)", body)
pcap_id = body["number"]
status, body, _ = upload(owner, "auth_log", "../../etc/evil.log", log)
evil_name = sql(f"SELECT original_filename FROM analysis_jobs WHERE {job_row('owner', body['number'])}")
check(status == 201 and evil_name == "evil.log", "путь в имени файла отброшен", evil_name)
files_before = len(os.listdir(directory))

bad_uploads = [
    (api.upload(owner, {}, [("file", "auth.log", log)]), "нет типа источника"),
    (upload(owner, "word", "auth.log", log), "неизвестный тип"),
    (upload(owner, "auth_log", "empty.log", b""), "пустой файл"),
    (upload(owner, "auth_log", "auth.exe", log), "неверное расширение журнала"),
    (upload(owner, "auth_log", "binary.log", b"abc\x00def"), "двоичные данные в журнале"),
    (upload(owner, "pcap", "wrong.txt", pcap), "PCAP с расширением .txt"),
    (upload(owner, "pcap", "wrong.pcap", b"not a capture"), "PCAP без заголовка"),
    (upload(owner, "pcap", "next.pcap", bytes.fromhex("0a0d0d0a") + bytes(28)), "файл PCAPNG"),
    (upload(owner, "suricata_eve", "eve.json", b"[1, 2]"), "Suricata не с объекта JSON"),
    (api.upload(owner, {"source_type": "auth_log"}, []), "нет файла"),
    (api.upload(owner, {"source_type": "auth_log"}, [("file", "a.log", log), ("file", "b.log", log)]), "два файла"),
    (upload(owner, "auth_log", "big.log", b"a" * (20 * 1024 * 1024 + 1)), "файл больше 20 МБ"),
]
for (status, body, _), name in bad_uploads:
    check(status == 400 and body["message"], f"отклонено: {name} — {body['message'] if body else ''}")
check(len(os.listdir(directory)) == files_before, "отклонённые файлы не сохранены на диск")

status, job, _ = api.call("GET", f"/jobs/{log_id}", owner)
check(status == 200 and job["number"] == log_id and job["status"] == "queued" and "id" not in job, "состояние задания №1: queued, без внутреннего id", job)
check(job["filename"] == "auth.log" and job["sha256"] == digest and job["progress"] == 0, "имя, SHA-256, прогресс 0")
check(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", job["createdAt"]) is not None, "время создания в формате ISO", job["createdAt"])
check(job["finishedAt"] is None and job["errorMessage"] is None and "capture" not in job, "у нового задания нет конца, ошибки и сводки")

for suffix in ("", "/findings", "/events"):
    status, body, _ = api.call("GET", f"/jobs/{log_id}{suffix}", other)
    check(status == 404 and body["message"] == "Задание не найдено", f"у other нет своего №{log_id}, чужое задание{suffix or ''}: 404")
status, body, _ = api.call("GET", "/jobs/999999", owner)
check(status == 404, "несуществующее задание: 404")
status, body, _ = api.call("GET", "/jobs/99999999999", owner)
check(status == 404, "слишком большой номер: 404, а не ошибка базы", body)

sql(f"""
UPDATE analysis_jobs SET fk_status_code = 'completed', progress_percent = 100, processed_records = 53, finished_at = now()
WHERE {job_row('owner', pcap_id)};
INSERT INTO events (fk_job_id, fk_event_type_code, occurred_at, source_ip, destination_ip, protocol,
                    capture_truncated, message, source_line_number)
SELECT (SELECT id FROM analysis_jobs WHERE {job_row('owner', pcap_id)}), 'network_packet', '2026-12-05 10:00:00+00'::timestamptz + n * interval '1 second',
       '10.0.0.5', '10.0.0.9', CASE WHEN n <= 50 THEN 'tcp' ELSE 'udp' END, n = 53, 'Пакет ' || n, n
FROM generate_series(1, 53) AS n;
WITH f AS (
    INSERT INTO findings (fk_rule_id, fk_job_id, source_ip, description)
    SELECT r.id, j.id, '10.0.0.5', 'Сканирование портов'
    FROM detection_rules r, analysis_jobs j WHERE r.code = 'PORT_SCAN' AND {job_row('owner', pcap_id)}
    RETURNING id, fk_job_id)
INSERT INTO finding_events (fk_finding_id, fk_event_id)
SELECT f.id, e.id FROM f JOIN events e ON e.fk_job_id = f.fk_job_id WHERE e.source_line_number <= 20;
""")

status, job, _ = api.call("GET", f"/jobs/{pcap_id}", owner)
check(job["status"] == "completed" and job["eventsCreated"] == 53 and job["findingsCreated"] == 1, "готовое задание: 53 события, 1 находка", job)
check(job["finishedAt"] is not None, "у готового задания есть время окончания")
capture = job["capture"]
check((capture["packets"], capture["tcp"], capture["udp"], capture["truncated"]) == (53, 50, 3, 1), "сводка PCAP: 53 / 50 TCP / 3 UDP / 1 обрезан", capture)
check(capture["complete"] is True and capture["firstPacket"] == "2026-12-05T10:00:01Z", "сводка: complete и время первого пакета", capture)

status, findings, _ = api.call("GET", f"/jobs/{pcap_id}/findings", owner)
check(status == 200 and len(findings) == 1, "находки: 1", findings)
finding = findings[0]
check(finding["relatedEvents"] == 20 and finding["severity"] == "high" and finding["title"], "находка: 20 событий, high, название правила", finding)
check(finding["number"] == 1 and "id" not in finding, "находка №1 по порядку в отчёте, без внутреннего id", finding)
check(finding["firstSeen"] == "2026-12-05T10:00:01Z" and finding["lastSeen"] == "2026-12-05T10:00:20Z", "период находки по событиям")

status, page, _ = api.call("GET", f"/jobs/{pcap_id}/events", owner)
check(status == 200 and len(page["items"]) == 50 and page["nextCursor"], "события: первая страница 50 и курсор")
check(page["items"][0]["recordNumber"] == 1 and page["items"][0]["message"] == "Пакет 1", "у события номер строки и текст")
check("id" not in page["items"][0] and page["nextCursor"] == "50", "у события нет внутреннего id, курсор — номер записи 50", page["nextCursor"])
status, rest, _ = api.call("GET", f"/jobs/{pcap_id}/events?after={page['nextCursor']}", owner)
check(len(rest["items"]) == 3 and rest["nextCursor"] is None, "вторая страница: 3 события, курсора нет")
check([e["recordNumber"] for e in rest["items"]] == [51, 52, 53], "страницы не пересекаются: дальше записи 51–53")
status, linked, _ = api.call("GET", f"/jobs/{pcap_id}/events?finding={finding['number']}", owner)
check(len(linked["items"]) == 20, "события находки №1: 20")
status, linked, _ = api.call("GET", f"/jobs/{pcap_id}/events?finding=2", owner)
check(status == 200 and linked["items"] == [], "находки №2 нет: событий нет")
status, body, _ = api.call("GET", f"/jobs/{pcap_id}/events?after=abc", owner)
check(status == 400, "after=abc: 400")

failed_id = again["number"]
sql(f"""UPDATE analysis_jobs SET fk_status_code = 'failed', error_message = 'Файл PCAP повреждён', finished_at = now()
WHERE {job_row('owner', failed_id)};""")
history = sql(f"SELECT string_agg(fk_status_code || ':' || coalesce(message, ''), ',' ORDER BY id) FROM job_status_history "
              f"WHERE fk_job_id = (SELECT id FROM analysis_jobs WHERE {job_row('owner', failed_id)})")
check(history == "queued:,failed:Файл PCAP повреждён", "журнал состояний ведёт триггер: queued, затем failed с причиной", history)
status, job, _ = api.call("GET", f"/jobs/{failed_id}", owner)
check(job["status"] == "failed" and job["errorMessage"] == "Файл PCAP повреждён", "текст ошибки задания", job)

for number in range(55):
    upload(owner, "auth_log", f"many{number}.log", log)
status, first, _ = api.call("GET", "/jobs", owner)
numbers = [item["number"] for item in first["items"]]
check(numbers == list(range(61, 11, -1)) and first["nextCursor"] == "12", "история: №61…№12, новые сверху, курсор — номер", numbers[:3])
check(set(first["items"][0]) == {"number", "filename", "sourceType", "status", "createdAt"}, "в истории нужные поля, без id")
status, second, _ = api.call("GET", f"/jobs?before={first['nextCursor']}", owner)
check(len(second["items"]) == 11 and second["nextCursor"] is None, "вторая страница истории: 11", len(second["items"]))
status, body, _ = api.call("GET", "/jobs", other)
check(status == 200 and body == {"items": [], "nextCursor": None}, "у другого пользователя история пустая")
for bad in ("-1", "abc", "1.5"):
    check(api.call("GET", "/jobs?before=" + bad, owner)[0] == 400, f"before={bad}: 400")


def parallel_upload(_):
    return upload(owner, "auth_log", "same.log", log)


with ThreadPoolExecutor(max_workers=16) as pool:
    answers = list(pool.map(parallel_upload, range(32)))
job_ids = [body["number"] for status, body, _ in answers if status == 201]
check(sorted(job_ids) == list(range(62, 94)), "32 одновременные загрузки same.log: номера №62…№93 без пропусков и повторов")
names = sql("SELECT count(DISTINCT stored_filename) FROM analysis_jobs WHERE original_filename = 'same.log'")
check(names == "32", "и 32 разных файла на диске", names)

for query, label in [("UPDATE detection_rules SET threshold_value = 1000", "менять пороги правил"),
                     ("DELETE FROM users", "удалять пользователей"),
                     ("UPDATE users SET password_hash = 'x'", "менять хеши паролей"),
                     ("DROP TABLE events", "удалять таблицы"),
                     ("CREATE TABLE stolen (id integer)", "создавать таблицы"),
                     ("INSERT INTO job_status_history (fk_job_id, fk_status_code) VALUES (1, 'completed')",
                      "подделывать журнал состояний заданий")]:
    check(app_sql_denied(query), "роль программы не может " + label)
