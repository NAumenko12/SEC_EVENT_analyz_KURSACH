import os
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from api_client import ApiClient, check, sql

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/integration"))
from test_analysis import pcap_file, pcap_scan_file

api = ApiClient(int(sys.argv[1]))
status, body, _ = api.call("POST", "/auth/register", data={
    "username": "analyst", "email": "analyst@example.test", "password": "test-only-long-password"})
token = body["token"]


def upload(source, filename, content):
    status, body, _ = api.upload(token, {"source_type": source}, [("file", filename, content)])
    assert status == 201, body
    return body["number"]


def internal_id(number):
    return sql(f"SELECT id FROM analysis_jobs WHERE user_job_number = {number} "
               "AND fk_user_id = (SELECT id FROM users WHERE username = 'analyst')")


def wait(job_id, seconds=20):
    deadline = time.time() + seconds
    while time.time() < deadline:
        job = api.call("GET", f"/jobs/{job_id}", token)[1]
        if job["status"] in ("completed", "failed"):
            return job
        time.sleep(0.2)
    raise SystemExit(f"ОШИБКА: задание {job_id} не завершилось: {job}")


demo_id = upload("auth_log", "demo-auth.log", (ROOT / "examples/demo-auth.log").read_bytes())
job = wait(demo_id)
check(job["status"] == "completed", "demo-auth.log обработан", job)
check(job["eventsCreated"] == 10 and job["findingsCreated"] == 1, "10 событий и 1 находка", job)
check(job["processedRecords"] == 10 and job["progress"] == 100 and job["finishedAt"], "прочитано 10 записей, прогресс 100, есть время окончания")
history = sql(f"SELECT string_agg(fk_status_code, ',' ORDER BY id) FROM job_status_history WHERE fk_job_id = {internal_id(demo_id)}")
check(history == "queued,processing,completed", "история состояний: " + history)

findings = api.call("GET", f"/jobs/{demo_id}/findings", token)[1]
finding = findings[0]
check(finding["title"] == "Перебор пароля" and finding["severity"] == "high", "находка «Перебор пароля», высокая")
check(finding["relatedEvents"] == 10 and finding["sourceIp"] == "203.0.113.42", "10 связанных событий с адреса 203.0.113.42")
check(finding["firstSeen"].endswith("-11-21T12:00:00Z") and finding["lastSeen"].endswith("-11-21T12:00:45Z"), "период находки 12:00:00–12:00:45")
check(finding["recommendation"], "есть рекомендация «Что делать»")
events = api.call("GET", f"/jobs/{demo_id}/events?finding={finding['number']}", token)[1]["items"]
check(len(events) == 10 and events[0]["type"] == "invalid_user_login" and events[0]["recordNumber"] == 1, "связанные события открываются")

fixture_id = upload("auth_log", "auth.log", (ROOT / "tests/fixtures/auth.log").read_bytes())
job = wait(fixture_id)
check(job["status"] == "completed" and job["processedRecords"] == 5 and job["eventsCreated"] == 4, "auth.log: 5 записей, 4 события")
check(job["findingsCreated"] == 0, "без подбора пароля находок нет")
types = [item["type"] for item in api.call("GET", f"/jobs/{fixture_id}/events", token)[1]["items"]]
check(types == ["failed_ssh_login", "invalid_user_login", "successful_ssh_login", "sudo_command"], "типы событий: " + ",".join(types))

empty_id = upload("auth_log", "noise.log", b"just text\nanother line\n")
job = wait(empty_id)
check(job["status"] == "completed" and job["processedRecords"] == 2 and job["eventsCreated"] == 0, "журнал без событий: завершён, 0 событий")

suricata_id = upload("suricata_eve", "eve.jsonl", (ROOT / "examples/demo-eve.jsonl").read_bytes())
job = wait(suricata_id)
check(job["status"] == "completed" and job["processedRecords"] == 5 and job["eventsCreated"] == 5, "demo-eve.jsonl: 5 записей, 5 событий", job)
findings = {item["title"]: item for item in api.call("GET", f"/jobs/{suricata_id}/findings", token)[1]}
check(sorted(findings) == ["Критическое срабатывание", "Серия срабатываний"], "2 находки Suricata: " + ", ".join(sorted(findings)))
critical = findings["Критическое срабатывание"]
series = findings["Серия срабатываний"]
check(critical["severity"] == "critical" and critical["relatedEvents"] == 1, "критическое: 1 связанное событие")
check(series["severity"] == "high" and series["relatedEvents"] == 5 and series["sourceIp"] == "192.0.2.10", "серия: 5 событий с 192.0.2.10")
alerts = api.call("GET", f"/jobs/{suricata_id}/events?finding={critical['number']}", token)[1]["items"]
check(alerts[0]["message"] == "Учебное критическое срабатывание" and alerts[0]["severity"] == "critical", "событие — сигнатура с уровнем «критический»")
check(alerts[0]["occurredAt"] == "2026-11-28T12:00:00Z", "время срабатывания в UTC: " + alerts[0]["occurredAt"])

mixed = b'{"timestamp":"2026-12-01T10:00:00Z","event_type":"flow"}\n{"timestamp":"2026-12-01T10:00:00Z","event_type":"alert","alert":{"severity":2,"signature":"A\\u0000B"}}\n'
mixed_id = upload("suricata_eve", "mixed.jsonl", mixed)
job = wait(mixed_id)
check(job["status"] == "completed" and job["processedRecords"] == 2 and job["eventsCreated"] == 1, "flow прочитан без события, alert с нулевым символом сохранён", job)

log = (ROOT / "examples/demo-auth.log").read_bytes()
with ThreadPoolExecutor(max_workers=10) as pool:
    ids = list(pool.map(lambda n: upload("auth_log", f"many{n}.log", log), range(20)))
jobs = [wait(job_id) for job_id in ids]
check(all(job["status"] == "completed" and job["findingsCreated"] == 1 for job in jobs), "20 заданий подряд: все завершены, у каждого 1 находка")
check(sorted(ids) == list(range(6, 26)), "20 одновременных загрузок получили номера №6…№25", ids)
internal = ",".join(internal_id(number) for number in ids)
taken = sql("SELECT count(*) FROM job_status_history WHERE fk_status_code = 'processing' AND fk_job_id IN (" + internal + ")")
check(taken == "20", "каждое задание взято в обработку ровно один раз")
check(sql(f"SELECT count(*) FROM events e JOIN analysis_jobs j ON j.id = e.fk_job_id WHERE j.id IN ({internal})") == "200", "в базе ровно 200 событий, без дублей")

sql(f"UPDATE analysis_jobs SET fk_status_code = 'processing' WHERE id = {internal_id(empty_id)}")
second = subprocess.Popen([os.environ["WORKER_BINARY"]], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
time.sleep(1.5)
job = api.call("GET", f"/jobs/{empty_id}", token)[1]
check(job["status"] == "failed" and "Загрузите файл повторно" in job["errorMessage"], "прерванное задание при старте worker → «Ошибка»", job)
second.send_signal(signal.SIGTERM)
try:
    output = second.communicate(timeout=5)[0]
except subprocess.TimeoutExpired:
    second.kill()
    raise SystemExit("ОШИБКА: worker не остановился за 5 с")
check(second.returncode == 0 and "Worker остановлен" in output, "worker останавливается по SIGTERM и завершает потоки")

nginx_demo = upload("nginx_access", "demo-nginx.log", (ROOT / "examples/demo-nginx.log").read_bytes())
job = wait(nginx_demo)
check(job["status"] == "completed" and job["processedRecords"] == 36 and job["eventsCreated"] == 35, "demo-nginx.log: 36 записей, 35 событий", job)
findings = api.call("GET", f"/jobs/{nginx_demo}/findings", token)[1]
titles = sorted(item["title"] for item in findings)
check(titles == ["Веб-сканирование", "Много ошибок HTTP", "Обращение к служебным путям"], "3 находки Nginx: " + ", ".join(titles))
check(all(item["severity"] == "medium" and item["sourceIp"] == "198.51.100.7" for item in findings), "все средние, источник 198.51.100.7")
probe = next(item for item in findings if item["title"] == "Обращение к служебным путям")
paths = [item["message"] for item in api.call("GET", f"/jobs/{nginx_demo}/events?finding={probe['number']}", token)[1]["items"]]
check(paths == ["GET /.env → 404", "GET /.git/config → 404", "GET /wp-admin/ → 404", "GET /phpmyadmin/ → 404", "GET /backup.zip → 404"], "связанные события — 5 служебных путей")
check(probe["firstSeen"].endswith("-11-21T12:00:12Z"), "время в отчёте в UTC: " + probe["firstSeen"])

capture = pcap_file()
capture_id = upload("pcap", "capture.pcap", capture)
job = wait(capture_id)
check(job["status"] == "completed" and job["processedRecords"] == 53 and job["eventsCreated"] == 53, "capture.pcap: 53 пакета, 53 события", job)
check(job["capture"]["packets"] == 53 and job["capture"]["tcp"] == 53 and job["capture"]["truncated"] == 0, "сводка захвата: 53 TCP", job)
check(job["capture"]["firstPacket"] == "2023-11-14T22:13:20Z" and job["capture"]["lastPacket"] == "2023-11-14T22:13:33Z", "время первого и последнего пакета", job)
findings = api.call("GET", f"/jobs/{capture_id}/findings", token)[1]
by_title = {item["title"]: item for item in findings}
check(sorted(by_title) == ["Возможный SYN-флуд", "Сканирование портов"], "2 находки: " + ", ".join(sorted(by_title)))
scan = by_title["Сканирование портов"]
flood = by_title["Возможный SYN-флуд"]
check(scan["relatedEvents"] == 20 and flood["relatedEvents"] == 33, "связано 20 и 33 пакета", findings)
check(scan["severity"] == "high" and scan["sourceIp"] == "192.0.2.10", "сканирование: высокая, источник 192.0.2.10")
messages = [item["message"] for item in api.call("GET", f"/jobs/{capture_id}/events?finding={scan['number']}", token)[1]["items"]]
check(messages == [f"TCP 192.0.2.10:53000 → 198.51.100.20:{port} [SYN]" for port in range(1000, 1020)], "связанные пакеты — порты 1000–1019")

scan_id = upload("pcap", "demo-scans.pcap", pcap_scan_file())
job = wait(scan_id)
summary = job["capture"]
check(job["status"] == "completed" and job["findingsCreated"] == 3, "demo-scans.pcap: 3 находки", job)
check((summary["packets"], summary["tcp"], summary["udp"], summary["truncated"]) == (37, 16, 6, 1), "сводка 37/16/6/1", summary)
titles = sorted(item["title"] for item in api.call("GET", f"/jobs/{scan_id}/findings", token)[1])
check(titles == ["UDP-сканирование", "Горизонтальное сканирование", "Поиск узлов по ICMP"], "находки: " + ", ".join(titles))

broken_id = upload("pcap", "broken.pcap", capture[:-1])
job = wait(broken_id)
check(job["status"] == "failed" and "PCAP" in job["errorMessage"], "оборванный PCAP → «Ошибка»: " + str(job["errorMessage"]))
check(job["eventsCreated"] == 0 and job["findingsCreated"] == 0, "у оборванного PCAP нет частичных результатов")
