import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[2]


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def pcap_file():
    result = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for index in range(53):
        ethernet = bytes(12) + bytes.fromhex("0800")
        ip_header = bytes.fromhex("450000280000000040060000c000020ac6336414")
        port = 1000 + index if index < 20 else 1000
        tcp_header = struct.pack(">HHIIBBHHH", 53000, port, 0, 0, 0x50, 2, 8192, 0, 0)
        packet = ethernet + ip_header + tcp_header
        result.extend(struct.pack("<IIII", 1700000000 + index // 4, 0, len(packet), len(packet)))
        result.extend(packet)
    return bytes(result)


def pcap_scan_file():
    data = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    source = bytes([192, 0, 2, 10])
    target = bytes([198, 51, 100, 20])

    def ipv4(sender, receiver, protocol, payload):
        return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, protocol, 0, sender, receiver) + payload

    def add_packet(ip_packet, truncated=False):
        packet = bytes(12) + bytes.fromhex("0800") + ip_packet
        data.extend(struct.pack("<IIII", 1700000000, 0, len(packet), len(packet) + int(truncated)))
        data.extend(packet)

    tcp = struct.pack(">HHIIBBHHH", 53000, 22, 0, 0, 0x50, 2, 8192, 0, 0)
    for index in range(15):
        add_packet(ipv4(source, bytes([198, 51, 100, 20 + index]), 6, tcp))
    add_packet(ipv4(source, target, 6, tcp))

    for index in range(10):
        add_packet(ipv4(source, bytes([203, 0, 113, 20 + index]), 1, bytes.fromhex("0800000000010001")))

    for index in range(5):
        udp = struct.pack(">HHHH", 53001, 1200 + index, 8, 0)
        request = ipv4(source, target, 17, udp)
        add_packet(request)
        add_packet(ipv4(target, source, 1, bytes.fromhex("0303000000000000") + request))

    add_packet(ipv4(source, target, 17, struct.pack(">HHHH", 53001, 1300, 8, 0)), truncated=True)
    return bytes(data)


class AnalysisTest:
    def __init__(self, port):
        self.url = f"http://127.0.0.1:{port}/api"

    def request(self, path, token=None, data=None, content_type="application/json"):
        headers = {"Content-Type": content_type}
        if token:
            headers["Authorization"] = "Bearer " + token
        request = Request(self.url + path, data=data, headers=headers)
        try:
            with urlopen(request, timeout=5) as response:
                body = response.read()
                return response.status, json.loads(body) if body else None
        except HTTPError as error:
            with error:
                return error.code, json.loads(error.read())

    def register(self, username):
        status, body = self.request("/auth/register", data=json.dumps({
            "username": username, "email": username + "@example.test",
            "password": "test-only-long-password",
        }).encode())
        assert status == 201, body
        return body["token"]

    def upload(self, token, source, filename, data, expected=201):
        boundary = "sea-integration-boundary"
        body = (
            f'--{boundary}\r\nContent-Disposition: form-data; name="source_type"\r\n\r\n{source}\r\n'
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            'Content-Type: application/octet-stream\r\n\r\n'
        ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
        status, payload = self.request("/uploads", token, body, "multipart/form-data; boundary=" + boundary)
        assert status == expected, payload
        return payload.get("number")

    def wait_job(self, token, job_id):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            status, job = self.request(f"/jobs/{job_id}", token)
            assert status == 200, job
            if job["status"] in ("completed", "failed"):
                return job
            time.sleep(0.15)
        raise AssertionError("Worker не завершил задание")

    def run(self):
        for _ in range(40):
            try:
                assert self.request("/health")[0] == 200
                break
            except URLError:
                time.sleep(0.2)
        owner = self.register("owner_test")
        other = self.register("other_test")
        assert self.request("/jobs")[0] == 401
        assert self.request("/jobs?before=-1", owner)[0] == 400

        log = (ROOT / "examples/demo-auth.log").read_bytes()
        log_id = self.upload(owner, "auth_log", "demo.log", log)
        log_job = self.wait_job(owner, log_id)
        assert log_job["status"] == "completed" and log_job["eventsCreated"] == 10, log_job
        assert log_job["findingsCreated"] == 1, log_job

        capture = pcap_file()
        capture_id = self.upload(owner, "pcap", "capture.pcap", capture)
        capture_job = self.wait_job(owner, capture_id)
        assert capture_job["status"] == "completed" and capture_job["eventsCreated"] == 53, capture_job
        assert capture_job["capture"]["packets"] == 53 and capture_job["capture"]["tcp"] == 53, capture_job
        status, findings = self.request(f"/jobs/{capture_id}/findings", owner)
        assert status == 200 and len(findings) == 2, findings
        scan = next(finding for finding in findings if finding["title"] == "Сканирование портов")
        flood = next(finding for finding in findings if finding["title"] == "Возможный SYN-флуд")
        assert scan["relatedEvents"] == 20 and flood["relatedEvents"] == 33, findings
        status, events = self.request(f"/jobs/{capture_id}/events", owner)
        assert status == 200 and len(events["items"]) == 50 and events["nextCursor"], events
        status, rest = self.request(f'/jobs/{capture_id}/events?after={events["nextCursor"]}', owner)
        assert status == 200 and len(rest["items"]) == 3 and not rest["nextCursor"], rest
        assert [item["recordNumber"] for item in rest["items"]] == [51, 52, 53], rest
        status, linked = self.request(f'/jobs/{capture_id}/events?finding={scan["number"]}', owner)
        assert status == 200 and len(linked["items"]) == 20, linked

        scan_id = self.upload(owner, "pcap", "demo-scans.pcap", pcap_scan_file())
        scans = self.wait_job(owner, scan_id)
        assert scans["status"] == "completed" and scans["findingsCreated"] == 3, scans
        summary = scans["capture"]
        assert (summary["packets"], summary["tcp"], summary["udp"], summary["truncated"]) == (37, 16, 6, 1), summary

        eve = (ROOT / "examples/demo-eve.jsonl").read_bytes()
        suricata_id = self.upload(owner, "suricata_eve", "eve.jsonl", eve)
        suricata = self.wait_job(owner, suricata_id)
        assert suricata["status"] == "completed" and suricata["findingsCreated"] == 2, suricata

        self.upload(owner, "pcap", "wrong.pcap", b"not a capture", 400)
        self.upload(owner, "pcap", "wrong.txt", capture, 400)
        broken_id = self.upload(owner, "pcap", "broken.pcap", capture[:-1])
        broken_job = self.wait_job(owner, broken_id)
        assert broken_job["status"] == "failed" and "PCAP" in broken_job["errorMessage"], broken_job
        status, history = self.request("/jobs", owner)
        assert [log_id, capture_id, scan_id, suricata_id, broken_id] == [1, 2, 3, 4, 5]
        assert status == 200 and [job["number"] for job in history["items"]] == [5, 4, 3, 2, 1], history
        assert self.request("/jobs", other) == (200, {"items": [], "nextCursor": None})
        for suffix in ("", "/events", "/findings"):
            assert self.request(f"/jobs/{capture_id}" + suffix, other)[0] == 404
        # К11: у каждого пользователя своя нумерация, по номеру 1 другой видит только своё задание.
        other_id = self.upload(other, "auth_log", "other.log", log)
        assert other_id == 1, other_id
        assert self.wait_job(other, other_id)["filename"] == "other.log"
        assert self.wait_job(owner, 1)["filename"] == "demo.log"
        assert self.request("/jobs/2", other)[0] == 404


def main():
    with tempfile.TemporaryDirectory(prefix="sea-test-") as folder:
        temp = Path(folder)
        db = temp / "db"
        pg_port = free_port()
        api_port = free_port()
        env = dict(os.environ, DATABASE_HOST=folder, DATABASE_PORT=str(pg_port), DATABASE_NAME="postgres",
                   DATABASE_USER="sea_app", DATABASE_PASSWORD="test_app_password", API_HOST="127.0.0.1",
                   API_PORT=str(api_port), UPLOAD_DIRECTORY=str(temp / "uploads"), UPLOAD_DAILY_MB="100",
                   QUERY_DIRECTORY=str(ROOT / "database/queries"), API_THREADS="8",
                   API_DB_CONNECTIONS="4", WORKER_THREADS="2")
        subprocess.run(["initdb", "-D", str(db), "-U", "sea_test", "-A", "trust", "--no-locale", "-E", "UTF8"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["pg_ctl", "-D", str(db), "-l", str(temp / "postgres.log"), "-o",
                        f"-k {folder} -p {pg_port} -c listen_addresses=''", "-w", "start"], check=True)
        processes = []
        try:
            subprocess.run(["psql", "-X", "-v", "ON_ERROR_STOP=1", "-h", folder, "-p", str(pg_port),
                            "-U", "sea_test", "-d", "postgres", "-f", str(ROOT / "database/schema.sql")],
                           check=True, stdout=subprocess.DEVNULL)
            subprocess.run(["psql", "-X", "-h", folder, "-p", str(pg_port), "-U", "sea_test", "-d", "postgres",
                            "-v", "app_user=sea_app", "-v", "app_password=test_app_password",
                            "-f", str(ROOT / "database/roles.sql")], check=True, stdout=subprocess.DEVNULL)
            with (temp / "processes.log").open("w+") as logs:
                for name in ("api", "worker"):
                    processes.append(subprocess.Popen([ROOT / "build" / f"security_analyzer_{name}"],
                                                     cwd=folder, env=env, stdout=logs, stderr=logs))
                try:
                    AnalysisTest(api_port).run()
                except Exception:
                    logs.seek(0)
                    print(logs.read())
                    raise
                finally:
                    for process in processes:
                        process.terminate()
                    for process in processes:
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()
        finally:
            subprocess.run(["pg_ctl", "-D", str(db), "-m", "fast", "-w", "stop"], check=True)
    print("API: история, auth.log, PCAP, повреждённый файл и права доступа проверены")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--demo-pcap":
        with Path(sys.argv[2]).open("xb") as capture:
            capture.write(pcap_scan_file())
    else:
        main()
