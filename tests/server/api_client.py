import os
import json
import subprocess
from urllib.error import HTTPError
from urllib.request import Request, urlopen


class ApiClient:
    def __init__(self, port):
        self.url = f"http://127.0.0.1:{port}/api"

    def call(self, method, path, token=None, data=None, headers=None):
        headers = dict(headers or {})
        if token:
            headers["Authorization"] = "Bearer " + token
        if isinstance(data, dict):
            data = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
        request = Request(self.url + path, data=data, headers=headers, method=method)
        try:
            with urlopen(request, timeout=10) as response:
                return response.status, self.read(response), response.headers
        except HTTPError as error:
            with error:
                return error.code, self.read(error), error.headers

    def upload(self, token, fields, files):
        boundary = "sea-test-boundary"
        body = b""
        for name, value in fields.items():
            body += f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        for name, filename, content in files:
            body += (f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
                     'Content-Type: application/octet-stream\r\n\r\n').encode() + content + b"\r\n"
        body += f"--{boundary}--\r\n".encode()
        headers = {"Content-Type": "multipart/form-data; boundary=" + boundary}
        return self.call("POST", "/uploads", token, body, headers)

    @staticmethod
    def read(response):
        body = response.read()
        return json.loads(body) if body else None


def check(condition, text, detail=""):
    if not condition:
        raise SystemExit(f"ОШИБКА: {text} {detail}")
    print("OK:", text)


def sql(query):
    result = subprocess.run(["psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-c", query],
                            capture_output=True, text=True, check=True)
    return result.stdout.strip()


def app_sql_denied(query):
    result = subprocess.run(["psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-U", os.environ["DATABASE_USER"], "-c", query],
                            capture_output=True, text=True)
    return result.returncode != 0 and ("permission denied" in result.stderr or "must be owner" in result.stderr)
