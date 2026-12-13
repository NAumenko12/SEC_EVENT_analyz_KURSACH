import os
import sys

from api_client import ApiClient, check

api = ApiClient(int(sys.argv[1]))
password = "quota-only-long-password"
megabyte = 1024 * 1024


def register(name):
    status, body, _ = api.call("POST", "/auth/register", data={
        "username": name, "email": name + "@example.test", "password": password})
    return body["token"]


def upload(token, size, name):
    content = b"a" * (size - 1) + b"\n"
    return api.upload(token, {"source_type": "auth_log"}, [("file", name, content)])


heavy = register("heavy")
light = register("light")
directory = os.environ["TEST_UPLOAD_DIRECTORY"]

status, body, _ = upload(heavy, 20 * megabyte, "big.log")
check(status == 201, "квота 25 МБ в сутки: файл 20 МБ принят", body)
files_before = len(os.listdir(directory))
status, body, _ = upload(heavy, 6 * megabyte, "over.log")
check(status == 429 and "25 МБ" in body["message"], "ещё 6 МБ сверх квоты: 429 и понятное сообщение", body)
check(len(os.listdir(directory)) == files_before, "файл сверх квоты удалён с диска")
status, body, _ = upload(heavy, 4 * megabyte, "fits.log")
check(status == 201 and body["number"] == 2, "4 МБ в остаток квоты помещаются: задание №2", body)
status, body, _ = upload(light, 6 * megabyte, "other.log")
check(status == 201, "квота считается для каждого пользователя отдельно", body)
