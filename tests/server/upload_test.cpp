#include <filesystem>
#include <iostream>
#include "api_client.h"
#include "../check.h"

using namespace std;

const string LOG = "Dec  5 10:00:01 host sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2\n";

string Register(ApiClient& api, const string& name){
    api.Post("/api/auth/register", "", json({{"username", name}, {"email", name + "@example.test"},
                                             {"password", "test-only-long-password"}}).dump());
    return api.Body()["token"];
}

int CountFiles(const string& directory){
    int count = 0;
    for (const filesystem::directory_entry& entry : filesystem::directory_iterator(directory)){
        ++count;
    }
    return count;
}

void TestUpload(ApiClient& api, const string& directory){
    string token = Register(api, "uploader");
    Check(api.Upload("", "auth_log", "auth.log", LOG) == 401, "загрузка без входа: 401");
    Check(api.Upload(token, "auth_log", "auth.log", LOG) == 201 && api.Body()["number"] == 1, "загрузка: 201, задание №1");
    Check(api.Body()["status"] == "queued", "задание ждёт обработки");
    filesystem::directory_entry file = *filesystem::directory_iterator(directory);
    Check(file.path().filename().string().size() == 36 && ReadFile(file.path().string()) == LOG, "файл сохранён под случайным именем без изменений");
    Check(file.status().permissions() == (filesystem::perms::owner_read | filesystem::perms::owner_write), "права файла 0600");
    Check(filesystem::status(directory).permissions() == filesystem::perms::owner_all, "права каталога 0700");
    Check(api.Get("/api/jobs/1", token) == 200 && api.Body()["sha256"] == api.Hasher().Sha256(LOG), "SHA-256 файла сохранён");
    api.Upload(token, "auth_log", "../../etc/evil.log", LOG);
    Check(api.Get("/api/jobs/2", token) == 200 && api.Body()["filename"] == "evil.log", "путь в имени файла отброшен");
}

void TestBadUploads(ApiClient& api, const string& directory){
    string token = Register(api, "careless");
    int before = CountFiles(directory);
    Check(api.Upload(token, "word", "auth.log", LOG) == 400, "неизвестный тип источника: 400");
    Check(api.Upload(token, "auth_log", "empty.log", "") == 400, "пустой файл: 400");
    Check(api.Upload(token, "auth_log", "auth.exe", LOG) == 400, "неверное расширение: 400");
    Check(api.Upload(token, "pcap", "wrong.pcap", "not a capture") == 400, "PCAP без заголовка: 400");
    Check(api.Upload(token, "auth_log", "", "") == 400, "нет файла: 400");
    Check(api.Upload(token, "auth_log", "big.log", string(20 * 1024 * 1024 + 1, 'a')) == 400, "файл больше 20 МБ: 400");
    Check(CountFiles(directory) == before, "отклонённые файлы не сохранены на диск");
}

void TestQuota(ApiClient& api, const string& directory){
    string heavy = Register(api, "heavy");
    int megabyte = 1024 * 1024;
    Check(api.Upload(heavy, "auth_log", "big.log", string(20 * megabyte, 'a')) == 201, "квота 25 МБ в сутки: 20 МБ принято");
    int before = CountFiles(directory);
    Check(api.Upload(heavy, "auth_log", "over.log", string(6 * megabyte, 'a')) == 429, "ещё 6 МБ сверх квоты: 429");
    Check(CountFiles(directory) == before, "файл сверх квоты удалён с диска");
    Check(api.Upload(heavy, "auth_log", "fits.log", string(4 * megabyte, 'a')) == 201, "4 МБ в остаток квоты помещаются");
    string light = Register(api, "light");
    Check(api.Upload(light, "auth_log", "other.log", string(6 * megabyte, 'a')) == 201, "у другого пользователя своя квота");
}

int main(){
    string directory = (filesystem::temp_directory_path() / "sea_upload_test").string();
    filesystem::remove_all(directory);
    int status = 0;
    try{
        ApiClient api(directory);
        TestUpload(api, directory);
        TestBadUploads(api, directory);
        TestQuota(api, directory);
    } catch (const exception& error){
        cout << error.what() << '\n';
        status = 1;
    }
    filesystem::remove_all(directory);
    return status;
}
