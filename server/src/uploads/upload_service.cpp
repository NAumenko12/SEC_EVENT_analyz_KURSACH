#include "upload_service.h"
#include <filesystem>
#include <fstream>
#include "http/api_error.h"
#include "pcap_format.h"
#include "store/job_store.h"
#include "suricata_format.h"
#include "text_log_format.h"

UploadService::UploadService(const Crypto& crypto, const string& directory, uint32_t dailyMegabytes)
    : crypto(crypto), directory(directory), dailyMegabytes(dailyMegabytes){
    formats["auth_log"] = make_unique<TextLogFormat>();
    formats["nginx_access"] = make_unique<TextLogFormat>();
    formats["suricata_eve"] = make_unique<SuricataFormat>();
    formats["pcap"] = make_unique<PcapFormat>();
}

string UploadService::CheckName(const UploadedFile& file) const{
    if (file.Content().empty()){
        throw ApiError(400, "Файл пуст");
    }
    if (file.Content().size() > 20 * 1024 * 1024){
        throw ApiError(400, "Размер файла превышает 20 МБ");
    }
    string name = filesystem::path(file.Filename()).filename().string();
    if (name.empty() || name.size() > 255){
        throw ApiError(400, "Недопустимое имя файла");
    }
    return name;
}

string UploadService::Extension(const string& filename) const{
    string extension = filesystem::path(filename).extension().string();
    for (char& curChar : extension){
        if (curChar >= 'A' && curChar <= 'Z'){
            curChar = char(curChar - 'A' + 'a');
        }
    }
    return extension;
}

void UploadService::SaveFile(const string& path, const string& content) const{
    filesystem::create_directories(directory);
    filesystem::permissions(directory, filesystem::perms::owner_all);
    ofstream out(path, ios::binary);
    if (!out){
        throw runtime_error("Не удалось создать файл " + path);
    }
    filesystem::permissions(path, filesystem::perms::owner_read | filesystem::perms::owner_write);
    out.write(content.data(), content.size());
    if (!out){
        throw runtime_error("Не удалось сохранить файл " + path);
    }
}

Job UploadService::Save(DbSession& db, uint32_t userId, const string& sourceType, const UploadedFile& file) const{
    if (sourceType.empty()){
        throw ApiError(400, "Тип источника не указан");
    }
    auto format = formats.find(sourceType);
    if (format == formats.end()){
        throw ApiError(400, "Этот тип источника не поддерживается");
    }
    string name = CheckName(file);
    string extension = Extension(name);
    format->second->Check(extension, file.Content());

    NewUpload upload(userId, sourceType, name);
    // имя на диске случайное (128 бит), имя пользователя хранится только в базе
    upload.SetFile(crypto.RandomHex(16) + extension, file.Content().size(), crypto.Sha256(file.Content()));
    string path = (filesystem::path(directory) / upload.StoredName()).string();
    SaveFile(path, file.Content());
    Job job;
    bool isSaved = false;
    try{
        isSaved = JobStore(db).Create(upload, dailyMegabytes, job);
    } catch (...){
        // задание не создалось, поэтому удаляем уже записанный файл
        filesystem::remove(path);
        throw;
    }
    if (!isSaved){
        filesystem::remove(path);
        throw ApiError(429, "Дневной лимит загрузок исчерпан: не больше " + to_string(dailyMegabytes) + " МБ за сутки");
    }
    return job;
}
