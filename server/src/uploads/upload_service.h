#pragma once
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include "auth/crypto.h"
#include "database/db_session.h"
#include "http/uploaded_file.h"
#include "model/job.h"
#include "upload_format.h"

using namespace std;

// приём файла, его проверка, запись на диск и задание в базе
class UploadService{
private:
    const Crypto& crypto;
    string directory;
    uint32_t dailyMegabytes;
    map<string, unique_ptr<UploadFormat>> formats;
    string CheckName(const UploadedFile& file) const;
    string Extension(const string& filename) const;
    void SaveFile(const string& path, const string& content) const;

public:
    UploadService(const Crypto& crypto, const string& directory, uint32_t dailyMegabytes);
    Job Save(DbSession& db, uint32_t userId, const string& sourceType, const UploadedFile& file) const;
};
