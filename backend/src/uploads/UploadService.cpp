#include "uploads/UploadService.h"

#include <drogon/utils/Utilities.h>
#include <stdexcept>
#include <system_error>
#include <utility>

using namespace std;

UploadService::UploadService(shared_ptr<Database> database, filesystem::path uploadDirectory) : database_(move(database)), uploadDirectory_(move(uploadDirectory)) {
}

CreatedAnalysisJob UploadService::createAnalysisJob(long long userId, const drogon::HttpFile& file, const string& sourceTypeCode) {
    const UploadData upload = prepareUpload(userId, file, sourceTypeCode);
    const filesystem::path savedPath = filesystem::absolute(upload.filePath);
    saveFile(file, savedPath);
    return saveJob(userId, upload, savedPath);
}

UploadData UploadService::prepareUpload(long long userId, const drogon::HttpFile& file, const string& sourceTypeCode) {
    const string originalFilename = getOriginalFilename(file);
    const string extension = validateExtension(originalFilename, sourceTypeCode);
    validateContent(file.fileContent(), sourceTypeCode);

    const string storedFilename = drogon::utils::getUuid() + extension;
    const filesystem::path path = uploadDirectory_ / to_string(userId) / storedFilename;
    return {
        sourceTypeCode,
        originalFilename,
        storedFilename,
        path.generic_string(),
        contentType(sourceTypeCode),
        file.fileLength(),
        sha256(file.fileContent()),
    };
}

void UploadService::saveFile(const drogon::HttpFile& file, const filesystem::path& path) {
    error_code error;
    filesystem::create_directories(path.parent_path(), error);
    if (error) {
        throw runtime_error("Не удалось создать каталог загрузок");
    }
    if (file.saveAs(path.string()) != 0) {
        throw runtime_error("Не удалось сохранить загруженный файл");
    }
}

CreatedAnalysisJob UploadService::saveJob(long long userId, const UploadData& upload, const filesystem::path& savedPath) {
    try {
        return database_->createUploadAndJob(userId, upload);
    } catch (...) {
        error_code error;
        filesystem::remove(savedPath, error);
        throw;
    }
}
