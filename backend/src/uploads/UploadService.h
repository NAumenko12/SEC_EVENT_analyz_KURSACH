#pragma once

#include "database/Database.h"

#include <drogon/MultiPart.h>

#include <filesystem>
#include <cstddef>
#include <memory>
#include <string>
#include <string_view>

using namespace std;

class UploadService {
public:
    UploadService(shared_ptr<Database> database, filesystem::path uploadDirectory);
    CreatedAnalysisJob createAnalysisJob(long long userId, const drogon::HttpFile& file, const string& sourceTypeCode);

private:
    const size_t maxUploadSize = 20 * 1024 * 1024;
    string getOriginalFilename(const drogon::HttpFile& file);
    string lowerCase(string value);
    string validateExtension(const filesystem::path& filename, const string& sourceTypeCode);
    void validateContent(string_view content, const string& sourceTypeCode);
    string contentType(const string& sourceTypeCode);
    string sha256(string_view content);
    UploadData prepareUpload(long long userId, const drogon::HttpFile& file, const string& sourceTypeCode);
    void saveFile(const drogon::HttpFile& file, const filesystem::path& path);
    CreatedAnalysisJob saveJob(long long userId, const UploadData& upload, const filesystem::path& savedPath);
    shared_ptr<Database> database_;
    filesystem::path uploadDirectory_;
};
