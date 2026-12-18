#pragma once
#include <cstdint>
#include <string>

using namespace std;

// данные загруженного файла для создания задания
class NewUpload{
private:
    uint32_t userId;
    string sourceType;
    string originalName;
    string storedName;
    uint32_t sizeBytes;
    string sha256;

public:
    NewUpload(uint32_t userId, const string& sourceType, const string& originalName);
    void SetFile(const string& storedName, uint32_t sizeBytes, const string& sha256);
    uint32_t UserId() const;
    const string& Source() const;
    const string& OriginalName() const;
    const string& StoredName() const;
    uint32_t SizeBytes() const;
    const string& Sha256() const;
};
