#include "new_upload.h"

NewUpload::NewUpload(uint32_t userId, const string& sourceType, const string& originalName)
    : userId(userId), sourceType(sourceType), originalName(originalName), sizeBytes(0){}

void NewUpload::SetFile(const string& storedName, long long sizeBytes, const string& sha256){
    this->storedName = storedName;
    this->sizeBytes = sizeBytes;
    this->sha256 = sha256;
}

uint32_t NewUpload::UserId() const{
    return userId;
}

const string& NewUpload::Source() const{
    return sourceType;
}

const string& NewUpload::OriginalName() const{
    return originalName;
}

const string& NewUpload::StoredName() const{
    return storedName;
}

long long NewUpload::SizeBytes() const{
    return sizeBytes;
}

const string& NewUpload::Sha256() const{
    return sha256;
}
