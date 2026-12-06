#include "job.h"

Job::Job() : Job(0, "", "", ""){}

Job::Job(uint32_t id, const string& filename, const string& sourceType, const string& status)
    : id(id), uploadId(0), filename(filename), sourceType(sourceType), status(status),
      progress(0), processedRecords(0), eventsCreated(0), findingsCreated(0){}

void Job::SetUpload(uint32_t uploadId, const string& sha256){
    this->uploadId = uploadId;
    this->sha256 = sha256;
}

void Job::SetTimes(const string& createdAt, const string& finishedAt){
    this->createdAt = createdAt;
    this->finishedAt = finishedAt;
}

void Job::SetProgress(int progress, long long processedRecords){
    this->progress = progress;
    this->processedRecords = processedRecords;
}

void Job::SetCounts(long long events, long long findings){
    eventsCreated = events;
    findingsCreated = findings;
}

void Job::SetError(const string& message){
    errorMessage = message;
}

uint32_t Job::Id() const{
    return id;
}

uint32_t Job::UploadId() const{
    return uploadId;
}

const string& Job::Filename() const{
    return filename;
}

const string& Job::Source() const{
    return sourceType;
}

const string& Job::Status() const{
    return status;
}

const string& Job::CreatedAt() const{
    return createdAt;
}

const string& Job::FinishedAt() const{
    return finishedAt;
}

const string& Job::ErrorMessage() const{
    return errorMessage;
}

const string& Job::Sha256() const{
    return sha256;
}

int Job::Progress() const{
    return progress;
}

long long Job::ProcessedRecords() const{
    return processedRecords;
}

long long Job::EventsCreated() const{
    return eventsCreated;
}

long long Job::FindingsCreated() const{
    return findingsCreated;
}
