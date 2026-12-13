#include "job.h"

Job::Job() : Job(0, "", "", ""){}

Job::Job(uint32_t id, const string& filename, const string& sourceType, const string& status)
    : id(id), number(0), filename(filename), sourceType(sourceType), status(status),
      progress(0), processedRecords(0), eventsCreated(0), findingsCreated(0){}

void Job::SetNumber(uint32_t number){
    this->number = number;
}

void Job::SetSha256(const string& sha256){
    this->sha256 = sha256;
}

void Job::SetTimes(const string& createdAt, const string& finishedAt){
    this->createdAt = createdAt;
    this->finishedAt = finishedAt;
}

void Job::SetProgress(int progress, uint32_t processedRecords){
    this->progress = progress;
    this->processedRecords = processedRecords;
}

void Job::SetCounts(uint32_t events, uint32_t findings){
    eventsCreated = events;
    findingsCreated = findings;
}

void Job::SetError(const string& message){
    errorMessage = message;
}

uint32_t Job::Id() const{
    return id;
}

uint32_t Job::Number() const{
    return number;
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

uint32_t Job::ProcessedRecords() const{
    return processedRecords;
}

uint32_t Job::EventsCreated() const{
    return eventsCreated;
}

uint32_t Job::FindingsCreated() const{
    return findingsCreated;
}
