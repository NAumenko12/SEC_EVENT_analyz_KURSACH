#include "queued_job.h"

QueuedJob::QueuedJob() : id(0){}

QueuedJob::QueuedJob(uint32_t id, const string& sourceType, const string& storedName)
    : id(id), sourceType(sourceType), storedName(storedName){}

uint32_t QueuedJob::Id() const{
    return id;
}

const string& QueuedJob::Source() const{
    return sourceType;
}

const string& QueuedJob::StoredName() const{
    return storedName;
}
