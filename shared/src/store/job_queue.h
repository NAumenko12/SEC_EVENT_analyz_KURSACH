#pragma once
#include <cstdint>
#include <string>
#include "database/db_session.h"
#include "model/queued_job.h"

using namespace std;

class JobQueue{
private:
    DbSession& db;

public:
    explicit JobQueue(DbSession& db);
    bool TakeNext(QueuedJob& job);
    void SetProgress(uint32_t jobId, int progress, long long processed);
    bool Complete(uint32_t jobId, long long processed);
    bool Fail(uint32_t jobId, const string& message);
    int FailAbandoned();
};
