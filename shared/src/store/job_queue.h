#pragma once
#include <cstdint>
#include <string>
#include "database/db_session.h"
#include "model/queued_job.h"

using namespace std;

// очередь заданий на таблице analysis_jobs, ей пользуется worker
class JobQueue{
private:
    DbSession& db;

public:
    explicit JobQueue(DbSession& db);
    bool TakeNext(QueuedJob& job);
    void SetProgress(uint32_t jobId, int progress, uint32_t processed);
    bool Complete(uint32_t jobId, uint32_t processed);
    bool Fail(uint32_t jobId, const string& message);
    int FailAbandoned();
};
