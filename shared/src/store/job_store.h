#pragma once
#include <cstdint>
#include <vector>
#include "database/db_session.h"
#include "model/capture_summary.h"
#include "model/job.h"
#include "model/new_upload.h"

using namespace std;

class JobStore{
private:
    DbSession& db;

public:
    explicit JobStore(DbSession& db);
    Job Create(const NewUpload& upload);
    vector<Job> ListForUser(uint32_t userId, uint32_t beforeId, int limit);
    bool GetForUser(uint32_t jobId, uint32_t userId, Job& job);
    CaptureSummary GetCapture(uint32_t jobId);
};
