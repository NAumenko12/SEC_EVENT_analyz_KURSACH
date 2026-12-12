#include "job_store.h"

JobStore::JobStore(DbSession& db) : db(db){}

Job JobStore::Create(const NewUpload& upload){
    DbParams params;
    params.Add(upload.UserId());
    params.Add(upload.Source());
    params.Add(upload.OriginalName());
    params.Add(upload.StoredName());
    params.Add(upload.SizeBytes());
    params.Add(upload.Sha256());
    DbResult result = db.Execute("jobs/create", params);
    Job job(result.GetUint(0, "id"), upload.OriginalName(), upload.Source(), result.GetText(0, "status"));
    job.SetSha256(upload.Sha256());
    job.SetTimes(result.GetText(0, "created_at"), "");
    return job;
}

vector<Job> JobStore::ListForUser(uint32_t userId, uint32_t beforeId, int limit){
    DbParams params;
    params.Add(userId);
    params.Add(beforeId);
    params.Add(limit);
    DbResult result = db.Execute("jobs/list_for_user", params);
    vector<Job> jobs;
    for (int row = 0; row < result.RowCount(); ++row){
        Job job(result.GetUint(row, "id"), result.GetText(row, "filename"), result.GetText(row, "source_type"), result.GetText(row, "status"));
        job.SetTimes(result.GetText(row, "created_at"), "");
        jobs.push_back(job);
    }
    return jobs;
}

bool JobStore::GetForUser(uint32_t jobId, uint32_t userId, Job& job){
    DbParams params;
    params.Add(jobId);
    params.Add(userId);
    DbResult result = db.Execute("jobs/get_for_user", params);
    if (result.RowCount() == 0){
        return false;
    }
    job = Job(jobId, result.GetText(0, "filename"), result.GetText(0, "source_type"), result.GetText(0, "status"));
    job.SetSha256(result.GetText(0, "sha256"));
    job.SetTimes(result.GetText(0, "created_at"), result.GetText(0, "finished_at"));
    job.SetProgress(int(result.GetLong(0, "progress")), result.GetLong(0, "processed_records"));
    job.SetCounts(result.GetLong(0, "events_created"), result.GetLong(0, "findings_created"));
    job.SetError(result.GetText(0, "error_message"));
    return true;
}

CaptureSummary JobStore::GetCapture(uint32_t jobId){
    DbParams params;
    params.Add(jobId);
    DbResult result = db.Execute("jobs/capture", params);
    CaptureSummary summary(result.GetLong(0, "packets"), result.GetLong(0, "tcp"), result.GetLong(0, "udp"), result.GetLong(0, "truncated"));
    summary.SetPeriod(result.GetText(0, "first_packet"), result.GetText(0, "last_packet"));
    return summary;
}
