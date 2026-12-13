#include "job_store.h"

JobStore::JobStore(DbSession& db) : db(db){}

bool JobStore::Create(const NewUpload& upload, uint32_t dailyMegabytes, Job& job){
    DbParams user;
    user.Add(upload.UserId());
    DbParams quota;
    quota.Add(upload.UserId());
    quota.Add(upload.SizeBytes());
    quota.Add(dailyMegabytes);
    DbParams params;
    params.Add(upload.UserId());
    params.Add(upload.Source());
    params.Add(upload.OriginalName());
    params.Add(upload.StoredName());
    params.Add(upload.SizeBytes());
    params.Add(upload.Sha256());
    db.Begin();
    try{
        db.Execute("jobs/lock_user", user);
        if (!db.Execute("jobs/fits_quota", quota).GetBool(0, "fits")){
            db.Rollback();
            return false;
        }
        DbResult result = db.Execute("jobs/create", params);
        job = Job(result.GetUint(0, "id"), upload.OriginalName(), upload.Source(), result.GetText(0, "status"));
        job.SetNumber(result.GetUint(0, "user_job_number"));
        job.SetSha256(upload.Sha256());
        job.SetTimes(result.GetText(0, "created_at"), "");
        db.Commit();
        return true;
    } catch (...){
        db.Rollback();
        throw;
    }
}

vector<Job> JobStore::ListForUser(uint32_t userId, uint32_t beforeNumber, int limit){
    DbParams params;
    params.Add(userId);
    params.Add(beforeNumber);
    params.Add(limit);
    DbResult result = db.Execute("jobs/list_for_user", params);
    vector<Job> jobs;
    for (int row = 0; row < result.RowCount(); ++row){
        Job job(0, result.GetText(row, "filename"), result.GetText(row, "source_type"), result.GetText(row, "status"));
        job.SetNumber(result.GetUint(row, "user_job_number"));
        job.SetTimes(result.GetText(row, "created_at"), "");
        jobs.push_back(job);
    }
    return jobs;
}

bool JobStore::GetForUser(uint32_t jobNumber, uint32_t userId, Job& job){
    DbParams params;
    params.Add(jobNumber);
    params.Add(userId);
    DbResult result = db.Execute("jobs/get_for_user", params);
    if (result.RowCount() == 0){
        return false;
    }
    job = Job(result.GetUint(0, "id"), result.GetText(0, "filename"), result.GetText(0, "source_type"), result.GetText(0, "status"));
    job.SetNumber(result.GetUint(0, "user_job_number"));
    job.SetSha256(result.GetText(0, "sha256"));
    job.SetTimes(result.GetText(0, "created_at"), result.GetText(0, "finished_at"));
    job.SetProgress(int(result.GetUint(0, "progress_percent")), result.GetUint(0, "processed_records"));
    job.SetCounts(result.GetUint(0, "events_created"), result.GetUint(0, "findings_created"));
    job.SetError(result.GetText(0, "error_message"));
    return true;
}

CaptureSummary JobStore::GetCapture(uint32_t jobId){
    DbParams params;
    params.Add(jobId);
    DbResult result = db.Execute("jobs/capture", params);
    CaptureSummary summary(result.GetUint(0, "packets"), result.GetUint(0, "tcp"), result.GetUint(0, "udp"), result.GetUint(0, "truncated"));
    summary.SetPeriod(result.GetText(0, "first_packet"), result.GetText(0, "last_packet"));
    return summary;
}
