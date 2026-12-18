#include "job_store.h"

JobStore::JobStore(DbSession& db) : db(db){}

bool JobStore::FitsQuota(const NewUpload& upload, uint32_t dailyMegabytes){
    DbParams params;
    params.Add(upload.UserId());
    DbResult result = db.Execute("jobs/used_today", params);
    uint64_t used = 0;
    if (!result.IsNull(0, "used")){
        used = stoull(result.GetText(0, "used"));
    }
    // квота в байтах за последние сутки
    uint64_t limit = uint64_t(dailyMegabytes) * 1024 * 1024;
    return used + upload.SizeBytes() <= limit;
}

uint32_t JobStore::NextNumber(uint32_t userId){
    DbParams params;
    params.Add(userId);
    DbResult result = db.Execute("jobs/last_number", params);
    if (result.IsNull(0, "last_number")){
        return 1;
    }
    return result.GetUint(0, "last_number") + 1;
}

bool JobStore::Create(const NewUpload& upload, uint32_t dailyMegabytes, Job& job){
    DbParams user;
    user.Add(upload.UserId());
    db.Begin();
    try{
        // блокировка по пользователю, чтобы две загрузки сразу не обошли квоту и не взяли один номер
        db.Execute("jobs/lock_user", user);
        if (!FitsQuota(upload, dailyMegabytes)){
            db.Rollback();
            return false;
        }
        uint32_t number = NextNumber(upload.UserId());
        DbParams params;
        params.Add(upload.UserId());
        params.Add(number);
        params.Add(upload.Source());
        params.Add(upload.OriginalName());
        params.Add(upload.StoredName());
        params.Add(upload.SizeBytes());
        params.Add(upload.Sha256());
        DbResult result = db.Execute("jobs/create", params);
        job = Job(result.GetUint(0, "id_job"), upload.OriginalName(), upload.Source(), result.GetText(0, "status"));
        job.SetNumber(number);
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
    job = Job(result.GetUint(0, "id_job"), result.GetText(0, "filename"), result.GetText(0, "source_type"), result.GetText(0, "status"));
    job.SetNumber(result.GetUint(0, "user_job_number"));
    job.SetSha256(result.GetText(0, "sha256"));
    job.SetTimes(result.GetText(0, "created_at"), result.GetText(0, "finished_at"));
    job.SetProgress(int(result.GetUint(0, "progress_percent")), result.GetUint(0, "processed_records"));
    job.SetCounts(Count("jobs/count_events", job.Id()), Count("jobs/count_findings", job.Id()));
    job.SetError(result.GetText(0, "error_message"));
    return true;
}

uint32_t JobStore::Count(const string& query, uint32_t jobId){
    DbParams params;
    params.Add(jobId);
    return db.Execute(query, params).GetUint(0, "total");
}

CaptureSummary JobStore::GetCapture(uint32_t jobId){
    DbParams params;
    params.Add(jobId);
    DbResult counts = db.Execute("jobs/capture_counts", params);
    uint32_t tcp = 0;
    uint32_t udp = 0;
    uint32_t truncated = 0;
    for (int row = 0; row < counts.RowCount(); ++row){
        uint32_t total = counts.GetUint(row, "total");
        string protocol = counts.GetText(row, "protocol");
        if (protocol == "tcp"){
            tcp += total;
        } else if (protocol == "udp"){
            udp += total;
        }
        if (counts.GetBool(row, "capture_truncated")){
            truncated += total;
        }
    }
    DbResult result = db.Execute("jobs/capture", params);
    CaptureSummary summary(result.GetUint(0, "packets"), tcp, udp, truncated);
    summary.SetPeriod(result.GetText(0, "first_packet"), result.GetText(0, "last_packet"));
    return summary;
}
