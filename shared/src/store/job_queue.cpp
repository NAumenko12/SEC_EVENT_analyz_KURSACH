#include "job_queue.h"

JobQueue::JobQueue(DbSession& db) : db(db){}

bool JobQueue::TakeNext(QueuedJob& job){
    db.Begin();
    try{
        // взять задание и перевести его в processing в одной транзакции
        DbResult result = db.Execute("queue/take_next", DbParams());
        if (result.RowCount() == 0){
            db.Commit();
            return false;
        }
        job = QueuedJob(result.GetUint(0, "id_job"), result.GetText(0, "source_type"), result.GetText(0, "stored_filename"));
        DbParams params;
        params.Add(job.Id());
        db.Execute("queue/start", params);
        db.Commit();
        return true;
    } catch (...){
        db.Rollback();
        throw;
    }
}

void JobQueue::SetProgress(uint32_t jobId, int progress, uint32_t processed){
    DbParams params;
    params.Add(jobId);
    params.Add(progress);
    params.Add(processed);
    db.Execute("queue/set_progress", params);
}

bool JobQueue::Complete(uint32_t jobId, uint32_t processed){
    DbParams params;
    params.Add(jobId);
    params.Add(processed);
    return db.Execute("queue/complete", params).RowCount() == 1;
}

bool JobQueue::Fail(uint32_t jobId, const string& message){
    DbParams params;
    params.Add(jobId);
    params.Add(message);
    return db.Execute("queue/fail", params).RowCount() == 1;
}

// задания, оставшиеся в processing после прошлой остановки worker
int JobQueue::FailAbandoned(){
    return db.Execute("queue/fail_abandoned", DbParams()).RowCount();
}
