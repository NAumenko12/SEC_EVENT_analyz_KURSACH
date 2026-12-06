#include "job_progress.h"
#include "store/job_queue.h"

JobProgress::JobProgress(DbSession& db, uint32_t jobId) : db(db), jobId(jobId){}

void JobProgress::Update(int percent, long long records){
    JobQueue(db).SetProgress(jobId, percent, records);
}
