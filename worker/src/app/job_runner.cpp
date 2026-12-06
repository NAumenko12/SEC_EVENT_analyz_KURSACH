#include "job_runner.h"
#include <unistd.h>
#include "log/log.h"
#include "stop_flag.h"
#include "store/job_queue.h"

JobRunner::JobRunner(DbPool& pool, const JobProcessor& processor) : pool(pool), processor(processor){}

bool JobRunner::RunOnce() const{
    DbLease db = pool.Take();
    QueuedJob job;
    if (!JobQueue(db).TakeNext(job)){
        return false;
    }
    processor.Process(db, job);
    return true;
}

void JobRunner::Run() const{
    while (!StopFlag::IsSet()){
        bool isWorked = false;
        try{
            isWorked = RunOnce();
        } catch (const exception& error){
            Log::Instance().Write(string("Ошибка worker: ") + error.what());
        }
        if (!isWorked){
            sleep(1);
        }
    }
}
