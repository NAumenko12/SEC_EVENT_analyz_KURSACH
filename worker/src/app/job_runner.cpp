#include "job_runner.h"
#include <unistd.h>
#include "store/job_queue.h"

JobRunner::JobRunner(DbPool& pool, const JobProcessor& processor, const StopFlag& stop, Log& log) : pool(pool), processor(processor), stop(stop), log(log){}

bool JobRunner::RunOnce() const{
    // у каждого потока своё подключение на время задания
    DbLease db = pool.Take();
    QueuedJob job;
    if (!JobQueue(db).TakeNext(job)){
        return false;
    }
    processor.Process(db, job);
    return true;
}

void JobRunner::Run() const{
    while (!stop.IsSet()){
        bool isWorked = false;
        try{
            isWorked = RunOnce();
        } catch (const exception& error){
            log.Write(string("Ошибка worker: ") + error.what());
        }
        if (!isWorked){
            // очередь пуста, ждём секунду и спрашиваем снова
            sleep(1);
        }
    }
}
