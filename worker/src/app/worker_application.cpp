#include "worker_application.h"
#include <future>
#include <vector>
#include "database/db_config.h"
#include "database/db_pool.h"
#include "database/query_store.h"
#include "job_processor.h"
#include "job_runner.h"
#include "log/log.h"
#include "stop_flag.h"
#include "store/job_queue.h"
#include "worker_config.h"

int WorkerApplication::Run(){
    WorkerConfig config;
    Log log;
    StopFlag stop;
    // блокируем SIGTERM до создания потоков, тогда его получит только sigwait
    stop.Block();
    QueryStore queries(config.QueryDirectory());
    DbPool pool(DbConfig(), queries, config.Threads());
    {
        DbLease db = pool.Take();
        // задания, прерванные прошлой остановкой, переводим в ошибку
        int failed = JobQueue(db).FailAbandoned();
        if (failed > 0){
            log.Write("Прерванных заданий переведено в ошибку: " + to_string(failed));
        }
    }
    JobProcessor processor(config.UploadDirectory(), log);
    JobRunner runner(pool, processor, stop, log);
    log.Write("Worker запущен, потоков: " + to_string(config.Threads()));

    vector<future<void>> threads;
    for (int i = 0; i < config.Threads(); ++i){
        // каждый поток в цикле берёт задания из очереди
        threads.push_back(async(launch::async, &JobRunner::Run, &runner));
    }
    stop.WaitForSignal();
    log.Write("Получен сигнал остановки, доделываем текущие задания");
    for (size_t i = 0; i < threads.size(); ++i){
        threads[i].get();
    }
    log.Write("Worker остановлен");
    return 0;
}
