#pragma once
#include "database/db_pool.h"
#include "job_processor.h"
#include "log/log.h"
#include "stop_flag.h"

using namespace std;

// цикл одного потока worker, задание за заданием до сигнала остановки
class JobRunner{
private:
    DbPool& pool;
    const JobProcessor& processor;
    const StopFlag& stop;
    Log& log;
    bool RunOnce() const;

public:
    JobRunner(DbPool& pool, const JobProcessor& processor, const StopFlag& stop, Log& log);
    void Run() const;
};
