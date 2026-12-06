#pragma once
#include "database/db_pool.h"
#include "job_processor.h"

using namespace std;

class JobRunner{
private:
    DbPool& pool;
    const JobProcessor& processor;
    bool RunOnce() const;

public:
    JobRunner(DbPool& pool, const JobProcessor& processor);
    void Run() const;
};
