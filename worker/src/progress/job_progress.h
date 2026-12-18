#pragma once
#include <cstdint>
#include "database/db_session.h"
#include "progress_observer.h"

using namespace std;

// пишет процент разбора в базу, его показывает сайт
class JobProgress : public ProgressObserver{
private:
    DbSession& db;
    uint32_t jobId;

public:
    JobProgress(DbSession& db, uint32_t jobId);
    void Update(int percent, uint32_t records) override;
};
