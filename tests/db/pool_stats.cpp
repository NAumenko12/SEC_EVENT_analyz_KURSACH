#include "pool_stats.h"

void PoolStats::Enter(){
    lock_guard<mutex> lock(statsMutex);
    ++active;
    if (active > maxActive){
        maxActive = active;
    }
}

void PoolStats::Leave(bool isOk){
    lock_guard<mutex> lock(statsMutex);
    --active;
    ++done;
    if (!isOk){
        ++errors;
    }
}

int PoolStats::MaxActive(){
    lock_guard<mutex> lock(statsMutex);
    return maxActive;
}

int PoolStats::Done(){
    lock_guard<mutex> lock(statsMutex);
    return done;
}

int PoolStats::Errors(){
    lock_guard<mutex> lock(statsMutex);
    return errors;
}
