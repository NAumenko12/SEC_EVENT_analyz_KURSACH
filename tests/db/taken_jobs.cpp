#include "taken_jobs.h"

void TakenJobs::Add(uint32_t jobId){
    lock_guard<mutex> lock(takenMutex);
    times[jobId] += 1;
}

int TakenJobs::Unique(){
    lock_guard<mutex> lock(takenMutex);
    return int(times.size());
}

int TakenJobs::Repeated(){
    lock_guard<mutex> lock(takenMutex);
    int repeated = 0;
    for (const auto& item : times){
        if (item.second > 1){
            ++repeated;
        }
    }
    return repeated;
}
