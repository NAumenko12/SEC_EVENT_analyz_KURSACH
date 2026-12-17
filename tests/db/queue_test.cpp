#include <future>
#include <iostream>
#include "database/db_config.h"
#include "database/db_pool.h"
#include "database/query_store.h"
#include "store/job_queue.h"
#include "store/job_store.h"
#include "store/user_store.h"
#include "taken_jobs.h"
#include "../check.h"

using namespace std;

Job CreateJob(DbSession& db, uint32_t userId, const string& source, int number){
    NewUpload upload(userId, source, "file" + to_string(number) + ".log");
    upload.SetFile("stored-" + to_string(userId) + "-" + to_string(number), 100, string(64, 'a'));
    Job job;
    JobStore(db).Create(upload, 100000, job);
    return job;
}

void CreateMany(DbPool& pool, uint32_t userId, int from, TakenJobs& numbers){
    DbLease db = pool.Take();
    for (int i = from; i < from + 10; ++i){
        numbers.Add(CreateJob(db, userId, "auth_log", 1000 + i).Number());
    }
}

void TakeAll(DbPool& pool, TakenJobs& taken){
    DbLease db = pool.Take();
    JobQueue queue(db);
    QueuedJob job;
    while (queue.TakeNext(job)){
        taken.Add(job.Id());
    }
}

void TestNumbers(DbPool& pool, uint32_t userId){
    TakenJobs numbers;
    vector<future<void>> threads;
    for (int i = 0; i < 4; ++i){
        threads.push_back(async(launch::async, CreateMany, ref(pool), userId, i * 10, ref(numbers)));
    }
    for (size_t i = 0; i < threads.size(); ++i){
        threads[i].get();
    }
    Check(numbers.Unique() == 40 && numbers.Repeated() == 0, "4 потока создали 40 заданий без повтора номеров");
    DbLease db = pool.Take();
    Job last;
    Check(JobStore(db).GetForUser(40, userId, last), "номера идут подряд: последний №40");
}

void TestQueue(DbPool& pool){
    TakenJobs taken;
    vector<future<void>> threads;
    for (int i = 0; i < 4; ++i){
        threads.push_back(async(launch::async, TakeAll, ref(pool), ref(taken)));
    }
    for (size_t i = 0; i < threads.size(); ++i){
        threads[i].get();
    }
    Check(taken.Unique() == 40, "4 потока забрали все 40 заданий");
    Check(taken.Repeated() == 0, "ни одно задание не досталось двум потокам");
    DbLease db = pool.Take();
    Check(JobQueue(db).FailAbandoned() == 40, "при перезапуске worker 40 брошенных заданий переведены в failed");
}

int main(){
    try{
        QueryStore queries(getenv("QUERY_DIRECTORY"));
        DbPool pool(DbConfig(), queries, 4);
        uint32_t userId = 0;
        {
            DbLease db = pool.Take();
            userId = UserStore(db).Create("queue", "queue@example.com", "hash").Id();
        }
        TestNumbers(pool, userId);
        TestQueue(pool);
    } catch (const exception& error){
        cout << error.what() << '\n';
        return 1;
    }
    return 0;
}
