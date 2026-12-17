#include <filesystem>
#include <future>
#include <iostream>
#include "app/job_processor.h"
#include "database/db_config.h"
#include "database/db_pool.h"
#include "database/query_store.h"
#include "store/finding_store.h"
#include "store/job_queue.h"
#include "store/job_store.h"
#include "store/user_store.h"
#include "job_factory.h"
#include "../check.h"

using namespace std;

Job Analyze(DbPool& pool, JobFactory& jobs, const JobProcessor& processor, const string& source, const string& name, const string& content){
    DbLease db = pool.Take();
    Job created = jobs.Create(db, source, name, content);
    QueuedJob queued;
    JobQueue(db).TakeNext(queued);
    processor.Process(db, queued);
    Job job;
    JobStore(db).GetForUser(created.Number(), jobs.UserId(), job);
    return job;
}

vector<Finding> Findings(DbPool& pool, const Job& job, uint32_t userId){
    DbLease db = pool.Take();
    return FindingStore(db).ListForJob(job.Id(), userId);
}

void TestFiles(DbPool& pool, JobFactory& jobs, const JobProcessor& processor){
    Job ssh = Analyze(pool, jobs, processor, "auth_log", "demo-auth.log", ReadFile("examples/demo-auth.log"));
    Check(ssh.Status() == "completed" && ssh.EventsCreated() == 10 && ssh.FindingsCreated() == 1, "demo-auth.log: 10 событий и 1 находка");
    Check(ssh.Progress() == 100 && !ssh.FinishedAt().empty(), "прогресс 100 и время окончания");
    vector<Finding> found = Findings(pool, ssh, jobs.UserId());
    Check(found[0].Title() == "Перебор пароля" && found[0].SourceIp() == "203.0.113.42", "«Перебор пароля» с адреса 203.0.113.42");
    Check(found[0].RelatedEvents() == 10 && !found[0].Recommendation().empty(), "10 связанных событий и рекомендация");
    Job noise = Analyze(pool, jobs, processor, "auth_log", "noise.log", "just text\nanother line\n");
    Check(noise.Status() == "completed" && noise.ProcessedRecords() == 2 && noise.EventsCreated() == 0, "журнал без событий: завершён, 0 событий");
    Job eve = Analyze(pool, jobs, processor, "suricata_eve", "eve.jsonl", ReadFile("examples/demo-eve.jsonl"));
    Check(eve.EventsCreated() == 5 && eve.FindingsCreated() == 2, "demo-eve.jsonl: 5 событий и 2 находки");
    Job nginx = Analyze(pool, jobs, processor, "nginx_access", "access.log", ReadFile("examples/demo-nginx.log"));
    Check(nginx.ProcessedRecords() == 36 && nginx.EventsCreated() == 35 && nginx.FindingsCreated() == 3, "demo-nginx.log: 36 записей, 35 событий, 3 находки");
}

void TestPcap(DbPool& pool, JobFactory& jobs, const JobProcessor& processor){
    string capture = ReadFile("examples/demo-ports-syn.pcap");
    Job ports = Analyze(pool, jobs, processor, "pcap", "ports.pcap", capture);
    Check(ports.EventsCreated() == 53 && ports.FindingsCreated() == 2, "demo-ports-syn.pcap: 53 пакета и 2 находки");
    DbLease db = pool.Take();
    CaptureSummary summary = JobStore(db).GetCapture(ports.Id());
    Check(summary.Tcp() == 53 && summary.FirstPacket() == "2023-11-14T22:13:20Z", "сводка: 53 TCP и время первого пакета");
    Job hosts = Analyze(pool, jobs, processor, "pcap", "hosts.pcap", ReadFile("examples/demo-host-icmp-udp.pcap"));
    Check(hosts.EventsCreated() == 37 && hosts.FindingsCreated() == 3, "demo-host-icmp-udp.pcap: 37 пакетов и 3 находки");
    Job broken = Analyze(pool, jobs, processor, "pcap", "broken.pcap", capture.substr(0, capture.size() - 1));
    Check(broken.Status() == "failed" && broken.ErrorMessage().find("PCAP") != string::npos, "оборванный PCAP: состояние «Ошибка»");
    Check(broken.EventsCreated() == 0, "после ошибки в базе нет частичных событий");
}

void TestAbandoned(DbPool& pool, JobFactory& jobs){
    DbLease db = pool.Take();
    Job created = jobs.Create(db, "auth_log", "stopped.log", "just text\n");
    QueuedJob queued;
    JobQueue queue(db);
    queue.TakeNext(queued);
    Check(queue.FailAbandoned() == 1, "при старте worker брошенное задание найдено");
    Job job;
    JobStore(db).GetForUser(created.Number(), jobs.UserId(), job);
    Check(job.Status() == "failed", "брошенное задание переведено в «Ошибка»");
}

int TakeAll(DbPool& pool, const JobProcessor& processor){
    int count = 0;
    DbLease db = pool.Take();
    QueuedJob job;
    while (JobQueue(db).TakeNext(job)){
        processor.Process(db, job);
        ++count;
    }
    return count;
}

void TestThreads(DbPool& pool, JobFactory& jobs, const JobProcessor& processor){
    DbLease db = pool.Take();
    for (int i = 0; i < 20; ++i){
        jobs.Create(db, "auth_log", "many.log", ReadFile("examples/demo-auth.log"));
    }
    vector<future<int>> threads;
    for (int i = 0; i < 3; ++i){
        threads.push_back(async(launch::async, TakeAll, ref(pool), ref(processor)));
    }
    int taken = 0;
    for (size_t i = 0; i < threads.size(); ++i){
        taken += threads[i].get();
    }
    Check(taken == 20, "3 потока обработали 20 заданий, каждое ровно один раз");
    vector<Job> history = JobStore(db).ListForUser(jobs.UserId(), 0, 20);
    int completed = 0;
    for (size_t i = 0; i < history.size(); ++i){
        completed += history[i].Status() == "completed" ? 1 : 0;
    }
    Check(completed == 20, "все 20 заданий завершены");
    Job last;
    JobStore(db).GetForUser(history[0].Number(), jobs.UserId(), last);
    Check(last.EventsCreated() == 10, "в задании 10 событий, повторной записи нет");
}

int main(){
    string directory = (filesystem::temp_directory_path() / "sea_processor_test").string();
    filesystem::create_directories(directory);
    int status = 0;
    try{
        QueryStore queries(getenv("QUERY_DIRECTORY"));
        DbPool pool(DbConfig(), queries, 4);
        Log log;
        JobProcessor processor(directory, log);
        uint32_t userId = 0;
        {
            DbLease db = pool.Take();
            userId = UserStore(db).Create("analyst", "analyst@example.test", "hash").Id();
        }
        JobFactory jobs(directory, userId);
        TestFiles(pool, jobs, processor);
        TestPcap(pool, jobs, processor);
        TestAbandoned(pool, jobs);
        TestThreads(pool, jobs, processor);
    } catch (const exception& error){
        cout << error.what() << '\n';
        status = 1;
    }
    filesystem::remove_all(directory);
    return status;
}
