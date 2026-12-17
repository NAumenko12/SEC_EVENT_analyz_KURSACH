#include <filesystem>
#include <iostream>
#include "api_client.h"
#include "store/event_store.h"
#include "store/finding_store.h"
#include "store/job_queue.h"
#include "store/job_store.h"
#include "store/user_store.h"
#include "../check.h"

using namespace std;

const string LOG = "Dec  5 10:00:01 host sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2\n";
const string PCAP = string("\xd4\xc3\xb2\xa1", 4) + string(20, '\0');

string Register(ApiClient& api, const string& name){
    api.Post("/api/auth/register", "", json({{"username", name}, {"email", name + "@example.test"},
                                             {"password", "test-only-long-password"}}).dump());
    return api.Body()["token"];
}

void SavePackets(DbSession& db, uint32_t jobId){
    vector<Event> events;
    NewFinding finding(5, "Сканирование портов");
    for (int line = 1; line <= 53; ++line){
        Event event(line, "network_packet", "2026-12-05T10:00:" + string(line < 10 ? "0" : "") + to_string(line) + "Z");
        event.SetProtocol(line <= 50 ? "tcp" : "udp", line == 53);
        event.SetMessage("Пакет " + to_string(line));
        events.push_back(event);
        if (line <= 20){
            finding.AddLine(line);
        }
    }
    db.Begin();
    EventStore(db).AddAll(jobId, events);
    FindingStore(db).Add(jobId, finding);
    JobQueue(db).Complete(jobId, 53);
    db.Commit();
}

void FinishQueue(ApiClient& api){
    DbLease db = api.Pool().Take();
    User owner;
    Job pcap;
    UserStore(db).FindForLogin("owner", owner);
    JobStore(db).GetForUser(1, owner.Id(), pcap);
    JobQueue queue(db);
    QueuedJob job;
    while (queue.TakeNext(job)){
        if (job.Id() == pcap.Id()){
            SavePackets(db, job.Id());
        } else {
            queue.Fail(job.Id(), "Файл повреждён");
        }
    }
}

void TestNewJob(ApiClient& api, const string& owner, const string& other){
    Check(api.Get("/api/jobs/1", owner) == 200 && api.Body()["status"] == "queued", "новое задание №1 ждёт обработки");
    Check(!api.Body().contains("id") && api.Body()["finishedAt"].is_null(), "внутреннего id нет, время окончания пустое");
    Check(api.Get("/api/jobs/1", other) == 404, "чужое задание: 404");
    Check(api.Get("/api/jobs/1/events", other) == 404, "чужие события: 404");
    Check(api.Get("/api/jobs/99999999999", owner) == 404, "слишком большой номер: 404, а не ошибка базы");
}

void TestReport(ApiClient& api, const string& owner){
    Check(api.Get("/api/jobs/1", owner) == 200 && api.Body()["eventsCreated"] == 53, "готовое задание: 53 события");
    json capture = api.Body()["capture"];
    Check(capture["tcp"] == 50 && capture["udp"] == 3 && capture["truncated"] == 1, "сводка PCAP: 50 TCP, 3 UDP, 1 обрезан");
    Check(api.Get("/api/jobs/1/findings", owner) == 200 && api.Body().size() == 1, "одна находка");
    Check(api.Body()[0]["relatedEvents"] == 20 && api.Body()[0]["severity"] == "high", "находка: 20 событий, важность из правила");
    Check(api.Body()[0]["lastSeen"] == "2026-12-05T10:00:20Z", "период находки по событиям");
    Check(api.Get("/api/jobs/1/events", owner) == 200 && api.Body()["items"].size() == 50, "первая страница событий: 50");
    Check(api.Body()["nextCursor"] == "50", "курсор — номер последней записи");
    Check(api.Get("/api/jobs/1/events?after=50", owner) == 200 && api.Body()["items"].size() == 3, "вторая страница: 3 события");
    Check(api.Get("/api/jobs/1/events?finding=1", owner) == 200 && api.Body()["items"].size() == 20, "события находки №1: 20");
    Check(api.Get("/api/jobs/1/events?after=abc", owner) == 400, "after=abc: 400");
    Check(api.Get("/api/jobs/2", owner) == 200 && api.Body()["errorMessage"] == "Файл повреждён", "текст ошибки задания");
}

void TestHistory(ApiClient& api, const string& owner, const string& other){
    for (int i = 0; i < 51; ++i){
        api.Upload(owner, "auth_log", "many.log", LOG);
    }
    Check(api.Get("/api/jobs", owner) == 200 && api.Body()["items"].size() == 50, "история: первая страница 50");
    Check(api.Body()["items"][0]["number"] == 53 && api.Body()["nextCursor"] == "4", "сначала новые: №53…№4");
    Check(api.Get("/api/jobs?before=4", owner) == 200 && api.Body()["items"].size() == 3, "вторая страница: 3");
    Check(api.Get("/api/jobs", other) == 200 && api.Body()["items"].empty(), "у другого пользователя история пустая");
    Check(api.Get("/api/jobs?before=-1", owner) == 400, "before=-1: 400");
}

int main(){
    string directory = (filesystem::temp_directory_path() / "sea_job_test").string();
    int status = 0;
    try{
        ApiClient api(directory);
        string owner = Register(api, "owner");
        string other = Register(api, "other");
        api.Upload(owner, "pcap", "capture.pcap", PCAP);
        api.Upload(owner, "auth_log", "auth.log", LOG);
        TestNewJob(api, owner, other);
        FinishQueue(api);
        TestReport(api, owner);
        TestHistory(api, owner, other);
    } catch (const exception& error){
        cout << error.what() << '\n';
        status = 1;
    }
    filesystem::remove_all(directory);
    return status;
}
