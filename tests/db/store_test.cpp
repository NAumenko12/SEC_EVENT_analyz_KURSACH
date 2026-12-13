#include <cstdlib>
#include <future>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#include "database/db_config.h"
#include "database/db_pool.h"
#include "database/query_store.h"
#include "store/event_store.h"
#include "store/finding_store.h"
#include "store/job_queue.h"
#include "store/job_store.h"
#include "store/rule_store.h"
#include "store/session_store.h"
#include "store/source_type_store.h"
#include "store/user_store.h"
#include "taken_jobs.h"

using namespace std;

void Check(bool isOk, const string& text){
    if (!isOk){
        throw runtime_error("ОШИБКА: " + text);
    }
    cout << "OK: " << text << '\n';
}

string TwoDigits(int value){
    return (value < 10 ? "0" : "") + to_string(value);
}

string TimeOfLine(int line){
    return "2026-12-05T" + TwoDigits(10 + line / 3600) + ":" + TwoDigits(line / 60 % 60) + ":" +
           TwoDigits(line % 60) + "Z";
}

Job CreateJob(DbSession& db, uint32_t userId, const string& source, int number){
    NewUpload upload(userId, source, "file" + to_string(number) + ".log");
    upload.SetFile("stored-" + to_string(userId) + "-" + to_string(number), 100, string(64, 'a'));
    Job job;
    JobStore(db).Create(upload, 100000, job);
    return job;
}

vector<Event> MakePackets(int count){
    vector<Event> events;
    for (int line = 1; line <= count; ++line){
        Event event(line, "network_packet", TimeOfLine(line));
        event.SetSource("10.0.0.5", 40000 + line % 1000);
        event.SetDestination("10.0.0.9", line % 1024);
        event.SetProtocol(line % 2 == 0 ? "tcp" : "udp", line % 100 == 0);
        events.push_back(event);
    }
    return events;
}

bool IsDuplicateError(DbSession& db, const string& username, const string& email){
    try{
        UserStore(db).Create(username, email, "hash");
    } catch (const DbError& error){
        return error.IsDuplicate();
    }
    return false;
}

void TestUsers(DbSession& db, User& alice, User& bob){
    UserStore users(db);
    alice = users.Create("alice", "alice@example.com", "hash-a");
    bob = users.Create("bob", "bob@example.com", "hash-b");
    Check(alice.Id() > 0 && alice.Role() == "user", "пользователь создан с ролью user");
    Check(IsDuplicateError(db, "alice", "other@example.com"), "повторное имя даёт ошибку 23505");
    User found;
    Check(users.FindForLogin("alice@example.com", found) && found.Id() == alice.Id(), "вход по почте находит пользователя");
    Check(found.PasswordHash() == "hash-a", "хеш пароля читается из базы");
    Check(!users.FindForLogin("nobody", found), "неизвестный логин не найден");
    Check(users.FindById(bob.Id(), found) && found.Username() == "bob", "поиск по номеру работает");
}

void TestSessions(DbSession& db, const User& alice){
    SessionStore sessions(db);
    string token(64, 'b');
    sessions.Create(alice.Id(), token);
    User found;
    Check(sessions.FindUser(token, found) && found.Id() == alice.Id(), "сессия находит пользователя");
    sessions.Delete(token);
    Check(!sessions.FindUser(token, found), "после выхода сессия не действует");
    sessions.DeleteExpired();
}

void TakeAll(DbPool& pool, TakenJobs& taken){
    DbLease db = pool.Take();
    JobQueue queue(db);
    QueuedJob job;
    while (queue.TakeNext(job)){
        taken.Add(job.Id());
    }
}

void TestQueue(DbPool& pool, int total){
    TakenJobs taken;
    vector<future<void>> workers;
    for (int i = 0; i < 4; ++i){
        workers.push_back(async(launch::async, TakeAll, ref(pool), ref(taken)));
    }
    for (size_t i = 0; i < workers.size(); ++i){
        workers[i].get();
    }
    Check(taken.Unique() == total, "4 потока забрали все " + to_string(total) + " заданий");
    Check(taken.Repeated() == 0, "ни одно задание не досталось двум потокам");
}

uint32_t FindRule(DbSession& db, const string& source, const string& code){
    vector<Rule> rules = RuleStore(db).ListBySource(source);
    for (size_t i = 0; i < rules.size(); ++i){
        if (rules[i].Code() == code){
            return rules[i].Id();
        }
    }
    throw runtime_error("Нет правила " + code);
}

NewFinding MakeFinding(uint32_t ruleId, int lines){
    NewFinding finding(ruleId, "Сканирование портов узла 10.0.0.9");
    finding.SetAddresses("10.0.0.5", "10.0.0.9");
    for (int line = 1; line <= lines; ++line){
        finding.AddLine(line);
    }
    return finding;
}

void TestResults(DbSession& db, const Job& job){
    JobQueue queue(db);
    EventStore(db).AddBatch(job.Id(), MakePackets(2500));
    queue.SetProgress(job.Id(), 50, 1250);
    db.Begin();
    uint32_t findingId = FindingStore(db).Add(job.Id(), MakeFinding(FindRule(db, "pcap", "PORT_SCAN"), 30));
    Check(queue.Complete(job.Id(), 2500), "задание завершено");
    db.Commit();
    Check(findingId > 0, "находка сохранена");
}

void TestReport(DbSession& db, const Job& created, const User& alice){
    Job job;
    Check(JobStore(db).GetForUser(created.Number(), alice.Id(), job), "владелец видит задание по своему номеру");
    Check(job.Id() == created.Id() && job.Number() == 1, "это первое задание Алисы: №1");
    Check(job.Status() == "completed" && job.Progress() == 100, "статус completed и прогресс 100");
    Check(job.EventsCreated() == 2500 && job.FindingsCreated() == 1, "счётчики: 2500 событий и 1 находка");
    Check(job.CreatedAt().size() == 20 && job.FinishedAt().size() == 20, "время в виде 2026-12-05T10:00:00Z");
    CaptureSummary capture = JobStore(db).GetCapture(job.Id());
    Check(capture.Packets() == 2500 && capture.Tcp() == 1250 && capture.Udp() == 1250, "сводка: 2500 пакетов, 1250 TCP, 1250 UDP");
    Check(capture.Truncated() == 25 && capture.FirstPacket() == TimeOfLine(1), "сводка: 25 обрезанных, время первого пакета");
    vector<Finding> findings = FindingStore(db).ListForJob(job.Id(), alice.Id());
    Check(findings.size() == 1 && findings[0].RelatedEvents() == 30, "находка связана с 30 событиями");
    Check(findings[0].Severity() == "high" && !findings[0].Recommendation().empty(), "важность и рекомендация берутся из правила");
    Check(findings[0].Number() == 1, "находки нумеруются по порядку в отчёте");
    EventStore events(db);
    vector<Event> page = events.ListForJob(job.Id(), alice.Id(), 0, 0, 51);
    Check(page.size() == 51 && page.front().LineNumber() == 1 && page.back().LineNumber() == 51, "страница событий: строки 1–51");
    vector<Event> next = events.ListForJob(job.Id(), alice.Id(), 50, 0, 51);
    Check(next.size() == 51 && next.front().LineNumber() == 51, "следующая страница начинается после строки 50");
    Check(events.ListForJob(job.Id(), alice.Id(), 0, findings[0].Number(), 51).size() == 30, "фильтр по находке №1 даёт 30 событий");
    Check(events.ListForJob(job.Id(), alice.Id(), 0, 2, 51).empty(), "находки №2 нет: событий нет");
}

void TestForeignUser(DbSession& db, const Job& job, const User& bob){
    Job found;
    Check(JobStore(db).GetForUser(job.Number(), bob.Id(), found) && found.Id() != job.Id(), "по номеру 1 Боб получает своё задание, а не задание Алисы");
    Check(!JobStore(db).GetForUser(41, bob.Id(), found), "задания с номером больше, чем у Боба, нет");
    Check(EventStore(db).ListForJob(job.Id(), bob.Id(), 0, 0, 50).empty(), "чужие события не видны");
    Check(FindingStore(db).ListForJob(job.Id(), bob.Id()).empty(), "чужие находки не видны");
}

void TestHistory(DbSession& db, const User& bob){
    JobStore jobs(db);
    vector<Job> first = jobs.ListForUser(bob.Id(), 0, 15);
    vector<Job> second = jobs.ListForUser(bob.Id(), first.back().Number(), 15);
    vector<Job> third = jobs.ListForUser(bob.Id(), second.back().Number(), 15);
    Check(first.size() == 15 && second.size() == 15 && third.size() == 10, "история листается страницами 15 + 15 + 10");
    Check(first[0].Number() == 40 && third.back().Number() == 1, "сначала новые задания: от №40 до №1");
}

bool HasError(DbSession& db, const Job& job){
    vector<Event> events = MakePackets(1);
    try{
        EventStore(db).AddBatch(job.Id(), events);
    } catch (const DbError& error){
        return error.IsDuplicate();
    }
    return false;
}

void TestFail(DbSession& db, const User& bob, const Job& failed){
    JobQueue queue(db);
    Check(queue.Fail(failed.Id(), "Файл повреждён"), "задание переведено в failed");
    Check(!queue.Fail(failed.Id(), "ещё раз"), "завершённое задание не меняется повторно");
    Job job;
    JobStore(db).GetForUser(failed.Number(), bob.Id(), job);
    Check(job.Status() == "failed" && job.ErrorMessage() == "Файл повреждён", "текст ошибки берётся из истории");
}

uint32_t CountFindings(DbSession& db, const Job& job, const User& alice){
    Job found;
    JobStore(db).GetForUser(job.Number(), alice.Id(), found);
    return found.FindingsCreated();
}

void TestRollback(DbPool& pool, const Job& job, const User& alice){
    {
        DbLease db = pool.Take();
        db.Begin();
        FindingStore(db).Add(job.Id(), MakeFinding(FindRule(db, "pcap", "SYN_FLOOD"), 5));
        db.Rollback();
        Check(CountFindings(db, job, alice) == 1, "Rollback отменил находку");
    }
    {
        DbLease db = pool.Take();
        db.Begin();
        FindingStore(db).Add(job.Id(), MakeFinding(FindRule(db, "pcap", "SYN_FLOOD"), 5));
    }
    DbLease db = pool.Take();
    Check(CountFindings(db, job, alice) == 1, "незавершённая транзакция откатилась при возврате подключения");
}

void CreateMany(DbPool& pool, uint32_t userId, int from, TakenJobs& numbers){
    DbLease db = pool.Take();
    for (int i = from; i < from + 10; ++i){
        numbers.Add(CreateJob(db, userId, "auth_log", 1000 + i).Number());
    }
}

void TestParallelNumbers(DbPool& pool, const User& alice){
    TakenJobs numbers;
    vector<future<void>> threads;
    for (int i = 0; i < 4; ++i){
        threads.push_back(async(launch::async, CreateMany, ref(pool), alice.Id(), i * 10, ref(numbers)));
    }
    for (size_t i = 0; i < threads.size(); ++i){
        threads[i].get();
    }
    Check(numbers.Unique() == 40 && numbers.Repeated() == 0, "4 потока создали 40 заданий Алисы без повтора номеров");
    DbLease db = pool.Take();
    Job last;
    Check(JobStore(db).GetForUser(41, alice.Id(), last), "номера идут подряд: последний №41");
}

void TestQuota(DbSession& db, const User& bob){
    NewUpload big(bob.Id(), "auth_log", "big.log");
    big.SetFile("stored-quota-big", 1048576, string(64, 'a'));
    Job job;
    Check(!JobStore(db).Create(big, 1, job), "квота 1 МБ: 40 старых файлов + 1 МБ не помещаются");
    Check(!JobStore(db).GetForUser(41, bob.Id(), job), "задание сверх квоты не создано");
    NewUpload small(bob.Id(), "auth_log", "small.log");
    small.SetFile("stored-quota-small", 100, string(64, 'a'));
    Check(JobStore(db).Create(small, 1, job) && job.Number() == 41, "маленький файл в квоту помещается");
}

void Run(DbPool& pool){
    DbLease db = pool.Take();
    User alice;
    User bob;
    TestUsers(db, alice, bob);
    TestSessions(db, alice);
    Check(SourceTypeStore(db).List().size() == 4, "4 типа источников");
    Job aliceJob = CreateJob(db, alice.Id(), "pcap", 0);
    Check(aliceJob.Status() == "queued" && aliceJob.Id() > 0, "загрузка создала задание в очереди");
    vector<Job> bobJobs;
    for (int i = 1; i <= 40; ++i){
        bobJobs.push_back(CreateJob(db, bob.Id(), "auth_log", i));
    }
    Check(bobJobs.front().Number() == 1 && bobJobs.back().Number() == 40, "у Боба свои номера: с 1 по 40");
    TestQueue(pool, 41);
    TestResults(db, aliceJob);
    TestReport(db, aliceJob, alice);
    TestForeignUser(db, aliceJob, bob);
    TestHistory(db, bob);
    Check(HasError(db, aliceJob), "повтор номера строки в задании запрещён");
    TestFail(db, bob, bobJobs[0]);
    TestRollback(pool, aliceJob, alice);
    Check(JobQueue(db).FailAbandoned() == 39, "39 брошенных заданий переведены в failed");
    TestQuota(db, bob);
    TestParallelNumbers(pool, alice);
}

int main(){
    try{
        const char* directory = getenv("QUERY_DIRECTORY");
        QueryStore queries(directory == nullptr ? "database/queries" : directory);
        DbConfig config;
        DbPool pool(config, queries, 4);
        Run(pool);
    } catch (const exception& error){
        cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
