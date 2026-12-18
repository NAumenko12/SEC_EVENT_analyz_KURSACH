#include "job_processor.h"
#include <filesystem>
#include "parsers/nginx_log_parser.h"
#include "parsers/parse_error.h"
#include "parsers/pcap_parser.h"
#include "parsers/ssh_log_parser.h"
#include "parsers/suricata_parser.h"
#include "progress/job_progress.h"
#include "store/event_store.h"
#include "store/finding_store.h"
#include "store/job_queue.h"
#include "store/rule_store.h"

JobProcessor::JobProcessor(const string& uploadDirectory, Log& log) : uploadDirectory(uploadDirectory), log(log){
    parsers["auth_log"] = make_unique<SshLogParser>();
    parsers["nginx_access"] = make_unique<NginxLogParser>();
    parsers["pcap"] = make_unique<PcapParser>();
    parsers["suricata_eve"] = make_unique<SuricataParser>();
}

const LogParser& JobProcessor::FindParser(const string& source) const{
    auto parser = parsers.find(source);
    if (parser == parsers.end()){
        throw ParseError("Разбор файлов этого типа пока не поддерживается");
    }
    return *parser->second;
}

void JobProcessor::Analyze(DbSession& db, const QueuedJob& job) const{
    const LogParser& parser = FindParser(job.Source());
    string path = (filesystem::path(uploadDirectory) / job.StoredName()).string();
    error_code error;
    int32_t size = int32_t(filesystem::file_size(path, error));
    if (error){
        throw ParseError("Загруженный файл не найден на сервере");
    }
    ParseResult result(size);
    JobProgress progress(db, job.Id());
    // подписываем запись прогресса в базу на разбор (паттерн Observer)
    result.Attach(&progress);
    parser.Parse(path, result);
    JobQueue(db).SetProgress(job.Id(), 90, result.Records());
    vector<NewFinding> findings = detector.Run(RuleStore(db).ListBySource(job.Source()), result.Events());
    Save(db, job, result, findings);
}

void JobProcessor::Save(DbSession& db, const QueuedJob& job, const ParseResult& result, const vector<NewFinding>& findings) const{
    // события, находки и статус completed сохраняются одной транзакцией
    db.Begin();
    EventStore(db).AddAll(job.Id(), result.Events());
    FindingStore findingStore(db);
    for (size_t i = 0; i < findings.size(); ++i){
        findingStore.Add(job.Id(), findings[i]);
    }
    if (!JobQueue(db).Complete(job.Id(), result.Records())){
        throw runtime_error("Задание уже не находится в обработке");
    }
    db.Commit();
}

// откат транзакции, поэтому частичных событий в базе не остаётся
void JobProcessor::Fail(DbSession& db, const QueuedJob& job, const string& message) const{
    db.Rollback();
    JobQueue(db).Fail(job.Id(), message);
}

void JobProcessor::Process(DbSession& db, const QueuedJob& job) const{
    string name = "Задание " + to_string(job.Id());
    try{
        Analyze(db, job);
        log.Write(name + " завершено");
    } catch (const ParseError& error){
        Fail(db, job, error.what());
        log.Write(name + ": ошибка разбора: " + error.what());
    } catch (const exception& error){
        Fail(db, job, "Не удалось обработать файл из-за внутренней ошибки");
        log.Write(name + ": внутренняя ошибка: " + error.what());
    }
}
