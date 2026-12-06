#pragma once
#include <map>
#include <memory>
#include <string>
#include "database/db_session.h"
#include "model/queued_job.h"
#include "parsers/log_parser.h"
#include "rules/detector.h"

using namespace std;

class JobProcessor{
private:
    string uploadDirectory;
    map<string, unique_ptr<LogParser>> parsers;
    Detector detector;
    const LogParser& FindParser(const string& source) const;
    void Analyze(DbSession& db, const QueuedJob& job) const;
    void Save(DbSession& db, const QueuedJob& job, const ParseResult& result, const vector<NewFinding>& findings) const;
    void Fail(DbSession& db, const QueuedJob& job, const string& message) const;

public:
    explicit JobProcessor(const string& uploadDirectory);
    void Process(DbSession& db, const QueuedJob& job) const;
};
