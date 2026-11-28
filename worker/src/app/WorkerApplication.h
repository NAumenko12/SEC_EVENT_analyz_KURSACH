#pragma once

#include "database/Database.h"
#include "ParseResult.h"

#include <csignal>
#include <string>

using namespace std;

class WorkerApplication {
public:
    int run();

private:
    static inline volatile sig_atomic_t running_ = 1;

    static void stop(int signal);
    Database::Config databaseConfig();
    string environment(const char* name, const char* fallback);
    void processJob(Database& database, const AnalysisTask& task);
    ParseResult readFile(const AnalysisTask& task);
    void analyzeFile(Database& database, const AnalysisTask& task);
};
