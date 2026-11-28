#include "WorkerApplication.h"

#include "detection/DetectionEngine.h"
#include "pcap/PcapReader.h"
#include "suricata/SuricataParser.h"

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <thread>

using namespace std;

int WorkerApplication::run() {
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
    try {
        Database database(databaseConfig());
        cout << "Worker ожидает задания в PostgreSQL\n";
        while (running_) {
            auto task = database.takeNextAnalysisJob();
            if (!task) {
                this_thread::sleep_for(chrono::seconds(1));
                continue;
            }
            processJob(database, *task);
        }
        cout << "Worker остановлен\n";
        return EXIT_SUCCESS;
    } catch (const exception& error) {
        cerr << "Worker не запущен: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
}

void WorkerApplication::stop(int) {
    running_ = 0;
}

string WorkerApplication::environment(const char* name, const char* fallback) {
    const char* value = getenv(name);
    return value == nullptr ? fallback : value;
}

void WorkerApplication::processJob(Database& database, const AnalysisTask& task) {
    try {
        analyzeFile(database, task);
    } catch (const PcapReadError& error) {
        database.failAnalysisJob(task.jobId, error.what());
    } catch (const SuricataReadError& error) {
        database.failAnalysisJob(task.jobId, error.what());
    } catch (const exception& error) {
        cerr << "Задание " << task.jobId << ": " << error.what() << '\n';
        database.failAnalysisJob(task.jobId, "Не удалось обработать загруженный файл");
    }
}

void WorkerApplication::analyzeFile(Database& database, const AnalysisTask& task) {
    const ParseResult parsed = readFile(task);
    const vector<DetectionRule> rules = database.getEnabledDetectionRules(task.sourceTypeCode);
    DetectionEngine engine;
    const vector<FindingCandidate> findings = engine.analyze(parsed.events, rules);
    database.completeAnalysisJob(task.jobId, parsed.processedRecords, parsed.events, findings);
    cout << "Задание " << task.jobId << " завершено: "
         << parsed.events.size() << " событий, " << findings.size() << " находок\n";
}

Database::Config WorkerApplication::databaseConfig() {
    return {
        environment("DATABASE_HOST", "127.0.0.1"),
        environment("DATABASE_PORT", "5433"),
        environment("DATABASE_NAME", "sec_event_anal"),
        environment("DATABASE_USER", "sea_admin"),
        environment("DATABASE_PASSWORD", "sea_local_development"),
        "security-event-analyzer-worker",
    };
}
