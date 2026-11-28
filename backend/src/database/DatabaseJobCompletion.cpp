#include "database/Database.h"

using namespace std;

void Database::completeAnalysisJob(long long jobId, long long processedRecords, const vector<NormalizedEvent>& events, const vector<FindingCandidate>& findings) {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    runTransactionCommand("BEGIN");

    try {
        const vector<long long> eventIds = saveEvents(jobId, events);
        saveFindings(jobId, findings, eventIds);
        markAnalysisJobCompleted(jobId, processedRecords, events.size(), findings.size());
        runTransactionCommand("COMMIT");
    } catch (...) {
        rollbackTransaction();
        throw;
    }
}

void Database::runTransactionCommand(const char* command) {
    ResultPtr result(PQexec(connection_, command), &PQclear);
    if (!result || PQresultStatus(result.get()) != PGRES_COMMAND_OK) {
        throw resultError(result.get(), connection_);
    }
}

void Database::rollbackTransaction() {
    // Ошибка отката не должна заменить исходную ошибку сохранения.
    ResultPtr result(PQexec(connection_, "ROLLBACK"), &PQclear);
}
