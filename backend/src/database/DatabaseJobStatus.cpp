#include "database/Database.h"

using namespace std;

void Database::markAnalysisJobCompleted(long long jobId, long long processedRecords, size_t eventsCreated, size_t findingsCreated) {
    const string id = to_string(jobId);
    const string records = to_string(processedRecords);
    const string eventCount = to_string(eventsCreated);
    const string findingCount = to_string(findingsCreated);
    const char* values[]{
        id.c_str(),
        records.c_str(),
        eventCount.c_str(),
        findingCount.c_str(),
    };
    ResultPtr result(
        PQexecParams(
            connection_,
            "WITH changed AS ("
            "    UPDATE analysis_jobs SET "
            "        fk_status_code = 'completed', progress = 100, "
            "        processed_records = $2::BIGINT, "
            "        events_created = $3::BIGINT, "
            "        findings_created = $4::INTEGER, "
            "        finished_at = CURRENT_TIMESTAMP "
            "    WHERE id = $1::BIGINT AND fk_status_code = 'processing' "
            "    RETURNING id"
            "), history AS ("
            "    INSERT INTO job_status_history ("
            "        fk_job_id, fk_old_status_code, fk_new_status_code, message"
            "    ) SELECT id, 'processing', 'completed', 'Обработка завершена' "
            "      FROM changed RETURNING fk_job_id"
            ") SELECT COUNT(*) FROM history",
            4, nullptr, values, nullptr, nullptr, 0),
        &PQclear);
    if (result == nullptr || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        throw resultError(result.get(), connection_);
    }
    if (stoll(PQgetvalue(result.get(), 0, 0)) != 1) {
        throw runtime_error("Задание нельзя завершить в текущем состоянии");
    }
}

void Database::failAnalysisJob(long long jobId, const string& message) {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    const string id = to_string(jobId);
    const char* values[]{ id.c_str(), message.c_str() };
    ResultPtr result(
        PQexecParams(
            connection_,
            "WITH changed AS ("
            "    UPDATE analysis_jobs SET "
            "        fk_status_code = 'failed', error_message = $2, "
            "        finished_at = CURRENT_TIMESTAMP "
            "    WHERE id = $1::BIGINT "
            "      AND fk_status_code IN ('queued', 'processing') "
            "    RETURNING id, fk_status_code"
            "), history AS ("
            "    INSERT INTO job_status_history ("
            "        fk_job_id, fk_old_status_code, fk_new_status_code, message"
            "    ) SELECT changed.id, "
            "             CASE WHEN analysis_jobs.started_at IS NULL "
            "                  THEN 'queued' ELSE 'processing' END, "
            "             'failed', $2 "
            "      FROM changed JOIN analysis_jobs ON analysis_jobs.id = changed.id "
            "    RETURNING fk_job_id"
            ") SELECT COUNT(*) FROM history",
            2, nullptr, values, nullptr, nullptr, 0),
        &PQclear);
    if (result == nullptr || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        throw connectionError(connection_);
    }
    if (stoll(PQgetvalue(result.get(), 0, 0)) != 1) {
        throw runtime_error("Задание нельзя перевести в состояние ошибки");
    }
}
