#include "database/Database.h"

#include <chrono>
#include <ctime>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <utility>

using namespace std;

CreatedAnalysisJob Database::createUploadAndJob(long long userId, const UploadData& upload) {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    const string sizeBytes = to_string(upload.sizeBytes);
    const string user = to_string(userId);
    const char* values[] = {
        user.c_str(),
        upload.sourceTypeCode.c_str(),
        upload.originalFilename.c_str(),
        upload.storedFilename.c_str(),
        upload.filePath.c_str(),
        upload.mimeType.c_str(),
        sizeBytes.c_str(),
        upload.sha256.c_str(),
    };
    ResultPtr result(
        PQexecParams(
            connection_,
            "WITH new_upload AS ("
            "    INSERT INTO uploads ("
            "        fk_user_id, fk_source_type_code, original_filename, "
            "        stored_filename, file_path, mime_type, size_bytes, sha256"
            "    ) VALUES ("
            "        $1::BIGINT, $2, $3, $4, $5, $6, $7::BIGINT, $8"
            "    ) "
            "    RETURNING id"
            "), new_job AS ("
            "    INSERT INTO analysis_jobs (fk_upload_id) "
            "    SELECT id FROM new_upload "
            "    RETURNING id, fk_upload_id"
            "), history AS ("
            "    INSERT INTO job_status_history ("
            "        fk_job_id, fk_old_status_code, fk_new_status_code, message"
            "    ) "
            "    SELECT id, NULL, 'queued', 'Задание создано' FROM new_job "
            "    RETURNING fk_job_id"
            ") "
            "SELECT id, fk_upload_id FROM new_job "
            "WHERE EXISTS (SELECT 1 FROM history)",
            8,
            nullptr,
            values,
            nullptr,
            nullptr,
            0),
        &PQclear);

    if (result == nullptr || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        throw connectionError(connection_);
    }
    if (PQntuples(result.get()) != 1) {
        throw runtime_error("Не удалось создать задание анализа");
    }
    const int jobIdColumn = PQfnumber(result.get(), "id");
    const int uploadIdColumn = PQfnumber(result.get(), "fk_upload_id");
    if (jobIdColumn < 0 || uploadIdColumn < 0) {
        throw runtime_error("PostgreSQL returned an unexpected result");
    }
    return CreatedAnalysisJob{
        stoll(PQgetvalue(result.get(), 0, uploadIdColumn)),
        stoll(PQgetvalue(result.get(), 0, jobIdColumn)),
    };
}

optional<AnalysisJob> Database::getAnalysisJob(long long jobId, long long userId) {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    const string id = to_string(jobId);
    const string user = to_string(userId);
    const char* values[]{ id.c_str(), user.c_str() };
    ResultPtr result(
        PQexecParams(
            connection_,
            "SELECT job.id, job.fk_upload_id, job.fk_status_code, job.progress, "
            "job.processed_records, job.events_created, job.findings_created, "
            "job.error_message, upload.original_filename, upload.sha256, "
            "to_char(upload.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), "
            "to_char(job.finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), upload.fk_source_type_code "
            "FROM analysis_jobs AS job "
            "JOIN uploads AS upload ON upload.id = job.fk_upload_id "
            "WHERE job.id = $1::BIGINT AND upload.fk_user_id = $2::BIGINT",
            2, nullptr, values, nullptr, nullptr, 0),
        &PQclear);
    if (result == nullptr || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        throw connectionError(connection_);
    }
    if (PQntuples(result.get()) == 0) {
        return nullopt;
    }

    AnalysisJob job{
        stoll(PQgetvalue(result.get(), 0, 0)),
        stoll(PQgetvalue(result.get(), 0, 1)),
        PQgetvalue(result.get(), 0, 2),
        stoi(PQgetvalue(result.get(), 0, 3)),
        stoll(PQgetvalue(result.get(), 0, 4)),
        stoll(PQgetvalue(result.get(), 0, 5)),
        stoi(PQgetvalue(result.get(), 0, 6)),
        nullopt,
        PQgetvalue(result.get(), 0, 8),
        PQgetvalue(result.get(), 0, 9),
        PQgetvalue(result.get(), 0, 10),
        nullopt,
        PQgetvalue(result.get(), 0, 12),
    };
    if (PQgetisnull(result.get(), 0, 7) == 0) {
        job.errorMessage = PQgetvalue(result.get(), 0, 7);
    }
    if (!PQgetisnull(result.get(), 0, 11)) {
        job.finishedAt = PQgetvalue(result.get(), 0, 11);
    }
    return job;
}

optional<AnalysisTask> Database::takeNextAnalysisJob() {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    ResultPtr result(PQexec(connection_,
                            "WITH next_job AS ("
                            "    SELECT id FROM analysis_jobs "
                            "    WHERE fk_status_code = 'queued' "
                            "    ORDER BY created_at, id "
                            "    FOR UPDATE SKIP LOCKED LIMIT 1"
                            "), changed AS ("
                            "    UPDATE analysis_jobs SET "
                            "        fk_status_code = 'processing', progress = 1, "
                            "        error_message = NULL, started_at = CURRENT_TIMESTAMP, "
                            "        finished_at = NULL "
                            "    WHERE id = (SELECT id FROM next_job) "
                            "    RETURNING id, fk_upload_id"
                            "), history AS ("
                            "    INSERT INTO job_status_history ("
                            "        fk_job_id, fk_old_status_code, fk_new_status_code, message"
                            "    ) "
                            "    SELECT id, 'queued', 'processing', 'Worker начал обработку' "
                            "    FROM changed RETURNING fk_job_id"
                            ") "
                            "SELECT changed.id, changed.fk_upload_id, "
                            "       uploads.fk_source_type_code, uploads.file_path "
                            "FROM changed JOIN uploads ON uploads.id = changed.fk_upload_id "
                            "WHERE EXISTS (SELECT 1 FROM history)"),
                     &PQclear);
    if (result == nullptr || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        throw connectionError(connection_);
    }
    if (PQntuples(result.get()) == 0) {
        return nullopt;
    }
    return AnalysisTask{
        stoll(PQgetvalue(result.get(), 0, 0)),
        stoll(PQgetvalue(result.get(), 0, 1)),
        PQgetvalue(result.get(), 0, 2),
        PQgetvalue(result.get(), 0, 3),
    };
}
