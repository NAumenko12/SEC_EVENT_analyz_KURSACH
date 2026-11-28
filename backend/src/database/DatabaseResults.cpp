#include "database/Database.h"

using namespace std;

vector<JobListItem> Database::getJobHistory(long long userId, long long before) {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    const string owner = to_string(userId);
    const string cursor = to_string(before);
    const char* values[]{owner.c_str(), cursor.c_str()};
    ResultPtr result(PQexecParams(connection_,
        "SELECT j.id, u.original_filename, u.fk_source_type_code, j.fk_status_code, "
        "to_char(j.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') "
        "FROM analysis_jobs j JOIN uploads u ON u.id = j.fk_upload_id "
        "WHERE u.fk_user_id = $1 AND ($2::bigint = 0 OR j.id < $2) "
        "ORDER BY j.id DESC LIMIT 51",
        2, nullptr, values, nullptr, nullptr, 0), &PQclear);
    if (!result || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        throw resultError(result.get(), connection_);
    }
    vector<JobListItem> jobs;
    for (int row = 0; row < PQntuples(result.get()); ++row) {
        jobs.push_back({
            stoll(PQgetvalue(result.get(), row, 0)),
            PQgetvalue(result.get(), row, 1),
            PQgetvalue(result.get(), row, 2),
            PQgetvalue(result.get(), row, 3),
            PQgetvalue(result.get(), row, 4),
        });
    }
    return jobs;
}

vector<JobEvent> Database::getJobEvents(long long jobId, long long userId, long long after, long long findingId) {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    const string job = to_string(jobId);
    const string owner = to_string(userId);
    const string cursor = to_string(after);
    const string finding = to_string(findingId);
    const char* values[]{job.c_str(), owner.c_str(), cursor.c_str(), finding.c_str()};
    ResultPtr result(PQexecParams(connection_,
        "SELECT e.id, to_char(e.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), "
        "e.fk_event_type_code, e.fk_severity_code, host(e.source_ip), host(e.destination_ip), "
        "left(e.message, 1000), coalesce(e.source_line_number, 0) "
        "FROM events e JOIN analysis_jobs j ON j.id = e.fk_job_id JOIN uploads u ON u.id = j.fk_upload_id "
        "WHERE j.id = $1 AND u.fk_user_id = $2 AND e.id > $3 AND ($4::bigint = 0 OR EXISTS ("
        "SELECT 1 FROM finding_events fe JOIN findings f ON f.id = fe.fk_finding_id "
        "WHERE fe.fk_event_id = e.id AND f.id = $4 AND f.fk_job_id = j.id)) ORDER BY e.id LIMIT 51",
        4, nullptr, values, nullptr, nullptr, 0), &PQclear);
    if (!result || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        throw resultError(result.get(), connection_);
    }
    vector<JobEvent> events;
    for (int row = 0; row < PQntuples(result.get()); ++row) {
        events.push_back({
            stoll(PQgetvalue(result.get(), row, 0)),
            PQgetvalue(result.get(), row, 1),
            PQgetvalue(result.get(), row, 2),
            PQgetvalue(result.get(), row, 3),
            PQgetvalue(result.get(), row, 4),
            PQgetvalue(result.get(), row, 5),
            PQgetvalue(result.get(), row, 6),
            stoll(PQgetvalue(result.get(), row, 7)),
        });
    }
    return events;
}
