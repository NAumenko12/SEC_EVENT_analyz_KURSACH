#include "database/Database.h"

using namespace std;

CaptureSummary Database::getCaptureSummary(long long jobId, long long userId) {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    const string job = to_string(jobId);
    const string owner = to_string(userId);
    const char* values[]{job.c_str(), owner.c_str()};
    ResultPtr result(PQexecParams(connection_,
        "SELECT COUNT(*), COUNT(*) FILTER (WHERE e.protocol = 'TCP'), "
        "COUNT(*) FILTER (WHERE e.protocol = 'UDP'), COUNT(*) FILTER (WHERE e.capture_truncated), "
        "COUNT(e.capture_truncated), "
        "to_char(MIN(e.occurred_at) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"'), "
        "to_char(MAX(e.occurred_at) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') "
        "FROM events e JOIN analysis_jobs j ON j.id = e.fk_job_id JOIN uploads u ON u.id = j.fk_upload_id "
        "WHERE j.id = $1 AND u.fk_user_id = $2 AND u.fk_source_type_code = 'pcap' AND e.fk_event_type_code = 'network_packet'",
        2, nullptr, values, nullptr, nullptr, 0), &PQclear);
    if (!result || PQresultStatus(result.get()) != PGRES_TUPLES_OK || PQntuples(result.get()) != 1) {
        throw resultError(result.get(), connection_);
    }
    return {
        stoll(PQgetvalue(result.get(), 0, 0)),
        stoll(PQgetvalue(result.get(), 0, 1)),
        stoll(PQgetvalue(result.get(), 0, 2)),
        stoll(PQgetvalue(result.get(), 0, 3)),
        stoll(PQgetvalue(result.get(), 0, 4)),
        PQgetvalue(result.get(), 0, 5),
        PQgetvalue(result.get(), 0, 6),
    };
}
