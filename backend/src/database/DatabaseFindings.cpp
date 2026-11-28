#include "database/Database.h"

#include <chrono>
#include <ctime>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <utility>

using namespace std;

vector<FindingSummary> Database::getFindings(long long jobId, long long userId) {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    const string job = to_string(jobId);
    const string user = to_string(userId);
    const char* values[]{ job.c_str(), user.c_str() };
    ResultPtr result(
        PQexecParams(connection_,
                     "SELECT f.id, f.title, f.fk_severity_code, f.description, "
                     "       host(f.source_ip), "
                     "       to_char(f.first_seen AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), "
                     "       to_char(f.last_seen AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), "
                     "       f.recommendation, COUNT(fe.fk_event_id) "
                     "FROM findings f "
                     "JOIN analysis_jobs j ON j.id = f.fk_job_id "
                     "JOIN uploads u ON u.id = j.fk_upload_id "
                     "LEFT JOIN finding_events fe ON fe.fk_finding_id = f.id "
                     "WHERE f.fk_job_id = $1::BIGINT AND u.fk_user_id = $2::BIGINT "
                     "GROUP BY f.id ORDER BY f.first_seen DESC, f.id DESC",
                     2, nullptr, values, nullptr, nullptr, 0),
        &PQclear);
    if (result == nullptr || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        throw resultError(result.get(), connection_);
    }
    vector<FindingSummary> findings;
    for (int row = 0; row < PQntuples(result.get()); ++row) {
        FindingSummary finding{
            stoll(PQgetvalue(result.get(), row, 0)),
            PQgetvalue(result.get(), row, 1),
            PQgetvalue(result.get(), row, 2),
            PQgetvalue(result.get(), row, 3),
            nullopt,
            PQgetvalue(result.get(), row, 5),
            PQgetvalue(result.get(), row, 6),
            nullopt,
            stoll(PQgetvalue(result.get(), row, 8)),
        };
        if (!PQgetisnull(result.get(), row, 4)) {
            finding.sourceIp = PQgetvalue(result.get(), row, 4);
        }
        if (!PQgetisnull(result.get(), row, 7)) {
            finding.recommendation = PQgetvalue(result.get(), row, 7);
        }
        findings.push_back(move(finding));
    }
    return findings;
}
