#include "database/Database.h"

#include <chrono>
#include <ctime>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <utility>

using namespace std;

vector<DetectionRule> Database::getEnabledDetectionRules(const string& sourceTypeCode) {
    lock_guard<mutex> lock(mutex_);
    ensureConnected();
    const char* values[]{ sourceTypeCode.c_str() };
    ResultPtr result(
        PQexecParams(
            connection_,
            "SELECT id, code, fk_severity_code, name, description, "
            "       threshold_value, coalesce(time_window_seconds, 0), recommendation "
            "FROM detection_rules "
            "WHERE is_enabled = TRUE "
            "  AND fk_source_type_code = $1 "
            "  AND threshold_value IS NOT NULL "
            "  AND (time_window_seconds IS NOT NULL OR code = 'CRITICAL_SURICATA_ALERT') "
            "ORDER BY id",
            1, nullptr, values, nullptr, nullptr, 0),
        &PQclear);
    if (result == nullptr || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        throw resultError(result.get(), connection_);
    }

    vector<DetectionRule> rules;
    rules.reserve(PQntuples(result.get()));
    for (int row = 0; row < PQntuples(result.get()); ++row) {
        DetectionRule rule{
            stoll(PQgetvalue(result.get(), row, 0)),
            PQgetvalue(result.get(), row, 1),
            PQgetvalue(result.get(), row, 2),
            PQgetvalue(result.get(), row, 3),
            PQgetvalue(result.get(), row, 4),
            stoi(PQgetvalue(result.get(), row, 5)),
            stoi(PQgetvalue(result.get(), row, 6)),
            nullopt,
        };
        if (PQgetisnull(result.get(), row, 7) == 0) {
            rule.recommendation = PQgetvalue(result.get(), row, 7);
        }
        rules.push_back(move(rule));
    }
    return rules;
}
