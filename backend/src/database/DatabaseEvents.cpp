#include "database/Database.h"

#include <stdexcept>
#include <string>

using namespace std;

vector<long long> Database::saveEvents(long long jobId, const vector<NormalizedEvent>& events) {
    vector<long long> eventIds;
    eventIds.reserve(events.size());
    for (const auto& event : events) {
        eventIds.push_back(saveEvent(jobId, event));
    }
    return eventIds;
}

long long Database::saveEvent(long long jobId, const NormalizedEvent& event) {
    const string job = to_string(jobId);
    const string occurredAt = timestampValue(event.occurredAt);
    const string sourcePort = event.sourcePort ? to_string(*event.sourcePort) : string();
    const string destinationPort = event.destinationPort
                                       ? to_string(*event.destinationPort)
                                       : string();
    const string lineNumber = to_string(event.sourceLineNumber);
    const char* values[]{
        job.c_str(),
        event.eventType.c_str(),
        event.severity.c_str(),
        event.outcome ? event.outcome->c_str() : nullptr,
        occurredAt.c_str(),
        event.sourceIp ? event.sourceIp->c_str() : nullptr,
        event.destinationIp ? event.destinationIp->c_str() : nullptr,
        event.sourcePort ? sourcePort.c_str() : nullptr,
        event.destinationPort ? destinationPort.c_str() : nullptr,
        event.hostname ? event.hostname->c_str() : nullptr,
        event.username ? event.username->c_str() : nullptr,
        event.processName ? event.processName->c_str() : nullptr,
        event.message.c_str(),
        event.rawEvent.c_str(),
        lineNumber.c_str(),
        event.protocol.empty() ? nullptr : event.protocol.c_str(),
        event.eventType == "network_packet" ? (event.captureTruncated ? "true" : "false") : nullptr,
    };
    const char* query =
        "INSERT INTO events ("
        "fk_job_id, fk_event_type_code, fk_severity_code, "
        "fk_outcome_code, occurred_at, source_ip, destination_ip, "
        "source_port, destination_port, hostname, username, "
        "process_name, message, raw_event, source_line_number, protocol, capture_truncated"
        ") VALUES ("
        "$1::BIGINT, $2, $3, $4, $5::TIMESTAMPTZ, $6::INET, "
        "$7::INET, $8::INTEGER, $9::INTEGER, $10, $11, $12, "
        "$13, $14, $15::BIGINT, $16, $17::BOOLEAN) RETURNING id";
    ResultPtr result(
        PQexecParams(connection_, query, 17, nullptr, values, nullptr, nullptr, 0),
        &PQclear);
    if (result == nullptr || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        throw resultError(result.get(), connection_);
    }
    return stoll(PQgetvalue(result.get(), 0, 0));
}

void Database::saveFindings(long long jobId, const vector<FindingCandidate>& findings, const vector<long long>& eventIds) {
    for (const auto& finding : findings) {
        const long long findingId = saveFinding(jobId, finding);
        saveFindingEvents(findingId, finding.eventIndexes, eventIds);
    }
}

long long Database::saveFinding(long long jobId, const FindingCandidate& finding) {
    const string job = to_string(jobId);
    const string rule = to_string(finding.ruleId);
    const string firstSeen = timestampValue(finding.firstSeen);
    const string lastSeen = timestampValue(finding.lastSeen);
    const char* values[]{
        job.c_str(),
        rule.c_str(),
        finding.severity.c_str(),
        finding.title.c_str(),
        finding.description.c_str(),
        finding.sourceIp ? finding.sourceIp->c_str() : nullptr,
        finding.destinationIp ? finding.destinationIp->c_str() : nullptr,
        finding.username ? finding.username->c_str() : nullptr,
        firstSeen.c_str(),
        lastSeen.c_str(),
        finding.recommendation ? finding.recommendation->c_str() : nullptr,
    };
    const char* query =
        "INSERT INTO findings ("
        "fk_job_id, fk_rule_id, fk_severity_code, title, description, "
        "source_ip, destination_ip, username, first_seen, last_seen, recommendation"
        ") VALUES ("
        "$1::BIGINT, $2::BIGINT, $3, $4, $5, $6::INET, $7::INET, "
        "$8, $9::TIMESTAMPTZ, $10::TIMESTAMPTZ, $11) RETURNING id";
    ResultPtr result(
        PQexecParams(connection_, query, 11, nullptr, values, nullptr, nullptr, 0),
        &PQclear);
    if (result == nullptr || PQresultStatus(result.get()) != PGRES_TUPLES_OK) {
        throw resultError(result.get(), connection_);
    }
    return stoll(PQgetvalue(result.get(), 0, 0));
}

void Database::saveFindingEvents(long long findingId, const vector<size_t>& eventIndexes, const vector<long long>& eventIds) {
    const string finding = to_string(findingId);
    for (size_t index : eventIndexes) {
        if (index >= eventIds.size()) {
            throw runtime_error("Находка ссылается на отсутствующее событие");
        }
        const string event = to_string(eventIds[index]);
        const char* values[]{ finding.c_str(), event.c_str() };
        ResultPtr result(
            PQexecParams(connection_,
                         "INSERT INTO finding_events (fk_finding_id, fk_event_id) "
                         "VALUES ($1::BIGINT, $2::BIGINT)",
                         2, nullptr, values, nullptr, nullptr, 0),
            &PQclear);
        if (result == nullptr || PQresultStatus(result.get()) != PGRES_COMMAND_OK) {
            throw resultError(result.get(), connection_);
        }
    }
}
