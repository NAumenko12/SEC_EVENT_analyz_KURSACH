#include "event_store.h"
json EventStore::TextOrNull(const string& value) const{
    if (value.empty()){
        return nullptr;
    }
    return value;
}

json EventStore::PortOrNull(int port) const{
    if (port < 0){
        return nullptr;
    }
    return port;
}

EventStore::EventStore(DbSession& db) : db(db), batchSize(1000){}

string EventStore::ToJson(const vector<Event>& events, size_t from, size_t to) const{
    json rows = json::array();
    for (size_t i = from; i < to; ++i){
        const Event& event = events[i];
        rows.push_back({
            {"type", event.Type()},
            {"severity", event.Severity()},
            {"outcome", TextOrNull(event.Outcome())},
            {"occurred_at", event.OccurredAt()},
            {"source_ip", TextOrNull(event.SourceIp())},
            {"destination_ip", TextOrNull(event.DestinationIp())},
            {"source_port", PortOrNull(event.SourcePort())},
            {"destination_port", PortOrNull(event.DestinationPort())},
            {"protocol", TextOrNull(event.Protocol())},
            {"truncated", event.Protocol().empty() ? json(nullptr) : json(event.Truncated())},
            {"username", TextOrNull(event.Username())},
            {"message", TextOrNull(event.Message())},
            {"line", event.LineNumber()}
        });
    }
    return rows.dump(-1, ' ', false, json::error_handler_t::replace);
}

void EventStore::AddBatch(uint32_t jobId, const vector<Event>& events){
    for (size_t from = 0; from < events.size(); from += batchSize){
        size_t to = min(events.size(), from + batchSize);
        DbParams params;
        params.Add(jobId);
        params.Add(ToJson(events, from, to));
        db.Execute("events/add_batch", params);
    }
}

vector<Event> EventStore::ListForJob(uint32_t jobId, uint32_t userId, uint32_t afterLine, uint32_t findingNumber, int limit){
    DbParams params;
    params.Add(jobId);
    params.Add(userId);
    params.Add(afterLine);
    params.Add(findingNumber);
    params.Add(limit);
    DbResult result = db.Execute("events/list_for_job", params);
    vector<Event> events;
    for (int row = 0; row < result.RowCount(); ++row){
        Event event(result.GetUint(row, "line_number"), result.GetText(row, "type"), result.GetText(row, "occurred_at"));
        event.SetSeverity(result.GetText(row, "severity"));
        event.SetSource(result.GetText(row, "source_ip"), -1);
        event.SetDestination(result.GetText(row, "destination_ip"), -1);
        event.SetMessage(result.GetText(row, "message"));
        events.push_back(event);
    }
    return events;
}
