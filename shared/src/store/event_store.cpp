#include "event_store.h"

EventStore::EventStore(DbSession& db) : db(db){}

void EventStore::AddPort(DbParams& params, int port) const{
    if (port < 0){
        params.AddNull();
    } else {
        params.Add(uint32_t(port));
    }
}

void EventStore::Add(uint32_t jobId, const Event& event){
    DbParams params;
    params.Add(jobId);
    params.Add(event.Type());
    params.Add(event.Severity());
    params.AddOptional(event.Outcome());
    params.Add(event.OccurredAt());
    params.AddOptional(event.SourceIp());
    params.AddOptional(event.DestinationIp());
    AddPort(params, event.SourcePort());
    AddPort(params, event.DestinationPort());
    params.AddOptional(event.Protocol());
    if (event.Protocol().empty()){
        params.AddNull();
    } else {
        params.Add(event.Truncated() ? "true" : "false");
    }
    params.AddOptional(event.Username());
    params.AddOptional(event.Message());
    params.Add(event.LineNumber());
    db.Execute("events/add", params);
}

void EventStore::AddAll(uint32_t jobId, const vector<Event>& events){
    for (size_t i = 0; i < events.size(); ++i){
        Add(jobId, events[i]);
    }
}

vector<Event> EventStore::ReadEvents(const DbResult& result) const{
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

// номер находки на сайте это её место в отчёте, переводим его в id_finding
bool EventStore::FindFindingId(uint32_t jobId, uint32_t userId, uint32_t findingNumber, uint32_t& findingId){
    DbParams params;
    params.Add(jobId);
    params.Add(userId);
    DbResult result = db.Execute("findings/ids_for_job", params);
    if (int(findingNumber) > result.RowCount()){
        return false;
    }
    findingId = result.GetUint(int(findingNumber) - 1, "id_finding");
    return true;
}

vector<Event> EventStore::ListForJob(uint32_t jobId, uint32_t userId, uint32_t afterLine, uint32_t findingNumber, int limit){
    // без номера находки отдаём все события задания, иначе только события этой находки
    if (findingNumber == 0){
        DbParams params;
        params.Add(jobId);
        params.Add(userId);
        params.Add(afterLine);
        params.Add(uint32_t(limit));
        return ReadEvents(db.Execute("events/list_for_job", params));
    }
    uint32_t findingId = 0;
    if (!FindFindingId(jobId, userId, findingNumber, findingId)){
        return vector<Event>();
    }
    DbParams params;
    params.Add(findingId);
    params.Add(afterLine);
    params.Add(uint32_t(limit));
    return ReadEvents(db.Execute("events/list_for_finding", params));
}
