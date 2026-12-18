#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "database/db_session.h"
#include "model/event.h"

using namespace std;

// работа с таблицей events (паттерн Repository)
class EventStore{
private:
    DbSession& db;
    void AddPort(DbParams& params, int port) const;
    vector<Event> ReadEvents(const DbResult& result) const;
    bool FindFindingId(uint32_t jobId, uint32_t userId, uint32_t findingNumber, uint32_t& findingId);

public:
    explicit EventStore(DbSession& db);
    void Add(uint32_t jobId, const Event& event);
    void AddAll(uint32_t jobId, const vector<Event>& events);
    vector<Event> ListForJob(uint32_t jobId, uint32_t userId, uint32_t afterLine, uint32_t findingNumber, int limit);
};
