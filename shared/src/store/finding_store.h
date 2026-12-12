#pragma once
#include <cstdint>
#include <vector>
#include "database/db_session.h"
#include "model/finding.h"
#include "model/new_finding.h"

using namespace std;

class FindingStore{
private:
    DbSession& db;
    string LinesArray(const vector<long long>& lines) const;

public:
    explicit FindingStore(DbSession& db);
    uint32_t Add(uint32_t jobId, const NewFinding& finding);
    vector<Finding> ListForJob(uint32_t jobId, uint32_t userId);
};
