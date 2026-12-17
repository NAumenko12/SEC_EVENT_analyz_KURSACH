#pragma once
#include <cstdint>
#include <string>
#include "database/db_session.h"
#include "model/job.h"

using namespace std;

class JobFactory{
private:
    string directory;
    uint32_t userId;
    int created;

public:
    JobFactory(const string& directory, uint32_t userId);
    Job Create(DbSession& db, const string& source, const string& name, const string& content);
    uint32_t UserId() const;
};
