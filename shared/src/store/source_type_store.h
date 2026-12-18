#pragma once
#include <vector>
#include "database/db_session.h"
#include "model/source_type.h"

using namespace std;

// список типов файлов из справочника
class SourceTypeStore{
private:
    DbSession& db;

public:
    explicit SourceTypeStore(DbSession& db);
    vector<SourceType> List();
};
