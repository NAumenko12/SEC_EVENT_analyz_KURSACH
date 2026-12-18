#pragma once
#include <string>
#include "db_params.h"
#include "db_result.h"

using namespace std;

// общий интерфейс работы с базой, через него хранилища не знают, откуда подключение
class DbSession{
public:
    virtual ~DbSession() {}
    virtual DbResult Execute(const string& query, const DbParams& params) = 0;
    virtual void Begin() = 0;
    virtual void Commit() = 0;
    virtual void Rollback() = 0;
};
