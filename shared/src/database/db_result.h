#pragma once
#include <cstdint>
#include <string>
#include <libpq-fe.h>
#include "db_error.h"

using namespace std;

class DbResult{
private:
    PGresult* result;
    DbResult(const DbResult& other);
    DbResult& operator=(const DbResult& other);
    int Column(const string& name) const;

public:
    explicit DbResult(PGresult* result);
    DbResult(DbResult&& other);
    ~DbResult();
    bool IsOk() const;
    DbError Error() const;
    int RowCount() const;
    bool IsNull(int row, const string& name) const;
    string GetText(int row, const string& name) const;
    long long GetLong(int row, const string& name) const;
    uint32_t GetUint(int row, const string& name) const;
    bool GetBool(int row, const string& name) const;
};
