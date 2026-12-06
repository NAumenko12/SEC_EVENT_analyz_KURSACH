#pragma once
#include <string>
#include "db_connection.h"
#include "db_session.h"

using namespace std;

class DbPool;

class DbLease : public DbSession{
private:
    DbPool* pool;
    DbConnection* conn;
    DbLease(const DbLease& other);
    DbLease& operator=(const DbLease& other);

public:
    DbLease(DbPool& pool, DbConnection* conn);
    DbLease(DbLease&& other);
    ~DbLease() override;
    DbResult Execute(const string& query, const DbParams& params) override;
    void Begin() override;
    void Commit() override;
    void Rollback() override;
};
