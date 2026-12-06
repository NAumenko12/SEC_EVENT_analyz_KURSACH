#pragma once
#include <set>
#include <string>
#include <libpq-fe.h>
#include "db_session.h"
#include "query_store.h"

using namespace std;

class DbConnection : public DbSession{
private:
    string connInfo;
    const QueryStore& queries;
    PGconn* conn{nullptr};
    set<string> prepared;
    bool inTransaction{false};
    DbConnection(const DbConnection& other);
    DbConnection& operator=(const DbConnection& other);
    void CheckAlive();
    void Prepare(const string& query);
    void RunCommand(const string& query);

public:
    DbConnection(const string& connInfo, const QueryStore& queries);
    ~DbConnection() override;
    DbResult Execute(const string& query, const DbParams& params) override;
    void Begin() override;
    void Commit() override;
    void Rollback() override;
    bool InTransaction() const;
};
