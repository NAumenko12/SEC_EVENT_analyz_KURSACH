#include "db_lease.h"
#include "db_pool.h"

DbLease::DbLease(DbPool& pool, DbConnection* conn) : pool(&pool), conn(conn) {}

DbLease::DbLease(DbLease&& other) : pool(other.pool), conn(other.conn){
    // при перемещении старый объект больше не вернёт подключение
    other.conn = nullptr;
}

DbLease::~DbLease(){
    // в деструкторе подключение само возвращается в пул
    if (conn != nullptr){
        pool->Return(conn);
    }
}

DbResult DbLease::Execute(const string& query, const DbParams& params){
    return conn->Execute(query, params);
}

void DbLease::Begin(){
    conn->Begin();
}

void DbLease::Commit(){
    conn->Commit();
}

void DbLease::Rollback(){
    conn->Rollback();
}
