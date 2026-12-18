#include "db_pool.h"

DbPool::DbPool(const DbConfig& config, const QueryStore& queries, int size){
    for (int i = 0; i < size; ++i){
        all.push_back(make_unique<DbConnection>(config.ConnInfo(), queries));
        free.push_back(all.back().get());
    }
    freeCount.release(size);
}

DbLease DbPool::Take(){
    // ждём свободное подключение, мьютекс защищает сам список
    freeCount.acquire();
    lock_guard<mutex> lock(freeMutex);
    DbConnection* conn = free.back();
    free.pop_back();
    return DbLease(*this, conn);
}

void DbPool::Return(DbConnection* conn){
    try{
        // незакрытая транзакция не должна попасть к следующему потоку
        conn->Rollback();
    } catch (const exception&){
    }
    {
        lock_guard<mutex> lock(freeMutex);
        free.push_back(conn);
    }
    freeCount.release();
}
