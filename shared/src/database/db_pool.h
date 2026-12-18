#pragma once
#include <memory>
#include <mutex>
#include <semaphore>
#include <vector>
#include "db_config.h"
#include "db_connection.h"
#include "db_lease.h"
#include "query_store.h"

using namespace std;

// пул подключений к базе (паттерн Object Pool), общий для всех потоков
class DbPool{
private:
    vector<unique_ptr<DbConnection>> all;
    vector<DbConnection*> free;
    mutex freeMutex;
    // сколько подключений свободно, если ноль, поток ждёт
    counting_semaphore<> freeCount{0};
    DbPool(const DbPool& other);
    DbPool& operator=(const DbPool& other);

public:
    DbPool(const DbConfig& config, const QueryStore& queries, int size);
    DbLease Take();
    void Return(DbConnection* conn);
};
