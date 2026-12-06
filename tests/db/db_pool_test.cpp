#include <cstdlib>
#include <future>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#include "database/db_config.h"
#include "database/db_pool.h"
#include "database/query_store.h"
#include "pool_stats.h"

using namespace std;

void Check(bool isOk, const string& text){
    if (!isOk){
        throw runtime_error("ОШИБКА: " + text);
    }
    cout << "OK: " << text << '\n';
}

int CountRules(DbSession& db, const string& source){
    DbParams params;
    params.Add(source);
    return db.Execute("rules/list_by_source", params).RowCount();
}

void RunClient(DbPool& pool, PoolStats& stats, int rounds){
    for (int i = 0; i < rounds; ++i){
        DbLease db = pool.Take();
        stats.Enter();
        bool isOk = false;
        try{
            isOk = CountRules(db, "pcap") == 5;
        } catch (const exception& error){
            cerr << error.what() << '\n';
        }
        stats.Leave(isOk);
    }
}

int main(){
    try{
        const char* directory = getenv("QUERY_DIRECTORY");
        QueryStore queries(directory == nullptr ? "database/queries" : directory);
        Check(queries.Count() == 25, "загружено 25 файлов запросов");

        DbConfig config;
        DbPool pool(config, queries, 3);

        PoolStats stats;
        vector<future<void>> clients;
        for (int i = 0; i < 8; ++i){
            clients.push_back(async(launch::async, RunClient, ref(pool), ref(stats), 25));
        }
        for (size_t i = 0; i < clients.size(); ++i){
            clients[i].get();
        }
        Check(stats.Done() == 200 && stats.Errors() == 0, "8 потоков выполнили 200 запросов без ошибок");
        Check(stats.MaxActive() <= 3, "одновременно занято не больше 3 подключений (было " +
              to_string(stats.MaxActive()) + ")");

        {
            DbLease db = pool.Take();
            Check(CountRules(db, "auth_log") == 1, "для SSH найдено 1 правило");
            Check(CountRules(db, "pcap' OR '1'='1") == 0, "строка с инъекцией ничего не нашла");
        }

        bool isCaught = false;
        try{
            DbLease db = pool.Take();
            db.Execute("rules/no_such_query", DbParams());
        } catch (const runtime_error&){
            isCaught = true;
        }
        Check(isCaught, "неизвестный запрос даёт понятную ошибку");
    } catch (const exception& error){
        cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
