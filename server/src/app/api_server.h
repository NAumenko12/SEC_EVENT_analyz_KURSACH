#pragma once
#include <memory>
#include <string>
#include <vector>
#include "auth/crypto.h"
#include "chain/api_handler.h"
#include "chain/cors_handler.h"
#include "commands/api_command.h"
#include "database/db_pool.h"

using namespace std;

namespace httplib{
class Server;
}

class ApiServer{
private:
    unique_ptr<httplib::Server> server;
    DbPool& pool;
    const Crypto& crypto;
    CorsHandler cors;
    vector<unique_ptr<ApiHandler>> handlers;
    ApiHandler* Keep(ApiHandler* handler);
    ApiHandler* BuildChain(const ApiCommand& command, bool needsAuth);
    void Route(const string& method, const string& pattern, const ApiCommand& command, bool needsAuth);
    void SetErrorAnswer();

public:
    ApiServer(DbPool& pool, const Crypto& crypto, int threads);
    ~ApiServer();
    void Get(const string& pattern, const ApiCommand& command, bool needsAuth);
    void Post(const string& pattern, const ApiCommand& command, bool needsAuth);
    void Listen(const string& host, int port);
};
