#pragma once
#include <cstdint>
#include <string>
#include "database/db_session.h"
#include "model/user.h"

using namespace std;

// сессии входа, в базе хранится только хеш токена
class SessionStore{
private:
    DbSession& db;

public:
    explicit SessionStore(DbSession& db);
    void Create(uint32_t userId, const string& tokenHash);
    bool FindUser(const string& tokenHash, User& user);
    void Delete(const string& tokenHash);
    void DeleteExpired();
};
