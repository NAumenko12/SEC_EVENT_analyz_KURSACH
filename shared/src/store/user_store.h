#pragma once
#include <cstdint>
#include <string>
#include "database/db_session.h"
#include "model/user.h"

using namespace std;

// работа с таблицей users
class UserStore{
private:
    DbSession& db;
    bool FindOne(const string& query, const DbParams& params, User& user);

public:
    explicit UserStore(DbSession& db);
    User FromRow(const DbResult& result, int row) const;
    User Create(const string& username, const string& email, const string& passwordHash);
    bool FindForLogin(const string& login, User& user);
    bool FindById(uint32_t id, User& user);
};
