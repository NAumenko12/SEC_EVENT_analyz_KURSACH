#pragma once
#include <string>
#include <vector>
#include "database/db_session.h"
#include "model/rule.h"

using namespace std;

// правила для типа файла, пороги и окна берутся из базы, а не из кода
class RuleStore{
private:
    DbSession& db;

public:
    explicit RuleStore(DbSession& db);
    vector<Rule> ListBySource(const string& source);
};
