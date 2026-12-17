#include <iostream>
#include "database/db_config.h"
#include "database/db_error.h"
#include "database/db_pool.h"
#include "database/query_store.h"
#include "../check.h"

using namespace std;

bool IsDenied(DbSession& db, const string& query){
    try{
        db.Execute(query, DbParams());
    } catch (const DbError& error){
        return error.Code() == "42501";
    }
    return false;
}

int main(){
    try{
        QueryStore queries("tests/db/denied");
        DbPool pool(DbConfig(), queries, 1);
        DbLease db = pool.Take();
        Check(IsDenied(db, "update_rules"), "роль программы не может менять пороги правил");
        Check(IsDenied(db, "delete_users"), "роль программы не может удалять пользователей");
        Check(IsDenied(db, "update_passwords"), "роль программы не может менять хеши паролей");
        Check(IsDenied(db, "drop_events"), "роль программы не может удалять таблицы");
        Check(IsDenied(db, "create_table"), "роль программы не может создавать таблицы");
        Check(IsDenied(db, "fake_history"), "роль программы не может подделывать журнал состояний");
    } catch (const exception& error){
        cout << error.what() << '\n';
        return 1;
    }
    return 0;
}
