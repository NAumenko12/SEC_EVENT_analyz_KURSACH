#include <iostream>
#include "database/db_config.h"
#include "database/db_error.h"
#include "database/db_pool.h"
#include "database/query_store.h"
#include "store/session_store.h"
#include "store/user_store.h"
#include "../check.h"

using namespace std;

bool IsDuplicateError(DbSession& db, const string& username, const string& email){
    try{
        UserStore(db).Create(username, email, "hash");
    } catch (const DbError& error){
        return error.IsDuplicate();
    }
    return false;
}

void TestUsers(DbSession& db){
    UserStore users(db);
    User carol = users.Create("carol", "carol@example.com", "hash-a");
    User dave = users.Create("dave", "dave@example.com", "hash-b");
    Check(carol.Id() > 0 && carol.Role() == "user", "пользователь создан с ролью user");
    Check(IsDuplicateError(db, "carol", "other@example.com"), "повторное имя даёт ошибку 23505");
    User found;
    Check(users.FindForLogin("carol@example.com", found) && found.Id() == carol.Id(), "вход по почте находит пользователя");
    Check(found.PasswordHash() == "hash-a", "хеш пароля читается из базы");
    Check(!users.FindForLogin("nobody", found), "неизвестный логин не найден");
    Check(users.FindById(dave.Id(), found) && found.Username() == "dave", "поиск по номеру работает");
}

void TestSessions(DbSession& db){
    User carol;
    UserStore(db).FindForLogin("carol", carol);
    SessionStore sessions(db);
    string token(64, 'b');
    sessions.Create(carol.Id(), token);
    User found;
    Check(sessions.FindUser(token, found) && found.Id() == carol.Id(), "сессия находит пользователя");
    sessions.Delete(token);
    Check(!sessions.FindUser(token, found), "после выхода сессия не действует");
    sessions.DeleteExpired();
}

int main(){
    try{
        QueryStore queries(getenv("QUERY_DIRECTORY"));
        DbPool pool(DbConfig(), queries, 1);
        DbLease db = pool.Take();
        TestUsers(db);
        TestSessions(db);
    } catch (const exception& error){
        cout << error.what() << '\n';
        return 1;
    }
    return 0;
}
