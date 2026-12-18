#include "user_store.h"

UserStore::UserStore(DbSession& db) : db(db){}

// одна строка ответа в объект User, используется и в SessionStore
User UserStore::FromRow(const DbResult& result, int row) const{
    User user(result.GetUint(row, "id_user"), result.GetText(row, "username"), result.GetText(row, "email"), result.GetText(row, "role"));
    user.SetPasswordHash(result.GetText(row, "password_hash"));
    return user;
}

bool UserStore::FindOne(const string& query, const DbParams& params, User& user){
    DbResult result = db.Execute(query, params);
    if (result.RowCount() == 0){
        return false;
    }
    user = FromRow(result, 0);
    return true;
}

User UserStore::Create(const string& username, const string& email, const string& passwordHash){
    DbParams params;
    params.Add(username);
    params.Add(email);
    params.Add(passwordHash);
    DbResult result = db.Execute("users/create", params);
    return FromRow(result, 0);
}

bool UserStore::FindForLogin(const string& login, User& user){
    DbParams params;
    params.Add(login);
    return FindOne("users/find_for_login", params, user);
}

bool UserStore::FindById(uint32_t id, User& user){
    DbParams params;
    params.Add(id);
    return FindOne("users/find_by_id", params, user);
}
