#include "session_store.h"
#include "user_store.h"

SessionStore::SessionStore(DbSession& db) : db(db){}

void SessionStore::Create(uint32_t userId, const string& tokenHash){
    DbParams params;
    params.Add(userId);
    params.Add(tokenHash);
    db.Execute("sessions/create", params);
}

bool SessionStore::FindUser(const string& tokenHash, User& user){
    DbParams params;
    params.Add(tokenHash);
    DbResult result = db.Execute("sessions/find_user", params);
    if (result.RowCount() == 0){
        return false;
    }
    user = UserStore(db).FromRow(result, 0);
    return true;
}

void SessionStore::Delete(const string& tokenHash){
    DbParams params;
    params.Add(tokenHash);
    db.Execute("sessions/delete", params);
}

void SessionStore::DeleteExpired(){
    db.Execute("sessions/delete_expired", DbParams());
}
