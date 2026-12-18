#include "db_connection.h"

DbConnection::DbConnection(const string& connInfo, const QueryStore& queries): connInfo(connInfo), queries(queries){
    conn = PQconnectdb(connInfo.c_str());
    if (PQstatus(conn) != CONNECTION_OK){
        string message = PQerrorMessage(conn);
        PQfinish(conn);
        throw DbError("Не удалось подключиться к базе данных: " + message, "08001");
    }
}

DbConnection::~DbConnection(){
    PQfinish(conn);
}

void DbConnection::CheckAlive(){
    if (PQstatus(conn) == CONNECTION_OK){
        return;
    }
    if (inTransaction){
        inTransaction = false;
        throw DbError("Связь с базой данных оборвалась во время транзакции", "08006");
    }
    // связь оборвалась вне транзакции, переподключаемся и готовим запросы заново
    PQreset(conn);
    prepared.clear();
    if (PQstatus(conn) != CONNECTION_OK){
        throw DbError("Нет связи с базой данных", "08006");
    }
}

void DbConnection::Prepare(const string& query){
    DbResult answer(PQprepare(conn, query.c_str(), queries.Get(query).c_str(), 0, nullptr));
    if (!answer.IsOk()){
        throw answer.Error();
    }
    prepared.insert(query);
}

DbResult DbConnection::Execute(const string& query, const DbParams& params){
    CheckAlive();
    // запрос готовится один раз при первом вызове
    if (prepared.count(query) == 0){
        Prepare(query);
    }
    vector<const char*> values = params.Pointers();
    // значения передаются отдельно от текста запроса, поэтому SQL-инъекция невозможна
    DbResult answer(PQexecPrepared(conn, query.c_str(), params.Count(), values.data(), nullptr, nullptr, 0));
    if (!answer.IsOk()){
        throw answer.Error();
    }
    return answer;
}

void DbConnection::RunCommand(const string& query){
    CheckAlive();
    DbResult answer(PQexec(conn, queries.Get(query).c_str()));
    if (!answer.IsOk()){
        throw answer.Error();
    }
}

void DbConnection::Begin(){
    RunCommand("transaction/begin");
    inTransaction = true;
}

void DbConnection::Commit(){
    RunCommand("transaction/commit");
    inTransaction = false;
}

void DbConnection::Rollback(){
    if (!inTransaction){
        return;
    }
    inTransaction = false;
    RunCommand("transaction/rollback");
}

bool DbConnection::InTransaction() const{
    return inTransaction;
}
