#include "db_result.h"

DbResult::DbResult(PGresult* result) : result(result) {}

DbResult::DbResult(DbResult&& other) : result(other.result){
    other.result = nullptr;
}

DbResult::~DbResult(){
    PQclear(result);
}

bool DbResult::IsOk() const{
    if (result == nullptr){
        return false;
    }
    ExecStatusType status = PQresultStatus(result);
    return status == PGRES_TUPLES_OK || status == PGRES_COMMAND_OK;
}

DbError DbResult::Error() const{
    if (result == nullptr){
        return DbError("Нет ответа от базы данных", "08000");
    }
    const char* code = PQresultErrorField(result, PG_DIAG_SQLSTATE);
    return DbError(PQresultErrorMessage(result), code == nullptr ? "" : code);
}

int DbResult::Column(const string& name) const{
    int column = PQfnumber(result, name.c_str());
    if (column < 0){
        throw runtime_error("В ответе базы нет столбца " + name);
    }
    return column;
}

int DbResult::RowCount() const{
    return PQntuples(result);
}

bool DbResult::IsNull(int row, const string& name) const{
    return PQgetisnull(result, row, Column(name)) == 1;
}

string DbResult::GetText(int row, const string& name) const{
    return PQgetvalue(result, row, Column(name));
}

long long DbResult::GetLong(int row, const string& name) const{
    return stoll(GetText(row, name));
}

uint32_t DbResult::GetUint(int row, const string& name) const{
    return uint32_t(stoul(GetText(row, name)));
}

bool DbResult::GetBool(int row, const string& name) const{
    return GetText(row, name) == "t";
}
