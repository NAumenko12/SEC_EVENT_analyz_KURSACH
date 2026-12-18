#include "db_error.h"

DbError::DbError(const string& message, const string& code) : runtime_error(message), code(code) {}

const string& DbError::Code() const{
    return code;
}

bool DbError::IsDuplicate() const{
    // 23505 это нарушение UNIQUE, повтор имени или почты
    return code == "23505";
}
