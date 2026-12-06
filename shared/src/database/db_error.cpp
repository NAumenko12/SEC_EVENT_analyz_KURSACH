#include "db_error.h"

DbError::DbError(const string& message, const string& code) : runtime_error(message), code(code) {}

const string& DbError::Code() const{
    return code;
}

bool DbError::IsDuplicate() const{
    return code == "23505";
}
