#pragma once
#include <stdexcept>
#include <string>

using namespace std;

// ошибка базы данных с кодом SQLSTATE
class DbError : public runtime_error{
private:
    string code;

public:
    DbError(const string& message, const string& code);
    const string& Code() const;
    bool IsDuplicate() const;
};
