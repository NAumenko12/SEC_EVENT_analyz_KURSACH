#pragma once
#include <stdexcept>
#include <string>

using namespace std;

// ожидаемая ошибка с кодом HTTP, её текст видит пользователь
class ApiError : public runtime_error{
private:
    int status;

public:
    ApiError(int status, const string& message);
    int Status() const;
};
