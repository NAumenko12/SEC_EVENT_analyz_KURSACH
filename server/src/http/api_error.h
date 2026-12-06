#pragma once
#include <stdexcept>
#include <string>

using namespace std;

class ApiError : public runtime_error{
private:
    int status;

public:
    ApiError(int status, const string& message);
    int Status() const;
};
