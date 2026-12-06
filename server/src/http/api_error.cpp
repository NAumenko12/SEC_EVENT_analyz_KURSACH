#include "api_error.h"

ApiError::ApiError(int status, const string& message) : runtime_error(message), status(status){}

int ApiError::Status() const{
    return status;
}
