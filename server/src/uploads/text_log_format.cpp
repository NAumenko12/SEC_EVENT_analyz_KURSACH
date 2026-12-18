#include "text_log_format.h"
#include "http/api_error.h"

void TextLogFormat::Check(const string& extension, const string& content) const{
    if (extension != ".log" && extension != ".txt"){
        throw ApiError(400, "Для текстового журнала нужен файл .log или .txt");
    }
    // нулевой байт значит, что файл не текстовый
    if (content.find('\0') != string::npos){
        throw ApiError(400, "Ожидался текстовый файл журнала");
    }
}
