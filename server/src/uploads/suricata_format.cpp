#include "suricata_format.h"
#include "http/api_error.h"

void SuricataFormat::Check(const string& extension, const string& content) const{
    if (extension != ".json" && extension != ".jsonl"){
        throw ApiError(400, "Для Suricata нужен журнал eve.json или .jsonl");
    }
    size_t start = content.find_first_not_of(" \t\r\n");
    // файл должен начинаться с JSON-объекта
    if (content.find('\0') != string::npos || start == string::npos || content[start] != '{'){
        throw ApiError(400, "Журнал Suricata должен содержать по одному JSON-объекту на строку");
    }
}
