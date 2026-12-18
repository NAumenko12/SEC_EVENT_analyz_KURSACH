#include "query_store.h"
#include <fstream>
#include <sstream>
#include <stdexcept>

QueryStore::QueryStore(const string& directory){
    filesystem::path root(directory);
    if (!filesystem::is_directory(root)){
        throw runtime_error("Нет каталога с запросами: " + directory);
    }
    // читаем все файлы один раз при запуске программы
    for (const filesystem::directory_entry& entry : filesystem::recursive_directory_iterator(root)){
        if (entry.is_regular_file() && entry.path().extension() == ".sql"){
            filesystem::path name = filesystem::relative(entry.path(), root).replace_extension();
            queries[name.generic_string()] = ReadFile(entry.path());
        }
    }
}

string QueryStore::ReadFile(const filesystem::path& path) const{
    ifstream file(path);
    if (!file){
        throw runtime_error("Не удалось прочитать запрос " + path.string());
    }
    stringstream text;
    text << file.rdbuf();
    return text.str();
}

const string& QueryStore::Get(const string& name) const{
    if (queries.count(name) == 0){
        throw runtime_error("Нет запроса " + name);
    }
    return queries.at(name);
}

int QueryStore::Count() const{
    return int(queries.size());
}
