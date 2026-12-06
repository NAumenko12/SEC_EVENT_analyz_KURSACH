#include "worker_config.h"
#include <cstdlib>
#include <stdexcept>

WorkerConfig::WorkerConfig(){
    uploadDirectory = ReadEnv("UPLOAD_DIRECTORY", "data/uploads");
    queryDirectory = ReadEnv("QUERY_DIRECTORY", "database/queries");
    string text = ReadEnv("WORKER_THREADS", "2");
    if (text.size() > 2 || text.find_first_not_of("0123456789") != string::npos || stoi(text) < 1 || stoi(text) > 16){
        throw runtime_error("WORKER_THREADS должен быть числом от 1 до 16");
    }
    threads = stoi(text);
}

string WorkerConfig::ReadEnv(const char* key, const string& fallback) const{
    const char* value = getenv(key);
    if (value == nullptr || value[0] == '\0'){
        return fallback;
    }
    return value;
}

const string& WorkerConfig::UploadDirectory() const{
    return uploadDirectory;
}

const string& WorkerConfig::QueryDirectory() const{
    return queryDirectory;
}

int WorkerConfig::Threads() const{
    return threads;
}
