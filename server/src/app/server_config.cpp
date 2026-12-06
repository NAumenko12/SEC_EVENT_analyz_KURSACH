#include "server_config.h"
#include <cstdlib>
#include <stdexcept>

ServerConfig::ServerConfig(){
    host = ReadEnv("API_HOST", "0.0.0.0");
    port = ReadNumber("API_PORT", 8080, 65535);
    uploadDirectory = ReadEnv("UPLOAD_DIRECTORY", "data/uploads");
    queryDirectory = ReadEnv("QUERY_DIRECTORY", "database/queries");
    threads = ReadNumber("API_THREADS", 8, 64);
    connections = ReadNumber("API_DB_CONNECTIONS", 4, 32);
}

string ServerConfig::ReadEnv(const char* key, const string& fallback) const{
    const char* value = getenv(key);
    if (value == nullptr || value[0] == '\0'){
        return fallback;
    }
    return value;
}

int ServerConfig::ReadNumber(const char* key, int fallback, int max) const{
    string text = ReadEnv(key, to_string(fallback));
    int number = 0;
    for (char curChar : text){
        if (curChar < '0' || curChar > '9' || number > max){
            throw runtime_error(string(key) + " должен быть числом от 1 до " + to_string(max));
        }
        number = number * 10 + (curChar - '0');
    }
    if (number < 1 || number > max){
        throw runtime_error(string(key) + " должен быть числом от 1 до " + to_string(max));
    }
    return number;
}

const string& ServerConfig::Host() const{
    return host;
}

int ServerConfig::Port() const{
    return port;
}

const string& ServerConfig::UploadDirectory() const{
    return uploadDirectory;
}

const string& ServerConfig::QueryDirectory() const{
    return queryDirectory;
}

int ServerConfig::Threads() const{
    return threads;
}

int ServerConfig::Connections() const{
    return connections;
}
