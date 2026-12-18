#include "server_config.h"
#include "config/env_reader.h"

ServerConfig::ServerConfig(){
    EnvReader env;
    host = env.Text("API_HOST");  // на сервере 127.0.0.1, снаружи только через nginx
    port = env.Number("API_PORT", 65535);
    uploadDirectory = env.Text("UPLOAD_DIRECTORY");
    queryDirectory = env.Text("QUERY_DIRECTORY");
    threads = env.Number("API_THREADS", 64);
    connections = env.Number("API_DB_CONNECTIONS", 32);
    uploadDailyMegabytes = env.Number("UPLOAD_DAILY_MB", 100000);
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

int ServerConfig::UploadDailyMegabytes() const{
    return uploadDailyMegabytes;
}
