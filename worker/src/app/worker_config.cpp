#include "worker_config.h"
#include "config/env_reader.h"

WorkerConfig::WorkerConfig(){
    EnvReader env;
    uploadDirectory = env.Text("UPLOAD_DIRECTORY");
    queryDirectory = env.Text("QUERY_DIRECTORY");
    threads = env.Number("WORKER_THREADS", 16);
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
