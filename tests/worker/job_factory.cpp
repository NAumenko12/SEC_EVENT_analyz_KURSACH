#include "job_factory.h"
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include "model/new_upload.h"
#include "store/job_store.h"

JobFactory::JobFactory(const string& directory, uint32_t userId) : directory(directory), userId(userId), created(0){}

Job JobFactory::Create(DbSession& db, const string& source, const string& name, const string& content){
    string stored = "stored-" + to_string(++created) + filesystem::path(name).extension().string();
    ofstream(filesystem::path(directory) / stored, ios::binary) << content;
    NewUpload upload(userId, source, name);
    upload.SetFile(stored, content.size(), string(64, 'a'));
    Job job;
    if (!JobStore(db).Create(upload, 100000, job)){
        throw runtime_error("Задание не создано");
    }
    return job;
}

uint32_t JobFactory::UserId() const{
    return userId;
}
