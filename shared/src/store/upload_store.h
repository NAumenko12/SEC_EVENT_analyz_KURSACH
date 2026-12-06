#pragma once
#include "database/db_session.h"
#include "model/job.h"
#include "model/new_upload.h"

using namespace std;

class UploadStore{
private:
    DbSession& db;

public:
    explicit UploadStore(DbSession& db);
    Job CreateWithJob(const NewUpload& upload);
};
