#pragma once
#include "api_command.h"
#include "uploads/upload_service.h"

using namespace std;

// POST /api/uploads, загрузка файла и постановка задания в очередь
class UploadCommand : public ApiCommand{
private:
    const UploadService& uploads;

public:
    explicit UploadCommand(const UploadService& uploads);
    void Execute(ApiContext& context) const override;
};
