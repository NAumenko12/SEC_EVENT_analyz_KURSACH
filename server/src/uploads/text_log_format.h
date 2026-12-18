#pragma once
#include "upload_format.h"

using namespace std;

// проверка текстовых журналов SSH и Nginx
class TextLogFormat : public UploadFormat{
public:
    void Check(const string& extension, const string& content) const override;
};
