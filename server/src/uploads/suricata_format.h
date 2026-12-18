#pragma once
#include "upload_format.h"

using namespace std;

// проверка журнала Suricata eve.json
class SuricataFormat : public UploadFormat{
public:
    void Check(const string& extension, const string& content) const override;
};
