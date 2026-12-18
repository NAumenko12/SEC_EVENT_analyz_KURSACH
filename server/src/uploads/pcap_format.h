#pragma once
#include "upload_format.h"

using namespace std;

// проверка захвата трафика .pcap
class PcapFormat : public UploadFormat{
public:
    void Check(const string& extension, const string& content) const override;
};
