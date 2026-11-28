#pragma once

#include <string_view>

using namespace std;

class PcapFormat {
public:
    bool hasHeader(string_view bytes) const {
        const auto magic = bytes.substr(0, 4);
        return bytes.size() >= 24 && (magic == "\xd4\xc3\xb2\xa1" || magic == "\xa1\xb2\xc3\xd4" || magic == "\x4d\x3c\xb2\xa1" || magic == "\xa1\xb2\x3c\x4d");
    }
};
