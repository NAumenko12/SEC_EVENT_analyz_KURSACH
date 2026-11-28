#pragma once

#include "ParseResult.h"

#include <filesystem>
#include <stdexcept>

using namespace std;

class PcapReadError : public runtime_error {
public:
    using runtime_error::runtime_error;
};

class PcapReader {
public:
    ParseResult read(const filesystem::path& path) const;

private:
    void readEthernet(NormalizedEvent& event, const unsigned char* bytes, size_t size) const;
    void readIpv4(NormalizedEvent& event, const unsigned char* bytes, size_t size) const;
    void readIcmp(NormalizedEvent& event, const unsigned char* bytes, size_t size) const;
    string readAddress(const unsigned char* bytes) const;
    uint16_t readNumber(const unsigned char* bytes) const;
};
