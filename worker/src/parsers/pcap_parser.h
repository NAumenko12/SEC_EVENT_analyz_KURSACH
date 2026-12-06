#pragma once
#include "log_parser.h"
#include "pcap/packet_decoder.h"

using namespace std;

class PcapParser : public LogParser{
private:
    PacketDecoder decoder;
    long long maxPackets;

public:
    PcapParser();
    void Parse(const string& path, ParseResult& result) const override;
};
