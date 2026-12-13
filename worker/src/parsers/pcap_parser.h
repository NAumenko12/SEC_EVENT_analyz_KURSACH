#pragma once
#include "log_parser.h"
#include "pcap/packet_decoder.h"
#include "time_text.h"

using namespace std;

class PcapParser : public LogParser{
private:
    TimeText timeText;
    PacketDecoder decoder;
    uint32_t maxPackets;

public:
    PcapParser();
    void Parse(const string& path, ParseResult& result) const override;
};
