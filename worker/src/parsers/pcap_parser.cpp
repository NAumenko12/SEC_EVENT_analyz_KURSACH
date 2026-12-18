#include "pcap_parser.h"
#include <pcap/pcap.h>
#include "parse_error.h"
#include "pcap/pcap_file.h"

PcapParser::PcapParser() : maxPackets(50000){}

void PcapParser::Parse(const string& path, ParseResult& result) const{
    PcapFile file(path);
    const pcap_pkthdr* header = nullptr;
    const unsigned char* bytes = nullptr;
    uint32_t number = 0;
    while (file.Next(header, bytes)){
        ++number;
        // ограничение 50 000 пакетов, чтобы один файл не занял worker надолго
        if (number > maxPackets){
            throw ParseError("В файле PCAP больше 50 000 пакетов");
        }
        result.CountRecord(file.Position());
        int64_t moment = int64_t(header->ts.tv_sec) * 1000000 + header->ts.tv_usec;
        Event event(number, "network_packet", timeText.Iso(moment));
        event.SetMoment(moment);
        // caplen меньше len значит пакет записан не целиком
        bool isTruncated = header->caplen < header->len;
        event.SetProtocol("", isTruncated);
        if (!decoder.Decode(bytes, header->caplen, event)){
            continue;
        }
        if (isTruncated){
            event.SetMessage(event.Message() + " — пакет обрезан при захвате");
        }
        result.AddEvent(event);
    }
}
