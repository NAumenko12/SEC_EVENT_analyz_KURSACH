#include "pcap_parser.h"
#include <pcap/pcap.h>
#include "parse_error.h"
#include "pcap/pcap_file.h"
#include "time_text.h"

PcapParser::PcapParser() : maxPackets(50000){}

void PcapParser::Parse(const string& path, ParseResult& result) const{
    PcapFile file(path);
    const pcap_pkthdr* header = nullptr;
    const unsigned char* bytes = nullptr;
    long long number = 0;
    while (file.Next(header, bytes)){
        ++number;
        if (number > maxPackets){
            throw ParseError("В файле PCAP больше 50 000 пакетов");
        }
        result.CountRecord(file.Position());
        long long moment = (long long)header->ts.tv_sec * 1000000 + header->ts.tv_usec;
        Event event(number, "network_packet", TimeText::Iso(moment));
        event.SetMoment(moment);
        bool isTruncated = header->caplen < header->len;
        event.SetProtocol("", isTruncated);
        if (!decoder.Decode(bytes, header->caplen, event)){
            continue;
        }
        if (isTruncated){
            event.SetMessage(event.Message() + " — пакет обрезан при захвате");
        }
        event.SetRaw("Пакет №" + to_string(number) + ": захвачено " + to_string(header->caplen) +
                     " из " + to_string(header->len) + " байт");
        result.AddEvent(event);
    }
}
