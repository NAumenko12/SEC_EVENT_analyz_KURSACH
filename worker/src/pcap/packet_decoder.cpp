#include "packet_decoder.h"
#include <arpa/inet.h>

int PacketDecoder::Number(const unsigned char* bytes) const{
    return bytes[0] * 256 + bytes[1];
}

string PacketDecoder::Address(const unsigned char* bytes) const{
    char text[INET_ADDRSTRLEN] = {};
    inet_ntop(AF_INET, bytes, text, sizeof(text));
    return text;
}

void PacketDecoder::DecodeTcp(const unsigned char* bytes, size_t size, Event& event) const{
    if (size < 14){
        event.SetMessage("TCP " + event.SourceIp() + " → " + event.DestinationIp() + " (заголовок TCP обрезан)");
        return;
    }
    event.SetSource(event.SourceIp(), Number(bytes));
    event.SetDestination(event.DestinationIp(), Number(bytes + 2));
    // флаги TCP в 13-м байте, SYN без ACK это попытка подключения
    bool isSyn = (bytes[13] & 0x02) != 0;
    bool isAck = (bytes[13] & 0x10) != 0;
    if (isSyn && !isAck){
        event.SetDetail("syn", "1");
    }
    event.SetMessage("TCP " + event.SourceIp() + ":" + to_string(event.SourcePort()) + " → " + event.DestinationIp() + ":" + to_string(event.DestinationPort()) +(isSyn && !isAck ? " [SYN]" : ""));
}

void PacketDecoder::DecodeUdp(const unsigned char* bytes, size_t size, Event& event) const{
    if (size < 4){
        event.SetMessage("UDP " + event.SourceIp() + " → " + event.DestinationIp() + " (заголовок UDP обрезан)");
        return;
    }
    event.SetSource(event.SourceIp(), Number(bytes));
    event.SetDestination(event.DestinationIp(), Number(bytes + 2));
    event.SetMessage("UDP " + event.SourceIp() + ":" + to_string(event.SourcePort()) + " → " + event.DestinationIp() + ":" + to_string(event.DestinationPort()));
}

void PacketDecoder::DecodeIcmp(const unsigned char* bytes, size_t size, Event& event) const{
    string route = event.SourceIp() + " → " + event.DestinationIp();
    if (size < 2){
        event.SetMessage("ICMP " + route + " (заголовок ICMP обрезан)");
        return;
    }
    int type = bytes[0];
    int code = bytes[1];
    event.SetDetail("icmp_type", to_string(type));
    event.SetDetail("icmp_code", to_string(code));
    event.SetMessage("ICMP " + route + " (тип " + to_string(type) + ", код " + to_string(code) + ")");
    if (type == 8){
        event.SetMessage("ICMP Echo-запрос " + route);
    }
    const unsigned char* inner = bytes + 8;
    // ICMP тип 3 код 3 это порт недоступен, внутри копия заголовка исходного UDP-пакета
    if (type != 3 || code != 3 || size < 8 + 20 || inner[9] != 17){
        return;
    }
    size_t innerHeader = (inner[0] & 0x0F) * 4;
    if (innerHeader < 20 || size < 8 + innerHeader + 4){
        return;
    }
    int port = Number(inner + innerHeader + 2);
    event.SetDetail("udp_source", Address(inner + 12));
    event.SetDetail("udp_target", Address(inner + 16));
    event.SetDetail("udp_port", to_string(port));
    event.SetMessage("ICMP «порт недоступен» " + route + " (UDP-порт " + to_string(port) + ")");
}

bool PacketDecoder::Decode(const unsigned char* bytes, size_t size, Event& event) const{
    size_t offset = 14;
    if (size < offset){
        return false;
    }
    int etherType = Number(bytes + 12);
    // 0x8100 это метка VLAN, после неё заголовок на 4 байта дальше
    if (etherType == 0x8100 && size >= 18){
        etherType = Number(bytes + 16);
        offset = 18;
    }
    if (etherType != 0x0800 || size < offset + 20 || (bytes[offset] >> 4) != 4){
        return false;
    }
    const unsigned char* ip = bytes + offset;
    size_t header = (ip[0] & 0x0F) * 4;
    if (header < 20){
        return false;
    }
    int protocol = ip[9];
    event.SetSource(Address(ip + 12), -1);
    event.SetDestination(Address(ip + 16), -1);
    bool isFirstFragment = (Number(ip + 6) & 0x1FFF) == 0;
    const unsigned char* payload = ip + header;
    size_t payloadSize = size >= offset + header && isFirstFragment ? size - offset - header : 0;
    bool isTruncated = event.Truncated();
    if (protocol == 6){
        event.SetProtocol("tcp", isTruncated);
        DecodeTcp(payload, payloadSize, event);
    } else if (protocol == 17){
        event.SetProtocol("udp", isTruncated);
        DecodeUdp(payload, payloadSize, event);
    } else if (protocol == 1){
        event.SetProtocol("icmp", isTruncated);
        DecodeIcmp(payload, payloadSize, event);
    } else {
        return false;
    }
    return true;
}
