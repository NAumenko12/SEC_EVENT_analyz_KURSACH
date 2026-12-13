#include "pcap_writer.h"

string PcapWriter::Little(unsigned value, int size) const{
    string bytes;
    for (int i = 0; i < size; ++i){
        bytes += char((value >> (8 * i)) & 0xFF);
    }
    return bytes;
}

string PcapWriter::Big(unsigned value, int size) const{
    string bytes;
    for (int i = size - 1; i >= 0; --i){
        bytes += char((value >> (8 * i)) & 0xFF);
    }
    return bytes;
}

PcapWriter::PcapWriter(unsigned linkType){
    data = Little(0xA1B2C3D4, 4) + Little(2, 2) + Little(4, 2) + Little(0, 4) + Little(0, 4) +
           Little(65535, 4) + Little(linkType, 4);
}

string PcapWriter::Address(int a, int b, int c, int d) const{
    return string{char(a), char(b), char(c), char(d)};
}

string PcapWriter::Ipv4(const string& sender, const string& receiver, int protocol, const string& payload) const{
    return Big(0x45, 1) + Big(0, 1) + Big(20 + payload.size(), 2) + Big(0, 4) + Big(64, 1) +
           Big(protocol, 1) + Big(0, 2) + sender + receiver + payload;
}

string PcapWriter::Syn(int port) const{
    return Big(53000, 2) + Big(port, 2) + Big(0, 4) + Big(0, 4) + Big(0x50, 1) + Big(0x02, 1) +
           Big(8192, 2) + Big(0, 4);
}

string PcapWriter::Udp(int port) const{
    return Big(53001, 2) + Big(port, 2) + Big(8, 2) + Big(0, 2);
}

string PcapWriter::Icmp(int type, int code, const string& inner) const{
    return Big(type, 1) + Big(code, 1) + Big(0, 2) + Big(type == 8 ? 0x00010001 : 0, 4) + inner;
}

void PcapWriter::AddFrame(const string& frame, unsigned seconds, unsigned micros, bool isTruncated){
    data += Little(seconds, 4) + Little(micros, 4) + Little(frame.size(), 4) + Little(frame.size() + (isTruncated ? 1 : 0), 4);
    data += frame;
}

void PcapWriter::Add(const string& ipPacket, unsigned seconds, bool isTruncated){
    AddFrame(string(12, '\0') + Big(0x0800, 2) + ipPacket, seconds, 0, isTruncated);
}

const string& PcapWriter::Data() const{
    return data;
}
