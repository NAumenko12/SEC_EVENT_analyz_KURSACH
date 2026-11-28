#include "PcapReader.h"

#include <arpa/inet.h>
#include <pcap/pcap.h>

#include <memory>

using namespace std;

ParseResult PcapReader::read(const filesystem::path& path) const {
    char error[PCAP_ERRBUF_SIZE]{};
    unique_ptr<pcap_t, decltype(&pcap_close)> input(pcap_open_offline(path.c_str(), error), &pcap_close);
    if (!input) {
        throw PcapReadError("Не удалось прочитать заголовок PCAP");
    }
    if (pcap_datalink(input.get()) != DLT_EN10MB) {
        throw PcapReadError("Поддерживаются только захваты Ethernet");
    }

    ParseResult result;
    pcap_pkthdr* header = nullptr;
    const unsigned char* bytes = nullptr;
    int status = 0;
    while ((status = pcap_next_ex(input.get(), &header, &bytes)) == 1) {
        if (++result.processedRecords > 50000) {
            throw PcapReadError("В PCAP больше 50 000 пакетов");
        }
        if (header->caplen > header->len || header->ts.tv_usec < 0 || header->ts.tv_usec >= 1000000 ||
            header->ts.tv_sec < 0 || header->ts.tv_sec > 4294967295LL) {
            throw PcapReadError("Некорректная запись пакета в PCAP");
        }
        NormalizedEvent event;
        event.eventType = "network_packet";
        event.sourceLineNumber = result.processedRecords;
        event.occurredAt = chrono::system_clock::time_point(chrono::seconds(header->ts.tv_sec) + chrono::microseconds(header->ts.tv_usec));
        event.message = "Пакет Ethernet";
        readEthernet(event, bytes, header->caplen);
        event.captureTruncated = header->caplen < header->len;
        if (event.captureTruncated) {
            event.message += " (данные пакета обрезаны при захвате)";
        }
        event.rawEvent = "Пакет №" + to_string(event.sourceLineNumber) + ", " + to_string(header->caplen) + "/" + to_string(header->len) + " байт";
        result.events.push_back(move(event));
    }
    if (status != PCAP_ERROR_BREAK) {
        throw PcapReadError("Повреждённая или незавершённая запись пакета в PCAP");
    }
    return result;
}

string PcapReader::readAddress(const unsigned char* bytes) const {
    char address[INET_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET, bytes, address, sizeof(address))) {
        return {};
    }
    return address;
}

uint16_t PcapReader::readNumber(const unsigned char* bytes) const {
    return bytes[0] * 256 + bytes[1];
}

void PcapReader::readEthernet(NormalizedEvent& event, const unsigned char* bytes, size_t size) const {
    if (size < 14) {
        return;
    }
    size_t offset = 14;
    uint16_t type = readNumber(bytes + 12);
    while ((type == 0x8100 || type == 0x88a8) && size - offset >= 4) {
        type = readNumber(bytes + offset + 2);
        offset += 4;
    }
    if (type == 0x0800) {
        readIpv4(event, bytes + offset, size - offset);
    }
}

void PcapReader::readIpv4(NormalizedEvent& event, const unsigned char* bytes, size_t size) const {
    if (size < 20 || bytes[0] >> 4 != 4) {
        return;
    }
    const size_t headerSize = (bytes[0] & 15) * 4;
    const size_t totalSize = readNumber(bytes + 2);
    if (headerSize < 20 || headerSize > size || headerSize > totalSize) {
        return;
    }
    event.sourceIp = readAddress(bytes + 12);
    event.destinationIp = readAddress(bytes + 16);
    event.message = "Пакет IPv4";
    if (bytes[9] == 6) {
        event.protocol = "TCP";
    } else if (bytes[9] == 17) {
        event.protocol = "UDP";
    } else if (bytes[9] == 1) {
        event.protocol = "ICMP";
    }
    if ((readNumber(bytes + 6) & 0x1fff) != 0) {
        return;
    }
    const size_t packetSize = size < totalSize ? size : totalSize;
    if (event.protocol == "ICMP") {
        readIcmp(event, bytes + headerSize, packetSize - headerSize);
        return;
    }
    const bool tcp = event.protocol == "TCP";
    const bool udp = event.protocol == "UDP";
    const size_t transportSize = tcp ? 20 : 8;
    if ((!tcp && !udp) || size - headerSize < transportSize || totalSize - headerSize < transportSize) {
        return;
    }
    event.sourcePort = readNumber(bytes + headerSize);
    event.destinationPort = readNumber(bytes + headerSize + 2);
    event.message = string(tcp ? "TCP" : "UDP") + ": порт " + to_string(*event.sourcePort) + " → " + to_string(*event.destinationPort);
    if (tcp && (bytes[headerSize + 13] & 4) != 0) {
        event.message += " (RST: сброс соединения)";
    }
    event.tcpSyn = tcp && (bytes[headerSize + 13] & 0x17) == 2;
}

void PcapReader::readIcmp(NormalizedEvent& event, const unsigned char* bytes, size_t size) const {
    if (size < 8) {
        return;
    }
    event.message = "Пакет ICMP";
    if (bytes[0] == 8 && bytes[1] == 0) {
        event.icmpEchoRequest = true;
        event.message = "ICMP Echo Request";
        return;
    }
    if (bytes[0] != 3 || bytes[1] != 3 || size < 36) {
        return;
    }
    const unsigned char* ip = bytes + 8;
    const size_t headerSize = (ip[0] & 15) * 4;
    if ((ip[0] >> 4) != 4 || headerSize < 20 || size - 8 < headerSize + 8 ||
        ip[9] != 17 || (readNumber(ip + 6) & 0x1fff) != 0 || readNumber(ip + 2) < headerSize + 8) {
        return;
    }
    event.quotedSourceIp = readAddress(ip + 12);
    event.quotedDestinationIp = readAddress(ip + 16);
    event.quotedSourcePort = readNumber(ip + headerSize);
    event.quotedDestinationPort = readNumber(ip + headerSize + 2);
    event.message = "ICMP: UDP-порт недоступен";
}
