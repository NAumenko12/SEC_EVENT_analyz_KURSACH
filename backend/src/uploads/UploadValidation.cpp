#include "uploads/UploadService.h"
#include "PcapFormat.h"

#include <cctype>
#include <stdexcept>

using namespace std;

string UploadService::getOriginalFilename(const drogon::HttpFile& file) {
    if (file.fileLength() == 0) {
        throw invalid_argument("Файл пуст");
    }
    if (file.fileLength() > maxUploadSize) {
        throw invalid_argument("Размер файла превышает 20 МБ");
    }
    const string filename = filesystem::path(file.getFileName()).filename().string();
    if (filename.empty() || filename.size() > 255) {
        throw invalid_argument("Недопустимое имя файла");
    }
    return filename;
}

string UploadService::lowerCase(string value) {
    for (char& character : value) {
        const unsigned char byte = character;
        character = tolower(byte);
    }
    return value;
}

string UploadService::validateExtension(const filesystem::path& filename, const string& sourceTypeCode) {
    const string extension = lowerCase(filename.extension().string());
    if (sourceTypeCode == "pcap") {
        if (extension != ".pcap") {
            throw invalid_argument("Для сетевого захвата нужен файл .pcap");
        }
        return extension;
    }
    if (sourceTypeCode == "suricata_eve") {
        if (extension != ".json" && extension != ".jsonl") {
            throw invalid_argument("Для Suricata нужен журнал eve.json или .jsonl");
        }
        return extension;
    }
    if (sourceTypeCode != "auth_log") {
        throw invalid_argument("Этот тип источника не поддерживается");
    }
    if (extension != ".log" && extension != ".txt") {
        throw invalid_argument(
            "Расширение файла не соответствует выбранному типу источника");
    }
    return extension;
}

void UploadService::validateContent(string_view content, const string& sourceTypeCode) {
    if (sourceTypeCode == "pcap") {
        PcapFormat format;
        if (!format.hasHeader(content)) {
            throw invalid_argument("Некорректный заголовок PCAP");
        }
        return;
    }
    if (content.find('\0') != string_view::npos) {
        throw invalid_argument("Ожидался текстовый файл журнала");
    }
    if (sourceTypeCode == "suricata_eve") {
        const size_t start = content.find_first_not_of(" \t\r\n");
        if (start == string_view::npos || content[start] != '{') {
            throw invalid_argument("Журнал Suricata должен содержать по одному JSON-объекту на строку");
        }
    }
}

string UploadService::contentType(const string& sourceTypeCode) {
    if (sourceTypeCode == "pcap") {
        return "application/vnd.tcpdump.pcap";
    }
    if (sourceTypeCode == "suricata_eve") {
        return "application/x-ndjson";
    }
    return "text/plain";
}
