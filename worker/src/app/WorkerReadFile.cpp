#include "WorkerApplication.h"

#include "logs/ParserFactory.h"
#include "logs/TextLogReader.h"
#include "pcap/PcapReader.h"
#include "suricata/SuricataParser.h"

#include <filesystem>
#include <stdexcept>

using namespace std;

ParseResult WorkerApplication::readFile(const AnalysisTask& task) {
    if (!filesystem::is_regular_file(task.filePath)) {
        throw runtime_error("Файл задания не найден");
    }
    if (task.sourceTypeCode == "pcap") {
        PcapReader reader;
        return reader.read(task.filePath);
    }
    if (task.sourceTypeCode == "suricata_eve") {
        SuricataParser parser;
        return parseTextLog(task.filePath, parser);
    }
    const auto parser = createParser(task.sourceTypeCode);
    return parseTextLog(task.filePath, *parser);
}
