CXX ?= c++
CPPFLAGS := -Ishared/src -Ibackend/src -Iworker/src
CXXFLAGS ?= -std=c++17 -Wall -Wextra -Wpedantic -O2
LDFLAGS ?=
NPM ?= npm
BUILD_DIR := build
BACKEND_SOURCES := $(wildcard backend/src/*.cpp backend/src/*/*.cpp)
WORKER_SOURCES := $(wildcard worker/src/*.cpp worker/src/*/*.cpp backend/src/database/*.cpp)
DETECTION_SOURCES := $(wildcard worker/src/detection/*.cpp)
BACKEND_HEADERS := $(wildcard backend/src/*/*.h shared/src/*.h)
WORKER_HEADERS := $(wildcard worker/src/*.h worker/src/*/*.h backend/src/database/*.h shared/src/*.h)
BACKEND_TARGET := $(BUILD_DIR)/security_analyzer_api
WORKER_TARGET := $(BUILD_DIR)/security_analyzer_worker
PARSER_TEST_TARGET := $(BUILD_DIR)/auth_log_parser_test
DETECTION_TEST_TARGET := $(BUILD_DIR)/detection_engine_test
PCAP_TEST_TARGET := $(BUILD_DIR)/pcap_reader_test
SURICATA_TEST_TARGET := $(BUILD_DIR)/suricata_parser_test
JSON_CFLAGS := $(shell pkg-config --cflags jsoncpp 2>/dev/null)
JSON_LIBS := $(shell pkg-config --libs jsoncpp 2>/dev/null)

DROGON_PREFIX ?= $(shell brew --prefix drogon 2>/dev/null)
DROGON_CFLAGS := -I$(DROGON_PREFIX)/include \
	$(shell pkg-config --cflags jsoncpp openssl 2>/dev/null)
DROGON_LIBS := -L$(DROGON_PREFIX)/lib \
	-Wl,-rpath,$(DROGON_PREFIX)/lib \
	-ldrogon -ltrantor \
	$(shell pkg-config --libs jsoncpp openssl 2>/dev/null) \
	-lz -lsqlite3

LIBPQ_PREFIX ?= $(shell brew --prefix libpq 2>/dev/null)
LIBPQ_CFLAGS := -I$(LIBPQ_PREFIX)/include
LIBPQ_LIBS := -L$(LIBPQ_PREFIX)/lib \
	-Wl,-rpath,$(LIBPQ_PREFIX)/lib \
	-lpq


SODIUM_PREFIX ?= $(shell brew --prefix libsodium 2>/dev/null)
SODIUM_CFLAGS := -I$(SODIUM_PREFIX)/include
SODIUM_LIBS := -L$(SODIUM_PREFIX)/lib \
	-Wl,-rpath,$(SODIUM_PREFIX)/lib \
	-lsodium

.PHONY: all backend worker test-worker test-integration test-frontend frontend frontend-lint run-backend run-worker \
	check-drogon check-libpq check-libsodium check-node \
	clean help

all: worker backend

backend: check-drogon check-libpq check-libsodium $(BACKEND_TARGET)

worker: check-libpq $(WORKER_TARGET)

test-worker: $(PARSER_TEST_TARGET) $(DETECTION_TEST_TARGET) $(PCAP_TEST_TARGET) $(SURICATA_TEST_TARGET)
	./$(PARSER_TEST_TARGET)
	./$(DETECTION_TEST_TARGET)
	python3 tests/integration/test_analysis.py --pcap-unit ./$(PCAP_TEST_TARGET)
	./$(SURICATA_TEST_TARGET)

test-frontend: check-node
	node tests/frontend/csv.test.mjs
	node tests/frontend/pdf.test.mjs

test-integration: all
	python3 tests/integration/test_analysis.py

frontend: check-node
	cd frontend && $(NPM) run build

frontend-lint: check-node
	cd frontend && $(NPM) run lint

$(BACKEND_TARGET): $(BACKEND_SOURCES) $(BACKEND_HEADERS) | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(DROGON_CFLAGS) $(LIBPQ_CFLAGS) $(SODIUM_CFLAGS) $(BACKEND_SOURCES) -o $@ $(LDFLAGS) $(DROGON_LIBS) $(LIBPQ_LIBS) $(SODIUM_LIBS)

$(WORKER_TARGET): $(WORKER_SOURCES) $(WORKER_HEADERS) | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(LIBPQ_CFLAGS) $(JSON_CFLAGS) $(WORKER_SOURCES) -o $@ $(LDFLAGS) $(LIBPQ_LIBS) -lpcap $(JSON_LIBS)

$(PARSER_TEST_TARGET): $(WORKER_HEADERS) tests/worker/AuthLogParserTest.cpp \
	worker/src/logs/AuthLogParser.cpp worker/src/logs/ParserFactory.cpp \
	worker/src/logs/TextLogReader.cpp | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(filter %.cpp,$^) -o $@

$(DETECTION_TEST_TARGET): $(WORKER_HEADERS) tests/worker/DetectionEngineTest.cpp \
	$(DETECTION_SOURCES) | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(filter %.cpp,$^) -o $@

$(PCAP_TEST_TARGET): $(WORKER_HEADERS) tests/worker/PcapReaderTest.cpp \
	worker/src/pcap/PcapReader.cpp $(DETECTION_SOURCES) | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(filter %.cpp,$^) -o $@ -lpcap

$(SURICATA_TEST_TARGET): $(WORKER_HEADERS) tests/worker/SuricataParserTest.cpp \
	worker/src/suricata/SuricataParser.cpp worker/src/logs/TextLogReader.cpp $(DETECTION_SOURCES) | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(JSON_CFLAGS) $(filter %.cpp,$^) -o $@ $(JSON_LIBS)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

check-drogon:
	@command -v brew >/dev/null 2>&1 || { \
		echo "Ошибка: Homebrew не установлен."; \
		exit 1; \
	}
	@command -v pkg-config >/dev/null 2>&1 || { \
		echo "Ошибка: pkg-config не установлен."; \
		exit 1; \
	}
	@test -f "$(DROGON_PREFIX)/include/drogon/drogon.h" || { \
		echo "Ошибка: заголовочные файлы Drogon не найдены."; \
		echo "Установите Drogon командой brew install drogon."; \
		exit 1; \
	}
	@test -f "$(DROGON_PREFIX)/lib/libdrogon.dylib" || { \
		echo "Ошибка: библиотека Drogon не найдена."; \
		exit 1; \
	}

check-libpq:
	@test -f "$(LIBPQ_PREFIX)/include/libpq-fe.h" || { \
		echo "Ошибка: заголовочные файлы libpq не найдены."; \
		echo "Установите libpq командой brew install libpq."; \
		exit 1; \
	}
	@test -f "$(LIBPQ_PREFIX)/lib/libpq.dylib" || { \
		echo "Ошибка: библиотека libpq не найдена."; \
		exit 1; \
	}

check-libsodium:
	@test -f "$(SODIUM_PREFIX)/include/sodium.h" || { \
		echo "Ошибка: заголовочные файлы libsodium не найдены."; \
		echo "Установите libsodium командой brew install libsodium."; \
		exit 1; \
	}
	@test -f "$(SODIUM_PREFIX)/lib/libsodium.dylib" || { \
		echo "Ошибка: библиотека libsodium не найдена."; \
		exit 1; \
	}

check-node:
	@command -v $(NPM) >/dev/null 2>&1 || { \
		echo "Ошибка: npm не найден. Установите Node.js."; \
		exit 1; \
	}
	@test -d frontend/node_modules || { \
		echo "Ошибка: зависимости frontend не установлены."; \
		echo "Выполните cd frontend && npm install."; \
		exit 1; \
	}

run-backend: backend
	./$(BACKEND_TARGET)

run-worker: worker
	./$(WORKER_TARGET)

clean:
	rm -rf $(BUILD_DIR)

help:
	@echo "Доступные команды:"
	@echo "  make worker       Собрать C++ worker"
	@echo "  make test-worker  Проверить парсеры и правила обнаружения"
	@echo "  make test-frontend Проверить CSV-экспорт"
	@echo "  make test-integration Проверить API и worker на временной БД"
	@echo "  make backend      Собрать Drogon API"
	@echo "  make all          Собрать worker и API"
	@echo "  make frontend     Собрать React-интерфейс"
	@echo "  make frontend-lint Проверить React линтером"
	@echo "  make run-worker   Собрать и запустить worker"
	@echo "  make run-backend  Собрать и запустить API"
	@echo "  make clean        Удалить каталог build"
