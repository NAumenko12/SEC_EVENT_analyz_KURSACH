CXX ?= c++
NPM ?= npm
BUILD_DIR := build

LIBPQ_PREFIX ?= $(shell brew --prefix libpq 2>/dev/null)
ifneq ($(LIBPQ_PREFIX),)
LIBPQ_CFLAGS := -I$(LIBPQ_PREFIX)/include
LIBPQ_LIBS := -L$(LIBPQ_PREFIX)/lib -Wl,-rpath,$(LIBPQ_PREFIX)/lib -lpq
else
LIBPQ_CFLAGS := $(shell pkg-config --cflags libpq 2>/dev/null)
LIBPQ_LIBS := $(shell pkg-config --libs libpq 2>/dev/null)
endif

SODIUM_PREFIX ?= $(shell brew --prefix libsodium 2>/dev/null)
ifneq ($(SODIUM_PREFIX),)
SODIUM_CFLAGS := -I$(SODIUM_PREFIX)/include
SODIUM_LIBS := -L$(SODIUM_PREFIX)/lib -Wl,-rpath,$(SODIUM_PREFIX)/lib -lsodium
else
SODIUM_CFLAGS := $(shell pkg-config --cflags libsodium 2>/dev/null)
SODIUM_LIBS := $(shell pkg-config --libs libsodium 2>/dev/null)
endif

FLAGS := -I$(LIBPQ_PREFIX)/include
LIBPQ_LIBS := -L$(LIBPQ_PREFIX)/lib -Wl,-rpath,$(LIBPQ_PREFIX)/lib -lpq

SODIUM_PREFIX ?= $(shell brew --prefix libsodium 2>/dev/null)
SODIUM_CFLAGS := -I$(SODIUM_PREFIX)/include
SODIUM_LIBS := -L$(SODIUM_PREFIX)/lib -Wl,-rpath,$(SODIUM_PREFIX)/lib -lsodium

FLAGS := -std=c++20 -Wall -Wextra -Wpedantic -O2 -Ishared/src -Ithird_party $(LIBPQ_CFLAGS) -MMD -MP

DB_SOURCES := $(wildcard shared/src/database/*.cpp shared/src/config/*.cpp)
STORE_SOURCES := $(wildcard shared/src/model/*.cpp shared/src/store/*.cpp shared/src/log/*.cpp)
SERVER_SOURCES := $(wildcard server/src/*.cpp server/src/*/*.cpp)
WORKER_SOURCES := $(wildcard worker/src/*/*.cpp)

SERVER_TARGET := $(BUILD_DIR)/security_analyzer_api
DB_TEST_TARGET := $(BUILD_DIR)/db_pool_test
STORE_TEST_TARGET := $(BUILD_DIR)/store_test
WORKER_TARGET := $(BUILD_DIR)/security_analyzer_worker
WORKER_TEST_TARGET := $(BUILD_DIR)/worker_test

LOAD_ENV := set -a; if [ -f .env ]; then . ./.env; fi; set +a;

objects = $(patsubst %.cpp,$(BUILD_DIR)/obj/%.o,$(1))

.PHONY: all server run-server test-server worker run-worker test-worker test-integration test-db test-frontend frontend run-frontend frontend-lint db-init \
	check-libpq check-libsodium check-libpcap check-node clean help

all: server worker

$(BUILD_DIR)/obj/server/%.o: server/%.cpp
	mkdir -p $(dir $@)
	$(CXX) $(FLAGS) -Iserver/src $(SODIUM_CFLAGS) -c $< -o $@

$(BUILD_DIR)/obj/worker/%.o: worker/%.cpp
	mkdir -p $(dir $@)
	$(CXX) $(FLAGS) -Iworker/src -c $< -o $@

$(BUILD_DIR)/obj/tests/worker/%.o: tests/worker/%.cpp
	mkdir -p $(dir $@)
	$(CXX) $(FLAGS) -Iworker/src -c $< -o $@

$(BUILD_DIR)/obj/%.o: %.cpp
	mkdir -p $(dir $@)
	$(CXX) $(FLAGS) -c $< -o $@

$(SERVER_TARGET): $(call objects,$(SERVER_SOURCES) $(DB_SOURCES) $(STORE_SOURCES))
	$(CXX) $^ -o $@ $(LIBPQ_LIBS) $(SODIUM_LIBS) -lpthread

$(DB_TEST_TARGET): $(call objects,$(DB_SOURCES) tests/db/db_pool_test.cpp tests/db/pool_stats.cpp)
	$(CXX) $^ -o $@ $(LIBPQ_LIBS) -lpthread

$(STORE_TEST_TARGET): $(call objects,$(DB_SOURCES) $(STORE_SOURCES) tests/db/store_test.cpp tests/db/taken_jobs.cpp)
	$(CXX) $^ -o $@ $(LIBPQ_LIBS) -lpthread

$(WORKER_TARGET): $(call objects,worker/src/main.cpp $(WORKER_SOURCES) $(DB_SOURCES) $(STORE_SOURCES))
	$(CXX) $^ -o $@ $(LIBPQ_LIBS) -lpcap -lpthread

$(WORKER_TEST_TARGET): $(call objects,tests/worker/worker_test.cpp tests/worker/pcap_writer.cpp $(WORKER_SOURCES) $(DB_SOURCES) $(STORE_SOURCES))
	$(CXX) $^ -o $@ $(LIBPQ_LIBS) -lpcap -lpthread

-include $(shell find $(BUILD_DIR) -name '*.d' 2>/dev/null)

server: check-libpq check-libsodium $(SERVER_TARGET)

run-server: server
	$(LOAD_ENV) ./$(SERVER_TARGET)

test-server: server
	tests/server/run_server_test.sh $(SERVER_TARGET) tests/server/test_auth.py tests/server/test_jobs.py

worker: check-libpq check-libpcap $(WORKER_TARGET)

run-worker: worker
	$(LOAD_ENV) ./$(WORKER_TARGET)

test-worker: worker server $(WORKER_TEST_TARGET)
	./$(WORKER_TEST_TARGET)
	tests/server/run_server_test.sh $(SERVER_TARGET) --worker $(WORKER_TARGET) tests/server/test_worker.py

test-integration: server worker
	python3 tests/integration/test_analysis.py

test-db: check-libpq $(DB_TEST_TARGET) $(STORE_TEST_TARGET)
	tests/db/run_db_test.sh $(DB_TEST_TARGET) $(STORE_TEST_TARGET)

test-frontend: check-node
	node tests/frontend/csv.test.mjs
	node tests/frontend/pdf.test.mjs

frontend: check-node
	cd frontend && $(NPM) run build

run-frontend: check-node
	cd frontend && $(NPM) run dev

db-init:
	@$(LOAD_ENV) PGPASSWORD="$$POSTGRES_ADMIN_PASSWORD" psql -X -q -v ON_ERROR_STOP=1 -h "$$DATABASE_HOST" -p "$$DATABASE_PORT" \
		-U "$$POSTGRES_ADMIN_USER" -d "$$DATABASE_NAME" -f database/schema.sql
	@$(LOAD_ENV) PGPASSWORD="$$POSTGRES_ADMIN_PASSWORD" psql -X -q -h "$$DATABASE_HOST" -p "$$DATABASE_PORT" \
		-U "$$POSTGRES_ADMIN_USER" -d "$$DATABASE_NAME" -v app_user="$$DATABASE_USER" -v app_password="$$DATABASE_PASSWORD" \
		-f database/roles.sql

frontend-lint: check-node
	cd frontend && $(NPM) run lint

check-libpq:
	@echo '#include <libpq-fe.h>' | $(CXX) $(LIBPQ_CFLAGS) -fsyntax-only -x c++ - 2>/dev/null || { \
		echo "Ошибка: libpq не найдена. Установите её: brew install libpq или sudo apt install libpq-dev."; \
		exit 1; \
	}

check-libsodium:
	@echo '#include <sodium.h>' | $(CXX) $(SODIUM_CFLAGS) -fsyntax-only -x c++ - 2>/dev/null || { \
		echo "Ошибка: libsodium не найдена. Установите её: brew install libsodium или sudo apt install libsodium-dev."; \
		exit 1; \
	}

check-libpcap:
	@echo '#include <pcap/pcap.h>' | $(CXX) -fsyntax-only -x c++ - 2>/dev/null || { \
		echo "Ошибка: libpcap не найдена. Установите её: sudo apt install libpcap-dev."; \
		exit 1; \
	}

check-node:
	@command -v $(NPM) >/dev/null 2>&1 || { \
		echo "Ошибка: npm не найден. Установите Node.js."; \
		exit 1; \
	}
	@test -d frontend/node_modules || { \
		echo "Ошибка: зависимости frontend не установлены. Выполните cd frontend && npm install."; \
		exit 1; \
	}

clean:
	rm -rf $(BUILD_DIR)

help:
	@echo "Доступные команды:"
	@echo "  make server        Собрать серверную часть"
	@echo "  make run-server    Собрать и запустить серверную часть"
	@echo "  make test-server   Проверить серверную часть запросами на временной БД"
	@echo "  make worker        Собрать worker"
	@echo "  make run-worker    Собрать и запустить worker"
	@echo "  make test-worker   Проверить разбор файлов, правила и обработку заданий"
	@echo "  make test-integration Проверить сервер и worker вместе на демо-файлах"
	@echo "  make test-db       Проверить работу с БД, пул подключений и хранилища"
	@echo "  make test-frontend Проверить экспорт CSV и PDF"
	@echo "  make frontend      Собрать React-интерфейс"
	@echo "  make run-frontend  Запустить React-интерфейс для разработки"
	@echo "  make db-init       Создать схему и роль программы в пустой базе (один раз)"
	@echo "  make frontend-lint Проверить React линтером"
	@echo "  make clean         Удалить каталог build"
