CXX = c++
FLAGS = -std=c++20 -Wall -O2 -I../shared/src -I../third_party -I$(shell pg_config --includedir)
LIBS = -L$(shell pg_config --libdir) -lpq -lpthread
SODIUM = $(shell pkg-config --cflags --libs libsodium)
BUILD = ../build/tests
SHARED = $(wildcard ../shared/src/*/*.cpp) check.cpp
SERVER = $(wildcard ../server/src/*/*.cpp) server/api_client.cpp -I../server/src $(SODIUM)
WORKER = $(wildcard ../worker/src/*/*.cpp) worker/parse_tools.cpp -I../worker/src -lpcap
RUN_WITH_DB = cd .. && tests/db/run_db_test.sh

all: db server worker

db:
	mkdir -p $(BUILD)
	$(CXX) $(FLAGS) db/db_pool_test.cpp db/pool_stats.cpp $(SHARED) -o $(BUILD)/db_pool_test $(LIBS)
	$(CXX) $(FLAGS) db/user_store_test.cpp $(SHARED) -o $(BUILD)/user_store_test $(LIBS)
	$(CXX) $(FLAGS) db/store_test.cpp $(SHARED) -o $(BUILD)/store_test $(LIBS)
	$(CXX) $(FLAGS) db/queue_test.cpp db/taken_jobs.cpp $(SHARED) -o $(BUILD)/queue_test $(LIBS)
	$(CXX) $(FLAGS) db/role_test.cpp $(SHARED) -o $(BUILD)/role_test $(LIBS)
	$(RUN_WITH_DB) build/tests/db_pool_test build/tests/user_store_test build/tests/queue_test build/tests/store_test build/tests/role_test

server:
	mkdir -p $(BUILD)
	$(CXX) $(FLAGS) server/input_test.cpp $(SHARED) $(SERVER) -o $(BUILD)/input_test $(LIBS)
	$(CXX) $(FLAGS) server/auth_test.cpp $(SHARED) $(SERVER) -o $(BUILD)/auth_test $(LIBS)
	$(CXX) $(FLAGS) server/upload_test.cpp $(SHARED) $(SERVER) -o $(BUILD)/upload_test $(LIBS)
	$(CXX) $(FLAGS) server/job_test.cpp $(SHARED) $(SERVER) -o $(BUILD)/job_test $(LIBS)
	$(CXX) $(FLAGS) server/audit_test.cpp $(SHARED) $(SERVER) -o $(BUILD)/audit_test $(LIBS)
	cd .. && build/tests/input_test
	$(RUN_WITH_DB) build/tests/auth_test build/tests/upload_test build/tests/job_test build/tests/audit_test

worker:
	mkdir -p $(BUILD)
	$(CXX) $(FLAGS) worker/ssh_test.cpp $(SHARED) $(WORKER) -o $(BUILD)/ssh_test $(LIBS)
	$(CXX) $(FLAGS) worker/nginx_test.cpp $(SHARED) $(WORKER) -o $(BUILD)/nginx_test $(LIBS)
	$(CXX) $(FLAGS) worker/pcap_test.cpp worker/pcap_writer.cpp $(SHARED) $(WORKER) -o $(BUILD)/pcap_test $(LIBS)
	$(CXX) $(FLAGS) worker/suricata_test.cpp $(SHARED) $(WORKER) -o $(BUILD)/suricata_test $(LIBS)
	$(CXX) $(FLAGS) worker/processor_test.cpp worker/job_factory.cpp $(SHARED) $(WORKER) -o $(BUILD)/processor_test $(LIBS)
	cd .. && build/tests/ssh_test && build/tests/nginx_test && build/tests/pcap_test && build/tests/suricata_test
	$(RUN_WITH_DB) build/tests/processor_test

frontend:
	cd .. && node tests/frontend/csv.test.mjs && node tests/frontend/pdf.test.mjs

.PHONY: all db server worker frontend
