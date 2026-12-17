CXX = c++
FLAGS = -std=c++20 -Wall -O2 -DCPPHTTPLIB_LISTEN_BACKLOG=128 -Isrc -I../shared/src -I../third_party \
        -I$(shell pg_config --includedir) $(shell pkg-config --cflags libsodium)
LIBS = -L$(shell pg_config --libdir) -lpq $(shell pkg-config --libs libsodium) -lpthread
SOURCES = $(wildcard src/*.cpp src/*/*.cpp ../shared/src/*/*.cpp)
TARGET = ../build/security_analyzer_api

all: $(TARGET)

$(TARGET): $(SOURCES)
	mkdir -p ../build
	$(CXX) $(FLAGS) $(SOURCES) -o $(TARGET) $(LIBS)

run: all
	cd .. && set -a && . ./.env && set +a && build/security_analyzer_api

clean:
	rm -f $(TARGET)
