CXX = c++
FLAGS = -std=c++20 -Wall -O2 -Isrc -I../shared/src -I../third_party -I$(shell pg_config --includedir)
LIBS = -L$(shell pg_config --libdir) -lpq -lpcap -lpthread
SOURCES = $(wildcard src/*.cpp src/*/*.cpp ../shared/src/*/*.cpp)
TARGET = ../build/security_analyzer_worker

all: $(TARGET)

$(TARGET): $(SOURCES)
	mkdir -p ../build
	$(CXX) $(FLAGS) $(SOURCES) -o $(TARGET) $(LIBS)

run: all
	cd .. && set -a && . ./.env && set +a && build/security_analyzer_worker

clean:
	rm -f $(TARGET)
