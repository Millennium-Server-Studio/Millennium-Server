CXX ?= g++
CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter -Ithird_party -Isrc -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00
DEPFLAGS = -MMD -MP
LDFLAGS ?= -lcrypto -lssl -lz -lsqlite3 -lws2_32 -lcrypt32 -lbcrypt

LIB_SRC := $(filter-out src/main.cpp,$(wildcard src/*.cpp))
LIB_OBJ := $(patsubst src/%.cpp,build/obj/%.o,$(LIB_SRC))
LIB_DEP := $(LIB_OBJ:.o=.d) build/obj/main.d

-include $(LIB_DEP)

.PHONY: all clean test run

all: build/millennium-server.exe

build/obj build:
	@mkdir -p $@

build/obj/%.o: src/%.cpp | build/obj
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -c $< -o $@

build/millennium-server.exe: $(LIB_OBJ) build/obj/main.o
	$(CXX) $(LIB_OBJ) build/obj/main.o -o $@ $(LDFLAGS)

build/tests.exe: $(LIB_OBJ) tests/test_main.cpp | build
	$(CXX) $(CXXFLAGS) -Itests $(LIB_OBJ) tests/test_main.cpp -o $@ $(LDFLAGS)

test: build/tests.exe
	./build/tests.exe

run: build/millennium-server.exe
	./build/millennium-server.exe

clean:
	-rm -rf build
