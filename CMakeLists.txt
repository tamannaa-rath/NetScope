cmake_minimum_required(VERSION 3.16)
project(PacketAnalyzer VERSION 1.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Source files
set(SOURCES
    src/main.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
)

# Header files location
include_directories(${CMAKE_SOURCE_DIR}/include)

# Create the executable
add_executable(packet_analyzer ${SOURCES})


# DPI engine core, shared by the program and the tests
find_package(Threads REQUIRED)

add_library(dpi_core STATIC
    src/dpi_engine.cpp
    src/load_balancer.cpp
    src/fast_path.cpp
    src/rule_manager.cpp
    src/connection_tracker.cpp
    src/sni_extractor.cpp
    src/types.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
)

target_include_directories(dpi_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(dpi_core PUBLIC Threads::Threads)


# DPI Engine
add_executable(dpi_engine src/main_dpi.cpp)
target_link_libraries(dpi_engine PRIVATE dpi_core)


# Tests (run with: ctest --test-dir build --output-on-failure)
enable_testing()

add_executable(pipeline_shutdown_test tests/pipeline_shutdown_test.cpp)
target_link_libraries(pipeline_shutdown_test PRIVATE dpi_core)
add_test(NAME pipeline_shutdown_test COMMAND pipeline_shutdown_test)


# For macOS, we might need to link against system libraries later
if(APPLE)
    # Add any macOS-specific settings here
endif()
