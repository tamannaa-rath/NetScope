cmake_minimum_required(VERSION 3.16)
project(NetScope VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Single-config generators (Make, Ninja) default to an optimised build.
# Visual Studio picks the configuration at build time with --config.
if(NOT CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

option(NETSCOPE_BUILD_TESTS "Build the unit tests (downloads GoogleTest)" ON)

# Build everything with a sanitizer (GCC/Clang only):
#   -DNETSCOPE_SANITIZER=address    AddressSanitizer + UndefinedBehaviorSanitizer
#   -DNETSCOPE_SANITIZER=thread     ThreadSanitizer
set(NETSCOPE_SANITIZER "" CACHE STRING "address, thread, or empty for none")

if(NETSCOPE_SANITIZER STREQUAL "address")
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
elseif(NETSCOPE_SANITIZER STREQUAL "thread")
    add_compile_options(-fsanitize=thread)
    add_link_options(-fsanitize=thread)
elseif(NOT NETSCOPE_SANITIZER STREQUAL "")
    message(FATAL_ERROR "NETSCOPE_SANITIZER must be address, thread or empty")
endif()

find_package(Threads REQUIRED)


# DPI engine core, shared by the program and the tests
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


# Command-line program
add_executable(dpi_engine src/main_dpi.cpp)
target_link_libraries(dpi_engine PRIVATE dpi_core)


# Throughput benchmark (run: build/netscope_bench, or build\Release\netscope_bench.exe)
add_executable(netscope_bench benchmarks/netscope_bench.cpp)
target_include_directories(netscope_bench PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
target_link_libraries(netscope_bench PRIVATE dpi_core)


# Tests (run with: ctest --test-dir build --output-on-failure)
if(NETSCOPE_BUILD_TESTS)
    enable_testing()

    include(FetchContent)
    FetchContent_Declare(
        googletest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG        v1.18.0
        GIT_SHALLOW    TRUE
    )
    # Use the same C runtime as the rest of the project on Windows
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)

    add_executable(netscope_tests
        tests/packet_parser_test.cpp
        tests/sni_extractor_test.cpp
        tests/rule_manager_test.cpp
        tests/connection_tracker_test.cpp
        tests/robustness_test.cpp
        tests/engine_test.cpp
        tests/pipeline_shutdown_test.cpp
    )
    target_link_libraries(netscope_tests PRIVATE dpi_core GTest::gtest_main)

    include(GoogleTest)
    gtest_discover_tests(netscope_tests DISCOVERY_TIMEOUT 60)
endif()
