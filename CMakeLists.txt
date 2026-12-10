cmake_minimum_required(VERSION 3.20)
project(pe_inspect VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(pe_inspect_lib INTERFACE)
target_include_directories(pe_inspect_lib INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)

add_executable(pe-inspect src/main.cpp)
target_link_libraries(pe-inspect PRIVATE pe_inspect_lib)

if(MSVC)
  target_compile_options(pe-inspect PRIVATE /W4 /utf-8 /permissive-)
else()
  target_compile_options(pe-inspect PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_executable(pe_inspect_tests tests/test_pe.cpp)
target_link_libraries(pe_inspect_tests PRIVATE pe_inspect_lib)
if(MSVC)
  target_compile_options(pe_inspect_tests PRIVATE /W4 /utf-8 /permissive-)
endif()
add_test(NAME pe_inspect_tests COMMAND pe_inspect_tests)
