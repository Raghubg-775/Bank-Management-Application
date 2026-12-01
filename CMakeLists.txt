cmake_minimum_required(VERSION 3.16)

project(bank_management_application LANGUAGES CXX)

find_package(OpenSSL REQUIRED)

add_executable(bank_management
    src/main.cpp
)

target_compile_features(bank_management PRIVATE cxx_std_17)
target_link_libraries(bank_management PRIVATE OpenSSL::Crypto)

if(MSVC)
    target_compile_options(bank_management PRIVATE /W4 /permissive-)
else()
    target_compile_options(bank_management PRIVATE -Wall -Wextra -Wpedantic)
endif()
