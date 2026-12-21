cmake_minimum_required(VERSION 3.16)
project(bluetti_tests LANGUAGES CXX)

find_path(MBEDTLS_INCLUDE_DIR mbedtls/aes.h REQUIRED)
find_library(MBEDCRYPTO_LIBRARY mbedcrypto REQUIRED)
find_path(BEARSSL_INCLUDE_DIR bearssl/bearssl.h REQUIRED)
find_library(BEARSSL_LIBRARY bearssl REQUIRED)

# Device K2 signatures cannot be manufactured in a test. Replace only the
# trust-anchor constant in a build-directory copy with the P-256 generator
# (test private key 1); production firmware keeps the original device key.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../components/bluetti/bluetti_encryption.cpp" CRYPTO_SOURCE)
string(REGEX MATCH "constexpr uint8_t PUBLIC_KEY_K2\\[65\\] = \\{[^}]*\\};" DEVICE_KEY "${CRYPTO_SOURCE}")
if(NOT DEVICE_KEY)
    message(FATAL_ERROR "Cannot locate the production K2 trust anchor")
endif()
set(TEST_KEY "constexpr uint8_t PUBLIC_KEY_K2[65] = {
    0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc,
    0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d,
    0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb,
    0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31,
    0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5};")
string(REPLACE "${DEVICE_KEY}" "${TEST_KEY}" CRYPTO_SOURCE "${CRYPTO_SOURCE}")
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/crypto_under_test.cpp" "${CRYPTO_SOURCE}")

option(SANITIZE "Run regression tests with AddressSanitizer and UndefinedBehaviorSanitizer" ON)
enable_testing()
foreach(BACKEND IN ITEMS esp32 esp32_psa rp2)
    set(TARGET bluetti_tests_${BACKEND})
    add_executable(${TARGET} test_bluetti.cpp
        ../components/bluetti/bluetti.cpp
        "${CMAKE_CURRENT_BINARY_DIR}/crypto_under_test.cpp")
    if(BACKEND STREQUAL rp2)
        target_sources(${TARGET} PRIVATE ../components/bluetti/bluetti_rp2.cpp
            ../components/bluetti/bluetti_crypto_bearssl.cpp)
        target_compile_definitions(${TARGET} PRIVATE USE_RP2 USE_OTA_STATE_LISTENER)
        target_link_libraries(${TARGET} PRIVATE "${BEARSSL_LIBRARY}")
    else()
        target_sources(${TARGET} PRIVATE ../components/bluetti/bluetti_esp32.cpp
            ../components/bluetti/bluetti_crypto_mbedtls.cpp
            ../components/bluetti/bluetti_crypto_psa.cpp)
        if(BACKEND STREQUAL esp32_psa)
            target_compile_definitions(${TARGET} PRIVATE USE_BLUETTI_PSA)
        endif()
    endif()
    target_compile_features(${TARGET} PRIVATE cxx_std_17)
    target_include_directories(${TARGET} PRIVATE stubs ../components/bluetti
        "${MBEDTLS_INCLUDE_DIR}" "${BEARSSL_INCLUDE_DIR}")
    target_link_libraries(${TARGET} PRIVATE "${MBEDCRYPTO_LIBRARY}")
    target_compile_options(${TARGET} PRIVATE -Wall -Wextra -Werror -Wformat=2 -UNDEBUG)
    if(SANITIZE)
        target_compile_options(${TARGET} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(${TARGET} PRIVATE -fsanitize=address,undefined)
    endif()
    add_test(NAME protocol_and_state_${BACKEND} COMMAND ${TARGET})
endforeach()
