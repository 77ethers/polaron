cmake_minimum_required(VERSION 3.16)
project(polaron VERSION 0.3.0 LANGUAGES C)

include(GNUInstallDirs)
include(CTest)

option(POLARON_SIMD "Enable runtime-dispatched x86_64 SIMD (AVX2 / AES-NI / PCLMULQDQ)" ON)
option(POLARON_BUILD_SHARED "Build shared libpolaron library" ON)
option(POLARON_BUILD_TESTS "Build libpolaron KAT and SIMD verification tests" ON)

set(POLARON_PORTABLE_SRCS
    src/cpu_features.c
    src/keccak.c
    src/keccak_x4.c
    src/polaron_arith.c
    src/aes128.c
    src/gf2_136.c
    src/sha512.c
    src/ed25519.c
    src/polaron128f.c
    src/polaron128s.c
    src/polaron_hybrid.c
)

set(POLARON_AVX2_SRCS
    src/keccak_x4_avx2.c
    src/polaron_arith_avx2.c
    src/polaron128s_avx2.c
)
set(POLARON_AESNI_SRCS src/aes128_aesni.c)
set(POLARON_PCLMUL_SRCS src/gf2_136_pclmul.c)

set(POLARON_USE_X86_SIMD OFF)
if(POLARON_SIMD AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    set(POLARON_USE_X86_SIMD ON)
endif()

set(POLARON_ALL_SRCS ${POLARON_PORTABLE_SRCS})
if(POLARON_USE_X86_SIMD)
    list(APPEND POLARON_ALL_SRCS ${POLARON_AVX2_SRCS} ${POLARON_AESNI_SRCS} ${POLARON_PCLMUL_SRCS})
    set_source_files_properties(${POLARON_AVX2_SRCS} PROPERTIES COMPILE_OPTIONS "-mavx2")
    set_source_files_properties(${POLARON_AESNI_SRCS} PROPERTIES COMPILE_OPTIONS "-maes")
    set_source_files_properties(${POLARON_PCLMUL_SRCS} PROPERTIES COMPILE_OPTIONS "-mpclmul")
endif()

add_library(polaron_obj OBJECT ${POLARON_ALL_SRCS})
target_compile_features(polaron_obj PUBLIC c_std_99)
set_target_properties(polaron_obj PROPERTIES
    C_STANDARD 99
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
)
target_include_directories(polaron_obj
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
set(POLARON_C_COMPILE_OPTIONS)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    list(APPEND POLARON_C_COMPILE_OPTIONS -Wall -Wextra -Werror -Wpedantic)
    # Default to -O3 only when no build configuration or explicit -O flag is set.
    if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES AND
       NOT CMAKE_C_FLAGS MATCHES "(^|[ \t])-O([0-3szg]|fast)?([ \t]|$)")
        list(APPEND POLARON_C_COMPILE_OPTIONS -O3)
    endif()
endif()
if(POLARON_C_COMPILE_OPTIONS)
    target_compile_options(polaron_obj PRIVATE ${POLARON_C_COMPILE_OPTIONS})
endif()
if(NOT POLARON_USE_X86_SIMD)
    target_compile_definitions(polaron_obj PRIVATE POLARON_NO_SIMD)
endif()

add_library(polaron_static STATIC $<TARGET_OBJECTS:polaron_obj>)
set_target_properties(polaron_static PROPERTIES OUTPUT_NAME polaron)
target_include_directories(polaron_static PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

if(POLARON_BUILD_SHARED)
    add_library(polaron_shared SHARED $<TARGET_OBJECTS:polaron_obj>)
    set_target_properties(polaron_shared PROPERTIES
        OUTPUT_NAME polaron
        VERSION ${PROJECT_VERSION}
        SOVERSION 0
    )
    target_include_directories(polaron_shared PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    )
endif()

configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/polaron.pc.in
    ${CMAKE_CURRENT_BINARY_DIR}/polaron.pc
    @ONLY
)

install(TARGETS polaron_static DESTINATION ${CMAKE_INSTALL_LIBDIR})
if(POLARON_BUILD_SHARED)
    install(TARGETS polaron_shared DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()
install(FILES include/polaron.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/polaron.pc DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

if(POLARON_BUILD_TESTS AND BUILD_TESTING)
    set(KAT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../test_vectors")

    foreach(tname test_simd test_polaron test_polaron128s test_hybrid)
        add_executable(${tname} tests/${tname}.c)
        target_link_libraries(${tname} PRIVATE polaron_static)
        target_include_directories(${tname} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
        set_target_properties(${tname} PROPERTIES C_STANDARD 99 C_EXTENSIONS OFF)
        if(POLARON_C_COMPILE_OPTIONS)
            target_compile_options(${tname} PRIVATE ${POLARON_C_COMPILE_OPTIONS})
        endif()
        if(NOT POLARON_USE_X86_SIMD)
            target_compile_definitions(${tname} PRIVATE POLARON_NO_SIMD)
        endif()
    endforeach()

    add_test(NAME simd_cross_verification COMMAND test_simd)
    add_test(NAME polaron128f_kat COMMAND test_polaron "${KAT_DIR}/polaron128f_kat.json")
    add_test(NAME polaron128s_kat COMMAND test_polaron128s "${KAT_DIR}/polaron128s_kat.json")
    add_test(NAME polaron_hybrid_kat COMMAND test_hybrid "${KAT_DIR}/polaron_hybrid_kat.json")
endif()
