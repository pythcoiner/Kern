set(SHRINCS_SRCS
    src/shrincs.c
    src/shrincs_fxmss.c
    src/shrincs_hash.c
    src/shrincs_sha256.c
    src/shrincs_stateless.c
    src/shrincs_wots.c)

if(ESP_PLATFORM)
    idf_component_register(
        SRCS ${SHRINCS_SRCS}
        INCLUDE_DIRS "include"
        PRIV_INCLUDE_DIRS "src")
else()
    cmake_minimum_required(VERSION 3.16)
    project(shrincs C)
    add_library(shrincs STATIC ${SHRINCS_SRCS})
    target_include_directories(shrincs PUBLIC include PRIVATE src)
    set_target_properties(shrincs PROPERTIES POSITION_INDEPENDENT_CODE ON)
    target_compile_options(shrincs PRIVATE -Wall -Wextra)
endif()
