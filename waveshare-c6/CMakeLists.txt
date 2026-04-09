cmake_minimum_required(VERSION 3.22)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)

# Register custom TEE secure services
include(${CMAKE_CURRENT_LIST_DIR}/components/tee_wallet/tee_project.cmake)

project(value_transfer)
