cmake_minimum_required(VERSION 3.18)
project(gateone_mlkem1024 C)

if(NOT DEFINED MLKEM_NATIVE_ROOT)
  message(FATAL_ERROR "Set MLKEM_NATIVE_ROOT to the checked-out, pinned mlkem-native source directory.")
endif()

set(MLKEM_NATIVE_ROOT "${MLKEM_NATIVE_ROOT}" CACHE PATH "Pinned mlkem-native repository root")
if(NOT EXISTS "${MLKEM_NATIVE_ROOT}/mlkem/mlkem_native.c" OR
   NOT EXISTS "${MLKEM_NATIVE_ROOT}/mlkem/mlkem_native.h")
  message(FATAL_ERROR "MLKEM_NATIVE_ROOT does not contain the expected mlkem-native source tree.")
endif()

add_library(gateone_mlkem1024 SHARED
  "${MLKEM_NATIVE_ROOT}/mlkem/mlkem_native.c"
  mlkem1024_ffi.c
)
target_include_directories(gateone_mlkem1024 PRIVATE
  "${MLKEM_NATIVE_ROOT}/mlkem"
  "${MLKEM_NATIVE_ROOT}/mlkem/src"
)
target_compile_definitions(gateone_mlkem1024 PRIVATE
  MLK_CONFIG_PARAMETER_SET=1024
  MLK_CONFIG_NAMESPACE_PREFIX=gateone_mlkem1024
  MLK_CONFIG_NO_RANDOMIZED_API
)
set_target_properties(gateone_mlkem1024 PROPERTIES
  C_STANDARD 99
  C_STANDARD_REQUIRED ON
  C_EXTENSIONS ON
  POSITION_INDEPENDENT_CODE ON
  OUTPUT_NAME gateone_mlkem1024
)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(gateone_mlkem1024 PRIVATE
    -Wall -Wextra -Wpedantic -Werror
    -Wconversion -Wsign-conversion -Wshadow -Wstrict-prototypes
  )
endif()

enable_testing()
add_executable(gateone_mlkem1024_selftest mlkem1024_selftest.c)
target_link_libraries(gateone_mlkem1024_selftest PRIVATE gateone_mlkem1024)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(gateone_mlkem1024_selftest PRIVATE
    -Wall -Wextra -Wpedantic -Werror
    -Wconversion -Wsign-conversion -Wshadow -Wstrict-prototypes
  )
endif()
add_test(NAME gateone_mlkem1024_roundtrip COMMAND gateone_mlkem1024_selftest)
