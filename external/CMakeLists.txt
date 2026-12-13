# Copyright (c) 2014-2018, The Monero Project
# 
# All rights reserved.
# 
# Redistribution and use in source and binary forms, with or without modification, are
# permitted provided that the following conditions are met:
# 
# 1. Redistributions of source code must retain the above copyright notice, this list of
#    conditions and the following disclaimer.
# 
# 2. Redistributions in binary form must reproduce the above copyright notice, this list
#    of conditions and the following disclaimer in the documentation and/or other
#    materials provided with the distribution.
# 
# 3. Neither the name of the copyright holder nor the names of its contributors may be
#    used to endorse or promote products derived from this software without specific
#    prior written permission.
# 
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
# EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
# THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
# SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
# PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
# STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
# THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
# 
# Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers


# oxen::logging, with matching fmt/spdlog targets.  This can't go through sessiondep_or_submodule
# because oxen-logging's public headers expose fmt types, which a system liboxen-logging's .pc file
# doesn't pull in; load.cmake resolves that for us.  It doesn't know about our submodule/static
# options, though, so translate those for it.
option(DEPS_FORCE_liboxen-logging_SUBMODULE "force using liboxen-logging submodule" OFF)
if(BUILD_STATIC_DEPS OR DEPS_FORCE_SUBMODULE OR DEPS_FORCE_liboxen-logging_SUBMODULE)
    set(OXEN_LOGGING_FORCE_SUBMODULES ON)
endif()
include(oxen-logging/cmake/load.cmake)

sessiondep_or_submodule(liboxenc 1.5.0 oxen-encoding oxenc::oxenc)

# 1.3.2 is the first release carrying session-deps' fixed libzmq (a submodule build takes libzmq
# from session-deps itself) and the proxy deadlock fix.
sessiondep_or_submodule(liboxenmq 1.3.2 oxen-mq oxenmq::oxenmq)

# 1.14.0 is the first release with the address/IP types split out into quic-utils and the event
# loop into quic-event, neither of which needs ngtcp2.  The submodule provides both targets, but a
# system lib only gives us the one we ask for, so a system quic-event needs quic-utils loaded
# separately (its .pc requires liboxenquic-utils, so it's always there to be found).
sessiondep_or_submodule(liboxenquic-event 1.14.0 libquic oxen::quic-event)
if(NOT TARGET oxen::quic-utils)
    sessiondep_or_submodule(liboxenquic-utils 1.14.0 libquic oxen::quic-utils)
endif()

add_subdirectory(db_drivers)
add_subdirectory(randomx EXCLUDE_FROM_ALL)
oxen_install_library(randomx)
add_subdirectory(date EXCLUDE_FROM_ALL)

set(BN256_ENABLE_TEST OFF CACHE BOOL "" FORCE)
set(BUILD_DOC OFF CACHE BOOL "" FORCE)
add_subdirectory(bn256 EXCLUDE_FROM_ALL)
oxen_install_library(bn256)

# blst is built here rather than through its build.sh, which turns on blst's ADX-only arithmetic
# whenever the *build* host's CPU has ADX.  __BLST_PORTABLE__ instead compiles in both the ADX and
# the plain x86-64 code paths and picks between them at load time, so that binaries built on new
# CPUs still run on old ones.  Its assembly.S picks the right assembly flavour for the target with
# the preprocessor, but only exists for x86-64 and ARM64: anywhere else blst has to be told to use
# its C fallbacks.
# blst's assembly.S is the only assembly source in the build, so the language is enabled here,
# beside the target that needs it, rather than for the whole project.
enable_language(ASM)
add_library(blst STATIC EXCLUDE_FROM_ALL blst/src/server.c blst/build/assembly.S)
target_include_directories(blst PUBLIC blst/bindings)
target_compile_definitions(blst PRIVATE __BLST_PORTABLE__)
# blst defines its exported functions with its internal types (such as POINTonE1 where blst.h has
# blst_p1, or int where it has bool), so under LTO the compiler sees them as different types from
# what callers pass, and GCC warns that the callers may be misoptimized under strict aliasing.
# Leaving blst out of LTO keeps that boundary an ordinary function call.
set_target_properties(blst PROPERTIES INTERPROCEDURAL_OPTIMIZATION OFF)
include(CheckSymbolExists)
check_symbol_exists(__x86_64__ "" BLST_TARGET_X86_64)
check_symbol_exists(__aarch64__ "" BLST_TARGET_AARCH64)
if(NOT BLST_TARGET_X86_64 AND NOT BLST_TARGET_AARCH64)
    target_compile_definitions(blst PRIVATE __BLST_NO_ASM__)
endif()
if(NOT MSVC)
    # blst is written not to depend on libc at all, and its own build.sh and Rust build use
    # -fno-builtin so that the compiler does not introduce library calls behind its back (such as
    # turning its copy and zeroing loops into memcpy or memset calls).
    target_compile_options(blst PRIVATE $<$<COMPILE_LANGUAGE:C>:-fno-builtin>)
endif()
if(BLST_TARGET_X86_64)
    # The assembly uses legacy (non-VEX) SSE encodings, which pay an AVX-to-SSE transition penalty
    # each time they run after AVX code has left the upper halves of the YMM registers dirty.  If
    # the compiler targets a CPU with AVX (through its own default or through CMAKE_C_FLAGS) it may
    # emit AVX in the C code that calls them, so AVX is turned off for blst's C code.
    target_compile_options(blst PRIVATE $<$<COMPILE_LANGUAGE:C>:-mno-avx>)
endif()
oxen_install_library(blst)

install(
    DIRECTORY boost
    DESTINATION include${OXEN_INSTALL_INCLUDEDIR_SUFFIX}
    COMPONENT development
    FILES_MATCHING PATTERN "*.hpp")

# uSockets doesn't really have a proper build system (just a very simple Makefile) so build it
# ourselves.
if (NOT CMAKE_VERSION VERSION_LESS 3.12)
    set(conf_depends "CONFIGURE_DEPENDS")
else()
    set(conf_depends "")
endif()
file(GLOB usockets_src ${conf_depends} uWebSockets/uSockets/src/*.c uWebSockets/uSockets/src/eventing/*.c)
file(COPY uWebSockets/uSockets/src/libusockets.h DESTINATION uWebSockets)
add_library(uSockets STATIC EXCLUDE_FROM_ALL ${usockets_src})
target_compile_definitions(uSockets PRIVATE LIBUS_NO_SSL=1)
target_include_directories(uSockets PRIVATE uWebSockets/uSockets/src)

# On Windows uSockets uses libuv for its event loop; on Mac kqueue is the default, but that seems to
# not be reliable on older macos versions (like 10.12), so we use libuv on macos as well.
if (WIN32 OR (APPLE AND NOT IOS))
  add_subdirectory(libuv EXCLUDE_FROM_ALL)
  target_link_libraries(uSockets uv_a)
  target_compile_definitions(uSockets PUBLIC LIBUS_USE_LIBUV)
endif()


# The uWebSockets C++ layer is header-only but isn't actually prefixed in the repository itself, but
# rather only on install (which, as above, is just a very simple Makefile).  This is unfortunate
# because it means that we can't use `#include <uWebSockets/App.h>` directly with the repo; so
# instead we emulate the installation process into the build directory and include it (with the
# prefix) from there.
file(COPY uWebSockets/src/ DESTINATION uWebSockets/uWebSockets FILES_MATCHING PATTERN "*.h" PATTERN "*.hpp")
add_library(uWebSockets INTERFACE)
target_include_directories(uWebSockets INTERFACE ${CMAKE_CURRENT_BINARY_DIR}/uWebSockets)
target_link_libraries(uWebSockets INTERFACE uSockets)
target_compile_definitions(uWebSockets INTERFACE UWS_HTTPRESPONSE_NO_WRITEMARK)
session_dep(zlib 1.2)
target_link_libraries(uWebSockets INTERFACE sessiondep::zlib)


# session-sqlite would otherwise build its own static sqlite3mc; instead it gets the same sqlite3 as
# everything else, which is whatever session_dep(sqlite3) found or built.  That might be sqlite3mc,
# but nothing here uses its encryption, so session-sqlite isn't told about it.
set(SESSION_SQLITE_BUILD_SQLITE3MC OFF CACHE BOOL "" FORCE)
add_library(SQLite::SQLite3 INTERFACE IMPORTED GLOBAL)
target_link_libraries(SQLite::SQLite3 INTERFACE sessiondep::sqlite3)
add_subdirectory(session-sqlite)
oxen_install_library(SQLiteCpp)
oxen_install_library(session_secure_buffer)
oxen_install_library(session_sqlite)

add_subdirectory(Catch2)

if(BUILD_PYBIND)
  add_subdirectory(pybind11 EXCLUDE_FROM_ALL)
endif()


set(JSON_BuildTests OFF CACHE INTERNAL "")
set(JSON_MultipleHeaders ON CACHE BOOL "") # Allows multi-header nlohmann use
sessiondep_or_submodule(nlohmann_json 3.7.0 ethyl/external/json nlohmann_json::nlohmann_json)

if(CMAKE_BUILD_TYPE STREQUAL "Release")
    set(default_nlohmann_diags OFF)
else()
    set(default_nlohmann_diags ON)
endif()
option(WITH_NLOHMANN_JSON_DIAGNOSTICS "Enables nlohmann-json extended diagnostic exception info" ${default_nlohmann_diags})
if(WITH_NLOHMANN_JSON_DIAGNOSTICS)
    # JSON_DIAGNOSTICS changes the layout of json values, so it has to reach every user of the
    # headers, whichever of the system library or the submodule they came from.
    get_target_property(nlohmann_json_target nlohmann_json::nlohmann_json ALIASED_TARGET)
    target_compile_definitions(${nlohmann_json_target} INTERFACE JSON_DIAGNOSTICS=1)
endif()


session_dep(libcurl 7)

# cpr is built here directly, which ethyl uses instead of its own copy when the target already
# exists: cpr's cmake would otherwise go looking for curl and an SSL backend with find_package,
# neither of which can see the static builds.  Its SSL backend choice only switches on an
# OpenSSL-specific in-memory CA certificate API we don't use; TLS itself is libcurl's business.
file(GLOB cpr_sources CONFIGURE_DEPENDS ethyl/external/cpr/cpr/*.cpp)
file(READ ethyl/external/cpr/CMakeLists.txt cpr_cmakelists_txt)
if(NOT cpr_cmakelists_txt MATCHES "project\\(cpr VERSION ([0-9]+)\\.([0-9]+)\\.([0-9]+) LANGUAGES CXX\\)")
    message(FATAL_ERROR "Failed to detect cpr version")
endif()
set(cpr_VERSION_MAJOR "${CMAKE_MATCH_1}")
set(cpr_VERSION_MINOR "${CMAKE_MATCH_2}")
set(cpr_VERSION_PATCH "${CMAKE_MATCH_3}")
set(cpr_VERSION "${cpr_VERSION_MAJOR}.${cpr_VERSION_MINOR}.${cpr_VERSION_PATCH}")
set(cpr_VERSION_NUM "(${cpr_VERSION_MAJOR} * 0x10000 + ${cpr_VERSION_MINOR} * 0x100 + ${cpr_VERSION_PATCH})")
configure_file(ethyl/external/cpr/cmake/cprver.h.in "${CMAKE_CURRENT_BINARY_DIR}/cpr-include/cpr/cprver.h")

add_library(cpr ${cpr_sources})
target_link_libraries(cpr PUBLIC sessiondep::libcurl)
target_include_directories(cpr PUBLIC ethyl/external/cpr/include "${CMAKE_CURRENT_BINARY_DIR}/cpr-include")
add_library(cpr::cpr ALIAS cpr)
oxen_install_library(cpr)

set(ethyl_ENABLE_CRYPTO_LIBRARY FALSE CACHE BOOL "" FORCE)
set(ethyl_ENABLE_SIGNER FALSE CACHE BOOL "" FORCE)
add_subdirectory(ethyl EXCLUDE_FROM_ALL)
oxen_install_library(ethyl)


option(TRACY_ENABLE "Enable the profiler markers to be captured and displayable with the Tracy Profiler" OFF)
if (TRACY_ENABLE)
    add_subdirectory(tracy)
endif()
