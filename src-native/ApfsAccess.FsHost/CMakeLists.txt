cmake_minimum_required(VERSION 3.20)
project(ApfsAccessFsHost LANGUAGES CXX)
include(CTest)

# Shipped builds keep this on. A development tree turns it off: every test program would
# otherwise re-optimize the whole engine while linking (about 30 s and 1 GB each).
option(APFSACCESS_WHOLE_PROGRAM_OPTIMIZATION "Whole-program optimization for Release builds" ON)

set(APFSACCESS_MSVC_PGO_MODE "" CACHE STRING "MSVC profile-guided optimization mode: empty, Instrument, or Optimize")
set_property(CACHE APFSACCESS_MSVC_PGO_MODE PROPERTY STRINGS "" "Instrument" "Optimize")
set(APFSACCESS_MSVC_PGO_PGD "" CACHE STRING "MSVC PGO database path")

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(ApfsAccess.FsHost
    src/main.cpp
    src/ApfsAccess.FsHost.manifest
)
target_compile_features(ApfsAccess.FsHost PRIVATE cxx_std_20)

target_compile_definitions(ApfsAccess.FsHost PRIVATE
    UNICODE
    _UNICODE
    NOMINMAX
)

if(MSVC)
    target_compile_options(ApfsAccess.FsHost PRIVATE
        /W4
        /permissive-
        $<$<CONFIG:Release>:/Oi>
        $<$<CONFIG:Release>:/Ot>
        $<$<CONFIG:Release>:/Gy>
        $<$<CONFIG:Release>:/Gw>
    )
    target_link_options(ApfsAccess.FsHost PRIVATE
        $<$<CONFIG:Release>:/OPT:REF>
        $<$<CONFIG:Release>:/OPT:ICF>
        $<$<CONFIG:Release>:/PDBALTPATH:%_PDB%>
    )
    set_property(TARGET ApfsAccess.FsHost PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE ${APFSACCESS_WHOLE_PROGRAM_OPTIMIZATION})
    if(CMAKE_BUILD_TYPE STREQUAL "Release" AND APFSACCESS_MSVC_PGO_MODE)
        if(APFSACCESS_MSVC_PGO_MODE STREQUAL "Instrument")
            target_link_options(ApfsAccess.FsHost PRIVATE /GENPROFILE)
        elseif(APFSACCESS_MSVC_PGO_MODE STREQUAL "Optimize")
            target_link_options(ApfsAccess.FsHost PRIVATE /USEPROFILE)
        else()
            message(FATAL_ERROR "Unsupported APFSACCESS_MSVC_PGO_MODE: ${APFSACCESS_MSVC_PGO_MODE}")
        endif()
        if(APFSACCESS_MSVC_PGO_PGD)
            target_link_options(ApfsAccess.FsHost PRIVATE "/PGD:${APFSACCESS_MSVC_PGO_PGD}")
        endif()
    endif()
endif()

# Prefer vendored WinFsp headers to avoid requiring a local SDK installation.
set(_winfsp_vendor_inc "${CMAKE_CURRENT_SOURCE_DIR}/../../third_party/winfsp/include")
set(_winfsp_hints
    "${_winfsp_vendor_inc}"
    "$ENV{ProgramFiles}/WinFsp/inc"
    "$ENV{ProgramW6432}/WinFsp/inc"
    "C:/Program Files (x86)/WinFsp/inc"
)
find_path(WINFSP_INCLUDE_DIR winfsp/winfsp.h PATHS ${_winfsp_hints})
if(WINFSP_INCLUDE_DIR)
    target_compile_definitions(ApfsAccess.FsHost PRIVATE APFSACCESS_HAS_WINFSP=1)
    target_include_directories(ApfsAccess.FsHost PRIVATE ${WINFSP_INCLUDE_DIR})
else()
    message(FATAL_ERROR "winfsp/winfsp.h not found. Ensure third_party/winfsp/include is present.")
endif()

set(_rw_engine_dir "${CMAKE_CURRENT_SOURCE_DIR}/../ApfsAccess.ApfsRwEngine")
if(EXISTS "${_rw_engine_dir}/CMakeLists.txt")
    add_subdirectory("${_rw_engine_dir}" "${CMAKE_BINARY_DIR}/ApfsAccess.ApfsRwEngine")
    target_link_libraries(ApfsAccess.FsHost PRIVATE ApfsAccess.ApfsRwEngine ApfsAccess.EncryptedReadTransport)
endif()

option(APFSACCESS_BUILD_FSHOST_TESTS "Build FsHost semantic tests" ON)
if(APFSACCESS_BUILD_FSHOST_TESTS)
    if(TARGET ApfsAccess.ApfsRwEngine)
        add_executable(ApfsAccess.FsHost.ManifestStartupTerminalTests tests/ManifestStartupTerminalTests.cpp)
        target_compile_features(ApfsAccess.FsHost.ManifestStartupTerminalTests PRIVATE cxx_std_20)
        target_compile_definitions(ApfsAccess.FsHost.ManifestStartupTerminalTests PRIVATE UNICODE _UNICODE NOMINMAX)
        target_include_directories(ApfsAccess.FsHost.ManifestStartupTerminalTests PRIVATE "${_rw_engine_dir}/include")
        target_link_libraries(ApfsAccess.FsHost.ManifestStartupTerminalTests PRIVATE ApfsAccess.ApfsRwEngine)
        add_test(NAME ApfsAccess.FsHost.ManifestStartupTerminalTests COMMAND ${CMAKE_COMMAND}
            "-DTEST_EXE=$<TARGET_FILE:ApfsAccess.FsHost.ManifestStartupTerminalTests>"
            "-DEVIDENCE_ROOT=${CMAKE_CURRENT_BINARY_DIR}/manifest-startup-terminal-evidence"
            "-DTEST_ARGUMENTS=--all"
            -P "${_rw_engine_dir}/tests/RunFreshNativeFileTest.cmake")
    endif()
    add_executable(ApfsAccess.FsHost.SemanticsTests
        tests/FsHostSemanticsTests.cpp
    )

    target_compile_definitions(ApfsAccess.FsHost.SemanticsTests PRIVATE
        UNICODE
        _UNICODE
        NOMINMAX
        APFSACCESS_FSHOST_UNIT_TEST=1
    )
    target_include_directories(ApfsAccess.FsHost.SemanticsTests PRIVATE ${WINFSP_INCLUDE_DIR})
    # Shared synthetic fixture builder (test-only writer) from the engine tests.
    target_include_directories(ApfsAccess.FsHost.SemanticsTests PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/../ApfsAccess.ApfsRwEngine/tests")

    if(MSVC)
        target_compile_options(ApfsAccess.FsHost.SemanticsTests PRIVATE /W4 /permissive- /bigobj)
        set_property(TARGET ApfsAccess.FsHost.SemanticsTests PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE ${APFSACCESS_WHOLE_PROGRAM_OPTIMIZATION})
    endif()

    if(TARGET ApfsAccess.ApfsRwEngine)
        target_link_libraries(ApfsAccess.FsHost.SemanticsTests PRIVATE ApfsAccess.ApfsRwEngine ApfsAccess.EncryptedReadTransport)
    endif()

    if(BUILD_TESTING)
        # Hundreds of callback and recovery scenarios, split into four processes. Each has its own
        # scratch folder because the fixtures have fixed names.
        foreach(shard RANGE 3)
            set(scratch "${CMAKE_CURRENT_BINARY_DIR}/semantics-${shard}")
            file(MAKE_DIRECTORY "${scratch}")
            add_test(NAME ApfsAccess.FsHost.Semantics${shard} COMMAND ApfsAccess.FsHost.SemanticsTests --shard=${shard}/4)
            set_tests_properties(ApfsAccess.FsHost.Semantics${shard} PROPERTIES TIMEOUT 5400 ENVIRONMENT "TEMP=${scratch};TMP=${scratch}")
        endforeach()
        # BasicInfoNoop, VolumeRename and SnapshotMount share fixed-name scratch
        # fixtures; ctest -j must not run them side by side.
    endif()
    add_executable(ApfsAccess.FsHost.SnapshotMountTests tests/SnapshotMountTests.cpp)
    if(TARGET ApfsAccess.ApfsRwEngine)
        add_executable(ApfsAccess.FsHost.SnapshotInventoryTests tests/SnapshotInventoryTests.cpp)
        target_compile_definitions(ApfsAccess.FsHost.SnapshotInventoryTests PRIVATE
            UNICODE _UNICODE NOMINMAX)
        target_include_directories(ApfsAccess.FsHost.SnapshotInventoryTests PRIVATE
            ${WINFSP_INCLUDE_DIR} "${_rw_engine_dir}/tests")
        target_compile_features(ApfsAccess.FsHost.SnapshotInventoryTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.FsHost.SnapshotInventoryTests PRIVATE /utf-8 /bigobj)
        endif()
        target_link_libraries(ApfsAccess.FsHost.SnapshotInventoryTests PRIVATE
            ApfsAccess.ApfsRwEngine ApfsAccess.EncryptedReadTransport)
        if(BUILD_TESTING)
            add_test(NAME ApfsAccess.FsHost.SnapshotInventory COMMAND ${CMAKE_COMMAND}
                "-DTEST_EXE=$<TARGET_FILE:ApfsAccess.FsHost.SnapshotInventoryTests>"
                "-DEVIDENCE_ROOT=${CMAKE_CURRENT_BINARY_DIR}/live-snapshot-evidence"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/RunFreshHostFeatureTest.cmake")
            set_tests_properties(ApfsAccess.FsHost.SnapshotInventory PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)
        endif()
        add_executable(ApfsAccess.FsHost.BasicInfoNoopTests tests/BasicInfoNoopCleanupTests626.cpp)
        target_compile_definitions(ApfsAccess.FsHost.BasicInfoNoopTests PRIVATE
            UNICODE _UNICODE NOMINMAX)
        target_include_directories(ApfsAccess.FsHost.BasicInfoNoopTests PRIVATE
            ${WINFSP_INCLUDE_DIR} "${_rw_engine_dir}/tests")
        target_compile_features(ApfsAccess.FsHost.BasicInfoNoopTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.FsHost.BasicInfoNoopTests PRIVATE /utf-8 /bigobj)
        endif()
        target_link_libraries(ApfsAccess.FsHost.BasicInfoNoopTests PRIVATE ApfsAccess.ApfsRwEngine ApfsAccess.EncryptedReadTransport)
        if(BUILD_TESTING)
            foreach(_basic_case noop change-only other-writer no-noop failed-noop other-handle
                    explicit-time same-time attributes write resize rename delete)
                add_test(NAME ApfsAccess.FsHost.BasicInfoNoop.${_basic_case}
                    COMMAND ApfsAccess.FsHost.BasicInfoNoopTests ${_basic_case})
                set_tests_properties(ApfsAccess.FsHost.BasicInfoNoop.${_basic_case} PROPERTIES RESOURCE_LOCK apfsaccess_shared_fixtures)
            endforeach()
        endif()
        add_executable(ApfsAccess.FsHost.VolumeRenameTests tests/VolumeRenameHostTests.cpp)
        target_compile_definitions(ApfsAccess.FsHost.VolumeRenameTests PRIVATE
            UNICODE _UNICODE NOMINMAX)
        target_include_directories(ApfsAccess.FsHost.VolumeRenameTests PRIVATE
            ${WINFSP_INCLUDE_DIR} "${_rw_engine_dir}/tests")
        target_compile_features(ApfsAccess.FsHost.VolumeRenameTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.FsHost.VolumeRenameTests PRIVATE /utf-8 /bigobj)
        endif()
        target_link_libraries(ApfsAccess.FsHost.VolumeRenameTests PRIVATE ApfsAccess.ApfsRwEngine ApfsAccess.EncryptedReadTransport)
        if(BUILD_TESTING)
            foreach(_rename_case success invalid acceptance-failure publication-failure
                    label-isolation refresh-isolation display-boundary shell-isolation shutdown container-status)
                add_test(NAME ApfsAccess.FsHost.VolumeRename.${_rename_case}
                    COMMAND ApfsAccess.FsHost.VolumeRenameTests ${_rename_case})
                set_tests_properties(ApfsAccess.FsHost.VolumeRename.${_rename_case} PROPERTIES RESOURCE_LOCK apfsaccess_shared_fixtures)
            endforeach()
        endif()
    endif()
    target_compile_definitions(ApfsAccess.FsHost.SnapshotMountTests PRIVATE
        UNICODE _UNICODE NOMINMAX)
    target_include_directories(ApfsAccess.FsHost.SnapshotMountTests PRIVATE
        ${WINFSP_INCLUDE_DIR} "${_rw_engine_dir}/tests")
    target_link_libraries(ApfsAccess.FsHost.SnapshotMountTests PRIVATE ApfsAccess.ApfsRwEngine ApfsAccess.EncryptedReadTransport)
    if(MSVC)
        target_compile_options(ApfsAccess.FsHost.SnapshotMountTests PRIVATE /bigobj)
    endif()
    add_executable(ApfsAccess.FsHost.SingleVolumeCensusTests tests/SingleVolumeCensusTests.cpp)
    target_compile_definitions(ApfsAccess.FsHost.SingleVolumeCensusTests PRIVATE
        UNICODE _UNICODE NOMINMAX)
    target_include_directories(ApfsAccess.FsHost.SingleVolumeCensusTests PRIVATE
        ${WINFSP_INCLUDE_DIR} "${_rw_engine_dir}/tests")
    target_compile_features(ApfsAccess.FsHost.SingleVolumeCensusTests PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(ApfsAccess.FsHost.SingleVolumeCensusTests PRIVATE /utf-8 /bigobj)
    endif()
    target_link_libraries(ApfsAccess.FsHost.SingleVolumeCensusTests PRIVATE
        ApfsAccess.ApfsRwEngine ApfsAccess.EncryptedReadTransport)
    if(BUILD_TESTING)
        add_test(NAME ApfsAccess.FsHost.SingleVolumeCensus COMMAND ApfsAccess.FsHost.SingleVolumeCensusTests
            "${CMAKE_CURRENT_BINARY_DIR}/single-volume-census-evidence")
        set_tests_properties(ApfsAccess.FsHost.SingleVolumeCensus PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)
    endif()
    add_executable(ApfsAccess.FsHost.EncryptedMountTests tests/EncryptedMountTests.cpp
        ${_rw_engine_dir}/src/ApfsEncryptedReadSession.cpp
        ${_rw_engine_dir}/src/ApfsKeybagUnlock.cpp ${_rw_engine_dir}/src/ApfsCrypto.cpp)
    target_compile_definitions(ApfsAccess.FsHost.EncryptedMountTests PRIVATE
        UNICODE _UNICODE NOMINMAX APFSACCESS_CRYPTO_TESTING)
    target_include_directories(ApfsAccess.FsHost.EncryptedMountTests PRIVATE
        ${WINFSP_INCLUDE_DIR} "${_rw_engine_dir}/tests")
    target_link_libraries(ApfsAccess.FsHost.EncryptedMountTests PRIVATE ApfsAccess.ApfsRwEngine ApfsAccess.EncryptedReadTransport)
    if(MSVC)
        target_compile_options(ApfsAccess.FsHost.EncryptedMountTests PRIVATE /utf-8 /bigobj)
    endif()
    if(BUILD_TESTING)
        add_test(NAME ApfsAccess.FsHost.EncryptedMount COMMAND ApfsAccess.FsHost.EncryptedMountTests)
        add_test(NAME ApfsAccess.FsHost.EncryptedBudgetRecovery COMMAND ApfsAccess.FsHost.EncryptedMountTests --review-budget)
        add_test(NAME ApfsAccess.FsHost.EncryptedCallbackBoundaries COMMAND ApfsAccess.FsHost.EncryptedMountTests --review-boundaries)
    endif()
    if(BUILD_TESTING)
        add_test(NAME ApfsAccess.FsHost.SnapshotMount COMMAND ApfsAccess.FsHost.SnapshotMountTests)
        set_tests_properties(ApfsAccess.FsHost.SnapshotMount PROPERTIES RESOURCE_LOCK apfsaccess_shared_fixtures)
    endif()
endif()
if(BUILD_TESTING AND TARGET ApfsAccess.ApfsRwEngine)
    include("${_rw_engine_dir}/tests/PrepareTests.cmake")
    apfs_prepare_tests()
endif()
