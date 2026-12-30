cmake_minimum_required(VERSION 3.20)
project(ApfsAccessApfsRwEngine LANGUAGES C CXX)
include(CTest)

# Shipped builds keep this on. A development tree turns it off: every test program would
# otherwise re-optimize the whole engine while linking (about 30 s and 1 GB each).
option(APFSACCESS_WHOLE_PROGRAM_OPTIMIZATION "Whole-program optimization for Release builds" ON)

add_library(ApfsAccess.Utf8Proc STATIC
    ../../third_party/utf8proc/utf8proc.c
)

target_include_directories(ApfsAccess.Utf8Proc
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/../../third_party/utf8proc
)

target_compile_definitions(ApfsAccess.Utf8Proc PRIVATE UTF8PROC_EXPORTS)

add_library(ApfsAccess.ApfsRwEngine STATIC
    src/AppleCheckpointPublisher.cpp
    src/AppleSpacemanAllocator.cpp
    src/AppleTransactionCommit.cpp
    src/AppleTreeDelta.cpp
    src/AppleVolumeTransaction.cpp
    src/ApfsContainerCatalog.cpp
    src/ApfsCompression.cpp
    src/ApfsExtendedRecordCodec.cpp
    src/ApfsFormat.cpp
    src/ApfsSharedSpace.cpp
    src/ApfsSnapshotStore.cpp
    src/ApfsNameCodec.cpp
    src/ApfsObjectMapStore.cpp
    src/ApfsSpacemanStore.cpp
    src/ApfsTransactionWriter.cpp
    src/BlockDevice.cpp
    src/ContainerMountCoordinator.cpp
    src/ExtentAllocator.cpp
    src/MetadataStore.cpp
    src/MetadataStoreCommittedChange.cpp
    src/PendingMutationList.cpp
    src/NativeApfsReader.cpp
    src/PayloadSpool.cpp
    src/TransactionManager.cpp
    src/WriteAheadLog.cpp
    src/WritePipeline.cpp
    src/VolumeMetadata.cpp
    ../../third_party/zlib/adler32.c
    ../../third_party/zlib/crc32.c
    ../../third_party/zlib/inflate.c
    ../../third_party/zlib/inffast.c
    ../../third_party/zlib/inftrees.c
    ../../third_party/zlib/zutil.c
    ../../third_party/lzfse/lzvn_decode_base.c
    ../../third_party/lzfse/apfsaccess_lzvn.c
    ../../third_party/lzfse/lzfse_decode_base.c
    ../../third_party/lzfse/lzfse_fse.c
    ../../third_party/lzfse/apfsaccess_lzfse.c
    ../../third_party/lzbitmap/apfsaccess_lzbitmap.c
)

target_include_directories(ApfsAccess.ApfsRwEngine
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/../../third_party/zlib
        ${CMAKE_CURRENT_SOURCE_DIR}/../../third_party/lzfse
        ${CMAKE_CURRENT_SOURCE_DIR}/../../third_party/lzbitmap
)

target_compile_features(ApfsAccess.ApfsRwEngine PUBLIC cxx_std_20)

target_compile_definitions(ApfsAccess.ApfsRwEngine PUBLIC NOMINMAX PRIVATE UTF8PROC_EXPORTS Z_PREFIX)

if(WIN32)
    target_sources(ApfsAccess.ApfsRwEngine PRIVATE
        src/ApfsCrypto.cpp src/ApfsKeybagUnlock.cpp
        src/ApfsEncryptedReadSession.cpp src/ApfsEncryptedWriteTransform.cpp
        src/EncryptedImageRuntime.cpp src/OldEncryptedJournal.cpp
        src/ApfsSoftwareKeybagMaintenance.cpp src/ApfsSoftwareKeybagPublication.cpp
        src/VolumePhysicalMedia.cpp src/VolumePhysicalGeometry.cpp src/VolumeGptGeometry.cpp src/DriveErase.cpp src/FreshContainer.cpp src/DriveCheck.cpp
        src/ContainerEdit.cpp src/DriveVolumes.cpp src/DriveResize.cpp)
    target_link_libraries(ApfsAccess.ApfsRwEngine PRIVATE bcrypt setupapi crypt32 uuid advapi32 ole32 oleaut32 wbemuuid)
endif()

target_link_libraries(ApfsAccess.ApfsRwEngine
    PRIVATE
        ApfsAccess.Utf8Proc
)

# Fixed repo-owned read-only APFS observer: emits C0a evidence records.
# Hashing adapter is platform-selected (CNG on Windows, portable elsewhere);
# the portable implementation is also unit-tested on every platform.
if(WIN32)
    foreach(geometry_tool DriveErase DriveCheck DriveVolumes)
        add_executable(${geometry_tool} tools/${geometry_tool}.cpp)
        target_link_libraries(${geometry_tool} PRIVATE ApfsAccess.ApfsRwEngine bcrypt user32 advapi32 shell32)
        target_compile_features(${geometry_tool} PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(${geometry_tool} PRIVATE /utf-8 /bigobj)
        endif()
    endforeach()
    if(BUILD_TESTING)
        add_executable(DriveEraseTests tests/DriveEraseTests.cpp)
        target_link_libraries(DriveEraseTests PRIVATE ApfsAccess.ApfsRwEngine bcrypt advapi32)
        target_compile_features(DriveEraseTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(DriveEraseTests PRIVATE /utf-8)
        endif()
        add_test(NAME DriveEraseTests COMMAND DriveEraseTests)
        add_executable(DriveCheckTests tests/DriveCheckTests.cpp)
        target_link_libraries(DriveCheckTests PRIVATE ApfsAccess.ApfsRwEngine)
        target_compile_features(DriveCheckTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(DriveCheckTests PRIVATE /utf-8)
        endif()
        # The test also saves its drives, so that the program itself has to find the container on a whole one.
        file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/drive-check")
        add_test(NAME DriveCheckTests COMMAND DriveCheckTests --write "${CMAKE_CURRENT_BINARY_DIR}/drive-check")
        add_test(NAME DriveCheckTests.WholeDrive COMMAND DriveCheck --image "${CMAKE_CURRENT_BINARY_DIR}/drive-check/whole.img")
        set_tests_properties(DriveCheckTests PROPERTIES FIXTURES_SETUP drive-check-images)
        set_tests_properties(DriveCheckTests.WholeDrive PROPERTIES FIXTURES_REQUIRED drive-check-images
            PASS_REGULAR_EXPRESSION "\"outcome\":\"clean\".*\"volumes\":2,")
        add_executable(DriveVolumesTests tests/DriveVolumesTests.cpp)
        target_link_libraries(DriveVolumesTests PRIVATE ApfsAccess.ApfsRwEngine)
        target_compile_features(DriveVolumesTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(DriveVolumesTests PRIVATE /utf-8 /bigobj)
        endif()
        add_test(NAME DriveVolumesTests COMMAND DriveVolumesTests)
        add_executable(DriveResizeTests tests/DriveResizeTests.cpp)
        target_link_libraries(DriveResizeTests PRIVATE ApfsAccess.ApfsRwEngine)
        target_compile_features(DriveResizeTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(DriveResizeTests PRIVATE /utf-8 /bigobj)
        endif()
        add_test(NAME DriveResizeTests COMMAND DriveResizeTests)
        add_executable(ObserverReadCacheTests tests/ObserverReadCacheTests.cpp)
        target_link_libraries(ObserverReadCacheTests PRIVATE ApfsAccess.ApfsRwEngine)
        target_compile_features(ObserverReadCacheTests PRIVATE cxx_std_20)
        add_test(NAME ObserverReadCacheTests COMMAND ObserverReadCacheTests)
        set_tests_properties(ObserverReadCacheTests PROPERTIES TIMEOUT 30)
    endif()
    add_executable(MintAppleFixtureImage tools/MintAppleFixtureImage.cpp)
    target_link_libraries(MintAppleFixtureImage PRIVATE ApfsAccess.ApfsRwEngine bcrypt user32)
    target_include_directories(MintAppleFixtureImage PRIVATE tests)
    target_compile_features(MintAppleFixtureImage PRIVATE cxx_std_20)
    set(APFSACCESS_OBSERVER_HASH_SRC tools/Sha256Win32.cpp)
else()
    set(APFSACCESS_OBSERVER_HASH_SRC tools/Sha256Portable.cpp)
endif()
add_executable(ApfsObserver
    tools/ApfsObserver.cpp
    ${APFSACCESS_OBSERVER_HASH_SRC}
)

target_link_libraries(ApfsObserver
    PRIVATE
        ApfsAccess.ApfsRwEngine
        $<$<PLATFORM_ID:Windows>:bcrypt>
)

target_compile_features(ApfsObserver PRIVATE cxx_std_20)

if(MSVC)
    target_compile_options(ApfsObserver PRIVATE /W4 /permissive-)
endif()

if(MSVC)
    target_compile_options(ApfsAccess.ApfsRwEngine PRIVATE
        /W4
        /permissive-
        $<$<CONFIG:Release>:/Oi>
        $<$<CONFIG:Release>:/Ot>
        $<$<CONFIG:Release>:/Gy>
        $<$<CONFIG:Release>:/Gw>
    )
    set_property(TARGET ApfsAccess.ApfsRwEngine PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE ${APFSACCESS_WHOLE_PROGRAM_OPTIMIZATION})
endif()

if(BUILD_TESTING)
    if(WIN32)
        foreach(snapshot_test SnapshotRuntimeTests SnapshotRuntimeWalTests)
            add_executable(ApfsAccess.ApfsRwEngine.${snapshot_test} tests/${snapshot_test}.cpp)
            target_link_libraries(ApfsAccess.ApfsRwEngine.${snapshot_test} PRIVATE ApfsAccess.ApfsRwEngine bcrypt user32)
            target_compile_features(ApfsAccess.ApfsRwEngine.${snapshot_test} PRIVATE cxx_std_20)
            add_test(NAME ApfsAccess.ApfsRwEngine.${snapshot_test} COMMAND ApfsAccess.ApfsRwEngine.${snapshot_test})
            # These suites create fixed-name images in the shared working directory.
            set_tests_properties(ApfsAccess.ApfsRwEngine.${snapshot_test} PROPERTIES RESOURCE_LOCK apfsaccess_shared_fixtures)
        endforeach()
    endif()
    if(WIN32)
        add_executable(ApfsAccess.ApfsRwEngine.VolumeRenameTests tests/VolumeRenameTests.cpp)
        target_link_libraries(ApfsAccess.ApfsRwEngine.VolumeRenameTests PRIVATE ApfsAccess.ApfsRwEngine bcrypt user32)
        target_compile_features(ApfsAccess.ApfsRwEngine.VolumeRenameTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.VolumeRenameTests PRIVATE /utf-8 /bigobj)
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.VolumeRename COMMAND ApfsAccess.ApfsRwEngine.VolumeRenameTests
            "${CMAKE_CURRENT_BINARY_DIR}/volume-rename-evidence")
        set_tests_properties(ApfsAccess.ApfsRwEngine.VolumeRename PROPERTIES RESOURCE_LOCK apfsaccess_shared_fixtures)
    endif()
    if(WIN32)
        add_executable(ApfsAccess.ApfsRwEngine.RawDeviceAdmissionTests tests/RawDeviceAdmissionTests.cpp)
        target_link_libraries(ApfsAccess.ApfsRwEngine.RawDeviceAdmissionTests PRIVATE ApfsAccess.ApfsRwEngine bcrypt user32)
        target_compile_features(ApfsAccess.ApfsRwEngine.RawDeviceAdmissionTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.RawDeviceAdmissionTests PRIVATE /utf-8 /bigobj)
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.RawDeviceAdmission COMMAND ApfsAccess.ApfsRwEngine.RawDeviceAdmissionTests)
        add_executable(ApfsAccess.ApfsRwEngine.BlockDeviceVerificationTests tests/BlockDeviceVerificationTests.cpp)
        target_link_libraries(ApfsAccess.ApfsRwEngine.BlockDeviceVerificationTests PRIVATE ApfsAccess.ApfsRwEngine bcrypt user32)
        target_compile_features(ApfsAccess.ApfsRwEngine.BlockDeviceVerificationTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.BlockDeviceVerificationTests PRIVATE /utf-8 /bigobj)
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.BlockDeviceVerification COMMAND ${CMAKE_COMMAND}
            "-DTEST_EXE=$<TARGET_FILE:ApfsAccess.ApfsRwEngine.BlockDeviceVerificationTests>"
            "-DEVIDENCE_ROOT=${CMAKE_CURRENT_BINARY_DIR}/block-device-verification"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/RunFreshTest.cmake")
        set_tests_properties(ApfsAccess.ApfsRwEngine.BlockDeviceVerification PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)
        add_executable(ApfsAccess.ApfsRwEngine.BlockDeviceCacheRangesTests tests/BlockDeviceCacheRangesTests.cpp)
        target_link_libraries(ApfsAccess.ApfsRwEngine.BlockDeviceCacheRangesTests PRIVATE ApfsAccess.ApfsRwEngine bcrypt user32)
        target_compile_features(ApfsAccess.ApfsRwEngine.BlockDeviceCacheRangesTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.BlockDeviceCacheRangesTests PRIVATE /utf-8 /bigobj)
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.BlockDeviceCacheRanges COMMAND ${CMAKE_COMMAND}
            "-DTEST_EXE=$<TARGET_FILE:ApfsAccess.ApfsRwEngine.BlockDeviceCacheRangesTests>"
            "-DEVIDENCE_ROOT=${CMAKE_CURRENT_BINARY_DIR}/block-device-cache-ranges"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/RunFreshTest.cmake")
        set_tests_properties(ApfsAccess.ApfsRwEngine.BlockDeviceCacheRanges PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)
    endif()
    if(WIN32)
        add_executable(ApfsAccess.ApfsRwEngine.ExtentCoalescingTests
            tests/ExtentCoalescingTests.cpp)
        target_include_directories(ApfsAccess.ApfsRwEngine.ExtentCoalescingTests PRIVATE src)
        target_link_libraries(ApfsAccess.ApfsRwEngine.ExtentCoalescingTests PRIVATE ApfsAccess.ApfsRwEngine)
        target_compile_features(ApfsAccess.ApfsRwEngine.ExtentCoalescingTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.ExtentCoalescingTests PRIVATE /W4 /WX /utf-8 /bigobj)
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.ExtentCoalescing
            COMMAND ApfsAccess.ApfsRwEngine.ExtentCoalescingTests)
    endif()
    add_executable(ApfsAccess.ApfsRwEngine.BtreeRoutingTests tests/BtreeRoutingTests.cpp)
    target_link_libraries(ApfsAccess.ApfsRwEngine.BtreeRoutingTests PRIVATE ApfsAccess.ApfsRwEngine)
    target_compile_features(ApfsAccess.ApfsRwEngine.BtreeRoutingTests PRIVATE cxx_std_20)
    add_test(NAME ApfsAccess.ApfsRwEngine.BtreeRouting COMMAND ApfsAccess.ApfsRwEngine.BtreeRoutingTests)
    if(WIN32)
        add_executable(ApfsAccess.ApfsRwEngine.CryptoFoundationTests
            tests/ApfsCryptoFoundationTests.cpp src/ApfsCrypto.cpp)
        target_compile_definitions(ApfsAccess.ApfsRwEngine.CryptoFoundationTests PRIVATE APFSACCESS_CRYPTO_TESTING)
        target_include_directories(ApfsAccess.ApfsRwEngine.CryptoFoundationTests PRIVATE tests)
        target_link_libraries(ApfsAccess.ApfsRwEngine.CryptoFoundationTests PRIVATE ApfsAccess.ApfsRwEngine bcrypt)
        target_compile_features(ApfsAccess.ApfsRwEngine.CryptoFoundationTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.CryptoFoundationTests PRIVATE /W4 /permissive-)
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.CryptoFoundationTests COMMAND ApfsAccess.ApfsRwEngine.CryptoFoundationTests)
        add_executable(ApfsAccess.ApfsRwEngine.KeybagUnlockTests
            tests/ApfsKeybagUnlockTests.cpp src/ApfsKeybagUnlock.cpp src/ApfsCrypto.cpp)
        target_compile_definitions(ApfsAccess.ApfsRwEngine.KeybagUnlockTests PRIVATE APFSACCESS_CRYPTO_TESTING)
        target_include_directories(ApfsAccess.ApfsRwEngine.KeybagUnlockTests PRIVATE tests)
        target_link_libraries(ApfsAccess.ApfsRwEngine.KeybagUnlockTests PRIVATE ApfsAccess.ApfsRwEngine bcrypt)
        target_compile_features(ApfsAccess.ApfsRwEngine.KeybagUnlockTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.KeybagUnlockTests PRIVATE /W4 /permissive-)
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.KeybagUnlockTests COMMAND ApfsAccess.ApfsRwEngine.KeybagUnlockTests)
        add_executable(ApfsAccess.ApfsRwEngine.EncryptedReadSessionTests
            tests/ApfsEncryptedReadSessionTests.cpp src/ApfsEncryptedReadSession.cpp
            src/ApfsKeybagUnlock.cpp src/ApfsCrypto.cpp)
        target_compile_definitions(ApfsAccess.ApfsRwEngine.EncryptedReadSessionTests PRIVATE APFSACCESS_CRYPTO_TESTING)
        target_include_directories(ApfsAccess.ApfsRwEngine.EncryptedReadSessionTests PRIVATE tests)
        target_link_libraries(ApfsAccess.ApfsRwEngine.EncryptedReadSessionTests PRIVATE ApfsAccess.ApfsRwEngine bcrypt)
        target_compile_features(ApfsAccess.ApfsRwEngine.EncryptedReadSessionTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.EncryptedReadSessionTests PRIVATE /W4 /permissive-)
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.EncryptedReadSessionTests COMMAND ApfsAccess.ApfsRwEngine.EncryptedReadSessionTests)
        add_executable(ApfsAccess.ApfsRwEngine.EncryptedWriteTransformTests
            tests/EncryptedWriteTransformTests.cpp src/ApfsEncryptedWriteTransform.cpp
            src/ApfsKeybagUnlock.cpp src/ApfsCrypto.cpp)
        target_link_libraries(ApfsAccess.ApfsRwEngine.EncryptedWriteTransformTests PRIVATE ApfsAccess.ApfsRwEngine bcrypt)
        target_compile_features(ApfsAccess.ApfsRwEngine.EncryptedWriteTransformTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.EncryptedWriteTransformTests PRIVATE /W4 /permissive-)
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.EncryptedWriteTransformTests COMMAND ApfsAccess.ApfsRwEngine.EncryptedWriteTransformTests)
    endif()
    foreach(_snapshot_test ApfsSnapshotStoreTests SnapshotParserRedTests SnapshotReadStoreTests SnapshotCompressionReadTests EncryptedWriteRefusalTests)
        add_executable(ApfsAccess.ApfsRwEngine.${_snapshot_test} tests/${_snapshot_test}.cpp)
        target_link_libraries(ApfsAccess.ApfsRwEngine.${_snapshot_test} PRIVATE ApfsAccess.ApfsRwEngine)
        target_compile_features(ApfsAccess.ApfsRwEngine.${_snapshot_test} PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.${_snapshot_test} PRIVATE /W4 /permissive-)
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.${_snapshot_test} COMMAND ApfsAccess.ApfsRwEngine.${_snapshot_test})
    endforeach()
    target_compile_definitions(ApfsAccess.ApfsRwEngine.SnapshotParserRedTests PRIVATE SNAPSHOT_STRICT_POLICY)
    foreach(_clone_test AppleCloneCowTests AppleCloneStoreTests AppleCloneWalTests)
        add_executable(ApfsAccess.ApfsRwEngine.${_clone_test} tests/${_clone_test}.cpp)
        target_link_libraries(ApfsAccess.ApfsRwEngine.${_clone_test} PRIVATE ApfsAccess.ApfsRwEngine)
        target_compile_features(ApfsAccess.ApfsRwEngine.${_clone_test} PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.${_clone_test} PRIVATE /W4 /permissive-)
            set_property(TARGET ApfsAccess.ApfsRwEngine.${_clone_test} PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE ${APFSACCESS_WHOLE_PROGRAM_OPTIMIZATION})
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.${_clone_test} COMMAND ApfsAccess.ApfsRwEngine.${_clone_test})
    endforeach()
    target_sources(ApfsAccess.ApfsRwEngine.AppleCloneWalTests PRIVATE tools/Sha256Portable.cpp)
    if(WIN32)
        foreach(_plain_test Layout Replay)
            set(_plain_target ApfsAccess.ApfsRwEngine.PlainExtent${_plain_test}Tests)
            add_executable(${_plain_target} tests/PlainExtent${_plain_test}Tests.cpp)
            target_link_libraries(${_plain_target} PRIVATE ApfsAccess.ApfsRwEngine bcrypt)
            target_compile_features(${_plain_target} PRIVATE cxx_std_20)
            if(MSVC)
                target_compile_options(${_plain_target} PRIVATE /utf-8 /bigobj)
            endif()
            add_test(NAME ${_plain_target} COMMAND ${CMAKE_COMMAND}
                "-DTEST_EXE=$<TARGET_FILE:${_plain_target}>"
                "-DMODE=${_plain_test}"
                "-DEVIDENCE_ROOT=${CMAKE_CURRENT_BINARY_DIR}/plain-extent-evidence"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/RunPlainExtentTest.cmake")
            set_tests_properties(${_plain_target} PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)
        endforeach()
    endif()
    add_executable(ApfsAccess.ApfsRwEngine.VolumeSpaceTests tests/ApfsVolumeSpaceTests.cpp)
    target_link_libraries(ApfsAccess.ApfsRwEngine.VolumeSpaceTests PRIVATE ApfsAccess.ApfsRwEngine)
    target_compile_features(ApfsAccess.ApfsRwEngine.VolumeSpaceTests PRIVATE cxx_std_20)
    add_test(NAME ApfsAccess.ApfsRwEngine.VolumeSpaceTests COMMAND ApfsAccess.ApfsRwEngine.VolumeSpaceTests)
    if(WIN32)
        add_executable(ApfsAccess.ApfsRwEngine.NativeCheckpointHandoffTests tests/NativeCheckpointHandoffTests.cpp)
        target_link_libraries(ApfsAccess.ApfsRwEngine.NativeCheckpointHandoffTests PRIVATE ApfsAccess.ApfsRwEngine bcrypt)
        target_compile_features(ApfsAccess.ApfsRwEngine.NativeCheckpointHandoffTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.NativeCheckpointHandoffTests PRIVATE /utf-8 /bigobj)
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.NativeCheckpointHandoffTests COMMAND ApfsAccess.ApfsRwEngine.NativeCheckpointHandoffTests)
        set_tests_properties(ApfsAccess.ApfsRwEngine.NativeCheckpointHandoffTests PROPERTIES
            ENVIRONMENT "APFSACCESS_PERF_COUNTERS=1" TIMEOUT 120)
        add_executable(ApfsAccess.ApfsRwEngine.CanonicalStagingCapacityTests tests/CanonicalStagingCapacityTests.cpp)
        target_link_libraries(ApfsAccess.ApfsRwEngine.CanonicalStagingCapacityTests PRIVATE ApfsAccess.ApfsRwEngine bcrypt)
        target_compile_features(ApfsAccess.ApfsRwEngine.CanonicalStagingCapacityTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.CanonicalStagingCapacityTests PRIVATE /utf-8 /bigobj)
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.CanonicalStagingCapacityTests COMMAND ApfsAccess.ApfsRwEngine.CanonicalStagingCapacityTests)
        set_tests_properties(ApfsAccess.ApfsRwEngine.CanonicalStagingCapacityTests PROPERTIES TIMEOUT 120)
    endif()
    add_executable(ApfsAccess.ApfsRwEngine.AppleVolumeTransactionTests tests/AppleVolumeTransactionTests.cpp)
    target_link_libraries(ApfsAccess.ApfsRwEngine.AppleVolumeTransactionTests PRIVATE ApfsAccess.ApfsRwEngine)
    target_compile_features(ApfsAccess.ApfsRwEngine.AppleVolumeTransactionTests PRIVATE cxx_std_20)
    add_test(NAME ApfsAccess.ApfsRwEngine.AppleVolumeTransactionTests COMMAND ApfsAccess.ApfsRwEngine.AppleVolumeTransactionTests)
    add_executable(ApfsAccess.ApfsRwEngine.AppleTreeDeltaTests tests/AppleTreeDeltaTests.cpp)
    target_link_libraries(ApfsAccess.ApfsRwEngine.AppleTreeDeltaTests PRIVATE ApfsAccess.ApfsRwEngine)
    target_compile_features(ApfsAccess.ApfsRwEngine.AppleTreeDeltaTests PRIVATE cxx_std_20)
    add_test(NAME ApfsAccess.ApfsRwEngine.AppleTreeDeltaTests COMMAND ApfsAccess.ApfsRwEngine.AppleTreeDeltaTests)
    add_executable(ApfsAccess.ApfsRwEngine.PlainVolumeSaveTests tests/PlainVolumeSaveTests.cpp)
    target_link_libraries(ApfsAccess.ApfsRwEngine.PlainVolumeSaveTests PRIVATE ApfsAccess.ApfsRwEngine)
    target_include_directories(ApfsAccess.ApfsRwEngine.PlainVolumeSaveTests PRIVATE src)
    target_compile_features(ApfsAccess.ApfsRwEngine.PlainVolumeSaveTests PRIVATE cxx_std_20)
    foreach(seed RANGE 1 4)
        add_test(NAME ApfsAccess.ApfsRwEngine.PlainVolumeSaveTests.${seed} COMMAND ApfsAccess.ApfsRwEngine.PlainVolumeSaveTests ${seed} 1)
    endforeach()

    add_executable(ApfsAccess.ApfsRwEngine.CurrentPayloadAdmissionTests tests/CurrentPayloadAdmissionTests.cpp)
    target_link_libraries(ApfsAccess.ApfsRwEngine.CurrentPayloadAdmissionTests PRIVATE ApfsAccess.ApfsRwEngine)
    target_compile_features(ApfsAccess.ApfsRwEngine.CurrentPayloadAdmissionTests PRIVATE cxx_std_20)
    add_test(NAME ApfsAccess.ApfsRwEngine.CurrentPayloadAdmissionTests COMMAND ApfsAccess.ApfsRwEngine.CurrentPayloadAdmissionTests)
    set_tests_properties(ApfsAccess.ApfsRwEngine.CurrentPayloadAdmissionTests PROPERTIES TIMEOUT 120)
    add_executable(ApfsAccess.ApfsRwEngine.CompressionTests tests/ApfsCompressionTests.cpp)
    target_include_directories(ApfsAccess.ApfsRwEngine.CompressionTests PRIVATE
        ../../third_party/lzfse ../../third_party/lzbitmap)
    target_link_libraries(ApfsAccess.ApfsRwEngine.CompressionTests PRIVATE ApfsAccess.ApfsRwEngine)
    target_compile_features(ApfsAccess.ApfsRwEngine.CompressionTests PRIVATE cxx_std_20)
    add_test(NAME ApfsAccess.ApfsRwEngine.CompressionTests COMMAND ApfsAccess.ApfsRwEngine.CompressionTests)
    add_executable(ApfsAccess.ApfsRwEngine.Tests
        tests/MetadataStorePersistenceTests.cpp
    )
    add_executable(ApfsAccess.ApfsRwEngine.CanonicalStoreTests
        tests/CanonicalStoreTests.cpp
    )
    add_executable(ApfsAccess.ApfsRwEngine.ConformanceTests
        tests/MetadataStoreConformanceTests.cpp
    )
    add_executable(ApfsAccess.ApfsRwEngine.ConformanceFaultTests
        tests/MetadataStoreConformanceFaultTests.cpp
    )
    add_executable(ApfsAccess.ApfsRwEngine.TransactionTests
        tests/TransactionManagerTests.cpp
    )
    add_executable(ApfsAccess.ApfsRwEngine.PayloadSpoolTests
        tests/PayloadSpoolTests.cpp
    )
    add_executable(ApfsAccess.ApfsRwEngine.ExtentAllocatorTests
        tests/ExtentAllocatorTests.cpp
    )
    add_executable(ApfsAccess.ApfsRwEngine.WriteAheadLogTests
        tests/WriteAheadLogTests.cpp
    )
    add_executable(ApfsAccess.ApfsRwEngine.WritePipelineTests
        tests/WritePipelineTests.cpp
    )

    add_executable(ApfsAccess.ApfsRwEngine.CompatibilityTests
        tests/ApfsCompatibilityTests.cpp
        tools/Sha256Portable.cpp
    )
    add_executable(ApfsAccess.ApfsRwEngine.ContainerCoordinatorTests
        tests/ContainerMountCoordinatorTests.cpp
        tools/Sha256Portable.cpp
    )
    add_executable(ApfsAccess.ApfsRwEngine.AppleTransactionWriterTests
        tests/ApfsTransactionWriterTests.cpp
    )
    add_executable(ApfsAccess.ApfsRwEngine.AppleSpacemanAllocatorTests
        tests/AppleSpacemanAllocatorTests.cpp
    )
    add_executable(ApfsAccess.ApfsRwEngine.AppleCheckpointPublisherTests
        tests/AppleCheckpointPublisherTests.cpp
    )
    add_executable(ApfsAccess.ApfsRwEngine.NameCodecTests
        tests/ApfsNameCodecTests.cpp
    )
    add_executable(ApfsAccess.ApfsRwEngine.ExtendedRecordCodecTests
        tests/ApfsExtendedRecordCodecTests.cpp
    )

    target_link_libraries(ApfsAccess.ApfsRwEngine.AppleTransactionWriterTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )
    target_link_libraries(ApfsAccess.ApfsRwEngine.AppleSpacemanAllocatorTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )
    target_link_libraries(ApfsAccess.ApfsRwEngine.AppleCheckpointPublisherTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )
    target_link_libraries(ApfsAccess.ApfsRwEngine.NameCodecTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )
    target_link_libraries(ApfsAccess.ApfsRwEngine.ExtendedRecordCodecTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )

    target_link_libraries(ApfsAccess.ApfsRwEngine.ContainerCoordinatorTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )

    target_link_libraries(ApfsAccess.ApfsRwEngine.CompatibilityTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )
    target_link_libraries(ApfsAccess.ApfsRwEngine.Tests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )
    target_link_libraries(ApfsAccess.ApfsRwEngine.CanonicalStoreTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )
    target_link_libraries(ApfsAccess.ApfsRwEngine.ConformanceTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )
    target_link_libraries(ApfsAccess.ApfsRwEngine.ConformanceFaultTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )
    target_link_libraries(ApfsAccess.ApfsRwEngine.TransactionTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )
    target_link_libraries(ApfsAccess.ApfsRwEngine.PayloadSpoolTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )
    target_link_libraries(ApfsAccess.ApfsRwEngine.ExtentAllocatorTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )
    target_link_libraries(ApfsAccess.ApfsRwEngine.WriteAheadLogTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )
    target_link_libraries(ApfsAccess.ApfsRwEngine.WritePipelineTests
        PRIVATE
            ApfsAccess.ApfsRwEngine
    )

    target_include_directories(ApfsAccess.ApfsRwEngine.CompatibilityTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.Tests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.CanonicalStoreTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.ConformanceTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.ConformanceFaultTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.TransactionTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.PayloadSpoolTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.ExtentAllocatorTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.WriteAheadLogTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.WritePipelineTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.ContainerCoordinatorTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.AppleTransactionWriterTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.AppleSpacemanAllocatorTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
            ${CMAKE_CURRENT_SOURCE_DIR}/tests
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.AppleCheckpointPublisherTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
            ${CMAKE_CURRENT_SOURCE_DIR}/tests
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.NameCodecTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_include_directories(ApfsAccess.ApfsRwEngine.ExtendedRecordCodecTests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )

    target_compile_features(ApfsAccess.ApfsRwEngine.CompatibilityTests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.Tests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.CanonicalStoreTests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.ConformanceTests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.ConformanceFaultTests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.TransactionTests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.PayloadSpoolTests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.ExtentAllocatorTests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.WriteAheadLogTests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.WritePipelineTests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.ContainerCoordinatorTests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.AppleTransactionWriterTests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.AppleSpacemanAllocatorTests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.AppleCheckpointPublisherTests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.NameCodecTests PRIVATE cxx_std_20)
    target_compile_features(ApfsAccess.ApfsRwEngine.ExtendedRecordCodecTests PRIVATE cxx_std_20)

    if(MSVC)
        target_compile_options(ApfsAccess.ApfsRwEngine.CompatibilityTests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.Tests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.CanonicalStoreTests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.ConformanceTests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.ConformanceFaultTests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.TransactionTests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.PayloadSpoolTests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.ExtentAllocatorTests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.WriteAheadLogTests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.WritePipelineTests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.ContainerCoordinatorTests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.AppleTransactionWriterTests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.AppleSpacemanAllocatorTests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.AppleCheckpointPublisherTests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.NameCodecTests PRIVATE /W4 /permissive-)
        target_compile_options(ApfsAccess.ApfsRwEngine.ExtendedRecordCodecTests PRIVATE /W4 /permissive-)

        foreach(_apfsaccess_rw_test_target
            ApfsAccess.ApfsRwEngine.CompatibilityTests
            ApfsAccess.ApfsRwEngine.Tests
            ApfsAccess.ApfsRwEngine.CanonicalStoreTests
            ApfsAccess.ApfsRwEngine.ConformanceTests
            ApfsAccess.ApfsRwEngine.ConformanceFaultTests
            ApfsAccess.ApfsRwEngine.TransactionTests
            ApfsAccess.ApfsRwEngine.PayloadSpoolTests
            ApfsAccess.ApfsRwEngine.ExtentAllocatorTests
            ApfsAccess.ApfsRwEngine.WriteAheadLogTests
            ApfsAccess.ApfsRwEngine.WritePipelineTests
            ApfsAccess.ApfsRwEngine.ContainerCoordinatorTests
            ApfsAccess.ApfsRwEngine.AppleTransactionWriterTests
            ApfsAccess.ApfsRwEngine.AppleSpacemanAllocatorTests
            ApfsAccess.ApfsRwEngine.AppleCheckpointPublisherTests
            ApfsAccess.ApfsRwEngine.NameCodecTests
            ApfsAccess.ApfsRwEngine.ExtendedRecordCodecTests
        )
            set_property(TARGET ${_apfsaccess_rw_test_target} PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE ${APFSACCESS_WHOLE_PROGRAM_OPTIMIZATION})
        endforeach()
    endif()

    add_test(
        NAME ApfsAccess.ApfsRwEngine.Compatibility
        COMMAND ApfsAccess.ApfsRwEngine.CompatibilityTests
    )
    add_test(
        NAME ApfsAccess.ApfsRwEngine.MetadataStorePersistence
        COMMAND ApfsAccess.ApfsRwEngine.Tests
    )
    add_test(
        NAME ApfsAccess.ApfsRwEngine.CanonicalStores
        COMMAND ApfsAccess.ApfsRwEngine.CanonicalStoreTests
    )
    add_test(
        NAME ApfsAccess.ApfsRwEngine.MetadataStoreConformance
        COMMAND ApfsAccess.ApfsRwEngine.ConformanceTests
    )
    add_test(
        NAME ApfsAccess.ApfsRwEngine.MetadataStoreConformanceFaults
        COMMAND ApfsAccess.ApfsRwEngine.ConformanceFaultTests
    )
    add_test(
        NAME ApfsAccess.ApfsRwEngine.TransactionLifecycle
        COMMAND ApfsAccess.ApfsRwEngine.TransactionTests
    )
    add_test(
        NAME ApfsAccess.ApfsRwEngine.PayloadSpool
        COMMAND ApfsAccess.ApfsRwEngine.PayloadSpoolTests
    )
    add_test(
        NAME ApfsAccess.ApfsRwEngine.ExtentAllocator
        COMMAND ApfsAccess.ApfsRwEngine.ExtentAllocatorTests
    )
    add_test(
        NAME ApfsAccess.ApfsRwEngine.WriteAheadLog
        COMMAND ApfsAccess.ApfsRwEngine.WriteAheadLogTests
    )
    add_test(
        NAME ApfsAccess.ApfsRwEngine.WritePipeline
        COMMAND ApfsAccess.ApfsRwEngine.WritePipelineTests
    )
    add_test(
        NAME ApfsAccess.ApfsRwEngine.ContainerCoordinator
        COMMAND ApfsAccess.ApfsRwEngine.ContainerCoordinatorTests
    )
    # Passes alone; collides with the snapshot suites' fixed-name fixtures under ctest -j.
    set_tests_properties(ApfsAccess.ApfsRwEngine.ContainerCoordinator PROPERTIES RESOURCE_LOCK apfsaccess_shared_fixtures)
    add_test(
        NAME ApfsAccess.ApfsRwEngine.AppleTransactionWriter
        COMMAND ApfsAccess.ApfsRwEngine.AppleTransactionWriterTests
    )
    add_test(
        NAME ApfsAccess.ApfsRwEngine.AppleSpacemanAllocator
        COMMAND ApfsAccess.ApfsRwEngine.AppleSpacemanAllocatorTests
    )
    add_test(
        NAME ApfsAccess.ApfsRwEngine.AppleCheckpointPublisher
        COMMAND ApfsAccess.ApfsRwEngine.AppleCheckpointPublisherTests
    )
    add_test(
        NAME ApfsAccess.ApfsRwEngine.NameCodec
        COMMAND ApfsAccess.ApfsRwEngine.NameCodecTests
    )
    add_test(
        NAME ApfsAccess.ApfsRwEngine.ExtendedRecordCodec
        COMMAND ApfsAccess.ApfsRwEngine.ExtendedRecordCodecTests
    )
endif()

# Private one-command encrypted image inspection/read precursor; no mount admission.
if(WIN32)
    add_library(ApfsAccess.EncryptedReadTransport STATIC tools/EncryptedReadTransport.cpp)
    target_include_directories(ApfsAccess.EncryptedReadTransport PUBLIC tools)
    target_link_libraries(ApfsAccess.EncryptedReadTransport PUBLIC ApfsAccess.ApfsRwEngine PRIVATE bcrypt advapi32)
    target_compile_features(ApfsAccess.EncryptedReadTransport PUBLIC cxx_std_20)
    target_compile_definitions(ApfsAccess.EncryptedReadTransport PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    if(BUILD_TESTING)
        add_executable(ApfsAccess.ApfsRwEngine.EncryptedDeltaCoreTests tests/EncryptedDeltaCoreTests.cpp)
        target_include_directories(ApfsAccess.ApfsRwEngine.EncryptedDeltaCoreTests PRIVATE src)
        target_link_libraries(ApfsAccess.ApfsRwEngine.EncryptedDeltaCoreTests PRIVATE
            ApfsAccess.ApfsRwEngine bcrypt crypt32)
        target_compile_features(ApfsAccess.ApfsRwEngine.EncryptedDeltaCoreTests PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.EncryptedDeltaCoreTests PRIVATE /W4 /utf-8)
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.EncryptedDeltaCore
            COMMAND ApfsAccess.ApfsRwEngine.EncryptedDeltaCoreTests)
        set_tests_properties(ApfsAccess.ApfsRwEngine.EncryptedDeltaCore PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
        add_executable(ApfsAccess.ApfsRwEngine.EncryptedImageEverydayTests tests/EncryptedImageEverydayTests.cpp)
        target_link_libraries(ApfsAccess.ApfsRwEngine.EncryptedImageEverydayTests PRIVATE ApfsAccess.ApfsRwEngine)
        if(MSVC)
            target_compile_options(ApfsAccess.ApfsRwEngine.EncryptedImageEverydayTests PRIVATE /W4 /utf-8)
        endif()
        add_test(NAME ApfsAccess.ApfsRwEngine.EncryptedImageEveryday COMMAND ApfsAccess.ApfsRwEngine.EncryptedImageEverydayTests)
    endif()
    add_executable(ApfsEncryptedReadTool tools/ApfsEncryptedReadTool.cpp)
    target_link_libraries(ApfsEncryptedReadTool PRIVATE ApfsAccess.EncryptedReadTransport)
    target_compile_definitions(ApfsEncryptedReadTool PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    add_executable(ApfsAccess.ApfsImageKeyManagementTool tools/ApfsImageKeyManagementTool.cpp)
    target_link_libraries(ApfsAccess.ApfsImageKeyManagementTool PRIVATE
        ApfsAccess.EncryptedReadTransport bcrypt crypt32 setupapi advapi32 user32 uuid ole32 shell32 version ws2_32)
    target_compile_features(ApfsAccess.ApfsImageKeyManagementTool PRIVATE cxx_std_20)
    target_compile_definitions(ApfsAccess.ApfsImageKeyManagementTool PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    if(MSVC)
        target_compile_options(ApfsAccess.ApfsImageKeyManagementTool PRIVATE /W4 /utf-8 /bigobj)
    endif()
    if(MSVC)
        target_compile_options(ApfsAccess.EncryptedReadTransport PRIVATE /W4 /permissive-)
        target_compile_options(ApfsEncryptedReadTool PRIVATE /W4 /permissive-)
    endif()
    if(BUILD_TESTING)

        add_executable(EncryptedReadToolFixtures tests/EncryptedReadToolFixtures.cpp)
        target_link_libraries(EncryptedReadToolFixtures PRIVATE ApfsAccess.ApfsRwEngine)
        target_compile_definitions(EncryptedReadToolFixtures PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
        # Caller selects a private artifact root; no fixture writes in the source tree.
        set(APFSACCESS_ENCRYPTED_READ_INTEGRATION_ROOT "" CACHE PATH "Private encrypted read integration artifacts")
        if(APFSACCESS_ENCRYPTED_READ_INTEGRATION_ROOT)
            find_package(Python3 REQUIRED COMPONENTS Interpreter)
            add_test(NAME EncryptedReadToolIntegration COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/EncryptedReadToolIntegration.py
                --root ${APFSACCESS_ENCRYPTED_READ_INTEGRATION_ROOT}
                --tool $<TARGET_FILE:ApfsEncryptedReadTool>
                --fixture-builder $<TARGET_FILE:EncryptedReadToolFixtures>
                --vectors ${CMAKE_CURRENT_SOURCE_DIR}/tests/ApfsKeybagUnlockVectors.h)
            set_tests_properties(EncryptedReadToolIntegration PROPERTIES TIMEOUT 120 FIXTURES_SETUP EncryptedReadFixture)
            add_test(NAME EncryptedReadToolReview COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/EncryptedReadToolReview.py
                --root ${APFSACCESS_ENCRYPTED_READ_INTEGRATION_ROOT}
                --tool $<TARGET_FILE:ApfsEncryptedReadTool> --label GREEN
                --vectors ${CMAKE_CURRENT_SOURCE_DIR}/tests/ApfsKeybagUnlockVectors.h)
            set_tests_properties(EncryptedReadToolReview PROPERTIES TIMEOUT 60 FIXTURES_REQUIRED EncryptedReadFixture)
        endif()
    endif()
endif()

if(WIN32 AND BUILD_TESTING)
    add_executable(VolumePhysicalInstanceTests tests/VolumePhysicalInstanceTests.cpp)
    target_link_libraries(VolumePhysicalInstanceTests PRIVATE ole32 oleaut32 wbemuuid advapi32)
    target_compile_features(VolumePhysicalInstanceTests PRIVATE cxx_std_20)
    add_test(NAME VolumePhysicalInstanceTests COMMAND VolumePhysicalInstanceTests)
endif()

if(WIN32 AND BUILD_TESTING)
    add_executable(VolumeQuotaReserveTests tests/VolumeQuotaReserveTests.cpp)
    target_link_libraries(VolumeQuotaReserveTests PRIVATE ApfsAccess.ApfsRwEngine bcrypt)
    target_compile_features(VolumeQuotaReserveTests PRIVATE cxx_std_20)
    add_test(NAME VolumeQuotaReserveTests COMMAND VolumeQuotaReserveTests "${CMAKE_CURRENT_BINARY_DIR}/volume-quota-evidence")
endif()
if(BUILD_TESTING)
    include(tests/PrepareTests.cmake)
    apfs_prepare_tests()
endif()
