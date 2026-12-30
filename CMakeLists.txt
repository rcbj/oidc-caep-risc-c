cmake_minimum_required(VERSION 3.16)

# The version is VERSION's, so the library, the package and the release tag agree.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" IYA_OIDC_VERSION)
string(STRIP "${IYA_OIDC_VERSION}" IYA_OIDC_VERSION)
project(oidc-caep-risc-c VERSION ${IYA_OIDC_VERSION} LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# On when this is the top-level project (a checkout, the Docker test stage); a package
# build (a Conan recipe, add_subdirectory) turns them off and gets the library alone.
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
  set(IYA_OIDC_TOP_LEVEL ON)
else()
  set(IYA_OIDC_TOP_LEVEL OFF)
endif()
option(IYA_OIDC_BUILD_TESTS "Build the tests" ${IYA_OIDC_TOP_LEVEL})
option(IYA_OIDC_BUILD_PROGRAMS "Build the demo and the command-line programs" ${IYA_OIDC_TOP_LEVEL})
# The embedded iya-sts PEP (iya-pep-c), as oidc-caep-risc-rust's optional `pep`
# feature. OFF builds the library without iya_pep: nothing is fetched, and a
# configuration carrying a pep section is refused at load.
option(IYA_OIDC_PEP "Build the embedded iya-sts PEP (fetches iya-pep-c at a pinned commit)" ON)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

# 3.5: ML-DSA, SLH-DSA and the message signature API (src/sigalg.cpp).
find_package(OpenSSL 3.5 REQUIRED)
find_package(Threads REQUIRED)
# libjwt, the standard JOSE library (src/crypto_table.cpp says which algorithm
# it carries), found through pkg-config; scripts/build-crypto-deps.sh builds it
# where the system has no libjwt 3.8.0 or later.
find_package(PkgConfig REQUIRED)
pkg_check_modules(IYA_LIBJWT REQUIRED IMPORTED_TARGET libjwt>=3.8.0)

# The embedded PEP. The pin is that commit, not a branch. A failed clone fails
# this build. Its own tests stay off: this library's suite covers the wiring.
if(IYA_OIDC_PEP)
  include(FetchContent)
  FetchContent_Declare(iya_pep
    GIT_REPOSITORY https://github.com/rcbj/iya-pep-c.git
    GIT_TAG 31cf567c38acb220a7768c2dda0df8b81fb196f7)
  set(IYA_PEP_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(iya_pep)
endif()

# Static or shared as BUILD_SHARED_LIBS says (static when it is unset).
add_library(iya_oidc
  src/b64.cpp
  src/c_api.cpp
  src/crypto.cpp
  src/http.cpp
  src/json.cpp
  src/jwe.cpp
  src/rp.cpp
  src/session_cache.cpp
  src/sigalg.cpp
  src/crypto_table.cpp
  src/jose_std.cpp
  src/signer.cpp
  src/ssf.cpp
  src/token_cache.cpp
  src/util.cpp)
if(IYA_OIDC_PEP)
  target_sources(iya_oidc PRIVATE src/pep.cpp)
  target_compile_definitions(iya_oidc PRIVATE IYA_OIDC_HAS_PEP)
  target_link_libraries(iya_oidc PUBLIC iya::pep)
endif()
add_library(iya::oidc ALIAS iya_oidc)
target_include_directories(iya_oidc
  PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
         $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(iya_oidc PUBLIC OpenSSL::SSL OpenSSL::Crypto Threads::Threads
  PRIVATE PkgConfig::IYA_LIBJWT)
# The C++ headers need C++17; a consumer gets that from the target.
target_compile_features(iya_oidc PUBLIC cxx_std_17)
set_target_properties(iya_oidc PROPERTIES
  EXPORT_NAME oidc
  POSITION_INDEPENDENT_CODE ON
  VERSION ${PROJECT_VERSION}
  # 0.x: every minor version may break the ABI.
  SOVERSION ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}
  # libiya_pep is installed beside this library. Debian's DT_RUNPATH on a
  # consumer does not apply to a dependency of a dependency, so this library
  # has to name its own directory.
  INSTALL_RPATH "$ORIGIN")

# The library, its public headers (include/ holds nothing else), and a CMake package:
#   find_package(iya_oidc REQUIRED)
#   target_link_libraries(app PRIVATE iya::oidc)
install(TARGETS iya_oidc EXPORT iya_oidcTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT iya_oidcTargets NAMESPACE iya:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_oidc)
configure_package_config_file(cmake/iya_oidcConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/iya_oidcConfig.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_oidc)
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/iya_oidcConfigVersion.cmake
  COMPATIBILITY SameMinorVersion)
install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/iya_oidcConfig.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/iya_oidcConfigVersion.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_oidc)

if(IYA_OIDC_BUILD_PROGRAMS OR IYA_OIDC_BUILD_TESTS)
add_executable(oidc-caep-risc-demo demo/main.cpp)
target_include_directories(oidc-caep-risc-demo PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(oidc-caep-risc-demo PRIVATE iya_oidc)
add_executable(oidc_tests
  tests/main.c
  tests/rp_tests.c
  tests/stub.cpp
)
target_include_directories(oidc_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/tests)
target_link_libraries(oidc_tests PRIVATE iya_oidc)
endif()

if(IYA_OIDC_BUILD_TESTS)
add_executable(oidc_trust_tests tests/trust.c)
target_include_directories(oidc_trust_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(oidc_trust_tests PRIVATE iya_oidc OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
add_executable(oidc_cpp_smoke tests/cpp_smoke.cpp)
target_link_libraries(oidc_cpp_smoke PRIVATE iya_oidc)
enable_testing()
set(IYA_TESTS
  TestDefaultScopesAndAtHash
  TestSignsInWithPKCE
  TestRefusesACallbackThatIsNotThisSignIn
  TestAcceptsACodeOnce
  TestRefusesBadTokens
  TestRefreshAndClientCredentials
  TestPAR
  TestPostAndPrivateKeyJWT
  TestReadsConfigurationFileNames
  TestSignalsFlag
  TestVerifiesASETAgainstTheJWKS
  TestReadsSubjectForms
  TestPollsAndEndsOnlyTheNamedSession
  TestOidcErrorIsExported
  TestDPoPProofsOnEveryRequest
  TestDPoPModes
  TestDPoPNonceAndTransmitterCalls
  TestMLDSA87RequestOver16KBIsSentWhole
  TestA431ToALargeRequestNamesTheStatus
  TestTokenTypeMustMatchTheProof
  TestAcrIsEnforced
  TestPARRequiredByTheProvider
  TestIdTokenAlgorithms
  TestTypAndAtHashAreRequired
  TestCreateAppliesTheSameRules
  TestSessionTokenCache
  TestTokenCacheCApi
)
foreach(name ${IYA_TESTS})
  add_test(NAME ${name} COMMAND oidc_tests ${name})
endforeach()
set(IYA_TRUST_TESTS
  TestTlsCaChainIsTheTrustStore
  TestAForgedLeafBeforeTheRealCaIsRefused
  TestHostNameIsChecked
  TestConfigureWritesTheWholeChain
  TestConfigurePlanAndRerun
)
foreach(name ${IYA_TRUST_TESTS})
  add_test(NAME ${name} COMMAND oidc_trust_tests ${name})
  set_tests_properties(${name} PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} TIMEOUT 180)
endforeach()
add_test(NAME CppSmoke COMMAND oidc_cpp_smoke)
# The signature interop vectors (tests/vectors, made by iya-sts's signer) through the
# SET receiver's check and the ID token validator's signature check.
add_executable(oidc_sig_vectors tests/sig_vectors.cpp)
target_include_directories(oidc_sig_vectors PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/tests)
target_compile_definitions(oidc_sig_vectors PRIVATE SIG_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors")
target_link_libraries(oidc_sig_vectors PRIVATE iya_oidc OpenSSL::Crypto)
set(IYA_SIG_VECTOR_TESTS
  TestEveryValidJwsVectorVerifies
  TestEveryInvalidJwsVectorIsRefused
  TestHmacVectorsAreRefusedAsSecurityEventTokens
  TestTheAlgorithmNamedEd25519Verifies
  TestEveryListedAlgorithmHasAPassingVector
  TestEdDSACurveComesFromTheKey
  TestAnAkpKeyMustNameItsAlgorithm
  TestEveryValidVectorVerifiesAsAnIdToken
  TestEveryInvalidVectorIsRefusedAsAnIdToken
  TestAClientSecretShorterThanTheHashIsRefused)
foreach(name ${IYA_SIG_VECTOR_TESTS})
  add_test(NAME ${name} COMMAND oidc_sig_vectors ${name})
endforeach()
# The algorithm table (src/crypto_table.cpp): a row for every algorithm, what
# each Iya row waits for, both providers at once from a barrier, and strict
# base64url.
add_executable(crypto_table_tests tests/crypto_table.cpp)
target_include_directories(crypto_table_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/tests ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(crypto_table_tests PRIVATE SIG_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors"
  OUTBOUND_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/outbound")
target_link_libraries(crypto_table_tests PRIVATE iya_oidc OpenSSL::Crypto Threads::Threads)
foreach(name TestEveryAlgorithmHasOneRow TestEveryIyaRowNamesWhatItWaitsFor TestStandardAndIyaRowsRunInParallel
        TestNonCanonicalBase64urlIsRefused TestPssSaltIsHashLength TestDuplicateMemberNameIsRefused)
  add_test(NAME ${name} COMMAND crypto_table_tests ${name})
  set_tests_properties(${name} PROPERTIES TIMEOUT 300)
endforeach()
# What the library signs (client assertions, DPoP proofs) and decrypts (JWE ID
# Tokens and UserInfo): tests/vectors/outbound (made by iya-sts's encryption code)
# and the relying party against the stub provider.
add_executable(oidc_outbound tests/outbound.cpp tests/stub.cpp)
target_include_directories(oidc_outbound PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/tests)
target_compile_definitions(oidc_outbound PRIVATE OUTBOUND_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/outbound")
target_link_libraries(oidc_outbound PRIVATE iya_oidc OpenSSL::Crypto Threads::Threads)
set(IYA_OUTBOUND_TESTS
  TestEveryJweVectorDecrypts
  TestEveryWrongKeyVectorFailsWithTheOneError
  TestNestedVectorInnerJwsVerifies
  TestCbcNeedsTheOptIn
  TestZipAndMalformedHeadersAreRefused
  TestEveryDecryptedAlgorithmHasAPassingVector
  TestGeneratedEncryptionKeysRoundTrip
  TestEveryOfferedAlgorithmSignsAndVerifies
  TestPemKeysAreClassifiedByWhatTheyAre
  TestTheRelyingPartySignsWithEveryAlgorithm
  TestTheAlgorithmOptionsAreChecked
  TestAnEd25519ClientAssertionIsSigned
  TestEncryptedIdTokenAndUserInfo
  TestEncryptionOptionsAreChecked)
foreach(name ${IYA_OUTBOUND_TESTS})
  add_test(NAME ${name} COMMAND oidc_outbound ${name})
  set_tests_properties(${name} PROPERTIES TIMEOUT 300)
endforeach()
# at_hash / c_hash / s_hash: one test per row of iya-sts's per-algorithm table.
add_executable(oidc_hash_claims tests/hash_claims.cpp)
target_link_libraries(oidc_hash_claims PRIVATE iya_oidc)
foreach(alg RS256 PS256 ES256 HS256 ES256K RS384 PS384 ES384 HS384 RS512 PS512 ES512 HS512 EdDSA Ed25519 ML-DSA-44 ML-DSA-65 ML-DSA-87 SLH-DSA-SHA2-128s SLH-DSA-SHAKE-128s ML-DSA-44-ES256 ML-DSA-65-ES256 ML-DSA-65-ES384 ML-DSA-87-ES384 ML-DSA-44-Ed25519 ML-DSA-65-Ed25519 ML-DSA-87-Ed448 unknown-alg)
  add_test(NAME HashClaim_${alg} COMMAND oidc_hash_claims ${alg})
endforeach()
# The concurrency suite (tests/concurrency_tests.cpp): threads released together,
# many rounds, each case a few seconds. The demo case starts the demo binary.
if(TARGET oidc_tests)
  add_executable(oidc_concurrency_tests tests/concurrency_tests.cpp tests/stub.cpp)
  target_include_directories(oidc_concurrency_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/tests)
  target_link_libraries(oidc_concurrency_tests PRIVATE iya_oidc Threads::Threads)
  set(IYA_CONCURRENCY_TESTS
    concurrency_MultipleUsersSignIn
    concurrency_CallbackAcceptedOnce
    concurrency_OneRefreshPerSession
    concurrency_SessionsRefreshInParallel
    concurrency_SignOutDuringRefresh
    concurrency_JwksFetchedOnce
    concurrency_SessionStoreUnderLoad
    concurrency_TrackUntrackKeepsSubjects
    concurrency_RevocationEndsOnlyThatPerson
    concurrency_StopWaitsForCallbacks
    concurrency_CApiGettersAreStable
  )
  foreach(name ${IYA_CONCURRENCY_TESTS})
    add_test(NAME ${name} COMMAND oidc_concurrency_tests ${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 120)
  endforeach()
  add_test(NAME concurrency_DemoServesUsersConcurrently
           COMMAND oidc_concurrency_tests concurrency_DemoServesUsersConcurrently $<TARGET_FILE:oidc-caep-risc-demo>)
  set_tests_properties(concurrency_DemoServesUsersConcurrently PROPERTIES TIMEOUT 120)
  # The session token cache (tests/token_cache_tests.cpp, docs/token-cache.md).
  add_executable(oidc_token_cache_tests tests/token_cache_tests.cpp tests/stub.cpp)
  target_include_directories(oidc_token_cache_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/tests)
  target_link_libraries(oidc_token_cache_tests PRIVATE iya_oidc Threads::Threads)
  set(IYA_TOKEN_CACHE_TESTS
    tc_EnvelopeRoundTrip
    tc_MemoryStoreEncrypts
    tc_AppStoreWithoutKeys
    tc_ProviderAndRotation
    tc_ProviderUnavailable
    tc_ReSignInDuringRefresh
    tc_IndexCapSignsOutOldest
    tc_IndexFailureFailsSignIn
    tc_SignalNotAckedOnFailure
    tc_AccountEventEndsEveryTrackedSession
    tc_UnknownKidNotAcked
    tc_IndexKinds
    tc_IndexPrunesGone
    tc_InvalidGrantNewGeneration
    tc_RemovalRetriedLocally
    tc_SessionOnlyUnknownKidNotAcked
    tc_RetryEndsOnlyEarlierSignIns
    tc_OnEndThrowsAfterRemovals
    tc_EvictedFailureIsPastWindow
    tc_RetryBudgetPerPoll
    tc_OldIatIsPastWindow
    tc_RetryWithKeysDownKeepsLaterSignIn
    tc_RedeliveryKeepsLaterSignIn
    tc_RetryRemovesOnlyCapturedSignIns
    tc_LocalRetryDeadlineDrops
    tc_LocalRetryDeadlineBoundary
    tc_ChangedMarkerIsBad
    tc_UnverifiedEmailIsNotTaken
    tc_SignOutWithKeysDown
    tc_Lifetimes
    tc_SignalsRemoveExactly
    tc_Redaction
    tc_Hardening
    tc_concurrency_RefreshAcrossProcesses
    tc_concurrency_SignOutRacesRefresh
    tc_concurrency_RevocationUnderLoad
  )
  foreach(name ${IYA_TOKEN_CACHE_TESTS})
    add_test(NAME ${name} COMMAND oidc_token_cache_tests ${name})
    set_tests_properties(${name} PROPERTIES TIMEOUT 120)
  endforeach()
endif()
if(IYA_OIDC_PEP)
  add_executable(oidc_pep_tests tests/pep_tests.cpp)
  target_include_directories(oidc_pep_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_definitions(oidc_pep_tests PRIVATE IYA_OIDC_HAS_PEP)
  target_link_libraries(oidc_pep_tests PRIVATE iya_oidc OpenSSL::Crypto)
  add_test(NAME Pep COMMAND oidc_pep_tests)
  set_tests_properties(Pep PROPERTIES TIMEOUT 120)
  add_executable(oidc_demo_flow_tests tests/demo_flow.cpp demo/main.cpp)
  target_include_directories(oidc_demo_flow_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_definitions(oidc_demo_flow_tests PRIVATE IYA_OIDC_DEMO_NO_MAIN IYA_OIDC_DEMO_FLOW)
  target_link_libraries(oidc_demo_flow_tests PRIVATE iya_oidc OpenSSL::Crypto Threads::Threads)
  add_test(NAME demo_flow_matches_the_policy COMMAND oidc_demo_flow_tests)
  set_tests_properties(demo_flow_matches_the_policy PROPERTIES TIMEOUT 120)
else()
  # Built without the PEP: a pep section is refused at load, and the PEP's C
  # API answers as for a relying party without one.
  add_executable(oidc_no_pep_tests tests/no_pep.c)
  target_link_libraries(oidc_no_pep_tests PRIVATE iya_oidc)
  set_target_properties(oidc_no_pep_tests PROPERTIES LINKER_LANGUAGE CXX)
  add_test(NAME TestAPepSectionIsRefusedWithoutThePep COMMAND oidc_no_pep_tests)
endif()
endif()
