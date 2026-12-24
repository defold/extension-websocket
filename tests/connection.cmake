# Include with CMAKE_PROJECT_defold_engine_INCLUDE when configuring the Defold engine.
set(WEBSOCKET_TEST_DIR "${CMAKE_CURRENT_LIST_DIR}")

function(add_websocket_connection_tests)
    get_filename_component(extension_root "${WEBSOCKET_TEST_DIR}/../websocket" ABSOLUTE)
    file(GLOB sources "${extension_root}/src/*.cpp" "${extension_root}/src/wslay/*.c")
    # test_connection.cpp includes websocket.cpp to access its internal lifecycle functions.
    list(REMOVE_ITEM sources "${extension_root}/src/websocket.cpp")
    engine_add_binary(test_websocket_connection "${WEBSOCKET_TEST_DIR}/test_connection.cpp" ${sources})
    engine_configure_executable(test_websocket_connection debug engine engine_service graphics "${ENGINE_PROFILE_LIBS}" "${ENGINE_PROFILE_SYMBOLS}")
    target_include_directories(test_websocket_connection PRIVATE "${extension_root}/include" "${extension_root}/include/wslay")
    target_compile_definitions(test_websocket_connection PRIVATE HAVE_CONFIG_H)
endfunction()

cmake_language(DEFER CALL add_websocket_connection_tests)
