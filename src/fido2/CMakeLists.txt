find_package(Python3 COMPONENTS Interpreter REQUIRED)
execute_process(
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_LIST_DIR}/../fidokey/unpack_font.py"
    RESULT_VARIABLE FK_FONT_RESULT
)
if(NOT FK_FONT_RESULT EQUAL 0)
    message(FATAL_ERROR "Could not unpack FidoKey display font")
endif()

set_source_files_properties(
    "${CMAKE_CURRENT_LIST_DIR}/../../pico-fido/src/fido/cbor_make_credential.c"
    "${CMAKE_CURRENT_LIST_DIR}/../../pico-fido/src/fido/cbor_get_assertion.c"
    PROPERTIES COMPILE_DEFINITIONS "check_user_presence=fidokey_check_user_presence"
)

idf_component_register(
    SRCS
        ${SOURCES}
        ${CMAKE_CURRENT_LIST_DIR}/../fidokey/fidokey_display.c
        ${CMAKE_CURRENT_LIST_DIR}/../fidokey/fidokey_display_lgfx.cpp
        ${CMAKE_CURRENT_LIST_DIR}/../fidokey/fidokey_ui.c
        ${CMAKE_CURRENT_LIST_DIR}/../fidokey/fidokey_presence.c
    INCLUDE_DIRS
        .
        ../fidokey
        ../../pico-keys-sdk/src
        ../../pico-keys-sdk/src/fs
        ../../pico-keys-sdk/src/rng
        ../../pico-keys-sdk/src/usb
        ../../pico-keys-sdk/src/led
        ../../pico-keys-sdk/tinycbor/src
        ../../pico-fido/src
        ../../pico-fido/src/fido
        ../../pico-openpgp/src
        ../../pico-openpgp/src/openpgp
    REQUIRES esp_tinyusb mbedtls efuse driver LovyanGFX
)
idf_component_set_property(${COMPONENT_NAME} WHOLE_ARCHIVE ON)
