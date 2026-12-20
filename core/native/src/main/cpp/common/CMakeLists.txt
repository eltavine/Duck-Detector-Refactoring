# Payload helpers every unit shares. libmain.so compiles its own copy of these sources.
set(DUCKDETECTOR_COMMON_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/payload_codec.cpp PARENT_SCOPE)

duckdetector_native_unit(duckdetector_common
    disposable_child.cpp
    payload_codec.cpp
    self_art_method_integrity.cpp
    self_art_method_integrity_jni.cpp
    witness_crypto.cpp
    witness_ledger.cpp
    witness_seal_render.cpp
    witness_jni.cpp
)
