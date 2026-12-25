# Payload helpers every unit shares. libmain.so compiles its own copy of these sources.
set(DUCKDETECTOR_COMMON_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/payload_codec.cpp PARENT_SCOPE)

duckdetector_native_unit(duckdetector_common
    disposable_child.cpp
    fail_stop_jni.cpp
    payload_codec.cpp
    self_art_method_integrity.cpp
    self_art_method_integrity_maps.cpp
    self_art_method_integrity_jni.cpp
)
