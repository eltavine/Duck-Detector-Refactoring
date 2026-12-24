# Consumer ProGuard / R8 rules shipped with the DuckDetector SDK AAR.
# Keeps native entry points and reflection-resolved anchors used by
# core/native/src/main/cpp/common/self_art_method_integrity_jni.cpp.

-keep class com.eltavine.duckdetector.core.native.ArtMethodAnchor {
    public static int anchorNormalA();
    public static int anchorNormalB();
    public static native int anchorNativeA();
    public static native int anchorNativeB();
}

-keep class com.eltavine.duckdetector.core.native.NativeArtMethodIntegrityBridge {
    private static native int nativeAuditSelfArtMethods(java.lang.Class[]);
    private static native long nativeAuditSelfArtMethodsScoped(java.lang.Class[], java.lang.Class[]);
}
