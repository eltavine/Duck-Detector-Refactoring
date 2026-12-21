# Consumer ProGuard / R8 rules shipped with the DuckDetector SDK AAR.
# Keeps native entry points and reflection-resolved anchors used by
# core/native/src/main/cpp/common/{self_art_method_integrity_jni,witness_jni}.cpp.

-keep class com.eltavine.duckdetector.core.native.ArtMethodAnchor {
    public static int anchorNormalA();
    public static int anchorNormalB();
    public static native int anchorNativeA();
    public static native int anchorNativeB();
}

-keep class com.eltavine.duckdetector.core.native.NativeArtMethodIntegrityBridge {
    private static native int nativeAuditSelfArtMethods(java.lang.Class[]);
}

-keep class com.eltavine.duckdetector.core.native.NativeWitnessBridge {
    private static native void nativeBeginEpoch(long);
    private static native long nativeSessionId();
    private static native byte[] nativeSignClaim(byte[]);
    private static native int nativeVerifyClaim(byte[], byte[]);
    private static native int nativeReconcileClaim(java.lang.String, long, int);
    private static native byte[] nativeRenderSealPixels(long, int, int, int, int);
    private static native java.lang.String nativeSealExportEnvelope(byte[], long, int, int);
}
