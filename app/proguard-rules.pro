# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile

-obfuscationdictionary dir.txt
-classobfuscationdictionary dir.txt
-packageobfuscationdictionary dir.txt
-repackageclasses ''

-keep class com.tencent.soter.** { *; }
-dontwarn com.tencent.soter.**

# Native preload launches MainActivity by explicit component name before Compose starts.
-keepnames class com.eltavine.duckdetector.MainActivity

# self_art_method_integrity_jni.cpp and witness_jni.cpp resolve only these anchors and JNI bridges
# by name. Card models and DetectorStatus stay fully obfuscated because native auditing enumerates
# declared constructors and methods directly through Executable.artMethod.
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
