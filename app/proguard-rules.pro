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

# self_art_method_integrity_jni.cpp resolves these classes and signatures by name.
-keep class com.eltavine.duckdetector.core.native.ArtMethodAnchor {
    public static int anchorNormalA();
    public static int anchorNormalB();
    public static native int anchorNativeA();
    public static native int anchorNativeB();
}
-keep class com.eltavine.duckdetector.core.native.NativeArtMethodIntegrityBridge {
    private static native int nativeAuditSelfArtMethods(java.lang.Class[]);
}
-keep,includedescriptorclasses class com.eltavine.duckdetector.core.evidence.DetectorStatus {
    public com.eltavine.duckdetector.core.evidence.DetectionSeverity getSeverity();
    public com.eltavine.duckdetector.core.evidence.InfoKind getInfoKind();
}
-keepclassmembers class com.eltavine.duckdetector.core.evidence.DetectorStatus {
    <init>(...);
}

# Card classes arrive as Class objects. Only their audited members require stable names.
-keepclassmembers class * implements com.eltavine.duckdetector.core.report.DetectorHeadline {
    <init>(...);
    public com.eltavine.duckdetector.core.evidence.DetectorStatus getStatus();
    public java.lang.String getVerdict();
    public java.lang.String getSummary();
    public java.lang.String getFindingDetail();
}
-keepclassmembers interface com.eltavine.duckdetector.core.report.DetectorHeadline {
    public java.lang.String getFindingDetail();
}
