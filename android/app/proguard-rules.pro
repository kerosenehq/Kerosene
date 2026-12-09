# JNA & UniFFI native bindings
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class uniffi.kerosene_mobile.** { *; }
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod

# Silence JNA desktop AWT references on Android
-dontwarn java.awt.**
-dontwarn javax.swing.**
-dontwarn java.beans.**

# Media3 ExoPlayer / CameraX keep rules
-keep class androidx.camera.** { *; }
-keep class androidx.media3.** { *; }
