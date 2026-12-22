# JNA finds both by name: its own classes from native code, and the generated structures,
# callbacks and native methods by reflection.
-keep class com.sun.jna.** { *; }
-keep class uniffi.envelopeq_ffi.** { *; }
# Desktop-only parts of JNA.
-dontwarn java.awt.**
