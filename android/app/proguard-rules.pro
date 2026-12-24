# VaultKey-S3 ProGuard / R8 Rules

# Keep Moshi codegen adapters and protocol DTOs
-keep class com.vaultkey.s3.protocol.** { *; }
-keep class * extends com.squareup.moshi.JsonAdapter {
    public <init>(com.squareup.moshi.Moshi);
}
-keepclassmembers class * {
    @com.squareup.moshi.Json <fields>;
}

# Keep Google Tink crypto primitives (X25519)
-keep class com.google.crypto.tink.** { *; }
-dontwarn com.google.crypto.tink.**

# Keep Nordic Kotlin BLE classes & callbacks
-keep class no.nordicsemi.android.kotlin.ble.** { *; }
-dontwarn no.nordicsemi.android.kotlin.ble.**

# Keep Android Autofill Service & USB / Biometric entry points
-keep public class com.vaultkey.s3.autofill.VaultKeyAutofillService
-keep public class com.vaultkey.s3.autofill.AutofillAuthActivity
-keep public class com.vaultkey.s3.VaultKeyApplication
-keep public class com.vaultkey.s3.MainActivity
-keepclassmembers class * implements android.os.Parcelable {
    public static final ** CREATOR;
}

# Preserve coroutine service loaders & Kotlin metadata for reflection if needed
-keepclassmembers class kotlinx.coroutines.internal.MainDispatcherFactory { *; }
-keepnames class kotlinx.coroutines.android.AndroidExceptionPreHandler
-keepattributes *Annotation*, Signature, InnerClasses, EnclosingMethod, SourceFile, LineNumberTable
