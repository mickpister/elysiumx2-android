# Keep the launcher activity and WebView client entry points. Vault derivation
# classes are left eligible for R8 renaming.
-keep class org.elysiumx2.browser.MainActivity { *; }
-keepclassmembers class org.elysiumx2.browser.MainActivity { *; }
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}
-keep class org.elysiumx2.browser.CookieProtection { *; }
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**
-dontwarn javax.naming.**
-keep class org.json.** { *; }
-keep class okhttp3.** { *; }
-dontwarn okhttp3.**
-dontwarn okio.**
