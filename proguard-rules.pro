# ConfiAPP ProGuard rules

# Mantener el JavascriptInterface para que el WebView funcione
-keepclassmembers class com.confiapp.AppBridge {
    @android.webkit.JavascriptInterface <methods>;
}

# Mantener clases de Android usadas por reflexión
-keep public class android.webkit.** { *; }
