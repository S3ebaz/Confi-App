package com.confiapp

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.webkit.JavascriptInterface
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Puente entre JavaScript (HTML) y el sistema Android.
 * Métodos accesibles desde JS como: Android.getInstalledApps()
 */
class AppBridge(private val context: Context) {

    companion object {
        // Permisos considerados peligrosos / de alto impacto en privacidad
        val DANGEROUS_PERMISSIONS = setOf(
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
            "android.permission.READ_CALL_LOG",
            "android.permission.WRITE_CALL_LOG",
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS",
            "android.permission.READ_PHONE_STATE",
            "android.permission.PROCESS_OUTGOING_CALLS",
            "android.permission.BODY_SENSORS",
            "android.permission.ACTIVITY_RECOGNITION",
            "android.permission.GET_ACCOUNTS",
            "android.permission.READ_CALENDAR",
            "android.permission.WRITE_CALENDAR",
            "android.permission.READ_MEDIA_IMAGES",
            "android.permission.READ_MEDIA_VIDEO",
            "android.permission.READ_MEDIA_AUDIO",
        )

        // Permisos de riesgo medio
        val MEDIUM_PERMISSIONS = setOf(
            "android.permission.BLUETOOTH_CONNECT",
            "android.permission.BLUETOOTH_SCAN",
            "android.permission.NEARBY_WIFI_DEVICES",
            "android.permission.USE_BIOMETRIC",
            "android.permission.USE_FINGERPRINT",
            "android.permission.CHANGE_NETWORK_STATE",
            "android.permission.NFC",
        )

        // Paquetes conocidos con alto riesgo de privacidad
        val HIGH_RISK_PACKAGES = mapOf(
            "com.zhiliaoapp.musically" to "Recopilación masiva de datos, acceso a portapapeles",
            "com.ss.android.ugc.trill" to "Recopilación masiva de datos, acceso a portapapeles",
            "com.facebook.katana" to "Seguimiento entre apps, reconocimiento facial",
            "com.facebook.mlite" to "Seguimiento entre apps",
            "com.truecaller" to "Sube agenda completa a servidores externos",
            "com.hiya.star" to "Comparte datos de llamadas con terceros",
            "com.cleanmaster.mguard" to "Spyware conocido disfrazado de antivirus",
            "com.virus.cleaner.booster" to "Spyware, recopila datos del dispositivo",
            "com.apus.launcher" to "Adware y recopilación de datos",
        )

        // Paquetes conocidos como seguros
        val SAFE_PACKAGES = setOf(
            "org.thoughtcrime.securesms",   // Signal
            "com.onepassword.android",       // 1Password
            "com.bitwarden.mobile",          // Bitwarden
            "org.mozilla.firefox",           // Firefox
            "com.brave.browser",             // Brave Browser
            "net.mullvad.mullvadvpn",        // Mullvad VPN
            "com.protonvpn.android",         // ProtonVPN
            "ch.protonmail.android",         // ProtonMail
        )

        // Nombres amigables para permisos Android
        val PERM_NAMES = mapOf(
            "android.permission.CAMERA" to "Cámara",
            "android.permission.RECORD_AUDIO" to "Micrófono",
            "android.permission.ACCESS_FINE_LOCATION" to "Ubicación exacta",
            "android.permission.ACCESS_COARSE_LOCATION" to "Ubicación aproximada",
            "android.permission.ACCESS_BACKGROUND_LOCATION" to "Ubicación en 2do plano",
            "android.permission.READ_CONTACTS" to "Leer contactos",
            "android.permission.WRITE_CONTACTS" to "Modificar contactos",
            "android.permission.READ_CALL_LOG" to "Historial de llamadas",
            "android.permission.READ_SMS" to "Leer SMS",
            "android.permission.RECEIVE_SMS" to "Recibir SMS",
            "android.permission.SEND_SMS" to "Enviar SMS",
            "android.permission.READ_PHONE_STATE" to "Estado del teléfono",
            "android.permission.PROCESS_OUTGOING_CALLS" to "Interceptar llamadas",
            "android.permission.BODY_SENSORS" to "Sensores corporales",
            "android.permission.ACTIVITY_RECOGNITION" to "Actividad física",
            "android.permission.GET_ACCOUNTS" to "Cuentas del dispositivo",
            "android.permission.READ_CALENDAR" to "Leer calendario",
            "android.permission.WRITE_CALENDAR" to "Modificar calendario",
            "android.permission.READ_MEDIA_IMAGES" to "Fotos",
            "android.permission.READ_MEDIA_VIDEO" to "Videos",
            "android.permission.READ_MEDIA_AUDIO" to "Archivos de audio",
            "android.permission.BLUETOOTH_CONNECT" to "Bluetooth",
            "android.permission.NEARBY_WIFI_DEVICES" to "Redes WiFi cercanas",
            "android.permission.USE_BIOMETRIC" to "Biometría",
            "android.permission.NFC" to "NFC",
            "android.permission.INTERNET" to "Internet",
        )
    }

    /**
     * Retorna JSON con la lista de apps instaladas y su análisis de riesgo.
     * Llamado desde JS: Android.getInstalledApps()
     */
    @JavascriptInterface
    fun getInstalledApps(): String {
        val pm = context.packageManager
        val result = JSONArray()

        try {
            val flags = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
                PackageManager.GET_PERMISSIONS or
                PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()).also { return@also }.let {
                    PackageManager.GET_PERMISSIONS
                }
            } else {
                @Suppress("DEPRECATION")
                PackageManager.GET_PERMISSIONS
            }

            val packages: List<PackageInfo> = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)

            for (pkgInfo in packages) {
                val appInfo = pkgInfo.applicationInfo ?: continue

                // Saltar apps del sistema (opcionales, descomentar para incluirlas)
                if (appInfo.flags and ApplicationInfo.FLAG_SYSTEM != 0) continue

                // Saltar si no tiene actividad lanzadora (no aparece en drawer)
                val launchIntent = pm.getLaunchIntentForPackage(pkgInfo.packageName)
                if (launchIntent == null) continue

                val appName = pm.getApplicationLabel(appInfo).toString()
                val packageName = pkgInfo.packageName
                val version = pkgInfo.versionName ?: "—"

                // Fecha de instalación
                val installDate = SimpleDateFormat("dd/MM/yyyy", Locale.getDefault())
                    .format(Date(pkgInfo.firstInstallTime))

                // Recopilar permisos solicitados
                val requestedPerms = pkgInfo.requestedPermissions?.toList() ?: emptyList()
                val dangerousPerms = requestedPerms.filter { it in DANGEROUS_PERMISSIONS }
                val mediumPerms = requestedPerms.filter { it in MEDIUM_PERMISSIONS }

                // Calcular score de riesgo
                val analysis = analyzeRisk(packageName, dangerousPerms, mediumPerms, requestedPerms.size)

                // Permisos con nombre amigable para mostrar en UI
                val permDisplayList = JSONArray()
                (dangerousPerms + mediumPerms).take(10).forEach { perm ->
                    val permObj = JSONObject()
                    permObj.put("name", PERM_NAMES[perm] ?: perm.substringAfterLast("."))
                    permObj.put("level", when (perm) {
                        in DANGEROUS_PERMISSIONS -> "r"
                        in MEDIUM_PERMISSIONS -> "o"
                        else -> "g"
                    })
                    permDisplayList.put(permObj)
                }

                // Agregar internet si lo usa
                if ("android.permission.INTERNET" in requestedPerms) {
                    val permObj = JSONObject()
                    permObj.put("name", "Internet")
                    permObj.put("level", "g")
                    permDisplayList.put(permObj)
                }

                val appObj = JSONObject()
                appObj.put("id", packageName.hashCode())
                appObj.put("name", appName)
                appObj.put("package", packageName)
                appObj.put("cat", getCategoryName(appInfo, pm))
                appObj.put("version", version)
                appObj.put("installed", installDate)
                appObj.put("risk", analysis.getString("level"))
                appObj.put("score", analysis.getInt("score"))
                appObj.put("perms", permDisplayList)
                appObj.put("totalPerms", requestedPerms.size)
                appObj.put("dangerousCount", dangerousPerms.size)
                appObj.put("knownFlag", HIGH_RISK_PACKAGES[packageName] ?: "")

                result.put(appObj)
            }

        } catch (e: Exception) {
            // Retornar error como JSON
            val errorObj = JSONObject()
            errorObj.put("error", e.message ?: "Error desconocido")
            return JSONArray().put(errorObj).toString()
        }

        // Ordenar: primero los de mayor riesgo
        val sortedList = (0 until result.length())
            .map { result.getJSONObject(it) }
            .sortedByDescending { it.getInt("score") }

        val sortedArray = JSONArray()
        sortedList.forEach { sortedArray.put(it) }
        return sortedArray.toString()
    }

    /**
     * Retorna el ícono de una app en Base64 para mostrar en el WebView.
     * Llamado desde JS: Android.getAppIcon(packageName)
     */
    @JavascriptInterface
    fun getAppIcon(packageName: String): String {
        return try {
            val pm = context.packageManager
            val drawable = pm.getApplicationIcon(packageName)
            val bitmap = android.graphics.Bitmap.createBitmap(
                drawable.intrinsicWidth.coerceAtLeast(48),
                drawable.intrinsicHeight.coerceAtLeast(48),
                android.graphics.Bitmap.Config.ARGB_8888
            )
            val canvas = android.graphics.Canvas(bitmap)
            drawable.setBounds(0, 0, canvas.width, canvas.height)
            drawable.draw(canvas)
            val stream = java.io.ByteArrayOutputStream()
            bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 85, stream)
            val bytes = stream.toByteArray()
            "data:image/png;base64," + android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)
        } catch (e: Exception) {
            "" // Retorna vacío, el JS usará el avatar por letra
        }
    }

    /**
     * Retorna la versión del sistema operativo Android.
     */
    @JavascriptInterface
    fun getAndroidVersion(): String {
        return android.os.Build.VERSION.RELEASE
    }

    /**
     * Retorna el fabricante y modelo del dispositivo.
     */
    @JavascriptInterface
    fun getDeviceInfo(): String {
        return "${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}"
    }

    // ── PRIVADO ──────────────────────────────────────────────────────────────

    private fun analyzeRisk(
        packageName: String,
        dangerousPerms: List<String>,
        mediumPerms: List<String>,
        totalPerms: Int
    ): JSONObject {
        val result = JSONObject()

        // Paquete conocido como seguro
        if (packageName in SAFE_PACKAGES) {
            result.put("level", "seguro")
            result.put("score", 5)
            return result
        }

        // Paquete conocido como peligroso
        if (packageName in HIGH_RISK_PACKAGES) {
            result.put("level", "alto")
            result.put("score", 90)
            return result
        }

        // Calcular score por permisos
        var score = 0

        // Permisos de máximo riesgo (cámara + micro + ubicación + contactos juntos)
        val criticalCombo = listOf(
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.READ_CONTACTS"
        ).count { it in dangerousPerms }

        score += criticalCombo * 18                      // Hasta +72 por combo crítico
        score += (dangerousPerms.size - criticalCombo).coerceAtLeast(0) * 8  // Otros peligrosos
        score += mediumPerms.size * 4                    // Permisos medios
        score += (totalPerms / 10) * 2                   // Muchos permisos en total

        // Penalización extra por SMS (acceso muy invasivo)
        if ("android.permission.READ_SMS" in dangerousPerms ||
            "android.permission.RECEIVE_SMS" in dangerousPerms) {
            score += 15
        }

        // Penalización por ubicación en segundo plano
        if ("android.permission.ACCESS_BACKGROUND_LOCATION" in dangerousPerms) {
            score += 12
        }

        // Penalización por historial de llamadas
        if ("android.permission.READ_CALL_LOG" in dangerousPerms) {
            score += 10
        }

        score = score.coerceIn(0, 100)

        val level = when {
            score >= 65 -> "alto"
            score >= 35 -> "medio"
            score >= 15 -> "bajo"
            else        -> "seguro"
        }

        result.put("level", level)
        result.put("score", score)
        return result
    }

    private fun getCategoryName(appInfo: ApplicationInfo, pm: PackageManager): String {
        return when (appInfo.category) {
            ApplicationInfo.CATEGORY_SOCIAL    -> "redes sociales"
            ApplicationInfo.CATEGORY_GAME      -> "juegos"
            ApplicationInfo.CATEGORY_AUDIO     -> "música y audio"
            ApplicationInfo.CATEGORY_VIDEO     -> "video"
            ApplicationInfo.CATEGORY_IMAGE     -> "fotografía"
            ApplicationInfo.CATEGORY_NEWS      -> "noticias"
            ApplicationInfo.CATEGORY_MAPS      -> "mapas y navegación"
            ApplicationInfo.CATEGORY_PRODUCTIVITY -> "productividad"
            else -> {
                // Intentar adivinar por nombre del paquete
                val pkg = appInfo.packageName.lowercase()
                when {
                    pkg.contains("bank") || pkg.contains("pay") || pkg.contains("wallet") -> "finanzas"
                    pkg.contains("shop") || pkg.contains("store") || pkg.contains("market") -> "compras"
                    pkg.contains("health") || pkg.contains("fitness") || pkg.contains("sport") -> "salud"
                    pkg.contains("camera") || pkg.contains("photo") -> "fotografía"
                    pkg.contains("music") || pkg.contains("audio") || pkg.contains("spotify") -> "música"
                    pkg.contains("video") || pkg.contains("player") -> "video"
                    pkg.contains("browser") || pkg.contains("chrome") || pkg.contains("firefox") -> "navegador"
                    pkg.contains("mail") || pkg.contains("email") -> "correo"
                    pkg.contains("map") || pkg.contains("gps") || pkg.contains("navigation") -> "navegación"
                    pkg.contains("message") || pkg.contains("chat") || pkg.contains("talk") -> "mensajería"
                    pkg.contains("vpn") || pkg.contains("secure") -> "seguridad"
                    else -> "utilidades"
                }
            }
        }
    }
}
