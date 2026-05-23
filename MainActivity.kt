package com.confiapp

import android.os.Bundle
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.appcompat.app.AppCompatActivity
import com.confiapp.databinding.ActivityMainBinding

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var webView: WebView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Ocultar ActionBar para UI inmersiva
        supportActionBar?.hide()

        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        webView = binding.webView
        setupWebView()
        webView.loadUrl("file:///android_asset/www/index.html")
    }

    private fun setupWebView() {
        val settings: WebSettings = webView.settings

        // Habilitar JavaScript
        settings.javaScriptEnabled = true

        // Habilitar acceso a archivos locales
        settings.allowFileAccess = true
        settings.allowContentAccess = true

        // Habilitar almacenamiento DOM (para la app)
        settings.domStorageEnabled = true

        // Zoom desactivado (app mobile)
        settings.setSupportZoom(false)
        settings.builtInZoomControls = false
        settings.displayZoomControls = false

        // Viewport correcto para mobile
        settings.useWideViewPort = true
        settings.loadWithOverviewMode = true

        // Fuente del sistema
        settings.defaultTextEncodingName = "UTF-8"

        // Registrar el puente JavaScript → Kotlin
        // "Android" es el nombre que usará el JS: Android.getInstalledApps()
        webView.addJavascriptInterface(
            AppBridge(this),
            "Android"
        )

        // Evitar que los links abran el navegador externo
        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, url: String): Boolean {
                // Solo permitir archivos locales y API de Anthropic
                return !url.startsWith("file://") && !url.startsWith("https://api.anthropic.com")
            }
        }
    }

    // Botón atrás navega en el WebView si puede
    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (webView.canGoBack()) {
            webView.goBack()
        } else {
            super.onBackPressed()
        }
    }
}
