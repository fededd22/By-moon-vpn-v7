package com.moon.vpn

import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import com.moon.vpn.ui.MoonVpnScreen
import com.moon.vpn.ui.theme.ByMoonVpnTheme

class MainActivity : ComponentActivity() {
    private val vpnViewModel: VpnViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val midnightNavyArgb = Color.rgb(12, 22, 39)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(midnightNavyArgb),
            navigationBarStyle = SystemBarStyle.dark(midnightNavyArgb)
        )
        handleIncomingIntent(intent)
        setContent {
            ByMoonVpnTheme {
                MoonVpnScreen(viewModel = vpnViewModel)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent?.action != Intent.ACTION_VIEW) return
        val data = intent.data ?: return
        val raw = data.toString()
        if (raw.startsWith(ConfigParser.MOON_LINK_PREFIX, ignoreCase = true)) {
            vpnViewModel.importFromText(raw, switchToConfigsTab = true)
            intent.data = null
        } else if (data.scheme == "content" || data.scheme == "file") {
            vpnViewModel.importFromFileUri(data)
            intent.data = null
        }
    }
}
