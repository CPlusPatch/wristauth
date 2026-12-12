package com.cpluspatch.wristauth

import android.content.SharedPreferences
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.unifiedpush.android.connector.UnifiedPush

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        UnifiedPush.tryUseCurrentOrDefaultDistributor(this) { ok ->
            if (ok) UnifiedPush.register(this)
        }

        setContent {
            WristauthTheme {
                RelayScreen(this)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun RelayScreen(activity: ComponentActivity) {
    Scaffold(
        topBar = { TopAppBar(title = { Text(stringResource(R.string.screen_title)) }) },
    ) { innerPadding ->
        Column(
            Modifier
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            EndpointSection()
            DistributorSection(activity)
            WatchSection()
        }
    }
}

@Composable
internal fun <T> rememberPref(read: SharedPreferences.() -> T): T {
    val prefs = RelayPrefs.of(LocalContext.current)
    var value by remember { mutableStateOf(prefs.read()) }

    DisposableEffect(prefs) {
        // SharedPreferences holds listeners weakly, so keep a strong reference.
        val listener = SharedPreferences.OnSharedPreferenceChangeListener { p, _ -> value = p.read() }
        prefs.registerOnSharedPreferenceChangeListener(listener)
        onDispose { prefs.unregisterOnSharedPreferenceChangeListener(listener) }
    }

    return value
}
