package com.cpluspatch.wristauth

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.os.Bundle
import android.os.PersistableBundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import com.google.android.gms.wearable.CapabilityClient
import com.google.android.gms.wearable.Wearable
import org.unifiedpush.android.connector.UnifiedPush

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        UnifiedPush.tryUseCurrentOrDefaultDistributor(this) { ok ->
            if (ok) UnifiedPush.register(this)
        }

        setContent {
            val dark = isSystemInDarkTheme()
            val colors = if (dark) dynamicDarkColorScheme(this) else dynamicLightColorScheme(this)
            MaterialTheme(colorScheme = colors) {
                Surface(Modifier.fillMaxSize()) {
                    Column(
                        Modifier.safeDrawingPadding().padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Text("wristauth relay", style = MaterialTheme.typography.titleLarge)
                        EndpointSection()
                        DistributorSection(this@MainActivity)
                        WatchSection()
                    }
                }
            }
        }
    }
}

@Composable
private fun <T> rememberPref(read: SharedPreferences.() -> T): T {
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

@Composable
private fun EndpointSection() {
    val context = LocalContext.current
    val endpoint = rememberPref { getString(RelayPrefs.ENDPOINT, null) }
    val temporary = rememberPref { getBoolean(RelayPrefs.TEMPORARY, false) }

    if (endpoint == null) {
        Text("No endpoint yet")
        return
    }

    SelectionContainer {
        Text(endpoint, fontFamily = FontFamily.Monospace)
    }
    if (temporary) Text("Temporary endpoint")
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(onClick = {
            val clipboard = context.getSystemService(ClipboardManager::class.java)
            val clip = ClipData.newPlainText("endpoint", endpoint)
            // Anyone holding the endpoint can send requests to the watch.
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
            clipboard.setPrimaryClip(clip)
        }) { Text("Copy") }
        Button(onClick = {
            val send = Intent(Intent.ACTION_SEND)
                .setType("text/plain")
                .putExtra(Intent.EXTRA_TEXT, endpoint)
            context.startActivity(Intent.createChooser(send, null))
        }) { Text("Share") }
    }
}

@Composable
private fun DistributorSection(activity: ComponentActivity) {
    val failure = rememberPref { getString(RelayPrefs.FAILURE, null) }
    // The distributor is acknowledged with the endpoint, which updates the prefs.
    val distributor = rememberPref { UnifiedPush.getAckDistributor(activity) }

    Text(distributor ?: "No distributor")
    if (failure != null) Text("Last failure: $failure")
    Button(onClick = {
        UnifiedPush.tryPickDistributor(activity) { ok ->
            if (ok) UnifiedPush.register(activity)
        }
    }) { Text("Choose distributor") }
}

@Composable
private fun WatchSection() {
    val context = LocalContext.current
    var names by remember { mutableStateOf<List<String>?>(null) }
    val refresh = {
        Wearable.getCapabilityClient(context)
            .getCapability(SIGNER_CAPABILITY, CapabilityClient.FILTER_REACHABLE)
            .addOnSuccessListener { info -> names = info.nodes.map { it.displayName } }
            .addOnFailureListener { names = emptyList() }
    }

    val lifecycle = LocalLifecycleOwner.current.lifecycle
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) refresh()
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }

    val current = names
    when {
        current == null -> Text("Looking for watches")
        current.isEmpty() -> Text("No watch with wristauth reachable")
        else -> current.forEach { Text(it) }
    }
    Button(onClick = { refresh() }) { Text("Refresh") }
}
