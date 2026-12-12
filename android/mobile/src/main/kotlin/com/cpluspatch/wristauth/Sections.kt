package com.cpluspatch.wristauth

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Intent
import android.os.PersistableBundle
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import com.google.android.gms.wearable.CapabilityClient
import com.google.android.gms.wearable.Wearable
import org.unifiedpush.android.connector.UnifiedPush

@Composable
private fun SectionCard(
    title: String,
    supporting: String,
    modifier: Modifier = Modifier,
    action: @Composable () -> Unit = {},
    content: @Composable () -> Unit,
) {
    ElevatedCard(modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(title, style = MaterialTheme.typography.titleMedium)
                    Text(
                        supporting,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                action()
            }
            content()
        }
    }
}

@Composable
private fun ButtonIcon(id: Int) {
    Icon(painterResource(id), contentDescription = null, Modifier.size(ButtonDefaults.IconSize))
    Spacer(Modifier.width(ButtonDefaults.IconSpacing))
}

@Composable
internal fun EndpointSection() {
    val context = LocalContext.current
    val endpoint = rememberPref { getString(RelayPrefs.ENDPOINT, null) }
    val temporary = rememberPref { getBoolean(RelayPrefs.TEMPORARY, false) }

    SectionCard(
        stringResource(R.string.endpoint_title),
        stringResource(R.string.endpoint_supporting),
    ) {
        if (endpoint == null) {
            Text(
                stringResource(R.string.endpoint_empty),
                style = MaterialTheme.typography.bodyMedium,
            )
            return@SectionCard
        }

        SelectionContainer {
            Text(
                endpoint,
                style = MaterialTheme.typography.bodyMedium,
                fontFamily = FontFamily.Monospace,
            )
        }
        if (temporary) {
            Surface(color = MaterialTheme.colorScheme.secondaryContainer, shape = MaterialTheme.shapes.small) {
                Text(
                    stringResource(R.string.endpoint_temporary),
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                    style = MaterialTheme.typography.labelMedium,
                )
            }
        }
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FilledTonalButton(onClick = {
                val clipboard = context.getSystemService(ClipboardManager::class.java)
                val clip = ClipData.newPlainText("endpoint", endpoint)
                // Anyone holding the endpoint can send requests to the watch.
                clip.description.extras = PersistableBundle().apply {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
                clipboard.setPrimaryClip(clip)
            }) {
                ButtonIcon(R.drawable.ic_copy)
                Text(stringResource(R.string.endpoint_copy))
            }
            OutlinedButton(onClick = {
                val send = Intent(Intent.ACTION_SEND)
                    .setType("text/plain")
                    .putExtra(Intent.EXTRA_TEXT, endpoint)
                context.startActivity(Intent.createChooser(send, null))
            }) {
                ButtonIcon(R.drawable.ic_share)
                Text(stringResource(R.string.endpoint_share))
            }
        }
    }
}

@Composable
internal fun DistributorSection(activity: ComponentActivity) {
    val failure = rememberPref { getString(RelayPrefs.FAILURE, null) }
    // The distributor is acknowledged with the endpoint, which updates the prefs.
    val distributor = rememberPref { UnifiedPush.getAckDistributor(activity) }

    SectionCard(
        stringResource(R.string.distributor_title),
        stringResource(R.string.distributor_supporting),
    ) {
        Text(
            distributor ?: stringResource(R.string.distributor_none),
            style = MaterialTheme.typography.bodyLarge,
            fontFamily = if (distributor != null) FontFamily.Monospace else null,
        )
        if (failure != null) {
            Text(
                stringResource(R.string.distributor_failure, failure),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
        }
        Button(onClick = {
            UnifiedPush.tryPickDistributor(activity) { ok ->
                if (ok) UnifiedPush.register(activity)
            }
        }) { Text(stringResource(R.string.distributor_choose)) }
    }
}

@Composable
internal fun WatchSection() {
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

    SectionCard(
        stringResource(R.string.watches_title),
        stringResource(R.string.watches_supporting),
        action = {
            IconButton(onClick = { refresh() }) {
                Icon(painterResource(R.drawable.ic_refresh), stringResource(R.string.watches_refresh))
            }
        },
    ) {
        val current = names
        when {
            current == null -> Text(
                stringResource(R.string.watches_loading),
                style = MaterialTheme.typography.bodyMedium,
            )
            current.isEmpty() -> Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(stringResource(R.string.watches_empty), style = MaterialTheme.typography.bodyLarge)
                Text(
                    stringResource(R.string.watches_empty_hint),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            else -> Column {
                current.forEach { name ->
                    ListItem(
                        headlineContent = { Text(name) },
                        leadingContent = { Icon(painterResource(R.drawable.ic_watch), contentDescription = null) },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                }
            }
        }
    }
}
