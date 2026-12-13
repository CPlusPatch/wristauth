package com.cpluspatch.wristauth

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.wear.compose.foundation.lazy.TransformingLazyColumn
import androidx.wear.compose.foundation.lazy.items
import androidx.wear.compose.foundation.lazy.TransformingLazyColumnItemScope
import androidx.wear.compose.foundation.lazy.rememberTransformingLazyColumnState
import androidx.wear.compose.material3.AlertDialog
import androidx.wear.compose.material3.AlertDialogDefaults
import androidx.wear.compose.material3.ButtonDefaults
import androidx.wear.compose.material3.FilledTonalButton
import androidx.wear.compose.material3.ListHeader
import androidx.wear.compose.material3.ListHeaderDefaults
import androidx.wear.compose.material3.MaterialTheme
import androidx.wear.compose.material3.ScreenScaffold
import androidx.wear.compose.material3.SurfaceTransformation
import androidx.wear.compose.material3.SwitchButton
import androidx.wear.compose.material3.Text
import androidx.wear.compose.material3.lazy.TransformationSpec
import androidx.wear.compose.material3.lazy.rememberTransformationSpec
import androidx.wear.compose.material3.lazy.transformedHeight

@Composable
fun MainScreen(
    notificationsAllowed: Boolean,
    showFullScreenButton: Boolean,
    hosts: List<PairedHost>,
    inlineApprove: Boolean,
    onAllowNotifications: () -> Unit,
    onOpenFullScreenSettings: () -> Unit,
    onUnpair: (PairedHost) -> Unit,
    onInlineApproveChange: (Boolean) -> Unit,
) {
    val listState = rememberTransformingLazyColumnState()
    val spec = rememberTransformationSpec()
    var unpairing by remember { mutableStateOf<PairedHost?>(null) }

    ScreenScaffold(listState) { padding ->
        TransformingLazyColumn(state = listState, contentPadding = padding) {
            item { Header(spec, "wristauth") }
            item {
                Centered(
                    if (notificationsAllowed) R.string.main_notifications_on else R.string.main_notifications_off,
                    Modifier.fillMaxWidth().transformedContainer(this, spec),
                )
            }
            if (!notificationsAllowed) {
                item { TonalButton(spec, R.string.main_allow_notifications, onAllowNotifications) }
            }
            if (showFullScreenButton) {
                item { TonalButton(spec, R.string.main_fullscreen_show, onOpenFullScreenSettings) }
            }

            item { Header(spec, stringResource(R.string.main_hosts_header)) }
            if (hosts.isEmpty()) {
                item {
                    Centered(R.string.main_hosts_empty, Modifier.fillMaxWidth().transformedContainer(this, spec))
                }
            }
            items(hosts, key = { it.alias }) { host ->
                FilledTonalButton(
                    onClick = { unpairing = host },
                    modifier = Modifier
                        .fillMaxWidth()
                        .minimumVerticalContentPadding(ButtonDefaults.minimumVerticalListContentPadding)
                        .transformedHeight(this, spec),
                    transformation = SurfaceTransformation(spec),
                    secondaryLabel = { Text(host.user) },
                ) {
                    Text(host.hostId)
                }
            }

            item { Header(spec, stringResource(R.string.main_settings_header)) }
            item {
                SwitchButton(
                    checked = inlineApprove,
                    onCheckedChange = onInlineApproveChange,
                    modifier = Modifier
                        .fillMaxWidth()
                        .minimumVerticalContentPadding(ButtonDefaults.minimumVerticalListContentPadding)
                        .transformedHeight(this, spec),
                    transformation = SurfaceTransformation(spec),
                    secondaryLabel = { Text(stringResource(R.string.main_inline_approve_hint)) },
                ) {
                    Text(stringResource(R.string.main_inline_approve))
                }
            }
        }
    }

    val host = unpairing
    if (host != null) {
        AlertDialog(
            visible = true,
            onDismissRequest = { unpairing = null },
            confirmButton = {
                AlertDialogDefaults.ConfirmButton(onClick = {
                    unpairing = null
                    onUnpair(host)
                })
            },
            dismissButton = { AlertDialogDefaults.DismissButton(onClick = { unpairing = null }) },
            title = { Text(stringResource(R.string.main_unpair_title, host.hostId, host.user)) },
            text = { Text(stringResource(R.string.main_unpair_text, host.user)) },
        )
    }
}

@Composable
private fun TransformingLazyColumnItemScope.Header(spec: TransformationSpec, text: String) {
    ListHeader(
        modifier = Modifier
            .minimumVerticalContentPadding(
                ListHeaderDefaults.minimumTopListContentPadding,
                ListHeaderDefaults.minimumBottomListContentPadding,
            )
            .transformedHeight(this, spec),
        transformation = SurfaceTransformation(spec),
    ) { Text(text) }
}

@Composable
private fun Centered(@StringRes text: Int, modifier: Modifier) {
    Text(
        text = stringResource(text),
        modifier = modifier,
        textAlign = TextAlign.Center,
        style = MaterialTheme.typography.bodyMedium,
    )
}

@Composable
private fun TransformingLazyColumnItemScope.TonalButton(
    spec: TransformationSpec,
    @StringRes label: Int,
    onClick: () -> Unit,
) {
    FilledTonalButton(
        onClick = onClick,
        modifier = Modifier
            .fillMaxWidth()
            .minimumVerticalContentPadding(ButtonDefaults.minimumVerticalListContentPadding)
            .transformedHeight(this, spec),
        transformation = SurfaceTransformation(spec),
    ) {
        Text(stringResource(label))
    }
}
