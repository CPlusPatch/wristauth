package com.cpluspatch.wristauth

import android.Manifest
import android.app.NotificationManager
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.wear.compose.foundation.lazy.TransformingLazyColumn
import androidx.wear.compose.foundation.lazy.TransformingLazyColumnItemScope
import androidx.wear.compose.foundation.lazy.rememberTransformingLazyColumnState
import androidx.wear.compose.material3.ButtonDefaults
import androidx.wear.compose.material3.FilledTonalButton
import androidx.wear.compose.material3.ListHeader
import androidx.wear.compose.material3.ListHeaderDefaults
import androidx.wear.compose.material3.MaterialTheme
import androidx.wear.compose.material3.ScreenScaffold
import androidx.wear.compose.material3.SurfaceTransformation
import androidx.wear.compose.material3.Text
import androidx.wear.compose.material3.lazy.TransformationSpec
import androidx.wear.compose.material3.lazy.rememberTransformationSpec
import androidx.wear.compose.material3.lazy.transformedHeight

class MainActivity : ComponentActivity() {
    private var notificationsAllowed by mutableStateOf(false)
    private var notificationsBlocked by mutableStateOf(false)
    private var fullScreenAllowed by mutableStateOf(true)
    private var fullScreenSettingsAvailable by mutableStateOf(true)

    private val requestNotifications =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            notificationsAllowed = granted
            // Once the system stops showing the dialog, only app settings can grant the permission.
            notificationsBlocked = !granted && !shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        refreshPermissions()
        if (!notificationsAllowed) requestNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)

        setContent {
            WristauthTheme {
                val listState = rememberTransformingLazyColumnState()
                val spec = rememberTransformationSpec()

                ScreenScaffold(listState) { padding ->
                    TransformingLazyColumn(state = listState, contentPadding = padding) {
                        item {
                            ListHeader(
                                modifier = Modifier
                                    .minimumVerticalContentPadding(
                                        ListHeaderDefaults.minimumTopListContentPadding,
                                        ListHeaderDefaults.minimumBottomListContentPadding,
                                    )
                                    .transformedHeight(this, spec),
                                transformation = SurfaceTransformation(spec),
                            ) { Text("wristauth") }
                        }
                        item {
                            Centered(
                                if (notificationsAllowed) R.string.main_notifications_on else R.string.main_notifications_off,
                                Modifier.fillMaxWidth().transformedContainer(this, spec),
                            )
                        }
                        if (!notificationsAllowed) {
                            item { TonalButton(spec, R.string.main_allow_notifications, ::allowNotifications) }
                        }
                        if (!fullScreenAllowed && fullScreenSettingsAvailable) {
                            item { TonalButton(spec, R.string.main_fullscreen_show, ::openFullScreenSettings) }
                        }
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshPermissions()
    }

    private fun refreshPermissions() {
        notificationsAllowed =
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        fullScreenAllowed = getSystemService(NotificationManager::class.java).canUseFullScreenIntent()
    }

    private fun allowNotifications() {
        if (notificationsBlocked) {
            startActivity(
                Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName),
            )
        } else {
            requestNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun openFullScreenSettings() {
        try {
            startActivity(
                Intent(Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT, Uri.fromParts("package", packageName, null)),
            )
        } catch (e: ActivityNotFoundException) {
            Log.w(TAG, "no full screen intent settings screen", e)
            fullScreenSettingsAvailable = false
        }
    }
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
