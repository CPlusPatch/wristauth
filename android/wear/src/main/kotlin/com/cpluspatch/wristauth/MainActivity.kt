package com.cpluspatch.wristauth

import android.Manifest
import android.app.NotificationManager
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.provider.Settings as SystemSettings
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.lifecycleScope
import java.io.IOException
import java.security.GeneralSecurityException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private var notificationsAllowed by mutableStateOf(false)
    private var notificationsBlocked by mutableStateOf(false)
    private var fullScreenAllowed by mutableStateOf(true)
    private var fullScreenSettingsAvailable by mutableStateOf(true)

    private val settings by lazy { Settings(this) }
    private var hosts by mutableStateOf(emptyList<PairedHost>())
    private var inlineApprove by mutableStateOf(false)

    private val requestNotifications =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            notificationsAllowed = granted
            // Once the system stops showing the dialog, only app settings can grant the permission.
            notificationsBlocked = !granted && !shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        inlineApprove = settings.inlineApprove
        refreshPermissions()
        if (!notificationsAllowed) requestNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)

        setContent {
            WristauthTheme {
                MainScreen(
                    notificationsAllowed = notificationsAllowed,
                    showFullScreenButton = !fullScreenAllowed && fullScreenSettingsAvailable,
                    hosts = hosts,
                    inlineApprove = inlineApprove,
                    onAllowNotifications = ::allowNotifications,
                    onOpenFullScreenSettings = ::openFullScreenSettings,
                    onUnpair = ::unpair,
                    onInlineApproveChange = { enabled ->
                        settings.inlineApprove = enabled
                        inlineApprove = enabled
                    },
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshPermissions()
        refreshHosts()
    }

    private fun refreshHosts() {
        lifecycleScope.launch {
            hosts = withContext(Dispatchers.IO) { Pairings(applicationContext).list() }
        }
    }

    private fun unpair(host: PairedHost) {
        lifecycleScope.launch {
            withContext(Dispatchers.IO) {
                try {
                    Keys.delete(host.alias)
                    Pairings(applicationContext).remove(host.alias)
                } catch (e: GeneralSecurityException) {
                    Log.w(TAG, "unpair failed: ${e.javaClass.simpleName}")
                } catch (e: IOException) {
                    Log.w(TAG, "unpair failed: ${e.javaClass.simpleName}")
                }
            }
            refreshHosts()
        }
    }

    private fun refreshPermissions() {
        notificationsAllowed =
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        fullScreenAllowed = getSystemService(NotificationManager::class.java).canUseFullScreenIntent()
    }

    private fun allowNotifications() {
        if (notificationsBlocked) {
            startActivity(
                Intent(SystemSettings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(SystemSettings.EXTRA_APP_PACKAGE, packageName),
            )
        } else {
            requestNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun openFullScreenSettings() {
        try {
            startActivity(
                Intent(SystemSettings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT, Uri.fromParts("package", packageName, null)),
            )
        } catch (e: ActivityNotFoundException) {
            Log.w(TAG, "no full screen intent settings screen", e)
            fullScreenSettingsAvailable = false
        }
    }
}
