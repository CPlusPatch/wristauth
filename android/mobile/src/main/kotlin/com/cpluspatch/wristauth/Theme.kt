package com.cpluspatch.wristauth

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext

// Dynamic color needs API 31, and minSdk is 34.
@Composable
fun WristauthTheme(content: @Composable () -> Unit) {
    val context = LocalContext.current
    val colors =
        if (isSystemInDarkTheme()) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)

    MaterialTheme(colorScheme = colors, content = content)
}
