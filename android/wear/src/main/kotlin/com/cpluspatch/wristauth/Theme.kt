package com.cpluspatch.wristauth

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.wear.compose.material3.AppScaffold
import androidx.wear.compose.material3.ColorScheme
import androidx.wear.compose.material3.MaterialTheme
import androidx.wear.compose.material3.dynamicColorScheme

@Composable
fun WristauthTheme(content: @Composable () -> Unit) {
    val context = LocalContext.current
    val colorScheme: ColorScheme = remember(context) { dynamicColorScheme(context) } ?: ColorScheme()

    MaterialTheme(colorScheme = colorScheme) {
        AppScaffold { content() }
    }
}
