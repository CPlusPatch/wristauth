package com.cpluspatch.wristauth

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.wear.compose.foundation.lazy.TransformingLazyColumn
import androidx.wear.compose.foundation.lazy.TransformingLazyColumnScope
import androidx.wear.compose.foundation.lazy.rememberTransformingLazyColumnState
import androidx.wear.compose.material3.Button
import androidx.wear.compose.material3.FilledTonalButton
import androidx.wear.compose.material3.MaterialTheme
import androidx.wear.compose.material3.ScreenScaffold
import androidx.wear.compose.material3.Text

@Composable
fun EnrollScreen(
    state: EnrollState,
    onAccept: () -> Unit,
    onReplace: () -> Unit,
    onRetry: () -> Unit,
    onClose: () -> Unit,
) {
    val listState = rememberTransformingLazyColumnState()

    ScreenScaffold(listState) { padding ->
        TransformingLazyColumn(state = listState, contentPadding = padding) {
            when (state) {
                EnrollState.Invalid -> {
                    body(R.string.enroll_invalid)
                    button(R.string.enroll_close, onClose)
                }
                is EnrollState.Prompt -> {
                    title(R.string.enroll_prompt, state.hostId, state.user)
                    button(R.string.enroll_pair, onAccept)
                    button(R.string.enroll_decline, onClose, primary = false)
                }
                is EnrollState.ConfirmReplace -> {
                    title(R.string.enroll_replace_title, state.hostId, state.user)
                    body(R.string.enroll_replace_body)
                    button(R.string.enroll_replace, onReplace)
                    button(R.string.enroll_cancel, onClose, primary = false)
                }
                EnrollState.Working -> title(R.string.enroll_working)
                is EnrollState.Done -> {
                    title(R.string.enroll_done_title)
                    item {
                        Text(
                            text = state.fingerprint,
                            modifier = Modifier.fillMaxWidth(),
                            fontFamily = FontFamily.Monospace,
                            textAlign = TextAlign.Center,
                            style = MaterialTheme.typography.titleLarge,
                        )
                    }
                    body(R.string.enroll_done_body)
                    button(R.string.enroll_done, onClose)
                }
                is EnrollState.Failed -> {
                    body(state.message)
                    button(R.string.enroll_retry, onRetry)
                    button(R.string.enroll_close, onClose, primary = false)
                }
            }
        }
    }
}

private fun TransformingLazyColumnScope.title(@StringRes text: Int, vararg args: Any) = item {
    Text(
        text = stringResource(text, *args),
        modifier = Modifier.fillMaxWidth(),
        textAlign = TextAlign.Center,
        style = MaterialTheme.typography.titleMedium,
    )
}

private fun TransformingLazyColumnScope.body(@StringRes text: Int) = item {
    Text(
        text = stringResource(text),
        modifier = Modifier.fillMaxWidth(),
        textAlign = TextAlign.Center,
        style = MaterialTheme.typography.bodyMedium,
    )
}

private fun TransformingLazyColumnScope.button(
    @StringRes label: Int,
    onClick: () -> Unit,
    primary: Boolean = true,
) = item {
    if (primary) {
        Button(onClick = onClick, modifier = Modifier.fillMaxWidth()) { Text(stringResource(label)) }
    } else {
        FilledTonalButton(onClick = onClick, modifier = Modifier.fillMaxWidth()) { Text(stringResource(label)) }
    }
}
