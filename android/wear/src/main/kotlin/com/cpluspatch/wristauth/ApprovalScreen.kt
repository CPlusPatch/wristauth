package com.cpluspatch.wristauth

import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.wear.compose.foundation.lazy.TransformingLazyColumn
import androidx.wear.compose.foundation.lazy.TransformingLazyColumnScope
import androidx.wear.compose.foundation.lazy.rememberTransformingLazyColumnState
import androidx.wear.compose.material3.Button
import androidx.wear.compose.material3.ConfirmationDialogDefaults
import androidx.wear.compose.material3.FilledTonalButton
import androidx.wear.compose.material3.MaterialTheme
import androidx.wear.compose.material3.OutlinedButton
import androidx.wear.compose.material3.ScreenScaffold
import androidx.wear.compose.material3.SuccessConfirmationDialog
import androidx.wear.compose.material3.Text
import androidx.wear.compose.material3.confirmationDialogCurvedText
import com.cpluspatch.wristauth.proto.Verdict

private const val CONFIRMATION_MS = 1500L

@Composable
fun ApprovalScreen(
    state: ApprovalState,
    onApprove: () -> Unit,
    onDeny: () -> Unit,
    onUsePassword: () -> Unit,
    onRetry: () -> Unit,
    onClose: () -> Unit,
) {
    val listState = rememberTransformingLazyColumnState()

    ScreenScaffold(listState) { padding ->
        TransformingLazyColumn(state = listState, contentPadding = padding) {
            when (state) {
                ApprovalState.Invalid -> {
                    body(R.string.approval_invalid)
                    button(R.string.approval_close, onClose)
                }
                is ApprovalState.Prompt -> {
                    item {
                        Text(
                            text = stringResource(R.string.approval_seconds_left, state.secondsLeft),
                            modifier = Modifier.fillMaxWidth(),
                            textAlign = TextAlign.Center,
                            color = MaterialTheme.colorScheme.primary,
                            style = MaterialTheme.typography.titleLarge,
                        )
                    }
                    title(R.string.approval_title, state.service, state.hostId)
                    body(R.string.approval_user, state.user)
                    state.tty?.let { monospace(it) }
                    state.cmd?.let { command(it) }
                    button(R.string.approval_approve, onApprove)
                    button(R.string.approval_deny, onDeny, ButtonKind.Tonal)
                    button(R.string.approval_password, onUsePassword, ButtonKind.Outlined)
                }
                ApprovalState.Working -> title(R.string.approval_working)
                is ApprovalState.Sent -> Unit
                ApprovalState.Expired -> {
                    body(R.string.approval_expired)
                    button(R.string.approval_close, onClose)
                }
                is ApprovalState.Failed -> {
                    body(state.message)
                    if (state.canRetry) button(R.string.approval_retry, onRetry)
                    button(R.string.approval_close, onClose, ButtonKind.Tonal)
                }
            }
        }
    }

    if (state is ApprovalState.Sent) {
        val message = stringResource(
            when (state.verdict) {
                Verdict.APPROVE -> R.string.approval_sent_approve
                Verdict.DENY -> R.string.approval_sent_deny
                Verdict.PASSWORD -> R.string.approval_sent_password
            },
        )

        val textStyle = ConfirmationDialogDefaults.curvedTextStyle

        SuccessConfirmationDialog(
            visible = true,
            onDismissRequest = onClose,
            curvedText = { confirmationDialogCurvedText(message, textStyle) },
            durationMillis = CONFIRMATION_MS,
        )
    }
}

private enum class ButtonKind { Primary, Tonal, Outlined }

private fun TransformingLazyColumnScope.title(@StringRes text: Int, vararg args: Any) = item {
    Text(
        text = stringResource(text, *args),
        modifier = Modifier.fillMaxWidth(),
        textAlign = TextAlign.Center,
        style = MaterialTheme.typography.titleMedium,
    )
}

private fun TransformingLazyColumnScope.body(@StringRes text: Int, vararg args: Any) = item {
    Text(
        text = stringResource(text, *args),
        modifier = Modifier.fillMaxWidth(),
        textAlign = TextAlign.Center,
        style = MaterialTheme.typography.bodyMedium,
    )
}

private fun TransformingLazyColumnScope.monospace(text: String) = item {
    Text(
        text = text,
        modifier = Modifier.fillMaxWidth(),
        fontFamily = FontFamily.Monospace,
        textAlign = TextAlign.Center,
        style = MaterialTheme.typography.bodySmall,
    )
}

private fun TransformingLazyColumnScope.command(text: String) = item {
    Text(
        text = text,
        modifier = Modifier
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.small)
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .padding(8.dp),
        fontFamily = FontFamily.Monospace,
        style = MaterialTheme.typography.bodySmall,
    )
}

private fun TransformingLazyColumnScope.button(
    @StringRes label: Int,
    onClick: () -> Unit,
    kind: ButtonKind = ButtonKind.Primary,
) = item {
    val modifier = Modifier.fillMaxWidth()
    val content: @Composable () -> Unit = { Text(stringResource(label)) }

    when (kind) {
        ButtonKind.Primary -> Button(onClick = onClick, modifier = modifier) { content() }
        ButtonKind.Tonal -> FilledTonalButton(onClick = onClick, modifier = modifier) { content() }
        ButtonKind.Outlined -> OutlinedButton(onClick = onClick, modifier = modifier) { content() }
    }
}
