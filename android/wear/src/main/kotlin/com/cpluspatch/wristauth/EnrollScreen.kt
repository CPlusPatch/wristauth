package com.cpluspatch.wristauth

import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.wear.compose.foundation.lazy.TransformingLazyColumn
import androidx.wear.compose.foundation.lazy.TransformingLazyColumnScope
import androidx.wear.compose.foundation.lazy.rememberTransformingLazyColumnState
import androidx.wear.compose.material3.Button
import androidx.wear.compose.material3.ButtonDefaults
import androidx.wear.compose.material3.CardDefaults
import androidx.wear.compose.material3.CircularProgressIndicator
import androidx.wear.compose.material3.EdgeButton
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

@Composable
fun EnrollScreen(
    state: EnrollState,
    onAccept: () -> Unit,
    onReplace: () -> Unit,
    onRetry: () -> Unit,
    onClose: () -> Unit,
) {
    val listState = rememberTransformingLazyColumnState()
    val spec = rememberTransformationSpec()

    val edgeButton: @Composable BoxScope.() -> Unit = when (state) {
        EnrollState.Invalid -> edgeButton(R.string.enroll_close, onClose)
        is EnrollState.Done -> edgeButton(R.string.enroll_done, onClose)
        else -> noEdgeButton
    }

    ScreenScaffold(listState, edgeButton = edgeButton) { padding ->
        if (state == EnrollState.Working) {
            Working(R.string.enroll_working)
            return@ScreenScaffold
        }

        TransformingLazyColumn(state = listState, contentPadding = padding) {
            when (state) {
                EnrollState.Invalid -> body(spec, R.string.enroll_invalid)
                is EnrollState.Prompt -> {
                    title(spec, R.string.enroll_prompt, state.hostId, state.user)
                    button(spec, R.string.enroll_pair, onAccept)
                    button(spec, R.string.enroll_decline, onClose, primary = false)
                }
                is EnrollState.ConfirmReplace -> {
                    title(spec, R.string.enroll_replace_title, state.hostId, state.user)
                    body(spec, R.string.enroll_replace_body)
                    button(spec, R.string.enroll_replace, onReplace)
                    button(spec, R.string.enroll_cancel, onClose, primary = false)
                }
                EnrollState.Working -> Unit
                is EnrollState.Done -> {
                    title(spec, R.string.enroll_done_title)
                    item {
                        // Not a Card: its minimum height leaves the one-line code off-center.
                        Text(
                            text = state.fingerprint,
                            modifier = Modifier
                                .fillMaxWidth()
                                .minimumVerticalContentPadding(CardDefaults.minimumVerticalListContentPadding)
                                .transformedContainer(this, spec)
                                .background(MaterialTheme.colorScheme.surfaceContainer, MaterialTheme.shapes.large)
                                .padding(vertical = 12.dp),
                            fontFamily = FontFamily.Monospace,
                            textAlign = TextAlign.Center,
                            style = MaterialTheme.typography.titleLarge,
                        )
                    }
                    body(spec, R.string.enroll_done_body)
                }
                is EnrollState.Failed -> {
                    body(spec, state.message)
                    button(spec, R.string.enroll_retry, onRetry)
                    button(spec, R.string.enroll_close, onClose, primary = false)
                }
            }
        }
    }
}

private val noEdgeButton: @Composable BoxScope.() -> Unit = {}

private fun edgeButton(@StringRes label: Int, onClick: () -> Unit): @Composable BoxScope.() -> Unit = {
    EdgeButton(onClick = onClick) { Text(stringResource(label)) }
}

private fun TransformingLazyColumnScope.title(
    spec: TransformationSpec,
    @StringRes text: Int,
    vararg args: Any,
) = item {
    ListHeader(
        modifier = Modifier
            .minimumVerticalContentPadding(
                ListHeaderDefaults.minimumTopListContentPadding,
                ListHeaderDefaults.minimumBottomListContentPadding,
            )
            .transformedHeight(this, spec),
        transformation = SurfaceTransformation(spec),
    ) {
        Text(text = stringResource(text, *args), textAlign = TextAlign.Center)
    }
}

private fun TransformingLazyColumnScope.body(spec: TransformationSpec, @StringRes text: Int) = item {
    Text(
        text = stringResource(text),
        modifier = Modifier.fillMaxWidth().transformedContainer(this, spec),
        textAlign = TextAlign.Center,
        style = MaterialTheme.typography.bodyMedium,
    )
}

@Composable
private fun Working(@StringRes label: Int) {
    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Column(
            verticalArrangement = Arrangement.spacedBy(8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            CircularProgressIndicator(modifier = Modifier.size(40.dp))
            Text(text = stringResource(label), style = MaterialTheme.typography.titleMedium)
        }
    }
}

private fun TransformingLazyColumnScope.button(
    spec: TransformationSpec,
    @StringRes label: Int,
    onClick: () -> Unit,
    primary: Boolean = true,
) = item {
    val modifier = Modifier
        .fillMaxWidth()
        .minimumVerticalContentPadding(ButtonDefaults.minimumVerticalListContentPadding)
        .transformedHeight(this, spec)
    val transformation = SurfaceTransformation(spec)

    if (primary) {
        Button(onClick = onClick, modifier = modifier, transformation = transformation) { Text(stringResource(label)) }
    } else {
        FilledTonalButton(onClick = onClick, modifier = modifier, transformation = transformation) {
            Text(stringResource(label))
        }
    }
}
