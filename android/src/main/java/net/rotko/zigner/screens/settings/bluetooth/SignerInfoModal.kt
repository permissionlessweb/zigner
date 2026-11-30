package net.rotko.zigner.screens.settings.bluetooth

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material.Button
import androidx.compose.material.ButtonDefaults
import androidx.compose.material.MaterialTheme
import androidx.compose.material.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import net.rotko.zigner.ui.theme.SignerTypeface
import net.rotko.zigner.ui.theme.textTertiary

/**
 * AN ACTION, EXPLAINED.
 *
 * Every action in the signer is a button that goes somewhere. This is the
 * modal that says what the button is about to do, before it does it:
 *
 *   WHAT  what will happen
 *   WHY   what it is for
 *   WHEN  when it takes effect
 *
 * The rule it enforces: an action's consequence is never only
 * discoverable by performing it. A cold wallet that says "this key was
 * deleted" after the fact is a cold wallet that makes you guess.
 *
 * It is deliberately three lines and no more. A modal that says a lot is
 * a modal nobody reads.
 */
@Composable
internal fun SignerInfoModal(
	show: Boolean,
	title: String,
	what: String,
	why: String,
	whenText: String,
	confirmText: String = "OK",
	onConfirm: () -> Unit,
	onDismiss: () -> Unit,
) {
	if (!show) return
	androidx.compose.material.AlertDialog(
		onDismissRequest = onDismiss,
		title = { Text(title, style = SignerTypeface.BodyL, color = MaterialTheme.colors.primary) },
		text = {
			Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
				InfoLine("WHAT", what)
				InfoLine("WHY", why)
				InfoLine("WHEN", whenText)
			}
		},
		confirmButton = {
			Button(
				colors = ButtonDefaults.buttonColors(
					backgroundColor = MaterialTheme.colors.background,
					contentColor = MaterialTheme.colors.onBackground,
				),
				onClick = onConfirm,
			) { Text(confirmText) }
		},
	)
}

@Composable
private fun InfoLine(label: String, body: String) {
	Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
		Text(
			label,
			style = SignerTypeface.CaptionM,
			color = MaterialTheme.colors.textTertiary,
			modifier = Modifier.width(52.dp).padding(top = 2.dp),
		)
		Text(body, style = SignerTypeface.BodyM, color = MaterialTheme.colors.primary)
	}
}
