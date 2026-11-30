package net.rotko.zigner.screens.settings.bluetooth

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material.MaterialTheme
import androidx.compose.material.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import net.rotko.zigner.ui.theme.SignerTypeface
import net.rotko.zigner.ui.theme.textSecondary
import net.rotko.zigner.ui.theme.textTertiary

/**
 * THE SIGNER'S DETAILS.
 *
 * Everything about this phone's Bluetooth pairing, in one place.
 *
 * The reason it exists: pairing is the part that goes wrong quietly. The
 * KMS says "connected", the phone says "linked", and neither of them says
 * WHICH KMS, or which identity, or whether the radio is even on. When it
 * does not work, the operator needs the facts, and the facts were spread
 * across three screens.
 *
 * So this screen is the answer to "what does the console actually think
 * my phone is", and it says:
 *
 *   - the phone's own identity, as tiles, which is what the console
 *     shows and what the operator compares against;
 *   - the pairing code, which is what identifies the phone in the
 *     console's list;
 *   - the KMS this phone is paired with, as tiles, which is the other
 *     half of the comparison;
 *   - the slots this phone signs;
 *   - the plain state of the radio and the signer.
 */
@Composable
internal fun SignerDetailsCard() {
	val context = LocalContext.current

	val phoneId = runCatching {
		KeyExport.fingerprint(X25519.base(ValidatorKeys.noiseSeed(context)))
	}.getOrDefault("")
	val paired = MoveFlow.pairedKms(context)
	val pairedFp = paired?.let { KeyExport.fingerprint(it) }.orEmpty()
	val code = SignerRuntime.pairingCode(context)
	val signing = SignerRuntime.keys.filter { SignerRuntime.isKeyStarted(context, it.id) }

	Column(Modifier.fillMaxWidth()) {
		Text("DETAILS", style = SignerTypeface.CaptionM, color = MaterialTheme.colors.textSecondary)
		Spacer(Modifier.height(4.dp))

		DetailLine("Phone identity", phoneId.ifBlank { "—" }, last = false)
		if (phoneId.isNotBlank() && phoneId.contains(' ')) {
			// The tiles, because the console shows tiles and a hex string
			// is not something an operator can hold in their head.
			Row(Modifier.padding(horizontal = 16.dp, vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
				Text(
					"Phone identity tiles",
					style = SignerTypeface.CaptionM,
					color = MaterialTheme.colors.textTertiary,
					modifier = Modifier.width(140.dp),
				)
				Tiles(
					runCatching { X25519.base(ValidatorKeys.noiseSeed(context)) }.getOrDefault(ByteArray(0)),
					size = 22,
				)
			}
		}
		DetailLine("Pairing code", code.ifBlank { "—" }, last = false)
		DetailLine(
			"KMS",
			when {
				SignerRuntime.pendingKms.isNotBlank() -> "waiting for you to confirm ${SignerRuntime.pendingKms}"
				pairedFp.isNotBlank() -> pairedFp
				else -> "not paired"
			},
			last = false,
		)
		DetailLine(
			"Signer",
			when {
				SignerRuntime.running -> "on"
				else -> "off"
			},
			last = false,
		)
		DetailLine(
			"Signs",
			if (signing.isEmpty()) "no keys started" else signing.joinToString(", ") { it.slot.ifBlank { it.name } },
			last = true,
		)
	}
}

/**
 * One line of the details: a label on the left, a value on the right.
 *
 * The value is monospaced when it is an identifier, because an identifier
 * is meant to be compared, and a proportional font makes two identifiers
 * that differ by one character look the same.
 */
@Composable
private fun DetailLine(label: String, value: String, last: Boolean = false) {
	Row(
		Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 3.dp),
		verticalAlignment = Alignment.CenterVertically,
	) {
		Text(
			label,
			style = SignerTypeface.CaptionM,
			color = MaterialTheme.colors.textTertiary,
			modifier = Modifier.width(140.dp),
		)
		Text(
			value,
			style = SignerTypeface.BodyM,
			color = MaterialTheme.colors.primary,
			modifier = Modifier.weight(1f),
		)
	}
}
