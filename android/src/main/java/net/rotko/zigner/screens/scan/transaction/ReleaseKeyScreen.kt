package net.rotko.zigner.screens.scan.transaction

import androidx.compose.foundation.background
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.MaterialTheme
import androidx.compose.material.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.parity.signer.uniffi.releaseSigningPubkey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import net.rotko.zigner.components.base.PrimaryButtonWide
import net.rotko.zigner.components.qrcode.AnimatedQrKeysInfo
import net.rotko.zigner.components.qrcode.EmptyQrCodeProvider
import net.rotko.zigner.domain.Callback
import net.rotko.zigner.ui.theme.*

// Step zero of the key ceremony: show this device's release public key so it
// can be baked into RELEASE_KEY_BYTES.
//
// Nothing secret leaves here - a public key is public. What matters is that
// the three keys come from three DIFFERENT seeds on three different devices.
// 2-of-3 only buys anything if the keys can fail independently; three keys
// derived from one seed, or three devices sitting in one drawer, is 1-of-1
// wearing a costume. The screen says so, because this is the moment the
// mistake gets made and it is invisible afterwards.
//
// Read-only: no approval, no signature, nothing consumed. Safe to open twice.

@Composable
fun ReleaseKeyScreen(
	seedPhrase: String,
	onDone: Callback,
	modifier: Modifier = Modifier,
) {
	var pubkeyHex by remember { mutableStateOf("") }
	var error by remember { mutableStateOf("") }
	var copied by remember { mutableStateOf(false) }
	val context = LocalContext.current

	// Reset the "Copied" confirmation after a moment.
	LaunchedEffect(copied) {
		if (copied) {
			delay(1500)
			copied = false
		}
	}

	LaunchedEffect(Unit) {
		try {
			pubkeyHex = withContext(Dispatchers.Default) {
				releaseSigningPubkey(seedPhrase)
			}
		} catch (e: Exception) {
			error = e.message ?: "Derivation failed"
		}
	}

	Column(
		modifier = modifier
			.fillMaxSize()
			.verticalScroll(rememberScrollState())
			.padding(horizontal = 24.dp)
			.padding(top = 32.dp, bottom = 24.dp),
	) {
		Text(
			text = "Release key",
			color = MaterialTheme.colors.primary,
			style = SignerTypeface.TitleL,
		)
		Spacer(Modifier.padding(top = 8.dp))
		Text(
			text = "This device's public key for signing module releases. Give it " +
				"to whoever is assembling the 2-of-3 set.",
			color = MaterialTheme.colors.textSecondary,
			style = SignerTypeface.BodyM,
		)

		Spacer(Modifier.padding(top = 24.dp))
		if (error.isNotEmpty()) {
			Text(
				text = error,
				color = MaterialTheme.colors.red500,
				style = SignerTypeface.BodyM,
			)
		} else if (pubkeyHex.isNotEmpty()) {
			Row(
				modifier = Modifier.fillMaxWidth(),
				verticalAlignment = Alignment.CenterVertically,
			) {
				Text(
					text = "Public key",
					color = MaterialTheme.colors.textTertiary,
					style = SignerTypeface.BodyM,
					modifier = Modifier.weight(1f),
				)
				// Copy the canonical lowercase hex (no grouping, no case
				// change), so it round-trips into the release-key assembly.
				Text(
					text = if (copied) "Copied" else "Copy",
					color = MaterialTheme.colors.primary,
					style = SignerTypeface.LabelM,
					modifier = Modifier
						.clip(RectangleShape)
						.clickable(enabled = !copied) {
							val cm = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE)
								as? android.content.ClipboardManager
							if (cm != null) {
								cm.setPrimaryClip(
									android.content.ClipData.newPlainText("release public key", pubkeyHex),
								)
								copied = true
							}
						}
						.padding(horizontal = 12.dp, vertical = 8.dp),
				)
			}
			Spacer(Modifier.padding(top = 8.dp))
			Text(
				text = pubkeyHex.chunked(8).joinToString(" ").uppercase(),
				color = MaterialTheme.colors.primary,
				fontFamily = FontFamily.Monospace,
				fontSize = 13.sp,
				modifier = Modifier
					.fillMaxWidth()
					.clip(RectangleShape)
					.background(MaterialTheme.colors.fill6)
					.padding(16.dp),
			)

			Spacer(Modifier.padding(top = 16.dp))
			// Transport the 32 RAW key bytes as base64 (44 chars), not the
			// 64-char hex string. Half the payload -> a much sparser QR a
			// poor desktop webcam can actually lock. Signatures are untagged,
			// so there is no slot to encode alongside it. The ceremony page
			// base64-decodes this back to the key.
			//
			// Pass the base64 text to the provider; it does the encoding.
			// Pre-encoding to a PNG here would put PNG bytes in the QR.
			val qrData = remember(pubkeyHex) {
				runCatching {
					val raw = pubkeyHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
					android.util.Base64.encodeToString(raw, android.util.Base64.NO_WRAP)
						.toByteArray(Charsets.UTF_8).map { it.toUByte() }
				}.getOrNull()
			}
			Box(
				modifier = Modifier.fillMaxWidth().heightIn(min = 260.dp),
				contentAlignment = Alignment.Center,
			) {
				if (qrData != null) {
					AnimatedQrKeysInfo<List<List<UByte>>>(
						input = listOf(qrData),
						provider = EmptyQrCodeProvider(),
						modifier = Modifier.fillMaxWidth(),
					)
				}
			}

			Spacer(Modifier.padding(top = 8.dp))
			Text(
				text = pubkeyHex,
				color = MaterialTheme.colors.textTertiary,
				fontFamily = FontFamily.Monospace,
				fontSize = 10.sp,
				modifier = Modifier
					.fillMaxWidth()
					.clip(RectangleShape)
					.background(MaterialTheme.colors.fill6)
					.padding(12.dp),
			)

			Spacer(Modifier.padding(top = 20.dp))
			Text(
				text = "One key per seed. The trust set is any three of these, from " +
					"three different seeds - if two come from the same seed or sit in " +
					"the same place, the threshold protects nothing.",
				color = MaterialTheme.colors.textTertiary,
				style = SignerTypeface.CaptionM,
			)
		}

		Spacer(Modifier.padding(top = 32.dp))
		PrimaryButtonWide(label = "Done", onClicked = onDone)
	}
}
