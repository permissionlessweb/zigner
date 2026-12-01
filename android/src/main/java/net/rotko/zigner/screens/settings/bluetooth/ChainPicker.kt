package net.rotko.zigner.screens.settings.bluetooth

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.MaterialTheme
import androidx.compose.material.Surface
import androidx.compose.material.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import net.rotko.zigner.domain.storage.ChainRegistry
import net.rotko.zigner.ui.theme.SignerTypeface
import net.rotko.zigner.ui.theme.textSecondary
import net.rotko.zigner.ui.theme.textTertiary
import net.rotko.zigner.ui.theme.fill6

/**
 * THE CHAIN PICKER.
 *
 * The phone signs for ONE chain at a time, and until now that chain was
 * the literal "terp" -- so an operator could not run a validator on any
 * other chain, could not read an Akash owner, and could not tell what the
 * phone was signing for.
 *
 * This is the modal that says which chain, and it is deliberately plain:
 *
 *   - the CURRENT chain is shown at the top, because that is the
 *     question the operator actually has;
 *   - the FAVOURITES come next, because a chain list sorted
 *     alphabetically is a list you have to read every time;
 *   - everything else is below, under a heading that says so.
 *
 * Selecting a chain says what it DOES: it changes the owner the KMS is
 * told about, and the validator keys the phone makes.
 */
@Composable
internal fun ChainPickerSheet(
	onDismiss: () -> Unit,
) {
	val context = LocalContext.current
	var selected by remember { mutableStateOf(ChainSelection.selected(context)) }
	var favourites by remember { mutableStateOf(ChainSelection.favourites(context)) }

	val current = ChainRegistry.option(selected)
	val favouriteNames = favourites.filter { it != current.name }
	val rest = ChainRegistry.options.map { it.name }.filter { it != current.name && it !in favouriteNames }

	Surface(
		color = MaterialTheme.colors.background,
		shape = RoundedCornerShape(18.dp),
		modifier = Modifier.fillMaxWidth(),
	) {
		Column(Modifier.padding(20.dp)) {
			Text(
				"Chain",
				style = SignerTypeface.TitleS,
				color = MaterialTheme.colors.primary,
			)
			Text(
				"The phone signs for one chain at a time. This changes the owner the KMS is told about, and the validator keys it makes.",
				style = SignerTypeface.CaptionM,
				color = MaterialTheme.colors.textSecondary,
				modifier = Modifier.padding(top = 6.dp),
			)

			ChainGroup("CURRENT") {
				ChainRow(
					chain = current,
					selected = true,
					favourite = current.name in favourites,
					onSelect = {
						ChainSelection.select(context, current.name)
						selected = current.name
						onDismiss()
					},
					onFavourite = {
						ChainSelection.toggleFavourite(context, current.name)
						favourites = ChainSelection.favourites(context)
					},
				)
			}

			if (favouriteNames.isNotEmpty()) {
				ChainGroup("FAVOURITES") {
					favouriteNames.forEach { name ->
						ChainRow(
							chain = ChainRegistry.option(name),
							selected = false,
							favourite = true,
							onSelect = {
								ChainSelection.select(context, name)
								selected = name
								onDismiss()
							},
							onFavourite = {
								ChainSelection.toggleFavourite(context, name)
								favourites = ChainSelection.favourites(context)
							},
						)
					}
				}
			}

			ChainGroup("ALL CHAINS") {
				rest.forEach { name ->
					ChainRow(
						chain = ChainRegistry.option(name),
						selected = false,
						favourite = name in favourites,
						onSelect = {
							ChainSelection.select(context, name)
							selected = name
							onDismiss()
						},
						onFavourite = {
							ChainSelection.toggleFavourite(context, name)
							favourites = ChainSelection.favourites(context)
						},
					)
				}
			}

			Spacer(Modifier.height(12.dp))
			Row(
				Modifier.fillMaxWidth(),
				horizontalArrangement = Arrangement.End,
			) {
				Text(
					"Close",
					style = SignerTypeface.LabelM,
					color = MaterialTheme.colors.primary,
					modifier = Modifier.clickable { onDismiss() }.padding(8.dp),
				)
			}
		}
	}
}

@Composable
private fun ChainGroup(title: String, content: @Composable () -> Unit) {
	Column(Modifier.padding(top = 16.dp)) {
		Text(
			title,
			style = SignerTypeface.CaptionM,
			color = MaterialTheme.colors.textTertiary,
			modifier = Modifier.padding(bottom = 6.dp),
		)
		content()
	}
}

@Composable
private fun ChainRow(
	chain: net.rotko.zigner.domain.storage.ChainOption,
	selected: Boolean,
	favourite: Boolean,
	onSelect: () -> Unit,
	onFavourite: () -> Unit,
) {
	Row(
		Modifier
			.fillMaxWidth()
			.padding(vertical = 3.dp)
			.clip(RoundedCornerShape(10.dp))
			.background(MaterialTheme.colors.fill6)
			.then(
				if (selected) {
					Modifier.border(1.dp, MaterialTheme.colors.primary, RoundedCornerShape(10.dp))
				} else {
					Modifier
				}
			)
			.clickable { onSelect() }
			.padding(horizontal = 14.dp, vertical = 11.dp),
		verticalAlignment = Alignment.CenterVertically,
	) {
		Text(
			chain.title,
			style = SignerTypeface.BodyL,
			color = MaterialTheme.colors.primary,
			modifier = Modifier.weight(1f),
		)
		Text(
			if (selected) "selected" else chain.name,
			style = SignerTypeface.CaptionM,
			color = MaterialTheme.colors.textSecondary,
			textAlign = TextAlign.End,
		)
		Spacer(Modifier.width(10.dp))
		Text(
			if (favourite) "★" else "☆",
			style = SignerTypeface.BodyL,
			color = if (favourite) {
				MaterialTheme.colors.primary
			} else {
				MaterialTheme.colors.textTertiary
			},
			modifier = Modifier
				.size(22.dp)
				.clickable { onFavourite() },
		)
	}
}

/**
 * The button that opens the chain picker.
 *
 * It shows the chain the phone is signing for, because "which chain is
 * this?" is the question an operator has while looking at the signer, and
 * a button that says "Chain" does not answer it.
 */
@Composable
internal fun ChainPickerButton(onClick: () -> Unit) {
	val context = LocalContext.current
	val chain = ChainRegistry.option(ChainSelection.selected(context))
	Row(
		Modifier
			.fillMaxWidth()
			.clip(RoundedCornerShape(10.dp))
			.background(MaterialTheme.colors.fill6)
			.clickable { onClick() }
			.padding(horizontal = 14.dp, vertical = 10.dp),
		verticalAlignment = Alignment.CenterVertically,
	) {
		Text(
			"Chain",
			style = SignerTypeface.CaptionM,
			color = MaterialTheme.colors.textTertiary,
		)
		Spacer(Modifier.width(10.dp))
		Text(
			chain.title,
			style = SignerTypeface.BodyL,
			color = MaterialTheme.colors.primary,
			modifier = Modifier.weight(1f),
		)
		Text(
			"change",
			style = SignerTypeface.CaptionM,
			color = MaterialTheme.colors.textSecondary,
		)
	}
}
