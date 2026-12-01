package net.rotko.zigner.screens.settings.bluetooth

import android.content.Context
import net.rotko.zigner.domain.storage.ChainRegistry

/**
 * WHICH CHAIN THIS PHONE IS SIGNING FOR.
 *
 * The chain is a setting, and it is read from the BLE callbacks, so it
 * has to be readable SYNCHRONOUSLY. SharedPreferences, like the granter
 * pin beside it.
 *
 * Two things are stored:
 *
 *   the SELECTED chain  -- what the phone signs for. The gates use it, so
 *                          "is this address for this chain?" has one
 *                          answer instead of a hard-coded "terp1".
 *   the FAVOURITES     -- the chains an operator reaches for. They are
 *                          offered first in the chain modal, because a
 *                          chain list sorted alphabetically is a list you
 *                          have to READ every time.
 */
internal object ChainSelection {
	private const val PREFS = "remote_signer"
	private const val KEY_SELECTED = "selected_chain"
	private const val KEY_FAVOURITES = "favourite_chains"

	/** The chain this phone is signing for. */
	fun selected(context: Context): String = try {
		context.applicationContext
			.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
			.getString(KEY_SELECTED, "")
			.orEmpty()
			.ifBlank { ChainRegistry.DEFAULT_NAME }
	} catch (_: Exception) {
		ChainRegistry.DEFAULT_NAME
	}

	/** Select a chain. */
	fun select(context: Context, name: String) {
		val chain = ChainRegistry.option(name)
		context.applicationContext
			.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
			.edit()
			.putString(KEY_SELECTED, chain.name)
			.apply()
	}

	/** The operator's favourite chains, by name. */
	fun favourites(context: Context): Set<String> = try {
		context.applicationContext
			.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
			.getStringSet(KEY_FAVOURITES, emptySet())
			.orEmpty()
	} catch (_: Exception) {
		emptySet()
	}

	/** Mark a chain as a favourite, or not. */
	fun toggleFavourite(context: Context, name: String) {
		val chain = ChainRegistry.option(name)
		val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
		val now = prefs.getStringSet(KEY_FAVOURITES, emptySet()).orEmpty().toMutableSet()
		if (!now.add(chain.name)) {
			now.remove(chain.name)
		}
		prefs.edit().putStringSet(KEY_FAVOURITES, now).apply()
	}

	/** Whether a chain is a favourite. */
	fun isFavourite(context: Context, name: String): Boolean =
		ChainRegistry.option(name).name in favourites(context)

	/**
	 * Select the chain a request names, if the signer knows it.
	 *
	 * THE AUTO-DETECT PATH. A sign request carries its own chain id, and
	 * a chain id names the chain exactly. So a phone that is handed an
	 * Akash request does not need to have been told it is an Akash
	 * phone: the request says so.
	 *
	 * It only ever moves FORWARD to a chain the signer knows. An unknown
	 * chain id leaves the selection alone, because guessing would be
	 * worse than asking.
	 */
	fun detect(context: Context, chainId: String?): Boolean {
		val named = ChainRegistry.nameForChainId(chainId) ?: return false
		if (named == selected(context)) {
			return false
		}
		select(context, named)
		return true
	}

	/**
	 * Select the chain an address names, if the signer knows it.
	 *
	 * The other auto-detect path: an owner account or a granter address
	 * carries its own prefix.
	 */
	fun detectFromAddress(context: Context, address: String?): Boolean {
		val named = ChainRegistry.nameForAddress(address) ?: return false
		if (named == selected(context)) {
			return false
		}
		select(context, named)
		return true
	}
}
