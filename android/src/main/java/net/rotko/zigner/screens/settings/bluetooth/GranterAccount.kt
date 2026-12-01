package net.rotko.zigner.screens.settings.bluetooth

import android.content.Context
import kotlinx.coroutines.runBlocking
import net.rotko.zigner.dependencygraph.ServiceLocator
import net.rotko.zigner.domain.backend.OperationResult
import net.rotko.zigner.domain.storage.ChainRegistry

/**
 * The granter is the Terp account of the key set currently selected on this phone.
 * Another key set on the same phone is a different granter. The seed phrase stays in the vault.
 */
internal object GranterAccount {
	private const val PREFS = "remote_signer"
	private const val PINNED = "granter_address"

	fun lookup(context: Context): String {
		return try {
			val selected = runBlocking { ServiceLocator.preferencesRepository.getLastSelectedSeed() }
				?: return ""
			val keys = terpKeys(context, selected)
			if (keys.isEmpty()) return ""
			val pinned = context.applicationContext
				.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
				.getString(PINNED, "")
				.orEmpty()
			if (pinned in keys) pinned else keys.first()
		} catch (_: Exception) {
			""
		}
	}

	fun pin(context: Context, address: String) {
		// The granter is an account ON THE SELECTED CHAIN.
		//
		// It used to be a "terp1" string check, which is how a phone that
		// can sign an Akash grant still refused an akash1 owner.
		if (!ChainRegistry.isAccountFor(ChainSelection.selected(context), address)) return
		context.applicationContext
			.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
			.edit()
			.putString(PINNED, address)
			.apply()
		bindOperator(address)
	}

	/** Tell the Rust card builder which owner this phone's slot is bound to. */
	fun bindOperator(address: String) {
		try {
			io.parity.signer.uniffi.setBoundOperator(address.takeIf { it.startsWith(ChainRegistry.prefixFor(ChainRegistry.DEFAULT_NAME)) })
		} catch (_: Throwable) {
		}
	}

	/**
	 * The key set's account addresses ON THE SELECTED CHAIN.
	 *
	 * Both halves matter: the address must belong to the chain (the
	 * prefix), and the key must BE on that chain (the network the card
	 * came from). A Terp key set has no Akash account in it, and a
	 * different chain's account is not this chain's granter.
	 */
	private fun terpKeys(context: Context, seedName: String): List<String> {
		val chain = ChainSelection.selected(context)
		val title = ChainRegistry.titleFor(chain)
		val result = runBlocking { ServiceLocator.uniffiInteractor.keySetBySeedName(seedName) }
		val details = (result as? OperationResult.Ok)?.result ?: return emptyList()
		return details.keysAndNetwork.mapNotNull { card ->
			val address = card.key.base58
			if (card.network.networkTitle.contains(title, ignoreCase = true) &&
				ChainRegistry.isAccountFor(chain, address)
			) {
				address
			} else {
				null
			}
		}
	}
}
