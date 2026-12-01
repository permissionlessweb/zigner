package net.rotko.zigner.domain.storage

/**
 * THE CHAINS THIS PHONE CAN SIGN FOR.
 *
 * The signing CORE is already generic Cosmos: it derives the bech32 prefix
 * from the signer's own address, takes arbitrary fee denoms (including
 * `uakt`), and renders an authz grant or a feegrant as an explicit card.
 *
 * The surface AROUND it was not. The gates were string checks for "terp1",
 * so a phone that could parse and sign an Akash grant would still refuse
 * an `akash1` owner, and an operator could not even pick Akash.
 *
 * So the chain is a first-class thing here: a name, a title, and a logo.
 * The bech32 prefix and the coin type are NOT here -- they are asked of
 * the Rust chain table, so the phone and the KMS cannot disagree about
 * what a chain's addresses look like.
 */
data class ChainOption(
	/** The chain's name, as the Rust chain table knows it: "terp", "akash". */
	val name: String,
	/** What the operator sees. */
	val title: String,
	/** The logo asset name. */
	val logo: String,
)

object ChainRegistry {

	/**
	 * The chains offered.
	 *
	 * The list is deliberately short and curated: every entry here is a
	 * chain whose addresses, fee denom and coin type the signer knows, and
	 * a chain the operator might plausibly run a validator on.
	 *
	 * The Cosmos entries share the Cosmos coin type (118); the prefix is
	 * what differs, and it comes from the Rust table.
	 */
	val options: List<ChainOption> = listOf(
		ChainOption("terp", "Terp", "terp"),
		ChainOption("akash", "Akash", "akash"),
		ChainOption("osmosis", "Osmosis", "osmosis"),
		ChainOption("noble", "Noble", "noble"),
		ChainOption("celestia", "Celestia", "celestia"),
		ChainOption("cosmos", "Cosmos Hub", "cosmos"),
	)

	/** The chain a phone starts on: Terp, which is what this build is for. */
	const val DEFAULT_NAME = "terp"

	/** The option for a chain name, falling back to the default. */
	fun option(name: String?): ChainOption {
		val want = name?.trim()?.lowercase() ?: return defaultOption()
		return options.firstOrNull { it.name == want } ?: defaultOption()
	}

	/** The default option. */
	fun defaultOption(): ChainOption =
		options.firstOrNull { it.name == DEFAULT_NAME } ?: options.first()

	/** The title for a chain name. */
	fun titleFor(name: String?): String = option(name).title

	/**
	 * The bech32 account prefix for a chain, or "" when the signer does
	 * not know the chain.
	 *
	 * Asked of the Rust chain table, so there is exactly one table.
	 */
	fun prefixFor(name: String): String = try {
		io.parity.signer.uniffi.cosmosAccountPrefix(name)
	} catch (_: Throwable) {
		""
	}

	/**
	 * Whether an address is an account address ON THIS CHAIN.
	 *
	 * An unknown chain is false rather than a guess: a phone that does not
	 * know the chain must not wave a stranger's address through.
	 */
	fun isAccountFor(name: String, address: String): Boolean = try {
		io.parity.signer.uniffi.cosmosAccountIsForChain(name, address)
	} catch (_: Throwable) {
		false
	}

	/**
	 * The chain a chain id names: "akash-1" -> "akash".
	 *
	 * This is the AUTO-DETECT path. A sign request carries its own
	 * `chain_id`, and a chain id names the chain exactly, so the phone
	 * does not have to be told -- it can read it off the request.
	 */
	fun nameForChainId(chainId: String?): String? {
		val id = chainId?.trim()?.lowercase() ?: return null
		return options.firstOrNull { id == it.name || id.startsWith("${it.name}-") }?.name
	}

	/** The chain a bech32 address names, by its prefix: "akash1…" -> "akash". */
	fun nameForAddress(address: String?): String? {
		val addr = address?.trim()?.lowercase() ?: return null
		// The prefix is the Rust table's, not the chain's name. Osmosis
		// is "osmosis" and its addresses are "osmo1…".
		return options.firstOrNull { opt ->
			val prefix = prefixFor(opt.name)
			prefix.isNotEmpty() && addr.startsWith(prefix) && addr.getOrNull(prefix.length) == '1'
		}?.name
	}
}
