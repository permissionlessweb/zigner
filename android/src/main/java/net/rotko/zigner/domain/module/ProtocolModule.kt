package net.rotko.zigner.domain.module

import android.content.Context
import io.parity.signer.uniffi.ModulePcztSummary
import io.parity.signer.uniffi.bakedModuleVersion
import io.parity.signer.uniffi.moduleSignRequestWithCounter
import io.parity.signer.uniffi.moduleSummarizeRequest
import java.io.File

/**
 * Protocol module access (docs/update-architecture.md).
 *
 * The active module comes from [ModuleSlotStore] (A/B slots, signed
 * packages, anti-rollback, self-test). When no slot is active - or the
 * active slot fails verification - the baked-in Module #0 asset is the
 * fallback, so signing always works.
 */
object ProtocolModule {
	private const val MODULE0_ASSET = "modules/module0.wasm"

	@Volatile
	private var cached: ModuleSlotStore.LoadedModule? = null

	private fun loaded(context: Context): ModuleSlotStore.LoadedModule =
		cached ?: (ModuleSlotStore.loadActiveVerified(context)
			?: ModuleSlotStore.LoadedModule(
				context.assets.open(MODULE0_ASSET).use { it.readBytes() },
				bakedModuleVersion(),
			))
			.also { cached = it }

	fun loadActive(context: Context): ByteArray = loaded(context).wasm

	/**
	 * Version of the module [loadActive] returns: the verified slot's manifest
	 * version, or BAKED_MODULE_VERSION for the asset. Reported to wallets in
	 * every sign response (see module_response_to_ur).
	 */
	fun activeVersion(context: Context): UInt = loaded(context).version

	/** Drop the cache after slot activation/revert. */
	fun invalidate() {
		cached = null
	}

	/** Confirmation data for a scanned PCZT payload (tx_type 0x03/0x04). */
	fun summarize(context: Context, payload: ByteArray): List<ModulePcztSummary> =
		moduleSummarizeRequest(loadActive(context).toUByteList(), payload.toUByteList())

	/**
	 * Sign after user confirmation: the response envelope for QR display, and
	 * whether mainnet keys signed it. The request names no network; it is the
	 * network whose keys own the spends.
	 */
	fun sign(
		context: Context,
		payload: ByteArray,
		seedPhrase: String,
		account: UInt,
	): Pair<ByteArray, Boolean> {
		// Do not pre-create the leaf counter directory: bonsai_pq treats an
		// absent per-key directory as count 0 and an empty one as a lost counter.
		val counterDir = File(context.filesDir, "bonsai-counter").absolutePath
		return moduleSignRequestWithCounter(
			loadActive(context).toUByteList(),
			payload.toUByteList(),
			seedPhrase,
			account,
			counterDir,
		).let { it.response.toByteArray() to it.mainnet }
	}

	/**
	 * Zcash PCZT tx_types on the [0x53][crypto][tx_type] prelude:
	 * 0x03 single / 0x04 batch (full signed PCZT back), 0x05/0x06 the
	 * compact signatures-only variants (Ironwood QR shrink).
	 */
	fun isPcztPayload(payload: ByteArray): Boolean =
		payload.size > 3 &&
			payload[0] == 0x53.toByte() &&
			payload[1] == 0x04.toByte() &&
			(payload[2] == 0x03.toByte() ||
				payload[2] == 0x04.toByte() ||
				payload[2] == 0x05.toByte() ||
				payload[2] == 0x06.toByte())
}

internal fun ByteArray.toUByteList(): List<UByte> = map { it.toUByte() }
internal fun List<UByte>.toByteArray(): ByteArray =
	ByteArray(size) { i -> this[i].toByte() }
