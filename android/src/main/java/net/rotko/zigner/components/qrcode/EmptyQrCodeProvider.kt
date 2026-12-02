package net.rotko.zigner.components.qrcode

import net.rotko.zigner.domain.backend.UniffiInteractor
import net.rotko.zigner.domain.backend.UniffiResult
import net.rotko.zigner.dependencygraph.ServiceLocator
import timber.log.Timber


/**
 * Get ready key into into qr image
 *
 * A rendering failure is not a signing failure: return null so the screen can
 * show its text fallback. `mapError()` routes through `submitErrorState`, which
 * throws on debug builds and would take the whole app down on a display error.
 */
class EmptyQrCodeProvider : AnimatedQrKeysProvider<List<List<UByte>>> {
	private val uniffiInteractor: UniffiInteractor =
		ServiceLocator.uniffiInteractor

	override suspend fun getQrCodesList(input: List<List<UByte>>): AnimatedQrImages? {
		return when (val result = uniffiInteractor.encodeToQrImages(input)) {
			is UniffiResult.Success -> AnimatedQrImages(result.result)
			is UniffiResult.Error -> {
				Timber.e("cannot encode QR: ${result.error}")
				null
			}
		}
	}
}
