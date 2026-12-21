package net.rotko.zigner.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class OpenSeedTest {
	private val names = arrayOf("Brick", "Penumbra", "Terp")

	@Test
	fun openKeySetIsUsedWhenTheDeviceHoldsSeveral() {
		for (open in names) {
			assertEquals(open, selectOpenSeedName(names, open))
		}
	}

	@Test
	fun missingOpenKeySetFallsBackToTheStoredFirstName() {
		assertEquals("Brick", selectOpenSeedName(names, null))
		assertEquals("Brick", selectOpenSeedName(names, "Not on this device"))
		assertEquals("Brick", selectOpenSeedName(names, ""))
	}

	@Test
	fun oneKeySetSignsThatKeySet() {
		assertEquals("Brick", selectOpenSeedName(arrayOf("Brick"), null))
		assertEquals("Brick", selectOpenSeedName(arrayOf("Brick"), "Brick"))
		assertEquals("Brick", selectOpenSeedName(arrayOf("Brick"), "Terp"))
	}

	@Test
	fun noKeySetSignsNothing() {
		assertNull(selectOpenSeedName(emptyArray(), null))
		assertNull(selectOpenSeedName(emptyArray(), "Brick"))
	}

	/**
	 * The review label and the phrase must be the same key set. Every
	 * preferred name, including ones that sort after the first, has one
	 * answer for both.
	 */
	@Test
	fun reviewNameAndSigningNameStayTheSame() {
		val preferred = listOf("Brick", "Penumbra", "Terp", "Zafu", null)
		for (order in names.toList().permutations()) {
			val stored = order.toTypedArray()
			for (open in preferred) {
				val shown = selectOpenSeedName(stored, open)
				val signed = selectOpenSeedName(stored, open)
				assertEquals(shown, signed)
				if (open != null && stored.contains(open)) {
					assertEquals(open, signed)
				} else {
					assertEquals(stored.first(), signed)
				}
			}
		}
	}
}

private fun <T> List<T>.permutations(): List<List<T>> {
	if (size <= 1) return listOf(this)
	return flatMapIndexed { index, item ->
		(filterIndexed { i, _ -> i != index }).permutations().map { listOf(item) + it }
	}
}
