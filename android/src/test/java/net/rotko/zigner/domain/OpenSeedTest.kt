package net.rotko.zigner.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import kotlinx.coroutines.test.runTest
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
	 * Review-to-sign binding. The review screen shows the open key set once;
	 * Approve & sign loads exactly the name that was shown. If the open key set
	 * changes while the review is on screen, signing still uses the reviewed
	 * name, and a blank review name signs nothing.
	 */
	@Test
	fun signingUsesTheReviewedKeySetEvenIfTheOpenKeySetChanges() = runTest {
		val reviewed = selectOpenSeedName(names, "Terp")
		assertEquals("Terp", reviewed)

		// The user opens another key set after the review was drawn.
		val openNow = selectOpenSeedName(names, "Brick")
		assertEquals("Brick", openNow)

		val requested = mutableListOf<String>()
		val loaded = loadReviewedSeed(reviewed ?: "") { name ->
			requested += name
			"phrase of $name"
		}
		assertEquals(listOf("Terp"), requested)
		assertEquals("phrase of Terp", loaded)
	}

	@Test
	fun blankReviewNameLoadsNothing() = runTest {
		val requested = mutableListOf<String>()
		val loaded = loadReviewedSeed("") { name ->
			requested += name
			"phrase of $name"
		}
		assertEquals(emptyList<String>(), requested)
		assertEquals("", loaded)
		assertEquals("", loadReviewedSeed("   ") { "phrase" })
	}

	@Test
	fun failedLookupDoesNotFallBackToAnotherKeySet() = runTest {
		val requested = mutableListOf<String>()
		val loaded = loadReviewedSeed("Penumbra") { name ->
			requested += name
			"" // missing, removed, or auth refused
		}
		assertEquals(listOf("Penumbra"), requested)
		assertEquals("", loaded)
	}

}
