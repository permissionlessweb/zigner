package net.rotko.zigner.screens.keydetails

import org.junit.Assert.assertEquals
import org.junit.Test

class ZcashAccountSelectorTest {

	@Test
	fun previousAtZeroStaysAtZero() {
		// The bug: a bare `zcashAccount--` took 0 -> -1, which rendered as
		// "Account -1" and wrapped to 4294967295 in `toUInt()`.
		assertEquals(0, clampedZcashAccount(0, -1))
		assertEquals(0, clampedZcashAccount(0, Int.MIN_VALUE))
	}

	@Test
	fun previousAtOneReachesZero() {
		assertEquals(0, clampedZcashAccount(1, -1))
	}

	@Test
	fun nextIncrements() {
		assertEquals(1, clampedZcashAccount(0, 1))
		assertEquals(2, clampedZcashAccount(1, 1))
	}

	@Test
	fun nextAtMaximumStaysValid() {
		val max = 0x7fffffff
		assertEquals(max, clampedZcashAccount(max, 1))
		assertEquals(max, clampedZcashAccount(max, Int.MAX_VALUE))
		// Every reachable value stays a valid, non-wrapping UInt.
		assertEquals(max.toUInt(), clampedZcashAccount(max, 1).toUInt())
		assertEquals(0u, clampedZcashAccount(0, -1).toUInt())
	}
}
