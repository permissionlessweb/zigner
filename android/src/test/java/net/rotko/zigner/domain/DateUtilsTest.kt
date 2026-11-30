package net.rotko.zigner.domain

import org.junit.Assert.*

import org.junit.Test
import java.util.*

class DateUtilsTest {

	@Test
	fun parseLogTimeProper() {
		val date = DateUtils.parseLogTime("2014-11-10 13:45")
		val expected = Calendar.Builder().setLocale(Locale.US)
			.setDate(2014, 10, 10) //month is 0 based
			.setTimeOfDay(13, 45, 0)
			.build()
		assertEquals(date!!.get(Calendar.HOUR_OF_DAY), 13)
		assertEquals(date.get(Calendar.YEAR), 2014)
		assertEquals(expected, date)
	}

	@Test
	fun parseLogTimeWrong() {
		assertRejected("2014/11/10 11:45")
	}

	@Test
	fun parseLogTimeWrong2() {
		assertRejected("2914-11-10")
	}

	/**
	 * A malformed date must be REJECTED, and how it is rejected depends on the
	 * build: submitErrorState throws only under BuildConfig.DEBUG, so a debug
	 * build rejects by throwing and a release build by returning null.
	 *
	 * The test used to assert the throw, which means it could only ever pass
	 * in a debug build -- and upstream's CI runs testDebugUnitTest, so nobody
	 * noticed that it fails in every release variant, the penumbra signer
	 * among them.
	 *
	 * Assert the contract, not the mechanism.
	 */
	private fun assertRejected(input: String) {
		val rejected = try {
			DateUtils.parseLogTime(input) == null
		} catch (e: RuntimeException) {
			true
		}
		assertTrue("a malformed date must be rejected: $input", rejected)
	}

	@Test
	fun dateMatch() {
		val date = DateUtils.parseLogTime("2014-11-10 13:45")!!
		assertEquals("Nov 10", date.toLogDateString())
	}

	@Test
	fun timeMatch() {
		val date = DateUtils.parseLogTime("2014-11-10 13:45")!!
		assertEquals("13:45", date.toLogTimeString())
	}
}
