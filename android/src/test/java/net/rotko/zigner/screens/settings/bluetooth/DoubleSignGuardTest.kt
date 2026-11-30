package net.rotko.zigner.screens.settings.bluetooth

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The double-sign guard.
 *
 * This is the test for the dark pattern the whole design is built to avoid:
 * **two signers, one consensus key.** Two nodes running the same validator
 * (a primary and its standby), both connected to the same phone, both asking
 * it to sign. If the phone signs both, the chain sees two different
 * signatures from the same validator address at the same height, round and
 * step, and that is a 10% slash and a permanent tombstone.
 *
 * The phone is the guard, not the KMS. It is the thing that holds the key, it
 * sees every signing request, and it has one durable floor. The KMS instances
 * each keep their own floor too, but those are per-host and per-chain: two
 * signers with two floors will each consider themselves free. Only the
 * phone's floor is shared.
 *
 * So these tests are about the phone, and they are the e2e for the property
 * that matters. The KMS mirrors the same rule in Go
 * (signing/bluetooth/zafu.go); `ci/check-doublesign-vectors.sh` checks the
 * two agree.
 *
 * The floor's ordering matters as much as its content: KmsGattServer commits
 * the floor and fsyncs it BEFORE it seals and sends the signature. If it
 * sent first and crashed, a repeated request would be signed afresh and
 * could differ. `theFloorSurvivesAProcessRestart` covers the load-bearing
 * half of that.
 */
class DoubleSignGuardTest {
	// A vote's sign bytes. Distinct byte strings, neither of which is a
	// canonical vote extension (an extension starts with a length varint
	// followed by tag 0x0a or 0x11).
	private fun voteA() = "a1b2c3d4".hexBytes()
	private fun voteB() = "b1b2c3d4".hexBytes()

	@Test
	fun twoSignersOneKey_theSecondIsRefusedAtTheSameHeight() {
		// Signer A: node A asks the phone to sign a precommit.
		val phone = HighWater()
		assertTrue(phone.decide(100, 0, 3, voteA()).isSignDecision)
		phone.commit(100, 0, 3, voteA(), "aa".hexBytes())

		// Signer B: node B, the standby, asks to sign a DIFFERENT vote at the
		// SAME height, round and step. This is exactly the double-sign. It
		// must be refused.
		assertTrue(phone.decide(100, 0, 3, voteB()) is Decision.Refuse)
	}

	@Test
	fun twoSignersOneKey_theSecondIsRefusedAtALowerHeight() {
		val phone = HighWater()
		assertTrue(phone.decide(100, 0, 3, voteA()).isSignDecision)
		phone.commit(100, 0, 3, voteA(), "aa".hexBytes())

		// The standby is behind. It must not be allowed to sign at a height
		// the primary already signed, even though those bytes are its own.
		assertTrue(phone.decide(99, 0, 3, voteB()) is Decision.Refuse)
		assertTrue(phone.decide(100, 0, 2, voteB()) is Decision.Refuse)
		assertTrue(phone.decide(100, 0, 1, voteB()) is Decision.Refuse)
	}

	@Test
	fun twoSignersOneKey_theFloorIsMonotonicAcrossBoth() {
		// Signer A signs at 100. Signer B, if it is ahead, may sign at 101 --
		// and then signer A is the one that gets refused. The floor is
		// monotonic across signers, not per signer. That is what makes ONE
		// floor enough to cover two nodes.
		val phone = HighWater()
		assertTrue(phone.decide(100, 0, 3, voteA()).isSignDecision)
		phone.commit(100, 0, 3, voteA(), "aa".hexBytes())

		assertTrue(phone.decide(101, 0, 3, voteB()).isSignDecision)
		phone.commit(101, 0, 3, voteB(), "bb".hexBytes())

		// Now A is behind and must be refused.
		assertTrue(phone.decide(100, 0, 3, voteA()) is Decision.Refuse)
	}

	@Test
	fun theSameBytesAreReplayedNotRefused() {
		// A retried request is not equivocation: the bytes are identical, so
		// the phone returns the SAME signature. This is what makes a lost
		// reply safe to retry.
		val phone = HighWater()
		assertTrue(phone.decide(100, 0, 3, voteA()).isSignDecision)
		phone.commit(100, 0, 3, voteA(), "aa".hexBytes())

		val again = phone.decide(100, 0, 3, voteA())
		assertTrue(again is Decision.Replay)
		assertTrue((again as Decision.Replay).signature.contentEquals("aa".hexBytes()))
	}

	@Test
	fun aLostFloorFailsClosed() {
		// The floor is the guard. If it cannot be read, the phone must not
		// sign, because it cannot know what it already signed.
		val dir = File(System.getProperty("java.io.tmpdir"), "hwm-guard-${System.nanoTime()}")
		dir.mkdirs()
		try {
			val file = File(dir, "hwm.txt")

			// Provisioned but missing: the floor was there and is now gone.
			File(dir, "hwm.txt.ok").writeText("1")
			val lost = HighWater.read(file)
			assertTrue(lost.decide(100, 0, 3, voteA()) is Decision.Refuse)

			// Provisioned but truncated: the floor is unreadable.
			val truncated = File(dir, "hwm2.txt")
			truncated.writeText("1\n100\n0\n")
			File(dir, "hwm2.txt.ok").writeText("1")
			val broken = HighWater.read(truncated)
			assertTrue(broken.decide(100, 0, 3, voteA()) is Decision.Refuse)

			// Never provisioned and missing: a key that has never signed.
			// This one is allowed, because there is nothing to contradict.
			val fresh = HighWater.read(File(dir, "hwm3.txt"))
			assertTrue(fresh.decide(100, 0, 3, voteA()).isSignDecision)
		} finally {
			dir.deleteRecursively()
		}
	}

	@Test
	fun theFloorSurvivesAProcessRestart() {
		// The floor is written to a temp file, fsynced, renamed into place,
		// and only then is the ".ok" sentinel written. So a crash at any
		// point leaves either the old floor or no floor -- never a half
		// written one that reads as "signed nothing".
		val dir = File(System.getProperty("java.io.tmpdir"), "hwm-durable-${System.nanoTime()}")
		dir.mkdirs()
		try {
			val file = File(dir, "hwm.txt")
			val phone = HighWater()
			assertTrue(phone.decide(100, 0, 3, voteA()).isSignDecision)
			phone.commit(100, 0, 3, voteA(), "aa".hexBytes())
			phone.write(file)

			// A fresh process reads it and refuses a conflicting signature.
			val reloaded = HighWater.read(file)
			assertTrue(reloaded.decide(100, 0, 3, voteB()) is Decision.Refuse)
			assertTrue(reloaded.decide(100, 0, 3, voteA()) is Decision.Replay)
			assertEquals(100L, reloaded.height)
			assertEquals(0, reloaded.round)
			assertEquals(3, reloaded.step)
		} finally {
			dir.deleteRecursively()
		}
	}

	@Test
	fun aVoteExtensionMayBeSignedAgainButTheVoteMayNot() {
		// A non-nil precommit signs the extension first, then the vote, at one
		// height, round and step. The extension may be re-signed (it is not
		// part of what the chain compares for equivocation); the vote bytes
		// may not.
		val extension = byteArrayOf(0x09, 0x11, 10, 0, 0, 0, 0, 0, 0, 0)
		val vote = byteArrayOf(0x20, 0x08, 0x02)
		val phone = HighWater()
		assertTrue(phone.decide(10, 0, 3, extension).isSignDecision)
		phone.note(10, 0, 3)
		assertTrue(phone.decide(10, 0, 3, vote).isSignDecision)
		phone.commit(10, 0, 3, vote, "ab".hexBytes())
		// The extension again is fine.
		assertTrue(phone.decide(10, 0, 3, extension).isSignDecision)
		// A different vote at the same step is not.
		assertTrue(phone.decide(10, 0, 3, byteArrayOf(0x20, 0x08, 0x03)) is Decision.Refuse)
	}
}

private val Decision.isSignDecision: Boolean
	get() = this is Decision.Sign

/** File-local hex, so this test does not depend on another file's helper. */
private fun String.hexBytes(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()
