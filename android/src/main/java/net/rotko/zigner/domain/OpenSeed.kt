package net.rotko.zigner.domain

/**
 * Key set a request is authorized with.
 *
 * Seed names are stored sorted, so the first name is not the open key set
 * when the device holds more than one. The open name is used when it is
 * one of [names]. Otherwise the first stored name is used, which is the
 * only name when the device holds one key set.
 */
fun selectOpenSeedName(names: Array<String>, preferred: String?): String? =
	preferred?.takeIf { names.contains(it) } ?: names.firstOrNull()

/**
 * Loads the phrase for the key set the review screen showed. A blank reviewed
 * name loads nothing, and the loader is asked for that one name only.
 */
suspend fun loadReviewedSeed(
	reviewedSeedName: String,
	loadPhrase: suspend (seedName: String) -> String,
): String = if (reviewedSeedName.isBlank()) "" else loadPhrase(reviewedSeedName)
