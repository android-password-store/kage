/**
 * Copyright 2026 The kage Authors. All rights reserved. Use of this source code is governed by
 * either an Apache 2.0 or MIT license at your discretion, that can be found in the LICENSE-APACHE
 * or LICENSE-MIT files respectively.
 */
package kage

/** Controls the handling of encryption that is not known to be post-quantum secure. */
public enum class PqcRequired {
  /** Allow legacy encryption and decryption. */
  ALLOW_INSECURE,
  /** Allow legacy decryption, but not encryption. */
  ALLOW_ONLY_DECRYPT,
  /** Reject legacy encryption and decryption. */
  YES,
}

/** Controls warnings about encryption that is not known to be post-quantum secure. */
public enum class PqcWarnings {
  /** Emit a warning without recipient details. */
  DEFAULT,
  /** Include recipient or stanza types in warnings. */
  VERBOSE,
  /** Disable warnings. */
  SILENCE_I_KNOW_ITS_NOT_SAFE,
}

/** Platform-independent access to age policy settings. */
public interface AgeConfig {
  /** The required post-quantum policy. */
  public val pqcRequired: PqcRequired
  /** The warning detail level. */
  public val pqcWarnings: PqcWarnings
}

/** Reads age policy from JVM system properties on each access. Invalid values are rejected. */
public object SystemPropertyAgeConfig : AgeConfig {
  override val pqcRequired: PqcRequired
    get() =
      System.getProperty("kage.pqc.required")?.let { PqcRequired.valueOf(it) }
        ?: PqcRequired.ALLOW_INSECURE

  override val pqcWarnings: PqcWarnings
    get() =
      System.getProperty("kage.pqc.warnings")?.let { PqcWarnings.valueOf(it) }
        ?: PqcWarnings.DEFAULT
}

internal class PqcPolicy(private val config: AgeConfig, private val warn: (String) -> Unit) {
  fun check(insecureTypes: List<String>, decrypt: Boolean) {
    if (insecureTypes.isEmpty()) return
    val required = config.pqcRequired
    if (required == PqcRequired.YES || (!decrypt && required == PqcRequired.ALLOW_ONLY_DECRYPT)) {
      throw IllegalStateException(
        "Post-quantum security required; legacy or unknown recipient types: ${insecureTypes.distinct().joinToString()}"
      )
    }
    when (config.pqcWarnings) {
      PqcWarnings.SILENCE_I_KNOW_ITS_NOT_SAFE -> Unit
      PqcWarnings.DEFAULT ->
        warn(
          "The encrypted file could be decrypted by a future quantum computer; see https://age-encryption.org/pq-warning"
        )
      PqcWarnings.VERBOSE ->
        warn(
          "The encrypted file could be decrypted by a future quantum computer; legacy or unknown recipient types: ${insecureTypes.distinct().joinToString()}; see https://age-encryption.org/pq-warning"
        )
    }
  }
}
