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

/** Platform-independent access to age policy settings. */
public interface AgeConfig {
  /** The required post-quantum policy. */
  public val pqcRequired: PqcRequired
}

/** Reads age policy from the `kage.pqc.required` JVM system property on each access. */
public object SystemPropertyAgeConfig : AgeConfig {
  override val pqcRequired: PqcRequired
    get() =
      System.getProperty("kage.pqc.required")?.let { PqcRequired.valueOf(it) }
        ?: PqcRequired.ALLOW_INSECURE
}

internal class PqcPolicy(private val config: AgeConfig) {
  inline fun check(insecure: Boolean, decrypt: Boolean, insecureTypes: () -> List<String>) {
    if (!insecure) return
    val required = config.pqcRequired
    if (required == PqcRequired.YES || (!decrypt && required == PqcRequired.ALLOW_ONLY_DECRYPT)) {
      throw IllegalStateException(
        "Post-quantum security required; legacy or unknown recipient types: ${insecureTypes().distinct().joinToString()}"
      )
    }
  }
}
