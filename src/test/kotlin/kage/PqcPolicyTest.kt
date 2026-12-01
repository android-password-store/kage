/**
 * Copyright 2026 The kage Authors. All rights reserved. Use of this source code is governed by
 * either an Apache 2.0 or MIT license at your discretion, that can be found in the LICENSE-APACHE
 * or LICENSE-MIT files respectively.
 */
package kage

import com.google.common.truth.Truth.assertThat
import java.io.ByteArrayOutputStream
import kage.crypto.mlkem.MlKem768X25519Identity
import kage.crypto.scrypt.ScryptRecipient
import kage.crypto.x25519.X25519Identity
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class PqcPolicyTest {
  private class Config(
    override val pqcRequired: PqcRequired,
    override val pqcWarnings: PqcWarnings,
  ) : AgeConfig

  @Test
  fun policyMatrix() {
    for (required in PqcRequired.entries) for (warnings in PqcWarnings.entries) for (decrypt in
      listOf(false, true)) {
      val messages = mutableListOf<String>()
      val policy = PqcPolicy(Config(required, warnings), messages::add)
      policy.check(emptyList(), decrypt)
      assertThat(messages).isEmpty()
      val blocked =
        required == PqcRequired.YES || (required == PqcRequired.ALLOW_ONLY_DECRYPT && !decrypt)
      if (blocked) {
        assertThrows<IllegalStateException> { policy.check(listOf("X25519"), decrypt) }
        assertThat(messages).isEmpty()
      } else {
        policy.check(listOf("X25519"), decrypt)
        if (warnings == PqcWarnings.SILENCE_I_KNOW_ITS_NOT_SAFE) assertThat(messages).isEmpty()
        else {
          assertThat(messages).hasSize(1)
          assertThat(messages.single().contains("X25519"))
            .isEqualTo(warnings == PqcWarnings.VERBOSE)
        }
      }
    }
  }

  @Test
  fun systemPropertiesAndEndToEnd() {
    val required = "kage.pqc.required"
    val warnings = "kage.pqc.warnings"
    val oldRequired = System.getProperty(required)
    val oldWarnings = System.getProperty(warnings)
    try {
      System.clearProperty(required)
      System.clearProperty(warnings)
      assertThat(SystemPropertyAgeConfig.pqcRequired).isEqualTo(PqcRequired.ALLOW_INSECURE)
      assertThat(SystemPropertyAgeConfig.pqcWarnings).isEqualTo(PqcWarnings.DEFAULT)
      System.setProperty(warnings, "SILENCE_I_KNOW_ITS_NOT_SAFE")
      val identity = X25519Identity.new()
      val encrypted = Age.encrypt(listOf(identity.recipient()), "hello".byteInputStream())
      System.setProperty(required, "ALLOW_ONLY_DECRYPT")
      assertThrows<IllegalStateException> {
        Age.encrypt(listOf(identity.recipient()), "hello".byteInputStream())
      }
      assertThrows<IllegalStateException> {
        Age.encryptReader(listOf(identity.recipient()), "hello".byteInputStream())
      }
      assertThat(Age.decrypt(identity, encrypted).readBytes().decodeToString()).isEqualTo("hello")
      System.setProperty(required, "YES")
      assertThrows<IllegalStateException> { Age.decrypt(identity, encrypted) }
      val pq = MlKem768X25519Identity.new()
      val safe = Age.encrypt(listOf(pq.recipient()), "safe".byteInputStream())
      assertThat(Age.decrypt(pq, safe).readBytes().decodeToString()).isEqualTo("safe")
      Age.encryptStream(
          listOf(ScryptRecipient("password".toByteArray(), 1)),
          ByteArrayOutputStream(),
        )
        .close()
      System.setProperty(required, "bad")
      assertThrows<IllegalArgumentException> { SystemPropertyAgeConfig.pqcRequired }
      System.setProperty(warnings, "bad")
      assertThrows<IllegalArgumentException> { SystemPropertyAgeConfig.pqcWarnings }
    } finally {
      if (oldRequired == null) System.clearProperty(required)
      else System.setProperty(required, oldRequired)
      if (oldWarnings == null) System.clearProperty(warnings)
      else System.setProperty(warnings, oldWarnings)
    }
  }
}
