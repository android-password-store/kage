/**
 * Copyright 2026 The kage Authors. All rights reserved. Use of this source code is governed by
 * either an Apache 2.0 or MIT license at your discretion, that can be found in the LICENSE-APACHE
 * or LICENSE-MIT files respectively.
 */
package kage

import com.google.common.truth.Truth.assertThat
import java.io.ByteArrayOutputStream
import java.util.logging.Handler
import java.util.logging.Level
import java.util.logging.LogRecord
import java.util.logging.Logger
import kage.crypto.mlkem.MlKem768X25519Identity
import kage.crypto.scrypt.ScryptRecipient
import kage.crypto.x25519.X25519Identity
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class PqcPolicyTest {
  private class Config(override val pqcRequired: PqcRequired) : AgeConfig

  @Test
  fun policyMatrix() {
    for (required in PqcRequired.entries) for (decrypt in listOf(false, true)) {
      val policy = PqcPolicy(Config(required))
      var typeReads = 0
      val insecureTypes = {
        typeReads++
        listOf("X25519")
      }
      policy.check(insecure = false, decrypt, insecureTypes)
      assertThat(typeReads).isEqualTo(0)
      val blocked =
        required == PqcRequired.YES || (required == PqcRequired.ALLOW_ONLY_DECRYPT && !decrypt)
      if (blocked) {
        val error =
          assertThrows<IllegalStateException> {
            policy.check(insecure = true, decrypt, insecureTypes)
          }
        assertThat(error).hasMessageThat().contains("X25519")
      } else {
        policy.check(insecure = true, decrypt, insecureTypes)
      }
      assertThat(typeReads).isEqualTo(if (blocked) 1 else 0)
    }
  }

  @Test
  fun systemPropertiesAndEndToEnd() {
    val required = "kage.pqc.required"
    val oldRequired = System.getProperty(required)
    val logger = Logger.getLogger("kage.pqc")
    val oldLevel = logger.level
    val messages = mutableListOf<String>()
    val handler =
      object : Handler() {
        override fun publish(record: LogRecord) {
          messages.add(record.message)
        }

        override fun flush() = Unit

        override fun close() = Unit
      }
    logger.addHandler(handler)
    logger.level = Level.ALL
    try {
      System.clearProperty(required)
      assertThat(SystemPropertyAgeConfig.pqcRequired).isEqualTo(PqcRequired.ALLOW_INSECURE)
      val identity = X25519Identity.new()
      val encrypted = Age.encrypt(listOf(identity.recipient()), "hello".byteInputStream())
      assertThat(Age.decrypt(identity, encrypted).use { it.readBytes().decodeToString() })
        .isEqualTo("hello")
      assertThat(messages).isEmpty()
      System.setProperty(required, "ALLOW_ONLY_DECRYPT")
      val recipient = identity.recipient()
      val encryptError =
        assertThrows<IllegalStateException> {
          Age.encrypt(listOf(recipient, recipient), "hello".byteInputStream())
        }
      assertThat(encryptError).hasMessageThat().endsWith("types: ${recipient.javaClass.name}")
      assertThrows<IllegalStateException> {
        Age.encryptReader(listOf(identity.recipient()), "hello".byteInputStream())
      }
      assertThat(Age.decrypt(identity, encrypted).readBytes().decodeToString()).isEqualTo("hello")
      System.setProperty(required, "YES")
      val decryptError = assertThrows<IllegalStateException> { Age.decrypt(identity, encrypted) }
      assertThat(decryptError).hasMessageThat().endsWith("types: X25519")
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
    } finally {
      logger.removeHandler(handler)
      logger.level = oldLevel
      if (oldRequired == null) System.clearProperty(required)
      else System.setProperty(required, oldRequired)
    }
  }
}
