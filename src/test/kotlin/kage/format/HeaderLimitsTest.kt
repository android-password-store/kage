/**
 * Copyright 2026 The kage Authors. All rights reserved. Use of this source code is governed by
 * either an Apache 2.0 or MIT license at your discretion, that can be found in the LICENSE-APACHE
 * or LICENSE-MIT files respectively.
 */
package kage.format

import com.google.common.truth.Truth.assertThat
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import kage.errors.InvalidRecipientException
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class HeaderLimitsTest {
  private fun stanza(args: List<String> = listOf("AAAA")) = AgeStanza("X25519", args, ByteArray(32))

  private fun serialize(stanzas: List<AgeStanza>): ByteArray {
    val out = ByteArrayOutputStream()
    out.bufferedWriter().use { AgeHeader(stanzas, ByteArray(32)).write(it) }
    return out.toByteArray()
  }

  private fun parse(bytes: ByteArray) = AgeHeader.parse(ByteArrayInputStream(bytes).buffered())

  @Test
  fun maxRecipientStanzasRoundTrip() {
    val stanzas = List(AgeHeader.MAX_RECIPIENT_STANZAS) { stanza() }
    assertThat(parse(serialize(stanzas)).recipients).hasSize(AgeHeader.MAX_RECIPIENT_STANZAS)
  }

  @Test
  fun tooManyRecipientStanzasIsRejectedWhenWritingAndReading() {
    val stanzas = List(AgeHeader.MAX_RECIPIENT_STANZAS + 1) { stanza() }
    assertThrows<InvalidRecipientException> { serialize(stanzas) }

    // Build the over-long header by hand, since writing it is refused above.
    val tooMany = buildString {
      append("age-encryption.org/v1\n")
      repeat(AgeHeader.MAX_RECIPIENT_STANZAS + 1) {
        append("-> X25519 AAAA\n")
        append("A".repeat(43)).append("\n")
      }
      append("--- AAAA\n")
    }
    assertThrows<InvalidRecipientException> { parse(tooMany.toByteArray()) }
  }

  @Test
  fun maxStanzaArgumentsAreAccepted() {
    val args = List(128) { "A" }
    val stanzas = listOf(stanza(args))
    assertThat(parse(serialize(stanzas)).recipients.single().args).hasSize(128)
  }

  @Test
  fun tooManyStanzaArgumentsAreRejectedWhenReading() {
    val args = List(129) { "A" }
    assertThrows<InvalidRecipientException> {
      AgeStanza.parseRecipientLine("-> X25519 " + args.joinToString(" "))
    }
  }
}
