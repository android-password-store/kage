/**
 * Copyright 2023 The kage Authors. All rights reserved. Use of this source code is governed by
 * either an Apache 2.0 or MIT license at your discretion, that can be found in the LICENSE-APACHE
 * or LICENSE-MIT files respectively.
 */
package kage.crypto.stream

import com.google.common.truth.Truth.assertThat
import java.io.ByteArrayOutputStream
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class ArmorOutputStreamTest {
  @Test
  fun footerHasLineEndingForEmptyAndNonEmptyOutput() {
    for (data in listOf(ByteArray(0), "payload".toByteArray(), ByteArray(48))) {
      val destination = ByteArrayOutputStream()
      ArmorOutputStream(destination).use { it.write(data) }
      val encoded = destination.toByteArray()
      assertThat(encoded.decodeToString()).endsWith("${ArmorInputStream.FOOTER}\n")
      assertThat(ArmorInputStream(encoded.inputStream()).readBytes()).isEqualTo(data)
      assertThat(ArmorInputStream(encoded.copyOf(encoded.size - 1).inputStream()).readBytes())
        .isEqualTo(data)
    }
  }

  @Test
  fun closeAfterRejectedWriteEmitsEmptyArmorLine() {
    val destination = ByteArrayOutputStream()
    val stream = ArmorOutputStream(destination)

    assertThrows<IndexOutOfBoundsException> { stream.write(byteArrayOf(), 0, 1) }

    stream.close()

    assertThat(destination.toString())
      .isEqualTo("${ArmorInputStream.HEADER}\n\n${ArmorInputStream.FOOTER}\n")
  }
}
