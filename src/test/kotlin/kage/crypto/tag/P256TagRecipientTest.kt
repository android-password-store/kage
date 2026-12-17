/**
 * Copyright 2026 The kage Authors. All rights reserved. Use of this source code is governed by
 * either an Apache 2.0 or MIT license at your discretion, that can be found in the LICENSE-APACHE
 * or LICENSE-MIT files respectively.
 */
package kage.crypto.tag

import com.google.common.truth.Truth.assertThat
import java.math.BigInteger
import kage.crypto.mlkem.Hpke
import kage.format.AgeStanza
import kage.utils.decodeBase64
import kage.utils.encodeBase64
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.junit.jupiter.api.Test

class P256TagRecipientTest {
  private val curve = ECNamedCurveTable.getByName("secp256r1")

  // Test identity from age's tag/internal/tagtest: DeriveKeyPair("test") on P-256.
  private val seedRecipient = "age1tag1qtz8430lpdwd6zvav6p09z9ms54mss3hp5w66gkenwfp3fjhk2gcsuxnjlf"

  // Stanza written by age v1.4.0 for seedRecipient, file key 16 x 0x01.
  private val ageStanza =
    AgeStanza(
      "p256tagv2",
      listOf(
        "fO1JRA",
        "BPOHkrDdwH/pKtzsF5Rf9p1jkTa8DMcmlnHGptfIKq/iDrVa/7xWl+9wv7n1XlZu5SqjS/rqH8dTPhuGaykrR84",
      ),
      "zo2/4Qqw2XRUpfJcpIekYMVxArqeRn7wObtUccvayH8".decodeBase64(),
    )

  private val fileKey = ByteArray(16) { 1 }

  @Test
  fun tag_matchesAgeVector() {
    // Vector from c2sp.org/age, as in age's tag/tag_test.go TestTagVectors.
    val recipient =
      P256TagRecipient.decode("age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e")
    val enc =
      "BAoYvFAw3baxRfVmEsGXFQQDTWXQm+AoP36r8PPxWojy6MfRmVhDt8bnCCD7sq28S8RPaMzeILpNFwUHtjFygSo"
        .decodeBase64()
    assertThat(recipient.tag(enc).encodeBase64()).isEqualTo("idJmVA")
  }

  @Test
  fun ageStanza_unwrapsWithIdentity() {
    val d = deriveKeyPair("test")
    assertThat(
        P256TagRecipient.decode(seedRecipient).tag(ageStanza.args[1].decodeBase64()).encodeBase64()
      )
      .isEqualTo(ageStanza.args[0])
    assertThat(unwrap(ageStanza, d)).isEqualTo(fileKey)
  }

  @Test
  fun wrap_unwrapsWithIdentity() {
    val stanza = P256TagRecipient.decode(seedRecipient).wrap(fileKey).single()
    assertThat(stanza.type).isEqualTo("p256tagv2")
    assertThat(unwrap(stanza, deriveKeyPair("test"))).isEqualTo(fileKey)
  }

  /** Test-only identity side: recomputes the shared secret from the private scalar [d]. */
  private fun unwrap(stanza: AgeStanza, d: BigInteger): ByteArray {
    val enc = stanza.args[1].decodeBase64()
    val dh = P256TagRecipient.decodePoint(enc).multiply(d).normalize().affineXCoord.encoded
    val pkR = curve.g.multiply(d).normalize().getEncoded(false)
    val sharedSecret = P256TagRecipient.kemSharedSecret(dh, enc.plus(pkR))
    return Hpke.open(
      sharedSecret,
      P256TagRecipient.LABEL.toByteArray(),
      stanza.body,
      Hpke.P256_KEM_ID,
    )
  }

  /** RFC 9180 section 7.1.3 DeriveKeyPair for DHKEM(P-256, HKDF-SHA256). */
  private fun deriveKeyPair(seed: String): BigInteger {
    val prk =
      Hpke.labeledExtract(P256TagRecipient.KEM_SUITE_ID, null, "dkp_prk", seed.toByteArray())
    for (counter in 0..255) {
      val candidate =
        Hpke.labeledExpand(
          P256TagRecipient.KEM_SUITE_ID,
          prk,
          "candidate",
          byteArrayOf(counter.toByte()),
          32,
        )
      val d = BigInteger(1, candidate)
      if (d.signum() > 0 && d < curve.n) return d
    }
    error("DeriveKeyPair failed")
  }
}
