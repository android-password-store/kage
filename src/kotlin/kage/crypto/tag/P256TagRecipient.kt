/**
 * Copyright 2026 The kage Authors. All rights reserved. Use of this source code is governed by
 * either an Apache 2.0 or MIT license at your discretion, that can be found in the LICENSE-APACHE
 * or LICENSE-MIT files respectively.
 */
package kage.crypto.tag

import at.favre.lib.hkdf.HKDF
import com.github.michaelbull.result.getOrThrow
import com.github.michaelbull.result.mapError
import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom
import kage.Recipient
import kage.crypto.mlkem.Hpke
import kage.errors.InvalidRecipientException
import kage.format.AgeStanza
import kage.format.Bech32
import kage.utils.encodeBase64
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.math.ec.ECPoint

/**
 * Encrypts age file keys for a P-256 public key, as the `age1tag` recipient type does. Only the
 * `p256tagv2` stanza is written; legacy `p256tag` stanzas are not.
 *
 * @param publicKey compressed 33-byte P-256 point
 */
public class P256TagRecipient(publicKey: ByteArray) : Recipient {
  private val publicKey = publicKey.copyOf()
  private val point = decodePoint(this.publicKey)

  /**
   * Encrypts [fileKey] for this recipient.
   *
   * @param fileKey file key to encrypt
   * @return recipient stanza containing the encrypted key
   */
  override fun wrap(fileKey: ByteArray): List<AgeStanza> {
    val scalar = randomScalar()
    val enc = CURVE.g.multiply(scalar).normalize().getEncoded(false)
    val dh = point.multiply(scalar).normalize().affineXCoord.encoded

    val sharedSecret = kemSharedSecret(dh, enc.plus(point.getEncoded(false)))
    val wrappedKey = Hpke.seal(sharedSecret, LABEL.toByteArray(), fileKey, Hpke.P256_KEM_ID)

    val stanza =
      AgeStanza(STANZA_TYPE, listOf(tag(enc).encodeBase64(), enc.encodeBase64()), wrappedKey)
    return listOf(stanza)
  }

  /** The 4-byte tag that lets a holder of the key find stanzas addressed to it. */
  internal fun tag(enc: ByteArray): ByteArray {
    val recipientHash = MessageDigest.getInstance("SHA-256").digest(publicKey)
    return HKDF.fromHmacSha256()
      .extract(LABEL.toByteArray(), enc.plus(recipientHash))
      .copyOf(TAG_LENGTH)
  }

  public companion object {
    internal const val STANZA_TYPE = "p256tagv2"
    internal const val LABEL = "age-encryption.org/p256tagv2"
    internal const val AGE_PUBLIC_KEY_PREFIX = "age1tag"
    internal const val TAG_LENGTH = 4
    internal const val PUBLIC_KEY_LENGTH = 33
    internal const val SHARED_SECRET_LENGTH = 32

    // "KEM" || I2OSP(0x0010, 2), the suite ID of DHKEM(P-256, HKDF-SHA256) in RFC 9180.
    internal val KEM_SUITE_ID = "KEM".toByteArray().plus(byteArrayOf(0x00, 0x10))

    private val CURVE = ECNamedCurveTable.getByName("secp256r1")

    /**
     * Decodes an `age1tag...` Bech32 public key into a [P256TagRecipient].
     *
     * @param string Bech32-encoded public key
     * @return decoded recipient
     */
    public fun decode(string: String): P256TagRecipient {
      val (hrp, key) =
        Bech32.decode(string)
          .mapError { InvalidRecipientException("Invalid public key", it) }
          .getOrThrow()

      if (key.size != PUBLIC_KEY_LENGTH)
        throw InvalidRecipientException("Invalid key size for age public key (${key.size})")

      if (hrp != AGE_PUBLIC_KEY_PREFIX)
        throw InvalidRecipientException("Invalid human readable part for age public key ($hrp)")

      return P256TagRecipient(key)
    }

    /**
     * RFC 9180 `ExtractAndExpand` for DHKEM. Returns the KEM shared secret.
     *
     * @param dh x-coordinate of the Diffie-Hellman shared point
     * @param kemContext encapsulated key followed by the recipient's uncompressed public key
     */
    internal fun kemSharedSecret(dh: ByteArray, kemContext: ByteArray): ByteArray {
      val eaePrk = Hpke.labeledExtract(KEM_SUITE_ID, null, "eae_prk", dh)
      return Hpke.labeledExpand(
        KEM_SUITE_ID,
        eaePrk,
        "shared_secret",
        kemContext,
        SHARED_SECRET_LENGTH,
      )
    }

    internal fun decodePoint(compressed: ByteArray): ECPoint =
      try {
        CURVE.curve.decodePoint(compressed).normalize()
      } catch (e: IllegalArgumentException) {
        throw InvalidRecipientException("Invalid P-256 public key", e)
      }

    private fun randomScalar(): BigInteger {
      val random = SecureRandom()
      while (true) {
        val d = BigInteger(CURVE.n.bitLength(), random)
        if (d.signum() > 0 && d < CURVE.n) return d
      }
    }
  }
}
