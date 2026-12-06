/**
 * Copyright 2022 The kage Authors. All rights reserved. Use of this source code is governed by
 * either an Apache 2.0 or MIT license at your discretion, that can be found in the LICENSE-APACHE
 * or LICENSE-MIT files respectively.
 */
package kage.crypto.scrypt

import java.security.SecureRandom
import kage.Recipient
import kage.RecipientWithLabels
import kage.crypto.mlkem.MlKem768X25519Recipient
import kage.crypto.stream.ChaCha20Poly1305
import kage.crypto.stream.ChaCha20Poly1305.KEY_LENGTH
import kage.format.AgeStanza
import kage.utils.encodeBase64
import org.bouncycastle.crypto.generators.SCrypt

/**
 * Encrypts age file keys with the supplied password.
 *
 * @param password password bytes used to derive the wrapping key
 * @param workFactor base-2 logarithm of scrypt's CPU and memory cost parameter N
 */
public class ScryptRecipient
@JvmOverloads
constructor(private val password: ByteArray, private val workFactor: Int = DEFAULT_WORK_FACTOR) :
  Recipient, RecipientWithLabels {

  init {
    // wrap() computes `1 shl workFactor`, whose shift is masked to 5 bits, so >= 31 silently wraps
    // to a weak N. Bound it to the range ScryptIdentity accepts on decrypt.
    require(workFactor in 1..30) { "workFactor must be in 1..30, was $workFactor" }
  }

  /**
   * Encrypts [fileKey] with a randomly salted scrypt-derived key.
   *
   * @param fileKey file key to encrypt
   * @return recipient stanza containing the encrypted key
   */
  override fun wrap(fileKey: ByteArray): List<AgeStanza> {
    val salt = ByteArray(SCRYPT_SALT_SIZE)
    SecureRandom().nextBytes(salt)

    val logN = this.workFactor

    val fullSalt = SCRYPT_SALT_LABEL.toByteArray().plus(salt)

    val scryptKey = SCrypt.generate(password, fullSalt, 1 shl logN, 8, 1, KEY_LENGTH)

    val wrappedKey = ChaCha20Poly1305.aeadEncrypt(scryptKey, fileKey)

    val stanza =
      AgeStanza(SCRYPT_STANZA_TYPE, listOf(salt.encodeBase64(), logN.toString()), wrappedKey)

    return listOf(stanza)
  }

  /**
   * Encrypts [fileKey] and returns the stanza with a random security label and the `postquantum`
   * label. The random label keeps a passphrase recipient from being mixed with any other recipient.
   *
   * @param fileKey file key to encrypt
   * @return recipient stanza and its security labels
   */
  override fun wrapWithLabels(fileKey: ByteArray): Pair<List<AgeStanza>, List<String>> {
    val stanzas = wrap(fileKey)
    val label = ByteArray(16)
    SecureRandom().nextBytes(label)

    return Pair(stanzas, listOf(label.encodeBase64(), MlKem768X25519Recipient.POST_QUANTUM_LABEL))
  }

  public companion object {
    /** Default base-2 logarithm of scrypt's CPU and memory cost parameter N. */
    public const val DEFAULT_WORK_FACTOR: Int = 18

    internal const val SCRYPT_SALT_SIZE = 16
    internal const val SCRYPT_STANZA_TYPE = "scrypt"
    internal const val SCRYPT_SALT_LABEL = "age-encryption.org/v1/scrypt"
  }
}
