/**
 * Copyright 2026 The kage Authors. All rights reserved. Use of this source code is governed by
 * either an Apache 2.0 or MIT license at your discretion, that can be found in the LICENSE-APACHE
 * or LICENSE-MIT files respectively.
 */
package kage.crypto.mlkem

import at.favre.lib.hkdf.HKDF
import kage.crypto.stream.ChaCha20Poly1305

/**
 * RFC 9180 HPKE in base mode, for the age recipient types that use HKDF-SHA256 and ChaCha20Poly1305
 * with the MLKEM768-X25519 or DHKEM(P-256) KEM.
 *
 * age seals exactly one message per stanza, so the sequence number is always zero and the base
 * nonce is used as-is.
 */
internal object Hpke {
  private const val VERSION_LABEL = "HPKE-v1"
  internal const val MLKEM768_X25519_KEM_ID = 0x647a
  internal const val P256_KEM_ID = 0x0010
  private const val KDF_ID = 0x0001
  private const val AEAD_ID = 0x0003
  private const val MODE_BASE: Byte = 0x00

  fun seal(
    sharedSecret: ByteArray,
    info: ByteArray,
    plainText: ByteArray,
    kemId: Int = MLKEM768_X25519_KEM_ID,
  ): ByteArray {
    val (key, nonce) = keySchedule(sharedSecret, info, suiteId(kemId))
    return ChaCha20Poly1305.encrypt(key, nonce, plainText, 0, plainText.size)
  }

  fun open(
    sharedSecret: ByteArray,
    info: ByteArray,
    cipherText: ByteArray,
    kemId: Int = MLKEM768_X25519_KEM_ID,
  ): ByteArray {
    val (key, nonce) = keySchedule(sharedSecret, info, suiteId(kemId))
    val out = ByteArray(cipherText.size - ChaCha20Poly1305.MAC_SIZE)
    ChaCha20Poly1305.decrypt(key, nonce, cipherText, 0, cipherText.size, out, 0)
    return out
  }

  private fun suiteId(kemId: Int): ByteArray =
    "HPKE".toByteArray().plus(bigEndian(kemId)).plus(bigEndian(KDF_ID)).plus(bigEndian(AEAD_ID))

  private fun keySchedule(
    sharedSecret: ByteArray,
    info: ByteArray,
    suite: ByteArray,
  ): Pair<ByteArray, ByteArray> {
    val pskIdHash = labeledExtract(suite, null, "psk_id_hash", ByteArray(0))
    val infoHash = labeledExtract(suite, null, "info_hash", info)
    val context = byteArrayOf(MODE_BASE).plus(pskIdHash).plus(infoHash)

    val secret = labeledExtract(suite, sharedSecret, "secret", ByteArray(0))

    return Pair(
      labeledExpand(suite, secret, "key", context, ChaCha20Poly1305.KEY_LENGTH),
      labeledExpand(suite, secret, "base_nonce", context, ChaCha20Poly1305.NONCE_LENGTH),
    )
  }

  internal fun labeledExtract(
    suite: ByteArray,
    salt: ByteArray?,
    label: String,
    ikm: ByteArray,
  ): ByteArray =
    HKDF.fromHmacSha256()
      .extract(salt, VERSION_LABEL.toByteArray().plus(suite).plus(label.toByteArray()).plus(ikm))

  internal fun labeledExpand(
    suite: ByteArray,
    prk: ByteArray,
    label: String,
    info: ByteArray,
    length: Int,
  ): ByteArray =
    HKDF.fromHmacSha256()
      .expand(
        prk,
        bigEndian(length)
          .plus(VERSION_LABEL.toByteArray())
          .plus(suite)
          .plus(label.toByteArray())
          .plus(info),
        length,
      )

  private fun bigEndian(value: Int): ByteArray =
    byteArrayOf((value ushr 8).toByte(), value.toByte())
}
