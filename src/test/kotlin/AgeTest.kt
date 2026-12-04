/**
 * Copyright 2022 The kage Authors. All rights reserved. Use of this source code is governed by
 * either an Apache 2.0 or MIT license at your discretion, that can be found in the LICENSE-APACHE
 * or LICENSE-MIT files respectively.
 */
package kage

import com.google.common.truth.Truth.assertThat
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.SecureRandom
import kage.crypto.scrypt.ScryptIdentity
import kage.crypto.scrypt.ScryptRecipient
import kage.crypto.stream.EncryptOutputStream.Companion.CHUNK_SIZE
import kage.crypto.stream.RandomAccessSource
import kage.crypto.x25519.X25519
import kage.crypto.x25519.X25519Identity
import kage.crypto.x25519.X25519Recipient
import kage.errors.InvalidArbitraryStringException
import kage.errors.InvalidNonceException
import kage.errors.InvalidRecipientException
import kage.errors.InvalidScryptRecipientException
import kage.errors.InvalidVersionException
import kage.errors.NoIdentitiesException
import kage.errors.NoRecipientsException
import kage.format.AgeFile
import kage.format.AgeStanza
import org.bouncycastle.util.encoders.Base64
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertDoesNotThrow
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.fail

class AgeTest {
  private fun genX25519Identity(): Pair<X25519Recipient, X25519Identity> {
    val privateKey = ByteArray(X25519Recipient.KEY_LENGTH)
    SecureRandom().nextBytes(privateKey)
    val publicKey = X25519.scalarMultBase(privateKey)

    return Pair(X25519Recipient(publicKey), X25519Identity(privateKey, publicKey))
  }

  @Test
  fun testDecryptHeaderWithEmptyRecipientList() {
    val header = "age-encryption.org/v1\n--- AA==\n".toByteArray()
    val (_, identity) = genX25519Identity()

    assertThrows<InvalidRecipientException> { Age.decryptHeader(header, listOf(identity)) }
  }

  @Test
  fun encryptRejectsEmptyRecipientList() {
    assertThrows<NoRecipientsException> {
      Age.encrypt(emptyList(), ByteArrayInputStream(ByteArray(0)))
    }
  }

  @Test
  fun encryptRejectsInvalidCustomStanzas() {
    fun recipient(stanzas: List<AgeStanza>) =
      object : Recipient {
        override fun wrap(fileKey: ByteArray): List<AgeStanza> = stanzas
      }
    assertThrows<NoRecipientsException> {
      Age.encrypt(listOf(recipient(emptyList())), ByteArrayInputStream(ByteArray(0)))
    }
    val output = ByteArrayOutputStream()
    assertThrows<NoRecipientsException> {
      Age.encryptStream(listOf(recipient(emptyList())), ByteArrayInputStream(ByteArray(0)), output)
    }
    assertThat(output.size()).isEqualTo(0)
    for (token in listOf("", "a b", "a\nb", "é", "\u007f")) {
      for (stanza in
        listOf(
          AgeStanza(token, emptyList(), ByteArray(0)),
          AgeStanza("custom", listOf(token), ByteArray(0)),
        )) {
        assertThrows<InvalidArbitraryStringException> {
          Age.encrypt(listOf(recipient(listOf(stanza))), ByteArrayInputStream(ByteArray(0)))
        }
      }
    }
  }

  @Test
  fun encryptRejectsCustomRecipientWithMixedScryptStanzas() {
    val scrypt = AgeStanza("scrypt", emptyList(), ByteArray(0))
    val other = AgeStanza("other", emptyList(), ByteArray(0))
    for (stanzas in listOf(listOf(scrypt, other), listOf(other, scrypt), listOf(scrypt, scrypt))) {
      val recipient =
        object : Recipient {
          override fun wrap(fileKey: ByteArray): List<AgeStanza> = stanzas
        }
      assertThrows<InvalidScryptRecipientException> {
        Age.encrypt(listOf(recipient), ByteArrayInputStream(ByteArray(0)))
      }
    }
    val recipients =
      listOf(scrypt, other).map { stanza ->
        object : Recipient {
          override fun wrap(fileKey: ByteArray): List<AgeStanza> = listOf(stanza)
        }
      }
    assertThrows<InvalidScryptRecipientException> {
      Age.encrypt(recipients, ByteArrayInputStream(ByteArray(0)))
    }
  }

  @Suppress("UNCHECKED_CAST")
  @Test
  fun encryptRejectsNullRecipientEntry() {
    val recipients = listOf(null) as List<Recipient>

    assertThrows<IllegalArgumentException> {
      Age.encrypt(recipients, ByteArrayInputStream(ByteArray(0)))
    }
  }

  @Test
  fun encryptReaderProducesDecryptableStream() {
    val (recipient, identity) = genX25519Identity()
    val encrypted = Age.encryptReader(listOf(recipient), "reader payload".byteInputStream())

    val decrypted = ByteArrayOutputStream()
    Age.decryptStream(listOf(identity), encrypted, decrypted)

    assertThat(decrypted.toByteArray().decodeToString()).isEqualTo("reader payload")
  }

  @Test
  fun armorHeaderBeyondWhitespaceLimitIsNotTreatedAsArmor() {
    val input = " ".repeat(1024) + "\n-----BEGIN AGE ENCRYPTED FILE-----\n"

    assertThrows<InvalidVersionException> {
      Age.extractHeader(ByteArrayInputStream(input.toByteArray()))
    }
  }

  @Test
  fun randomAccessInputStreamHandlesSingleAndBulkReads() {
    val data = byteArrayOf(1, 2)
    var calls = 0
    val source = RandomAccessSource { destination, destinationOffset, length, sourceOffset ->
      if (calls++ == 0) return@RandomAccessSource 0
      if (sourceOffset >= data.size) return@RandomAccessSource -1
      val count = minOf(length.toLong(), data.size - sourceOffset).toInt()
      data.copyInto(
        destination,
        destinationOffset,
        sourceOffset.toInt(),
        sourceOffset.toInt() + count,
      )
      count
    }
    val stream = newRandomAccessInputStream(source, data.size.toLong())

    assertThat(stream.read()).isEqualTo(1)
    assertThat(stream.read(ByteArray(0), 0, 0)).isEqualTo(0)
    val remaining = ByteArray(1)
    assertThat(stream.read(remaining, 0, 1)).isEqualTo(1)
    assertThat(remaining).isEqualTo(byteArrayOf(2))
    assertThat(stream.read()).isEqualTo(-1)
    assertThat(stream.read(ByteArray(1), 0, 1)).isEqualTo(-1)

    val prematurelyEnded = newRandomAccessInputStream(RandomAccessSource { _, _, _, _ -> -1 }, 1)
    assertThat(prematurelyEnded.read(ByteArray(1), 0, 1)).isEqualTo(-1)
  }

  private fun newRandomAccessInputStream(source: RandomAccessSource, size: Long): InputStream {
    val streamClass = Class.forName("kage.RandomAccessSourceInputStream")
    val constructor =
      streamClass.getDeclaredConstructor(
        RandomAccessSource::class.java,
        Long::class.javaPrimitiveType,
      )
    constructor.isAccessible = true
    return constructor.newInstance(source, size) as InputStream
  }

  @Test
  fun testEncryptDecryptScrypt() {
    val recipients = listOf(ScryptRecipient("mypass1".toByteArray(), workFactor = 2))

    val bais = ByteArrayInputStream("this is my file".toByteArray())
    val baos = ByteArrayOutputStream()

    Age.encryptStream(recipients, bais, baos, generateArmor = false)

    val identity = ScryptIdentity("mypass1".toByteArray())

    val encryptedInput = ByteArrayInputStream(baos.toByteArray())
    val decryptedOutput = ByteArrayOutputStream()

    Age.decryptStream(listOf(identity), encryptedInput, decryptedOutput)

    assertThat(decryptedOutput.toByteArray().decodeToString()).isEqualTo("this is my file")
  }

  @Test
  fun testEncryptDecryptX25519() {
    val (recipient, identity) = genX25519Identity()

    val recipients = listOf(recipient)

    val bais = ByteArrayInputStream("this is my file".toByteArray())
    val baos = ByteArrayOutputStream()

    Age.encryptStream(recipients, bais, baos)

    val encryptedInput = ByteArrayInputStream(baos.toByteArray())
    val decryptedOutput = ByteArrayOutputStream()

    Age.decryptStream(listOf(identity), encryptedInput, decryptedOutput)

    assertThat(decryptedOutput.toByteArray().decodeToString()).isEqualTo("this is my file")
  }

  @Test
  fun testEncryptWithOutputStreamReturnValue() {
    val (recipient, identity) = genX25519Identity()

    val recipients = listOf(recipient)

    val baos = ByteArrayOutputStream()

    val now = System.currentTimeMillis()
    Age.encryptStream(recipients, baos).use { output ->
      output.write("this is my ".toByteArray())
      output.write("dynamically generated data. ".toByteArray())
      output.write("Time $now".toByteArray())
    }

    val encryptedInput = ByteArrayInputStream(baos.toByteArray())
    val decryptedOutput = ByteArrayOutputStream()

    Age.decryptStream(listOf(identity), encryptedInput, decryptedOutput)

    assertThat(decryptedOutput.toByteArray().decodeToString())
      .isEqualTo("this is my dynamically generated data. Time $now")
  }

  @Test
  fun testScryptEncryptDecryptExactBlockSizeMultiple() {
    val (recipient, identity) = genX25519Identity()

    // Encrypt exactly 2 chunks
    val i = ByteArray(CHUNK_SIZE * 2)
    SecureRandom().nextBytes(i)

    val bais = ByteArrayInputStream(i)
    val baos = ByteArrayOutputStream()

    Age.encryptStream(listOf(recipient), bais, baos)

    val encryptedInput = ByteArrayInputStream(baos.toByteArray())
    val decryptedOutput = ByteArrayOutputStream()

    Age.decryptStream(listOf(identity), encryptedInput, decryptedOutput)

    assertThat(decryptedOutput.toByteArray()).asList().containsExactlyElementsIn(i.asList())
  }

  @Test
  fun testScryptEncryptDecryptExactBlock() {
    val (recipient, identity) = genX25519Identity()

    // Encrypt exactly 1 chunk
    val i = ByteArray(CHUNK_SIZE)
    SecureRandom().nextBytes(i)

    val bais = ByteArrayInputStream(i)
    val baos = ByteArrayOutputStream()

    Age.encryptStream(listOf(recipient), bais, baos)

    val encryptedInput = ByteArrayInputStream(baos.toByteArray())
    val decryptedOutput = ByteArrayOutputStream()

    Age.decryptStream(listOf(identity), encryptedInput, decryptedOutput)

    assertThat(decryptedOutput.toByteArray()).asList().containsExactlyElementsIn(i.asList())
  }

  @Test
  fun testEncryptDecryptAgeFile() {
    val (recipient, identity) = genX25519Identity()

    val bais = ByteArrayInputStream("this is my file".toByteArray())
    val ageFile = Age.encrypt(listOf(recipient), bais)

    val out = Age.decrypt(identity, ageFile)

    assertThat(out.readAllBytes().decodeToString()).isEqualTo("this is my file")
  }

  @Test
  fun testDecryptRejectsTruncatedInMemoryPayloadNonce() {
    val (recipient, identity) = genX25519Identity()
    val ageFile = Age.encrypt(listOf(recipient), ByteArrayInputStream(ByteArray(0)))

    for (nonceLength in 0 until 16) {
      val truncated = AgeFile(ageFile.header, ageFile.body.copyOf(nonceLength))
      assertThrows<InvalidNonceException> { Age.decrypt(identity, truncated) }
    }
  }

  @Test
  fun testEncryptDecryptEmptyPayload() {
    val (recipient, identity) = genX25519Identity()

    val bais = ByteArrayInputStream(ByteArray(0))
    val ageFile = Age.encrypt(listOf(recipient), bais)

    val out = Age.decrypt(identity, ageFile)

    assertThat(out.readAllBytes()).hasLength(0)
  }

  @Test
  fun testTriesMultipleIdentities() {
    val (recipient, identity) = genX25519Identity()
    val (otherRecipient, otherIdentity) = genX25519Identity()

    val payload = ByteArray(1023)
    SecureRandom().nextBytes(payload)

    val bais = ByteArrayInputStream(payload)
    val ageFile = Age.encrypt(listOf(otherRecipient, recipient), bais)

    val out = Age.decrypt(identity, ageFile)
    assertThat(out.readAllBytes()).asList().containsExactlyElementsIn(payload.asList())

    val otherOut = Age.decrypt(otherIdentity, ageFile)
    assertThat(otherOut.readAllBytes()).asList().containsExactlyElementsIn(payload.asList())
  }

  @Test
  fun testTriesMultipleIdentitiesWhenNotAllDecrypt() {
    val (recipient, identity) = genX25519Identity()
    val (_, otherIdentity) = genX25519Identity()

    val payload = ByteArray(1023)
    SecureRandom().nextBytes(payload)

    val bais = ByteArrayInputStream(payload)
    val ageFile = Age.encrypt(listOf(recipient), bais)

    val out = Age.decrypt(listOf(otherIdentity, identity), ageFile)
    assertThat(out.readAllBytes()).asList().containsExactlyElementsIn(payload.asList())
  }

  @Test
  fun testScryptIdentityIsTheOnlyIdentity() {
    val (recipient, _) = genX25519Identity()
    val scryptRecipient = ScryptRecipient("mypass1".toByteArray())

    val payload = ByteArray(1023)
    SecureRandom().nextBytes(payload)

    val bais = ByteArrayInputStream(payload)

    assertThrows<InvalidScryptRecipientException> {
      Age.encrypt(listOf(recipient, scryptRecipient), bais)
    }
  }

  @Test
  fun testDecryptAgeGoAgeFileX25519() {
    val ageGoEncrypted =
      Base64.decode(
        """
        YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSB0YWtyekFwWXdUWXc4TVBPcTlyMUU3UUpl
        S0dQR3RRbURubzJ5L0k5WERFCms5ZnlnMVg3WXVUeXdOU2NlYnExeWV0aXJLanpuMjBUZWk0VlFv
        WUZSR28KLS0tICtlcGZtVE13TmdVMjZrdVZLVUlTYXlWQXpDV200a0ZwNnN2eWk1Wk1VdmsKGhQA
        6bs5tBCG4FteXxjzEzxWhw4opD1bsn9vUqSXTqQN0lt9vgoXYPT8kgBAfQFKhWngGwIrYVzHslpq
        """
          .trimIndent()
      )

    val agePrivateKey =
      X25519Identity.decode(
        "AGE-SECRET-KEY-1M4FTVTZNTJKMXLW2Q6P3L5K2EZ3SFN856KNJFYNVY6UC6LPR0XYSKZV9EP"
      )

    val ageFile = AgeFile.parse(ByteArrayInputStream(ageGoEncrypted))

    val decryptedStream = Age.decrypt(agePrivateKey, ageFile)

    val decrypted = decryptedStream.readAllBytes().decodeToString()

    assertThat(decrypted).isEqualTo("this was encrypted by age.go")
  }

  @Test
  fun testDecryptAgeGoAgeFileScrypt() {
    val ageGoEncrypted =
      Base64.decode(
        """
        YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdCAxeTNqOTFEZU1WZ051WjFPQlVCbEJnIDE4
        CnI3Nm1kekNyTWphdTU2MFBlOVRJeU41ZklVNkFqOVdXQStWNzFxaDJ2Z00KLS0tIFdJaU9UNUVz
        NjViOE1CbEU5ZHVTOHZLWlJLNjQvZE5KSzRQbkRzTWtxaGsKPyFHbFyyZBLyV8FdaFVi/qIBFclK
        3Z1g750U9RBWS/vY33fIBOjRrnzj5scCgrI1OI0U5Etx91NUXSpALiDXCLtMpKQ1
        """
          .trimIndent()
      )

    val identity = ScryptIdentity("somepass".toByteArray())

    val ageFile = AgeFile.parse(ByteArrayInputStream(ageGoEncrypted))

    val decryptedStream = Age.decrypt(identity, ageFile)

    val decrypted = decryptedStream.readAllBytes().decodeToString()

    assertThat(decrypted).isEqualTo("[scrypt] this was encrypted by age.go")
  }

  @Test
  fun testEncryptToAgeGoX25519() {
    val agePublicKey =
      X25519Recipient.decode("age1z2fw2ks7jp7ak3tjven6kxd53m7lxgmn9j7nrt0gfmewcr4sav9sp2n34j")

    val ciphertextStream = ByteArrayOutputStream()

    val payload = "this was encrypted by kage"

    Age.encryptStream(
      listOf(agePublicKey),
      ByteArrayInputStream(payload.toByteArray()),
      ciphertextStream,
    )

    val ciphertext = Base64.toBase64String(ciphertextStream.toByteArray())

    // TODO: Test this using an integration test calling age.go
    println(ciphertext)
  }

  @Test
  fun noIdentities() {
    val (recipient, _) = genX25519Identity()

    val inputStream = ByteArrayInputStream("this is my file".toByteArray())
    val ageFile = Age.encrypt(listOf(recipient), inputStream)

    assertThrows<NoIdentitiesException> { Age.decrypt(emptyList(), ageFile) }
  }

  /**
   * Scrypt-like recipient that returns a hard-coded value on wrapping, allowing assertions against
   * it.
   */
  private class TestRecipient(private val labels: List<String>) : Recipient, RecipientWithLabels {
    override fun wrap(fileKey: ByteArray): List<AgeStanza> {
      fail("Should never be called")
    }

    override fun wrapWithLabels(fileKey: ByteArray): Pair<List<AgeStanza>, List<String>> {
      return Pair(listOf(AgeStanza("Test", emptyList(), ByteArray(16))), labels)
    }
  }

  /**
   * Spin on `io.Discard` from Golang which discards all writes, but instead this reports EOF on all
   * reads.
   */
  private object Discard : InputStream() {
    override fun read(): Int {
      return -1
    }
  }

  @Test
  fun labels() {
    val scrypt = ScryptRecipient("xxx".toByteArray())
    val x25519 = X25519Identity.new().recipient()
    val pqc = TestRecipient(listOf("postquantum"))
    val pqcAndFoo = TestRecipient(listOf("postquantum", "foo"))
    val fooAndPqc = TestRecipient(listOf("foo", "postquantum"))

    assertThrows<InvalidScryptRecipientException> { Age.encrypt(listOf(scrypt, scrypt), Discard) }
    assertThrows<InvalidScryptRecipientException> { Age.encrypt(listOf(scrypt, x25519), Discard) }
    assertThrows<InvalidScryptRecipientException> { Age.encrypt(listOf(x25519, scrypt), Discard) }
    assertThrows<InvalidScryptRecipientException> { Age.encrypt(listOf(pqc, x25519), Discard) }
    assertThrows<InvalidScryptRecipientException> { Age.encrypt(listOf(x25519, pqc), Discard) }
    assertDoesNotThrow { Age.encrypt(listOf(pqc, pqc), Discard) }
    assertDoesNotThrow { Age.encrypt(listOf(pqc), Discard) }
    assertThrows<InvalidScryptRecipientException> { Age.encrypt(listOf(pqcAndFoo, pqc), Discard) }
    assertThrows<InvalidScryptRecipientException> { Age.encrypt(listOf(pqc, pqcAndFoo), Discard) }
    assertThrows<InvalidScryptRecipientException> {
      Age.encrypt(listOf(pqc, pqc, pqcAndFoo), Discard)
    }
    assertDoesNotThrow { Age.encrypt(listOf(pqcAndFoo, pqcAndFoo), Discard) }
    assertDoesNotThrow { Age.encrypt(listOf(fooAndPqc, pqcAndFoo), Discard) }
  }
}
