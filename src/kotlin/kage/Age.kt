/**
 * Copyright 2022 The kage Authors. All rights reserved. Use of this source code is governed by
 * either an Apache 2.0 or MIT license at your discretion, that can be found in the LICENSE-APACHE
 * or LICENSE-MIT files respectively.
 */
package kage

import java.io.BufferedInputStream
import java.io.BufferedReader
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.io.SequenceInputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Collections
import kage.crypto.mlkem.MlKem768X25519Identity
import kage.crypto.mlkem.MlKem768X25519Recipient
import kage.crypto.scrypt.ScryptRecipient
import kage.crypto.stream.ArmorInputStream
import kage.crypto.stream.ArmorOutputStream
import kage.crypto.stream.DecryptInputStream
import kage.crypto.stream.EncryptInputStream
import kage.crypto.stream.EncryptOutputStream
import kage.crypto.stream.RandomAccessSource
import kage.crypto.stream.SeekableDecrypt
import kage.crypto.x25519.X25519Identity
import kage.crypto.x25519.X25519Recipient
import kage.errors.IncorrectHMACException
import kage.errors.IncorrectIdentityException
import kage.errors.InvalidHMACHeaderException
import kage.errors.InvalidIdentityFileException
import kage.errors.InvalidNonceException
import kage.errors.InvalidRecipientFileException
import kage.errors.InvalidScryptRecipientException
import kage.errors.NoIdentitiesException
import kage.errors.NoRecipientsException
import kage.errors.ScryptIdentityException
import kage.format.AgeFile
import kage.format.AgeHeader
import kage.format.AgeKeyFile
import kage.format.AgeStanza
import kage.utils.readFully

/** Encrypts and decrypts data using the age file format. */
public object Age {
  internal const val FILE_KEY_SIZE: Int = 16
  private val pqcPolicy = PqcPolicy(SystemPropertyAgeConfig)
  private const val STREAM_NONCE_SIZE = 16
  private const val HMAC_SIZE = 32
  private const val KEY_FILE_SIZE_LIMIT = 1 shl 24 // 16 MiB
  private const val BECH32_SEPARATOR = "1"
  private const val X25519_IDENTITY_PREFIX = AgeKeyFile.AGE_SECRET_KEY_PREFIX + BECH32_SEPARATOR
  private const val MLKEM768_X25519_IDENTITY_PREFIX =
    MlKem768X25519Identity.AGE_SECRET_KEY_PQ_PREFIX + BECH32_SEPARATOR
  private const val X25519_RECIPIENT_PREFIX = AgeKeyFile.AGE_PUBLIC_KEY_PREFIX + BECH32_SEPARATOR
  private const val MLKEM768_X25519_RECIPIENT_PREFIX =
    MlKem768X25519Recipient.AGE_PUBLIC_KEY_PQ_PREFIX + BECH32_SEPARATOR

  /**
   * Starts encrypting data for [recipients] to [outputStream].
   *
   * Write plaintext to the returned stream, then close it to finish the encrypted payload and close
   * [outputStream]. Set [generateArmor] to emit ASCII-armored ciphertext.
   */
  @JvmStatic
  public fun encryptStream(
    recipients: List<Recipient>,
    outputStream: OutputStream,
    generateArmor: Boolean = false,
  ): OutputStream {
    val dstStream = if (generateArmor) ArmorOutputStream(outputStream) else outputStream

    val (_, stream) = encryptInternal(recipients, dstStream)

    return stream
  }

  /**
   * Encrypts all data from [inputStream] for [recipients] and writes it to [outputStream].
   *
   * After encryption setup succeeds, this method closes both streams. Set [generateArmor] to emit
   * ASCII-armored ciphertext.
   */
  @JvmStatic
  public fun encryptStream(
    recipients: List<Recipient>,
    inputStream: InputStream,
    outputStream: OutputStream,
    generateArmor: Boolean = false,
  ) {
    encryptStream(recipients, outputStream, generateArmor).use { output ->
      inputStream.use { input -> input.copyTo(output) }
    }
  }

  /**
   * Encrypts [plainText] for [recipients] and returns the resulting in-memory age file.
   *
   * After encryption setup succeeds, this method closes [plainText]. Prefer [encryptStream] for
   * large plaintexts.
   */
  @JvmStatic
  public fun encrypt(recipients: List<Recipient>, plainText: InputStream): AgeFile {
    val out = ByteArrayOutputStream()

    val (header, stream) = encryptInternal(recipients, out, writeHeaders = false)

    stream.use { output -> plainText.use { input -> input.copyTo(output) } }

    return AgeFile(header, out.toByteArray())
  }

  /**
   * Returns a stream that encrypts [plainText] for [recipients] as it's read.
   *
   * Nothing is encrypted until the returned stream is read. Prefer [encryptStream] when writing to
   * an [OutputStream] directly.
   */
  @JvmStatic
  public fun encryptReader(recipients: List<Recipient>, plainText: InputStream): InputStream {
    val (ageHeader, fileKey) = buildHeader(recipients)

    val headerBytes = ByteArrayOutputStream()
    headerBytes.bufferedWriter().use { writer -> ageHeader.write(writer) }

    val nonce = ByteArray(STREAM_NONCE_SIZE)
    SecureRandom().nextBytes(nonce)
    val streamKey = Primitives.streamKey(fileKey, nonce)

    return SequenceInputStream(
      Collections.enumeration(
        listOf(
          ByteArrayInputStream(headerBytes.toByteArray()),
          ByteArrayInputStream(nonce),
          EncryptInputStream(streamKey, plainText),
        )
      )
    )
  }

  /**
   * Decrypts an age stream using one of [identities] and writes the plaintext to [dstStream].
   *
   * Accepts binary and ASCII-armored ciphertext. After setup succeeds, closes both [srcStream] and
   * [dstStream].
   */
  @JvmStatic
  public fun decryptStream(
    identities: List<Identity>,
    srcStream: InputStream,
    dstStream: OutputStream,
  ) {
    // Parse only the header, then stream the payload — avoids buffering the whole body in memory.
    decryptStreamInternal(identities, decodeArmor(srcStream).buffered(), dstStream)
  }

  /**
   * Returns a stream that decrypts [ageFile] with one of [identities].
   *
   * Close the returned stream when finished. Prefer [decryptStream] when the ciphertext is already
   * available as a stream.
   */
  @JvmStatic
  public fun decrypt(identities: List<Identity>, ageFile: AgeFile): InputStream =
    decryptInternal(identities, ageFile)

  /** Returns a stream that decrypts [ageFile] with [identity]. */
  @JvmStatic
  public fun decrypt(identity: Identity, ageFile: AgeFile): InputStream =
    decryptInternal(listOf(identity), ageFile)

  /**
   * Extracts the detached header from the age file in [srcStream].
   *
   * Accepts binary and ASCII-armored ciphertext and returns the header in binary form. Buffering
   * may read ahead into the payload. Use [decryptHeader] to decrypt the header separately.
   *
   * This is a low-level method that most users won't need.
   */
  @JvmStatic
  public fun extractHeader(srcStream: InputStream): ByteArray {
    val header = AgeHeader.parse(decodeArmor(srcStream).buffered())

    val out = ByteArrayOutputStream()
    out.bufferedWriter().use { writer -> header.write(writer) }

    return out.toByteArray()
  }

  /**
   * Decrypts a detached [header] with one of [identities] and returns its file key.
   *
   * Obtain [header] with [extractHeader].
   *
   * The file key can be handed to [InjectedFileKeyIdentity] to decrypt the corresponding payload.
   * It is the caller's responsibility to keep track of which file the returned key decrypts, and to
   * ensure it is not used for any other purpose.
   *
   * This is a low-level method that most users won't need.
   */
  @JvmStatic
  public fun decryptHeader(header: ByteArray, identities: List<Identity>): ByteArray =
    resolveFileKey(identities, AgeHeader.parse(ByteArrayInputStream(header).buffered()))

  /**
   * Opens an age file at [source] ([encryptedSize] bytes) for random access with one of
   * [identities]. Unlike [decryptStream], [source] must be raw binary; armor is not handled.
   *
   * [encryptedSize] must be the exact length of the encrypted file, and [source] must not change
   * for the lifetime of the returned [SeekableDecrypt]; both are trusted, not re-validated per
   * read.
   *
   * This is a low-level method that most users won't need.
   */
  @JvmStatic
  public fun decryptSeekable(
    identities: List<Identity>,
    source: RandomAccessSource,
    encryptedSize: Long,
  ): SeekableDecrypt {
    val headerStream = RandomAccessSourceInputStream(source, encryptedSize).buffered()
    val header = AgeHeader.parse(headerStream)
    val fileKey = resolveFileKey(identities, header)

    val nonce = readPayloadNonce(headerStream)

    // Re-serialize to measure the header length: BufferedInputStream's read-ahead may have
    // already pulled past the header boundary, so the stream's own position isn't reliable.
    val headerBytes = ByteArrayOutputStream()
    headerBytes.bufferedWriter().use { writer -> header.write(writer) }
    val payloadOffset = headerBytes.size().toLong() + STREAM_NONCE_SIZE
    val payloadSize = encryptedSize - payloadOffset

    val streamKey = Primitives.streamKey(fileKey, nonce)
    return SeekableDecrypt(streamKey, source, payloadOffset, payloadSize)
  }

  /**
   * Parses [X25519Identity] and [MlKem768X25519Identity] lines from [reader].
   *
   * Ignores blank lines and lines starting with `#` after trimming whitespace. Limits the input to
   * 16,777,216 characters, counting one extra character per line, and requires an identity.
   *
   * @throws InvalidIdentityFileException if the input is too large, empty, or contains an invalid
   *   identity
   */
  @JvmStatic
  public fun parseIdentities(reader: BufferedReader): List<Identity> {
    val identities = mutableListOf<Identity>()
    var bytesRead = 0
    var lineIndex = 0
    while (true) {
      val rawLine =
        readBoundedLine(reader, KEY_FILE_SIZE_LIMIT - bytesRead) {
          throw InvalidIdentityFileException("identities file exceeds the 16 MiB size limit")
        } ?: break
      bytesRead += rawLine.length + 1
      lineIndex++
      val line = rawLine.trim()
      if (line.isEmpty() || line.startsWith("#")) continue
      val lineNumber = lineIndex
      val identity =
        try {
          when {
            line.startsWith(X25519_IDENTITY_PREFIX) -> X25519Identity.decode(line)
            line.startsWith(MLKEM768_X25519_IDENTITY_PREFIX) -> MlKem768X25519Identity.decode(line)
            else -> throw InvalidIdentityFileException("unknown identity type")
          }
        } catch (_: Exception) {
          // Decoder errors can include the supplied secret key. Do not retain them as a cause.
          throw InvalidIdentityFileException("invalid identity on line $lineNumber")
        }
      identities.add(identity)
    }
    if (identities.isEmpty()) throw InvalidIdentityFileException("no identities found")
    return identities
  }

  /** Reads one line without allowing it to exceed the remaining key-file size budget. */
  private fun readBoundedLine(
    reader: BufferedReader,
    remaining: Int,
    onLimitExceeded: () -> Nothing,
  ): String? {
    val line = StringBuilder()
    while (true) {
      val char = reader.read()
      if (char == -1) return if (line.isEmpty()) null else line.toString()
      if (char == '\n'.code || char == '\r'.code) {
        if (line.length + 1 > remaining) onLimitExceeded()
        if (char == '\r'.code) {
          reader.mark(1)
          if (reader.read() != '\n'.code) reader.reset()
        }
        return line.toString()
      }
      if (line.length + 2 > remaining) onLimitExceeded()
      line.append(char.toChar())
    }
  }

  /**
   * Parses [X25519Recipient] and [MlKem768X25519Recipient] lines from [reader].
   *
   * Ignores blank lines and lines starting with `#` after trimming whitespace. Limits the input to
   * 16,777,216 characters, counting one extra character per line, and requires a recipient.
   *
   * @throws InvalidRecipientFileException if the input is too large, empty, or has an unknown
   *   recipient type
   */
  @JvmStatic
  public fun parseRecipients(reader: BufferedReader): List<Recipient> {
    val recipients = mutableListOf<Recipient>()
    var bytesRead = 0
    while (true) {
      val rawLine =
        readBoundedLine(reader, KEY_FILE_SIZE_LIMIT - bytesRead) {
          throw InvalidRecipientFileException("recipients file exceeds the 16 MiB size limit")
        } ?: break
      bytesRead += rawLine.length + 1
      val line = rawLine.trim()
      if (line.isEmpty() || line.startsWith("#")) continue
      recipients.add(
        when {
          line.startsWith(MLKEM768_X25519_RECIPIENT_PREFIX) -> MlKem768X25519Recipient.decode(line)
          line.startsWith(X25519_RECIPIENT_PREFIX) -> X25519Recipient.decode(line)
          else -> throw InvalidRecipientFileException("unknown recipient type: $line")
        }
      )
    }
    if (recipients.isEmpty()) throw InvalidRecipientFileException("no recipients found")
    return recipients
  }

  private fun encryptInternal(
    recipients: List<Recipient>,
    dst: OutputStream,
    writeHeaders: Boolean = true,
  ): Pair<AgeHeader, OutputStream> {
    val (ageHeader, fileKey) = buildHeader(recipients)

    val nonce = ByteArray(STREAM_NONCE_SIZE)
    SecureRandom().nextBytes(nonce)

    if (writeHeaders) {
      val writer = dst.bufferedWriter()
      ageHeader.write(writer)
      // Need to flush the wrapping stream before writing again to the underlying stream
      writer.flush()
    }

    dst.write(nonce)

    val streamKey = Primitives.streamKey(fileKey, nonce)

    return Pair(ageHeader, EncryptOutputStream(streamKey, dst))
  }

  private fun buildHeader(recipients: List<Recipient>): Pair<AgeHeader, ByteArray> {
    if (recipients.isEmpty()) {
      throw NoRecipientsException("No recipients specified")
    }

    val fileKey = generateFileKey()
    val stanzas = mutableListOf<AgeStanza>()
    var labels = emptyList<String>()
    var hasNonScryptRecipient = false

    for (idx in 0 until recipients.size) {
      val recipient = requireNotNull(recipients[idx])
      val (s, l) = wrapWithLabels(recipient, fileKey)
      val sorted = l.sorted()
      if (recipient !is ScryptRecipient) hasNonScryptRecipient = true
      stanzas.addAll(s.map { AgeStanza(it.type, it.args.toList(), it.body.copyOf()) })
      if (idx == 0) {
        labels = sorted
        continue
      }
      if (labels != sorted) {
        throw InvalidScryptRecipientException("incompatible scrypt recipients")
      }
    }

    if (stanzas.isEmpty()) throw NoRecipientsException("No recipient stanzas produced")
    stanzas.forEach { it.validateTokens() }
    if (stanzas.size != 1 && stanzas.any { it.type == ScryptRecipient.SCRYPT_STANZA_TYPE }) {
      throw InvalidScryptRecipientException("an scrypt stanza must be the only recipient")
    }

    // All recipients have the same labels after the compatibility check above.
    pqcPolicy.check(hasNonScryptRecipient && "postquantum" !in labels, decrypt = false) {
      recipients.mapNotNull { if (it is ScryptRecipient) null else it.javaClass.name }
    }
    return Pair(AgeHeader.withMac(stanzas, fileKey), fileKey)
  }

  private fun wrapWithLabels(
    recipient: Recipient,
    fileKey: ByteArray,
  ): Pair<List<AgeStanza>, List<String>> {
    if (recipient is RecipientWithLabels) {
      return recipient.wrapWithLabels(fileKey)
    }
    return Pair(recipient.wrap(fileKey), emptyList())
  }

  private fun generateFileKey(): ByteArray {
    val fileKey = ByteArray(FILE_KEY_SIZE)
    SecureRandom().nextBytes(fileKey)
    return fileKey
  }

  // Unwraps the file key from [header] with the first matching identity and authenticates the
  // header against it. Shared by every decryption entry point so they cannot drift apart.
  private fun resolveFileKey(identities: List<Identity>, header: AgeHeader): ByteArray {
    if (identities.isEmpty()) throw NoIdentitiesException("no identities specified")

    header.recipients.forEach { stanza ->
      if (stanza.type == ScryptRecipient.SCRYPT_STANZA_TYPE && header.recipients.size != 1)
        throw ScryptIdentityException("an scrypt identity must be the only one")
    }

    if (header.mac.size != HMAC_SIZE) throw InvalidHMACHeaderException("invalid header mac")

    val exceptions = mutableListOf<Exception>()
    var unwrappedCandidate = false

    for (identity in identities) {
      val fileKey =
        try {
          identity.unwrap(header.recipients)
        } catch (err: IncorrectIdentityException) {
          exceptions.add(err)
          continue
        }

      unwrappedCandidate = true
      val calculatedMac = Primitives.headerMAC(fileKey, header)
      if (MessageDigest.isEqual(header.mac, calculatedMac)) {
        val stanzas = header.recipients
        pqcPolicy.check(stanzas.any { isInsecureStanzaType(it.type) }, decrypt = true) {
          stanzas.mapNotNull { if (isInsecureStanzaType(it.type)) it.type else null }
        }
        return fileKey
      }
    }

    if (unwrappedCandidate) throw IncorrectHMACException("bad header MAC")
    throw exceptions.reduce { acc, exception -> acc.apply { addSuppressed(exception) } }
  }

  private fun isInsecureStanzaType(type: String): Boolean =
    type != ScryptRecipient.SCRYPT_STANZA_TYPE &&
      type != MlKem768X25519Recipient.MLKEM768X25519_STANZA_TYPE

  // Wraps [srcStream] in an ArmorInputStream when it starts with an armor header, so that callers
  // always read binary age data.
  private fun decodeArmor(srcStream: InputStream): InputStream {
    val markSupportedStream =
      if (srcStream.markSupported()) srcStream else BufferedInputStream(srcStream)

    // Check if the InputStream contains whitespace + header
    // Read one byte past the longest valid whitespace + header prefix to distinguish a complete
    // opening line from a header followed by a suffix.
    val readLimit = ArmorInputStream.MAX_WHITESPACE + ArmorInputStream.HEADER.length + 1
    markSupportedStream.mark(readLimit)

    val initialBytes = ByteArray(readLimit)
    val bytesRead = markSupportedStream.readFully(initialBytes)
    if (bytesRead == 0) {
      throw InvalidHMACHeaderException("stream was too short")
    }
    val initialString = String(initialBytes, 0, bytesRead)

    markSupportedStream.reset()

    var leadingWhitespace = 0
    val firstNonWhitespaceLine =
      initialString
        .lineSequence()
        .dropWhile { line ->
          line.trim().isEmpty().also { isWhitespace ->
            if (isWhitespace) leadingWhitespace += line.length + 1
          }
        }
        .firstOrNull()
    val startsWithArmorHeader =
      firstNonWhitespaceLine == ArmorInputStream.HEADER &&
        leadingWhitespace <= ArmorInputStream.MAX_WHITESPACE

    return if (startsWithArmorHeader) ArmorInputStream(markSupportedStream) else markSupportedStream
  }

  private fun readPayloadNonce(stream: InputStream): ByteArray {
    val nonce = ByteArray(STREAM_NONCE_SIZE)
    if (stream.readFully(nonce) != nonce.size)
      throw InvalidNonceException("could not read payload nonce: stream truncated")
    return nonce
  }

  private fun decryptInternal(identities: List<Identity>, ageFile: AgeFile): InputStream {
    val fileKey = resolveFileKey(identities, ageFile.header)

    val nonce = readPayloadNonce(ByteArrayInputStream(ageFile.body))

    val streamKey = Primitives.streamKey(fileKey, nonce)

    val bis = ByteArrayInputStream(ageFile.body)
    bis.skip(STREAM_NONCE_SIZE.toLong())

    return DecryptInputStream(streamKey, bis)
  }

  // Streaming counterpart of decryptInternal: parses the header off [src], then decrypts the
  // remaining live stream chunk-by-chunk into [dstStream] without holding the body in memory.
  private fun decryptStreamInternal(
    identities: List<Identity>,
    src: BufferedInputStream,
    dstStream: OutputStream,
  ) {
    val header = AgeHeader.parse(src)

    val fileKey = resolveFileKey(identities, header)

    val nonce = readPayloadNonce(src)

    val streamKey = Primitives.streamKey(fileKey, nonce)

    DecryptInputStream(streamKey, src).use { decrypted ->
      dstStream.use { dst -> decrypted.copyTo(dst) }
    }
  }
}

/** Presents a [RandomAccessSource] as a plain sequential stream, bounded to [size] bytes. */
private class RandomAccessSourceInputStream(
  private val source: RandomAccessSource,
  private val size: Long,
) : InputStream() {
  private var position = 0L

  override fun read(): Int {
    val single = ByteArray(1)
    return if (read(single, 0, 1) <= 0) -1 else single[0].toInt() and 0xFF
  }

  override fun read(b: ByteArray, off: Int, len: Int): Int {
    if (len == 0) return 0
    if (position >= size) return -1
    var n: Int
    do {
      val toRead = minOf(len.toLong(), size - position).toInt()
      n = source.readAt(b, off, toRead, position)
    } while (n == 0)
    if (n < 0) return -1
    position += n
    return n
  }
}
