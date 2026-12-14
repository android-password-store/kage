/**
 * Copyright 2021-2022 The kage Authors. All rights reserved. Use of this source code is governed by
 * either an Apache 2.0 or MIT license at your discretion, that can be found in the LICENSE-APACHE
 * or LICENSE-MIT files respectively.
 */
package kage.format

import com.github.michaelbull.result.getOrThrow
import com.github.michaelbull.result.mapError
import com.github.michaelbull.result.runCatching
import java.io.BufferedInputStream
import java.io.BufferedWriter
import java.io.ByteArrayOutputStream
import kage.errors.InvalidArbitraryStringException
import kage.errors.InvalidRecipientException
import kage.format.AgeFile.Companion.BYTES_PER_LINE
import kage.format.AgeFile.Companion.COLUMNS_PER_LINE
import kage.format.AgeFile.Companion.FOOTER_PREFIX
import kage.format.AgeFile.Companion.RECIPIENT_PREFIX
import kage.format.ParseUtils.isValidArbitraryString
import kage.format.ParseUtils.splitArgs
import kage.utils.HeaderByteBudget
import kage.utils.HeaderTooLargeException
import kage.utils.LineTooLongException
import kage.utils.decodeBase64
import kage.utils.encodeBase64
import kage.utils.readFully
import kage.utils.readLine
import kage.utils.writeNewLine
import kage.utils.writeSpace

/**
 * Holds a recipient stanza in an age file header.
 *
 * @property type recipient type name
 * @property args recipient-specific arguments
 * @property body recipient-specific binary body
 */
public class AgeStanza(
  public val type: String,
  public val args: List<String>,
  public val body: ByteArray,
) {

  override fun equals(other: Any?): Boolean {
    if (other == null) return false
    if (other !is AgeStanza) return false

    if (this === other) return true

    if (type != other.type) return false
    if (args != other.args) return false
    if (!body.contentEquals(other.body)) return false

    return true
  }

  override fun hashCode(): Int {
    var result = type.hashCode()
    result = 31 * result + args.hashCode()
    result = 31 * result + body.contentHashCode()
    return result
  }

  internal fun validateTokens() {
    for (token in listOf(type) + args) {
      if (!isValidArbitraryString(token)) {
        throw InvalidArbitraryStringException("Argument: '$token' is not a valid arbitrary string")
      }
    }
  }

  internal fun serializedSize(): Int {
    val recipientLineBytes = 3 + type.length + args.sumOf { it.length + 1 } + 1
    val encodedLength = (body.size * 4 + 2) / 3
    val lines = (encodedLength + COLUMNS_PER_LINE - 1) / COLUMNS_PER_LINE
    val blankLine = if (encodedLength % COLUMNS_PER_LINE == 0) 1 else 0
    return recipientLineBytes + encodedLength + lines + blankLine
  }

  internal companion object {
    @JvmStatic
    internal fun parse(reader: BufferedInputStream): AgeStanza =
      parse(reader, HeaderByteBudget(AgeHeader.MAX_HEADER_BYTES))

    internal fun parse(reader: BufferedInputStream, budget: HeaderByteBudget): AgeStanza {
      // The first line should be a recipient line with at least one argument
      val recipientLine =
        readHeaderLine(reader, budget)
          ?: throw InvalidRecipientException("Line is null, could not parse recipient")

      val (type, args) = parseRecipientLine(recipientLine)

      // Pass the reader object to parse the body of the recipient
      val body = parseBodyLines(reader, budget)

      return AgeStanza(type, args, body)
    }

    @JvmStatic
    internal fun write(writer: BufferedWriter, ageStanza: AgeStanza) {
      writer.write(RECIPIENT_PREFIX)
      writer.writeSpace()
      writer.write(ageStanza.type)
      if (ageStanza.args.isNotEmpty()) {
        writer.writeSpace()
      }
      writer.write(ageStanza.args.joinToString(" "))
      writer.writeNewLine()
      writeBody(writer, ageStanza.body)
    }

    @JvmStatic
    internal fun writeBody(writer: BufferedWriter, body: ByteArray) {
      val encodedBody = body.encodeBase64()
      val lines =
        encodedBody.windowed(
          size = COLUMNS_PER_LINE,
          step = COLUMNS_PER_LINE,
          partialWindows = true,
        )
      lines.forEach {
        writer.write(it)
        writer.writeNewLine()
      }

      if (encodedBody.length % COLUMNS_PER_LINE == 0) writer.writeNewLine()
    }

    /*
     * Age Spec:
     * Each recipient stanza starts with a line beginning with -> and its type name,
     * followed by zero or more SP-separated arguments. The type name and the arguments
     * are arbitrary strings. Unknown recipient types are ignored.
     *
     * Example:
     * ->(RECIPIENT_PREFIX) X25519(TYPE_NAME) 8hWaIUmk67IuRZ41zMk2V9f/w3f5qUnXLL7MGPA+zE8(ARGUMENTS)
     */
    private const val MAX_LINE_BYTES = 64 * 1024
    // The type plus up to 128 arguments, as in age's splitArgs.
    private const val MAX_LINE_TOKENS = 129
    internal const val MAX_STANZA_BODY_BYTES = 1024 * 1024

    private fun readHeaderLine(
      reader: BufferedInputStream,
      budget: HeaderByteBudget?,
    ): String? =
      try {
        reader.readLine(MAX_LINE_BYTES, budget)
      } catch (e: HeaderTooLargeException) {
        throw InvalidRecipientException("Header exceeds the maximum size", e)
      } catch (e: LineTooLongException) {
        throw InvalidRecipientException("Header line exceeds the maximum length", e)
      }

    @JvmStatic
    internal fun parseRecipientLine(recipientLine: String): Pair<String, List<String>> {
      val (prefix, args) = splitArgs(recipientLine)

      if (prefix != RECIPIENT_PREFIX)
        throw InvalidRecipientException("Recipient line does not start with '->': $recipientLine")
      if (args.size > MAX_LINE_TOKENS)
        throw InvalidRecipientException("Recipient line has too many arguments")
      if (args.isEmpty())
        throw InvalidRecipientException("Recipient line does not contain any type: $recipientLine")

      args.forEach { arg ->
        if (!isValidArbitraryString(arg))
          throw InvalidArbitraryStringException("Argument: '$arg' is not a valid arbitrary string")
      }

      // First element is the type name
      val type = args.first()
      // Second is the list of stanza arguments
      val stanzaArgs = args.drop(1)

      return Pair(type, stanzaArgs)
    }

    /* Age Spec:
     * ... The rest of the recipient stanza is a body of canonical base64 from RFC 4648 without padding wrapped at
     * exactly 64 columns.
     */
    @JvmStatic
    internal fun parseBodyLines(
      reader: BufferedInputStream,
      budget: HeaderByteBudget? = null,
    ): ByteArray {
      val body = ByteArrayOutputStream()
      val charArray = ByteArray(3)
      var stopParsing = false

      do {
        // Add a mark to be able to reset the reader after reading the first 3 characters of the
        // line
        reader.mark(3)
        val peeked = reader.readFully(charArray)
        val incompleteString = charArray.decodeToString(0, peeked)

        // Reset the reader back to the start of the line
        reader.reset()

        // Always check using startsWith instead of contains otherwise "\n->" will be a false
        // positive
        if (incompleteString.startsWith(RECIPIENT_PREFIX)) {
          throw InvalidRecipientException("Encountered a new stanza while parsing the current one")
        }
        if (incompleteString.startsWith(FOOTER_PREFIX)) {
          throw InvalidRecipientException("Encountered the footer while parsing the current stanza")
        }

        val line =
          readHeaderLine(reader, budget)
            ?: throw InvalidRecipientException(
              "Line is null, did you forget an extra newline after a full length body chunk?"
            )

        val bytes = runCatching {
          line.decodeBase64()
        }
          .mapError { e -> InvalidRecipientException("error occurred while decoding", e) }
          .getOrThrow()
        if (bytes.size > BYTES_PER_LINE)
          throw InvalidRecipientException("Body line is too long: $line")

        if (body.size() > MAX_STANZA_BODY_BYTES - bytes.size)
          throw InvalidRecipientException("Stanza body exceeds the maximum size")
        body.write(bytes)

        if (bytes.size < BYTES_PER_LINE) stopParsing = true
      } while (!stopParsing)

      return body.toByteArray()
    }
  }
}
