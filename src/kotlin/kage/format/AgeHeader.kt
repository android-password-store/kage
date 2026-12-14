/**
 * Copyright 2021-2022 The kage Authors. All rights reserved. Use of this source code is governed by
 * either an Apache 2.0 or MIT license at your discretion, that can be found in the LICENSE-APACHE
 * or LICENSE-MIT files respectively.
 */
package kage.format

import java.io.BufferedInputStream
import java.io.BufferedWriter
import kage.Primitives
import kage.errors.InvalidFooterException
import kage.errors.InvalidHMACException
import kage.errors.InvalidRecipientException
import kage.errors.InvalidVersionException
import kage.format.AgeFile.Companion.FOOTER_PREFIX
import kage.format.AgeFile.Companion.RECIPIENT_PREFIX
import kage.format.AgeFile.Companion.VERSION_LINE
import kage.format.ParseUtils.splitArgs
import kage.utils.HeaderByteBudget
import kage.utils.HeaderTooLargeException
import kage.utils.LineTooLongException
import kage.utils.UnterminatedLineException
import kage.utils.decodeBase64
import kage.utils.encodeBase64
import kage.utils.readFully
import kage.utils.readLine
import kage.utils.writeNewLine
import kage.utils.writeSpace

/**
 * Holds the authenticated header of an age file.
 *
 * @property recipients stanzas that wrap the file key for each recipient
 * @property mac message authentication code for the serialized header
 */
public class AgeHeader(public val recipients: List<AgeStanza>, public val mac: ByteArray) {

  internal fun write(writer: BufferedWriter) {
    if (mac.isEmpty()) throw InvalidHMACException("MAC must not be empty")
    writeWithoutMac(writer)
    writer.writeSpace()
    writer.write(mac.encodeBase64())
    writer.writeNewLine()
  }

  internal fun writeWithoutMac(writer: BufferedWriter) {
    if (recipients.size > MAX_RECIPIENT_STANZAS)
      throw InvalidRecipientException(
        "too many recipient stanzas: maximum is $MAX_RECIPIENT_STANZAS"
      )
    writer.write(VERSION_LINE)
    writer.writeNewLine()
    for (recipient in recipients) {
      AgeStanza.write(writer, recipient)
    }
    writer.write(FOOTER_PREFIX)
  }

  override fun equals(other: Any?): Boolean {
    if (other == null) return false
    if (other !is AgeHeader) return false

    if (this === other) return true

    if (recipients != other.recipients) return false
    if (!mac.contentEquals(other.mac)) return false

    return true
  }

  override fun hashCode(): Int {
    var result = recipients.hashCode()
    result = 31 * result + mac.contentHashCode()
    return result
  }

  internal companion object {

    internal fun parse(reader: BufferedInputStream): AgeHeader {
      val budget = HeaderByteBudget(MAX_HEADER_BYTES)
      parseVersion(reader, budget)
      val recipients = parseRecipients(reader, budget)
      val mac = parseFooter(reader, budget)
      return AgeHeader(recipients, mac)
    }

    private const val MAX_HEADER_LINE_BYTES = 64 * 1024
    internal const val MAX_HEADER_BYTES = 16 * 1024 * 1024
    internal const val MAX_RECIPIENT_STANZAS = 1024

    private fun readHeaderLine(
      reader: BufferedInputStream,
      budget: HeaderByteBudget? = null,
    ): String? =
      try {
        reader.readLine(MAX_HEADER_LINE_BYTES, budget)
      } catch (e: HeaderTooLargeException) {
        throw InvalidRecipientException("Header exceeds the maximum size", e)
      } catch (e: LineTooLongException) {
        throw InvalidRecipientException("Header line exceeds the maximum length", e)
      }

    internal fun parseVersion(reader: BufferedInputStream) = parseVersion(reader, null)

    private fun parseVersion(reader: BufferedInputStream, budget: HeaderByteBudget?) {
      val versionLine = readHeaderLine(reader, budget)
      parseVersionLine(versionLine)
    }

    /*
     * Age Spec:
     * The first line of the header is age-encryption.org/ followed by an arbitrary version string.
     */
    private fun parseVersionLine(versionLine: String?) {
      if (versionLine != VERSION_LINE)
        throw InvalidVersionException("Version line is not correct: $versionLine")
    }

    internal fun parseRecipients(reader: BufferedInputStream): List<AgeStanza> =
      parseRecipients(reader, HeaderByteBudget(MAX_HEADER_BYTES - VERSION_LINE.length - 1))

    private fun parseRecipients(
      reader: BufferedInputStream,
      budget: HeaderByteBudget,
    ): List<AgeStanza> {
      val recipientList = mutableListOf<AgeStanza>()
      val buf = ByteArray(3)

      while (true) {
        // Add a mark to be able to reset the reader after reading the first 3 characters of the
        // line
        reader.mark(3)
        val peeked = reader.readFully(buf)
        if (peeked == 0)
          throw InvalidRecipientException("End of stream reached while reading recipients")

        val prefix = buf.decodeToString(0, peeked)
        reader.reset()

        if (prefix.startsWith(RECIPIENT_PREFIX)) {
          if (recipientList.size == MAX_RECIPIENT_STANZAS)
            throw InvalidRecipientException(
              "header contains more than $MAX_RECIPIENT_STANZAS recipient stanzas"
            )
          val stanza = AgeStanza.parse(reader, budget)
          recipientList.add(stanza)
        } else if (prefix.startsWith(FOOTER_PREFIX)) {
          if (recipientList.isEmpty())
            throw InvalidRecipientException("Header does not contain any recipient stanzas")
          return recipientList
        } else {
          val unexpectedLine = readHeaderLine(reader, budget)
          throw InvalidRecipientException("Unexpected line found: $unexpectedLine")
        }
      }
    }

    internal fun parseFooter(reader: BufferedInputStream): ByteArray = parseFooter(reader, null)

    private fun parseFooter(
      reader: BufferedInputStream,
      budget: HeaderByteBudget?,
    ): ByteArray {
      val footerLine =
        try {
          reader.readLine(MAX_HEADER_LINE_BYTES, budget, requireNewline = true)
        } catch (e: HeaderTooLargeException) {
          throw InvalidFooterException("Header exceeds the maximum size", e)
        } catch (e: LineTooLongException) {
          throw InvalidFooterException("Footer line exceeds the maximum length", e)
        } catch (e: UnterminatedLineException) {
          throw InvalidFooterException("Footer line is not terminated", e)
        } ?: throw InvalidFooterException("Footer line is empty")
      return parseFooterLine(footerLine)
    }

    /*
     * Age Spec:
     * The header ends with the following line
     * --- encode(HMAC[HKDF["", "header"](file key)](header))
     * where header is the whole header up to the --- mark included.
     */
    internal fun parseFooterLine(footerLine: String): ByteArray {
      val (prefix, args) = splitArgs(footerLine)

      if (prefix != FOOTER_PREFIX)
        throw InvalidFooterException("Footer line does not start with '---': $footerLine")

      // Age does not check if the mac is empty but the mac can never be empty, so let's keep the
      // `isEmpty` check
      if (args.size != 1 || args.first().isEmpty())
        throw InvalidFooterException("Footer line does not contain MAC")

      val mac = args.first().decodeBase64()
      if (mac.size != 32) throw InvalidFooterException("Footer MAC must be 32 bytes")
      return mac
    }

    internal fun withMac(stanzas: List<AgeStanza>, fileKey: ByteArray): AgeHeader {
      val ageHeaderWithoutMac = AgeHeader(stanzas, ByteArray(0))
      val mac = Primitives.headerMAC(fileKey, ageHeaderWithoutMac)

      return AgeHeader(stanzas, mac)
    }
  }
}
