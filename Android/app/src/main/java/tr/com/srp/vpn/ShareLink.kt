package tr.com.srp.vpn

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import org.brotli.dec.BrotliInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Base64

/** A shared WaterWall config, as SRPWaterWallNodeChain JSONFromShareText reads it on iOS (same messages) */
object ShareLink {
    private const val LIMIT = 1048576

    /** The JSON of `ww://js/<json>`, `ww://br/<Brotli, unpadded Base64URL>` or of the JSON text itself; or the problem */
    fun jsonFromShareText(text: String?): Pair<String?, String?> {
        val trimmed = text?.trim().orEmpty()
        val json: String? = when {
            trimmed.isEmpty() -> return null to "There is no text to import."
            !trimmed.startsWith("ww://", ignoreCase = true) -> trimmed
            trimmed.startsWith("ww://js/", ignoreCase = true) -> trimmed.substring(8).let { payload ->
                // A link may carry the JSON percent-encoded
                if (payload.startsWith("{")) payload else runCatching { URLDecoder.decode(payload.replace("+", "%2B"), "UTF-8") }.getOrDefault(payload)
            }
            trimmed.startsWith("ww://br/", ignoreCase = true) -> {
                val compressed = runCatching { Base64.getUrlDecoder().decode(trimmed.substring(8)) }.getOrNull()
                    ?.takeIf { it.isNotEmpty() } ?: return null to "The ww://br/ link is not valid Base64URL."
                brotliText(compressed) ?: return null to "The ww://br/ link does not hold Brotli-compressed UTF-8 text of at most 1 MB."
            }
            else -> return null to "This WaterWall link is neither ww://js/ nor ww://br/."
        }
        if (json != null && json.length > LIMIT) return null to "The config is larger than 1 MB."
        return json to null
    }

    /** Raw Brotli to UTF-8 text, null when broken, truncated, not UTF-8 or larger than 1 MB */
    private fun brotliText(compressed: ByteArray): String? = runCatching {
        val output = ByteArrayOutputStream()
        BrotliInputStream(ByteArrayInputStream(compressed)).use { input ->
            val buffer = ByteArray(65536)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                output.write(buffer, 0, count)
                if (output.size() > LIMIT) return null
            }
        }
        Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(output.toByteArray())).toString()
    }.getOrNull()

    /** The text of a QR code in ARGB pixels (a photo or screenshot), null when there is none */
    fun qrText(pixels: IntArray, width: Int, height: Int): String? = runCatching {
        val bitmap = BinaryBitmap(HybridBinarizer(RGBLuminanceSource(width, height, pixels)))
        val hints = mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true)
        MultiFormatReader().decode(bitmap, hints).text
    }.getOrNull()?.takeIf { it.isNotEmpty() }
}
