package tr.com.srp.vpn

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.net.URLEncoder

/** ww://js/ and ww://br/ links and QR codes, with the same samples and messages as iOS's SROptionsTests */
class ShareLinkTest {
    private val json = "{\"name\":\"پروفایل اشتراکی\",\"nodes\":[{\"name\":\"input\",\"type\":\"HintConnectionIN\",\"settings\":{},\"next\":\"vless\"},{\"name\":\"vless\",\"type\":\"VlessClient\",\"settings\":{\"uuid\":\"00112233-4455-6677-8899-aabbccddeeff\",\"address\":\"dest_context->address\",\"port\":\"dest_context->port\"},\"next\":\"tls\"},{\"name\":\"tls\",\"type\":\"TlsClient\",\"settings\":{\"sni\":\"vpn.example.com\",\"verify\":true},\"next\":\"uplink\"},{\"name\":\"uplink\",\"type\":\"TcpConnector\",\"settings\":{\"address\":\"vpn.example.com\",\"port\":443,\"nodelay\":true}}]}"
    /** What `brotli -q 11` and unpadded Base64URL make of [json] (scratch sample of 2026-12-11) */
    private val brotliLink = "ww://br/oagPAGJRYMfCEBqNH4dByeYIg4c496S751sLrKn6RwWIL_I0NbZ9CBl9uckwJjYRfC3aLDpdfa1thlyFFw5M8qjhsNsMYh08H9I2loK1bHcVj6HEDzbb8BLd6RcMO9Hf_TV_p85Yr_AuYLB5yBHMiXGlvIugJ5DciTDXh9s5o2n5YCALff-4oIzxYL9zmGBhUhTjZUoOkr-539czQgkyU4Jdhe4Z7N7h28lkOp3N5vPFAgjiQszm11strSZSo9C130CSGe_ztoP7bQcfgh3welgzVk-H32UgG0PBYlNSkKGh99N0QUCZzXV6Eu3L8eLBpk8QDHbD0l7btcT5HQ"

    @Test
    fun shareLinksGiveTheirJson() {
        assertEquals(json to null, ShareLink.jsonFromShareText(brotliLink))
        assertEquals(json to null, ShareLink.jsonFromShareText("  WW://BR/" + brotliLink.substring(8) + "\n"))
        assertEquals(json to null, ShareLink.jsonFromShareText("ww://js/" + json))
        assertEquals(json to null, ShareLink.jsonFromShareText("ww://js/" + URLEncoder.encode(json, "UTF-8").replace("+", "%20")))
        assertEquals(json to null, ShareLink.jsonFromShareText(json))
        val (document, problem) = importedShareText(brotliLink)
        assertNull(problem)
        assertEquals(listOf("HintConnectionIN", "VlessClient", "TlsClient", "TcpConnector"), NodeChain.chain(document!!).map { it["type"] })
    }

    @Test
    fun shareLinksRefuseBrokenText() {
        val payload = brotliLink.substring(8)
        val cases = mapOf(
            "" to "There is no text to import.",
            "ww://xz/abc" to "This WaterWall link is neither ww://js/ nor ww://br/.",
            "ww://br/***" to "The ww://br/ link is not valid Base64URL.",
            "ww://br/" + payload.substring(0, payload.length / 2 / 4 * 4) to "The ww://br/ link does not hold Brotli-compressed UTF-8 text of at most 1 MB.",
        )
        for ((text, message) in cases) assertEquals(text, null to message, ShareLink.jsonFromShareText(text))
    }

    @Test
    fun shareLinkReadsFromAQrCodeImage() {
        val matrix = QRCodeWriter().encode(brotliLink, BarcodeFormat.QR_CODE, 600, 600)
        val pixels = IntArray(matrix.width * matrix.height) { if (matrix.get(it % matrix.width, it / matrix.width)) 0xFF000000.toInt() else -1 }
        val text = ShareLink.qrText(pixels, matrix.width, matrix.height)
        assertNotNull(text)
        assertEquals(brotliLink, text)
        assertNull(ShareLink.qrText(IntArray(100 * 100) { -1 }, 100, 100))
    }
}
