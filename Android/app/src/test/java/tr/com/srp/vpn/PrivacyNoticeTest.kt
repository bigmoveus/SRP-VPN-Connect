package tr.com.srp.vpn

import org.junit.Assert.assertTrue
import org.junit.Test

class PrivacyNoticeTest {
    /** The Privacy page names what goes where, as the iOS page does; Android has no connectivity check, so no gstatic.com */
    @Test
    fun namesWhatGoesWhere() {
        for (part in listOf("What we collect: nothing", "sends nothing to us", "Android Keystore", "registers a free WARP device with Cloudflare",
                "GeoIP database only from an address you enter", "the camera is used only to read the QR code", "No picture is stored or sent", "Tap I Agree")) {
            assertTrue(part, PRIVACY_NOTICE.contains(part))
        }
        assertTrue(!PRIVACY_NOTICE.contains("gstatic"))
    }
}
