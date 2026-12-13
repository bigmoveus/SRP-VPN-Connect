package tr.com.srp.vpn

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** What the app sends where, shown once before first use (the iOS app's Privacy page, App Store guideline 5.4) */
const val PRIVACY_NOTICE =
    "SRP VPN Connect is a VPN client: it connects to the VPN servers that you add or import. We run no VPN service and no server that receives your data.\n\n" +
        "What we collect: nothing. The app has no account, analytics, advertising or tracking, and sends nothing to us.\n\n" +
        "On this device: your profiles, passwords and connection logs stay on this device, the passwords encrypted with a key that the Android Keystore holds. " +
        "A log leaves the device only when you share it yourself.\n\n" +
        "Your traffic: while you are connected, it goes to the server of the profile you chose, which handles it under its own privacy policy. " +
        "The app measures the latency to your profiles' servers, and it downloads a GeoIP database only from an address you enter.\n\n" +
        "Aether: an Aether profile registers a free WARP device with Cloudflare, with a key the app creates on this device and no personal data, " +
        "and your traffic then goes through Cloudflare under Cloudflare's privacy policy.\n\n" +
        "Camera and photos: the camera is used only to read the QR code of a config you import, and a photo you pick only for the same. No picture is stored or sent.\n\n" +
        "Tap I Agree to use the app."

/** Covers the whole app, touches included, until the user agrees */
@Composable
fun PrivacyNotice(onAgree: () -> Unit) {
    val colors = LocalIosColors.current
    Column(
        Modifier.fillMaxSize().background(colors.plainBackground).clickable(remember { MutableInteractionSource() }, null) {}
            .statusBarsPadding().navigationBarsPadding().padding(horizontal = 20.dp),
    ) {
        Label("Privacy", IosText.body.copy(fontSize = 34.sp, lineHeight = 41.sp, fontWeight = FontWeight.Bold),
            modifier = Modifier.padding(top = 24.dp, bottom = 12.dp).semantics { heading() })
        Label(PRIVACY_NOTICE, modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()))
        Box(
            Modifier.padding(vertical = 16.dp).fillMaxWidth().height(50.dp).background(colors.blue, RoundedCornerShape(25.dp))
                .clickable(onClickLabel = "I Agree", onClick = onAgree),
            contentAlignment = Alignment.Center,
        ) {
            Label("I Agree", IosText.headline, Color.White)
        }
    }
}
