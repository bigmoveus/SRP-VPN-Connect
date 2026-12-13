package tr.com.srp.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** The EAP settings of an SSTP profile, as SRPEapConfig on iOS: ttlsInnerMethod 0 = off, 1 = EAP, 2 = PAP, 3 = CHAP, 4 = MSCHAPv2. */
data class EapConfig(
    val eapMschapv2Enabled: Boolean = false,
    val peapEnabled: Boolean = false,
    val peapRequireCryptoBinding: Boolean = false,
    val ttlsInnerMethod: Int = 0,
    val teapEnabled: Boolean = false,
    val identityPrivacyEnabled: Boolean = false,
    val anonymousIdentity: String = "anonymous",
    val eapTls13Enabled: Boolean = true,
    val disableLegacyEapTls: Boolean = true,
) {
    val anyMethod get() = eapMschapv2Enabled || peapEnabled || teapEnabled || ttlsInnerMethod != 0

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "eap_mschapv2_enabled" to eapMschapv2Enabled, "peap_enabled" to peapEnabled, "peap_require_crypto_binding" to peapRequireCryptoBinding,
        "ttls_inner_method" to ttlsInnerMethod.toLong(), "teap_enabled" to teapEnabled, "teap_secondary_method" to 0L,
        "identity_privacy_enabled" to identityPrivacyEnabled, "anonymous_identity" to anonymousIdentity,
        "eap_tls13_enabled" to eapTls13Enabled, "disable_legacy_eap_tls" to disableLegacyEapTls,
    )

    companion object {
        fun fromMap(item: Map<*, *>?): EapConfig {
            val defaults = EapConfig()
            if (item == null) return defaults
            fun flag(key: String, default: Boolean) = item[key] as? Boolean ?: default
            return EapConfig(
                eapMschapv2Enabled = flag("eap_mschapv2_enabled", defaults.eapMschapv2Enabled),
                peapEnabled = flag("peap_enabled", defaults.peapEnabled),
                peapRequireCryptoBinding = flag("peap_require_crypto_binding", defaults.peapRequireCryptoBinding),
                ttlsInnerMethod = (item["ttls_inner_method"] as? Number)?.toInt()?.takeIf { it in 0..4 } ?: defaults.ttlsInnerMethod,
                teapEnabled = flag("teap_enabled", defaults.teapEnabled),
                identityPrivacyEnabled = flag("identity_privacy_enabled", defaults.identityPrivacyEnabled),
                anonymousIdentity = item["anonymous_identity"] as? String ?: defaults.anonymousIdentity,
                eapTls13Enabled = flag("eap_tls13_enabled", defaults.eapTls13Enabled),
                disableLegacyEapTls = flag("disable_legacy_eap_tls", defaults.disableLegacyEapTls),
            )
        }
    }
}

/** One saved connection, with the same fields and defaults as a NodeModel on iOS. Secrets stay out of the stored profile. */
data class Profile(
    val nodeId: String = UUID.randomUUID().toString().uppercase(),
    /** "waterwall", "sstp", "softether", "openconnect" (SSL VPN), "ssh" or "openvpn" */
    val protocolType: String = "waterwall",
    val desc: String = "",
    val username: String = "",
    val password: String = "",
    val passwordKey: String = "",
    val server: String = "",
    val port: String = "443",
    val allowInsecure: Boolean = false,
    /** The former WaterWall form's configuration, with the server, port, SNI, secrets and form options beside it: read only to convert
     *  a profile made before the node editor, and kept while that fails */
    val configJson: String = "",
    val outerSecret: String = "",
    val outerSecretRef: String = "",
    /** The WaterWall profile: WaterWall JSON nodes whose chain starts with an input hint (NodeChain). The SecretStore keeps it under
     *  [chainRef], because node settings hold UUIDs and passwords. */
    val chainJson: String = NodeChain.emptyJson,
    val chainRef: String = "",
    val probeIp: String = "",
    val dnsProbeIp: String = "",
    val fakeDns: Boolean = true,
    val smartRouting: Boolean = false,
    val autoSwitch: Boolean = true,
    val tlsFragMode: Int = 0,
    val tlsFragFirst: Int = 0,
    val tlsFragFollowing: Int = 0,
    val autoReconnect: Boolean = true,
    val retryTimes: Int = 0,
    val switchToWifi: Boolean = true,
    val onSleep: Int = 2,
    val logLevel: Int = 0,
    val customSni: String = "",
    val wgConfig: String = "",
    val wgPrivateKey: String = "",
    val wgPeerPublicKey: String = "",
    val wgPresharedKey: String = "",
    val wgAddress: String = "",
    val wgDns: String = "",
    val wgAllowedIps: String = "",
    val wgKeepalive: Int = 0,
    val wgSecretRef: String = "",
    // AmneziaWG's manual settings (NodeModel's wgJc … wgDisableCookies; 0 or empty = unset). S1-S4, H1-H4, the header protection key
    // and Random Trailers must match the server; the rest is this device's own.
    val wgJc: Int = 0,
    val wgJmin: Int = 0,
    val wgJmax: Int = 0,
    val wgS1: Int = 0,
    val wgS2: Int = 0,
    val wgS3: Int = 0,
    val wgS4: Int = 0,
    /** H1-H4: a number or a range ("1100000000-1199999999") */
    val wgH1: String = "",
    val wgH2: String = "",
    val wgH3: String = "",
    val wgH4: String = "",
    val wgI1: String = "",
    val wgI2: String = "",
    val wgI3: String = "",
    val wgI4: String = "",
    val wgI5: String = "",
    /** A secret like the keys: kept in the SecretStore with them */
    val wgHeaderProtectionKey: String = "",
    /** The content padding and the timings: a number or a range ("4-6") */
    val wgContentPaddingAddition: String = "",
    val wgRekeyAfterTime: String = "",
    val wgRekeyTimeout: String = "",
    val wgRejectAfterTime: String = "",
    val wgKeepaliveTimeout: String = "",
    val wgMaxHandshakeAttempts: String = "",
    val wgRandomTrailers: Boolean = false,
    val wgDisableCookies: Boolean = false,
    // SSTP, with the defaults the iOS editor gives a new SSTP profile
    val mschap2: Boolean = true,
    val allowLegacyPapChap: Boolean = false,
    /** "password" or "certificate" */
    val authMethod: String = "password",
    val certKey: String = "",
    val certName: String = "",
    val eap: EapConfig = EapConfig(),
    /** 0 = none, 1 = manual, 2 = auto (PAC) */
    val proxyMode: Int = 0,
    val proxyAddress: String = "",
    val proxyPort: String = "",
    val proxyUsername: String = "",
    val proxyPassword: String = "",
    val proxyPasswordRef: String = "",
    val pacUrl: String = "",
    val disableLegacyOuterTls: Boolean = false,
    val customSniEnabled: Boolean = false,
    // SoftEther (NodeModel's se* fields): standardPassword, radiusNT, certificate or anonymous
    val seAuthMethod: String = "standardPassword",
    val hubName: String = "DEFAULT",
    /** TLS SNI and certificate-verification name; empty = the server field */
    val hostnameOverride: String = "",
    val seConnections: Int = 1,
    val seUdpAcceleration: Boolean = false,
    val seNatTraversal: Boolean = false,
    val seNatTHint: String = "",
    /** The manual proxy's protocol: "http" or "socks5" (SSTP finds it by negotiation instead) */
    val proxyType: String = "http",
    /** SSL VPN server type: "anyconnect", "f5" (F5 BIG-IP) or "gp" (Palo Alto GlobalProtect) */
    val ocProtocol: String = "anyconnect",
    /** SSL VPN: what follows the server in its URL, such as ocserv camouflage's "?secret"; empty for none */
    val ocPath: String = "",
    /** SSH: the server's host key fingerprint ("SHA256:..." or the line ssh-keygen -lf prints); empty accepts any key */
    val sshHostKey: String = "",
    /** SSH: UDP through the HEV relay on the server (off by default, as on iOS) */
    val sshUdpRelay: Boolean = false,
    /** OpenVPN: the imported .ovpn with its keys inline; it holds the client's private key, so it is kept in the SecretStore */
    val ovpnProfile: String = "",
    val ovpnProfileRef: String = "",
    /** OpenVPN inside TLS to the server's stunnel listener (TCP; also for a UDP profile) */
    val ovpnStunnelEnabled: Boolean = false,
    /** Empty = the Server field */
    val ovpnStunnelHost: String = "",
    /** Empty = 443 */
    val ovpnStunnelPort: String = "",
    /** The outer TLS's SNI and certificate name; empty = the stunnel host */
    val ovpnStunnelSni: String = "",
    /** PEM of the CA that signs the stunnel certificate; empty = the system's trust */
    val ovpnStunnelCa: String = "",
    // Aether (NodeModel's aether* fields)
    /** "masque" (HTTP/3), "masque-h2", "masque-both" (HTTP/3, then HTTP/2) or "wg" (WARP over WireGuard) */
    val aetherTransport: String = "masque",
    /** The endpoint scan: "balanced" or "turbo" */
    val aetherScan: String = "balanced",
    /** "off", "reverse" (WARP dialled through Tor) or "only" (Tor alone) */
    val aetherTor: String = "off",
    /** An optional WARP+ license key, kept in the SecretStore */
    val aetherLicense: String = "",
    val aetherLicenseRef: String = "",
) {
    val isSstp get() = protocolType == "sstp"
    val isSoftEther get() = protocolType == "softether"
    val isOpenConnect get() = protocolType == "openconnect"
    val isSsh get() = protocolType == "ssh"
    val isOpenVpn get() = protocolType == "openvpn"
    /** WireGuard or AmneziaWG: the same client, editor and options (AmneziaWG adds its obfuscation settings) */
    val isWireGuard get() = protocolType == "wireguard" || protocolType == "amnezia"
    val isAmnezia get() = protocolType == "amnezia"
    val isPlainWireGuard get() = protocolType == "wireguard"
    val isAether get() = protocolType == "aether"
    val isWaterWall get() = protocolType == "waterwall"
    /** SSTP, SoftEther and SSL VPN: TLS protocols with a server, a port and the same OPTIONS (not WaterWall) */
    val isTlsVpn get() = isSstp || isSoftEther || isOpenConnect

    val certificateMode get() = ((isSstp || isOpenConnect) && authMethod == "certificate") || (isSoftEther && seAuthMethod == "certificate")

    /** An empty port means 443, 22 for SSH, 1194 for OpenVPN, or 51820 for WireGuard. */
    val effectivePort: String
        get() = port.ifEmpty { if (isSsh) "22" else if (isOpenVpn) "1194" else if (isWireGuard) "51820" else "443" }

    val nodeName get() = if (isSstp) "SSTP VPN" else if (isSoftEther) "SoftEther VPN" else if (isOpenConnect) "SSL VPN" else if (isSsh) "SSH VPN" else if (isOpenVpn) "OpenVPN" else if (isAmnezia) "AmneziaWG VPN" else if (isWireGuard) "WireGuard VPN" else if (isAether) "Aether VPN" else "WaterWall VPN"

    /** The imported config, or one generated from the manual fields. */
    fun wgEffectiveConfig(): String? {
        // The editor's Server and Port replace the file's Endpoint (WireGuard and AmneziaWG)
        if (wgConfig.isNotEmpty()) return if (isWireGuard) wgConfigWithEndpointFromFields(wgConfig) else wgConfig
        if (wgPrivateKey.isEmpty() || wgPeerPublicKey.isEmpty() || wgAddress.isEmpty() || server.isEmpty()) return null
        return buildString {
            append("[Interface]\nPrivateKey = $wgPrivateKey\nAddress = $wgAddress\n")
            if (wgDns.isNotEmpty()) append("DNS = $wgDns\n")
            if (isAmnezia) {
                listOf("Jc" to wgJc, "Jmin" to wgJmin, "Jmax" to wgJmax, "S1" to wgS1, "S2" to wgS2, "S3" to wgS3, "S4" to wgS4)
                    .filter { it.second > 0 }.forEach { append("${it.first} = ${it.second}\n") }
                listOf("H1" to wgH1, "H2" to wgH2, "H3" to wgH3, "H4" to wgH4, "I1" to wgI1, "I2" to wgI2, "I3" to wgI3, "I4" to wgI4,
                    "I5" to wgI5, "HeaderProtectionKey" to wgHeaderProtectionKey, "ContentPaddingAddition" to wgContentPaddingAddition,
                    "RekeyAfterTime" to wgRekeyAfterTime, "RekeyTimeout" to wgRekeyTimeout, "RejectAfterTime" to wgRejectAfterTime,
                    "KeepaliveTimeout" to wgKeepaliveTimeout, "MaxHandshakeAttempts" to wgMaxHandshakeAttempts)
                    .filter { it.second.trim().isNotEmpty() }.forEach { append("${it.first} = ${it.second.trim()}\n") }
                if (wgRandomTrailers) append("RandomTrailers = on\n")
                if (wgDisableCookies) append("DisableCookies = on\n")
            }
            append("\n[Peer]\nPublicKey = $wgPeerPublicKey\n")
            if (wgPresharedKey.isNotEmpty()) append("PresharedKey = $wgPresharedKey\n")
            append("Endpoint = $server:$effectivePort\n")
            append("AllowedIPs = ${wgAllowedIps.ifEmpty { "0.0.0.0/0" }}\n")
            if (wgKeepalive > 0) append("PersistentKeepalive = $wgKeepalive\n")
        }
    }
}

/**
 * An imported WireGuard config with the editor's Server and Port as its Endpoint (NodeModel wgConfigWithEndpointFromFields): the
 * import fills them from the Endpoint line, so they differ only when changed. An empty field keeps the file's value.
 */
internal fun Profile.wgConfigWithEndpointFromFields(config: String): String {
    val host = server.trim()
    val number = port.trim()
    if (host.isEmpty() && number.isEmpty()) return config
    val endpoint = Regex("""^([ \t]*Endpoint[ \t]*=[ \t]*)(\[[^\]]*\]|[^\s#;]*?)(?::(\d+))?[ \t]*$""", setOf(RegexOption.MULTILINE, RegexOption.IGNORE_CASE))
    val match = endpoint.find(config) ?: return config
    var name = host.ifEmpty { match.groupValues[2] }
    if (':' in name && !name.startsWith("[")) name = "[$name]"
    val value = number.ifEmpty { match.groups[3]?.value ?: "51820" }
    return config.replaceRange(match.range, "${match.groupValues[1]}$name:$value")
}

/** Server and Port of a WaterWall profile follow its chain (its last connector's address) for the home screen, the TCP ping and Auto
 *  Switch; a chain without a server of its own leaves them empty (NodeModel syncWaterWallServer) */
fun Profile.withWaterWallServer(): Profile {
    val endpoint = NodeChain.endpoints(Json.parseOrNull(chainJson)).firstOrNull()
    return copy(server = endpoint?.first.orEmpty(), port = endpoint?.second?.toString().orEmpty())
}

/** A WaterWall profile that still holds the former form's settings, or nothing at all */
internal val Profile.hasLegacyWaterWallSettings get() = isWaterWall && (configJson.isNotEmpty() || (chainJson.isEmpty() && chainRef.isEmpty()))

/**
 * A profile made with the former WaterWall form as the chain the app built for it when it connected, the form's settings cleared
 * (CheckConnectData convertLegacyWaterWallProfile); WaterWall's WireGuard mode becomes a WireGuard profile. Null when the configuration
 * cannot be converted, an invalid one or one without its UUID: the profile then keeps its former settings until a chain is saved.
 */
internal fun Profile.convertedFromLegacyWaterWall(): Profile? {
    // An empty configuration reads as the default one; an invalid one converts to nothing
    val configuration = ChainConfig.configurationWithJson(configJson) ?: return null
    // The UUID, password and outer secret are in the chain now, which the store keeps as a whole
    val cleared = copy(configJson = "", password = "", passwordKey = "", outerSecret = "", outerSecretRef = "", smartRouting = false,
        tlsFragMode = 0, tlsFragFirst = 0, tlsFragFollowing = 0, customSniEnabled = false, customSni = "", username = "")
    if (ChainConfig.isWireGuard(configuration)) {
        // WireGuard mode ends its chain in the packet device, which a leading input hint cannot express: the profile becomes a
        // WireGuard profile with the same keys, and with the Endpoint its imported file had
        val (host, number) = wireGuardEndpoint(wgConfig) ?: (server to port)
        return cleared.copy(protocolType = "wireguard", server = host, port = number, chainJson = "")
    }
    val options = mapOf<String, Any?>("ww_fake_dns" to fakeDns, "ww_smart_routing" to smartRouting, "tls_frag" to tlsFragMode.toLong(),
        "tls_frag_first" to tlsFragFirst.toLong(), "tls_frag_following" to tlsFragFollowing.toLong(), "username" to username,
        "log_level" to listOf("normal", "expert", "debug")[logLevel])
    // The SNI field applied to outer TLS, Reality and QUIC only; left empty, the builder names the server or the Reality cover
    val sni = if (ChainConfig.usesTls(configuration)) customSni else ""
    val document = NodeChain.documentForConfiguration(configuration, server, effectivePort.toLongOrNull() ?: 0, sni, !allowInsecure,
        password, outerSecret, options) ?: return null
    // A direct chain had no fake DNS; the option now shapes only the input SRP supplies
    return cleared.copy(chainJson = NodeChain.json(document), fakeDns = fakeDns && !ChainConfig.isDirect(configuration)).withWaterWallServer()
}

/** The GeoIP update link of the former form's configuration */
internal val Profile.legacyGeoIpUpdateUrl: String?
    get() = ((ChainConfig.configurationWithJson(configJson)?.get("geoip") as? Map<*, *>)?.get("update-url") as? String)?.takeIf { it.isNotEmpty() }

/** The Endpoint of a WireGuard file, as host and port */
private fun wireGuardEndpoint(config: String): Pair<String, String>? {
    for (line in config.lines()) {
        val equals = line.indexOf('=')
        if (equals < 0 || !line.substring(0, equals).trim().equals("Endpoint", ignoreCase = true)) continue
        val value = line.substring(equals + 1).trim()
        val colon = value.lastIndexOf(':')
        if (colon <= 0) return null
        return value.substring(0, colon).trim('[', ']') to value.substring(colon + 1)
    }
    return null
}

/** The app's own settings, which no profile holds (iOS keeps them in its user defaults) */
class AppSettings(context: Context) {
    private val preferences = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    /** Settings → WaterWall Input, one choice for every WaterWall profile, System VPN unless chosen otherwise; the next connect uses it */
    var waterWallInput: String
        get() = NodeChain.inputOf(preferences.getString(INPUT, null))
        set(value) = preferences.edit().putString(INPUT, value).apply()

    /** Settings → GeoIP Database: the HTTPS link Download & Replace fetches the country database from */
    var geoIpUpdateUrl: String
        get() = preferences.getString(GEOIP_URL, null).orEmpty()
        set(value) = preferences.edit().apply { if (value.isEmpty()) remove(GEOIP_URL) else putString(GEOIP_URL, value) }.apply()

    /** The user tapped I Agree on the Privacy page; nothing connects before it */
    var privacyAccepted: Boolean
        get() = preferences.getBoolean(PRIVACY, false)
        set(value) = preferences.edit().putBoolean(PRIVACY, value).apply()

    private companion object {
        const val INPUT = "SRPWaterWallInput"
        const val GEOIP_URL = "SRPGeoIPUpdateURL"
        const val PRIVACY = "SRPPrivacyNoticeAccepted"
    }
}

/** The app's secrets, encrypted with a key that the Android Keystore holds; the counterpart of the iOS Keychain. Open for the tests,
 *  whose JVM has no Keystore. */
open class SecretStore(context: Context, private val durableWrites: Boolean = false) {
    private val preferences = context.getSharedPreferences("secrets", Context.MODE_PRIVATE)

    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }

    open fun set(name: String, value: String) {
        val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key()) }
        val sealed = cipher.iv + cipher.doFinal(value.toByteArray())
        val edit = preferences.edit().putString(name, Base64.encodeToString(sealed, Base64.NO_WRAP))
        if (durableWrites) {
            if (!edit.commit()) throw IOException("Could not save credentials")
        } else {
            edit.apply()
        }
    }

    open fun get(name: String): String? {
        val sealed = Base64.decode(preferences.getString(name, null) ?: return null, Base64.NO_WRAP)
        return runCatching {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, sealed, 0, IV_BYTES))
            String(cipher.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES))
        }.getOrNull()
    }

    open fun delete(name: String) {
        preferences.edit().remove(name).apply()
    }

    private companion object {
        const val ALIAS = "srp-secrets"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
    }
}

/** Saved profiles, in the same parameter names as iOS: profiles.json holds no secret, the SecretStore holds the rest. */
class ProfileStore internal constructor(
    context: Context,
    private val secrets: SecretStore,
    private val replaceFile: (File, File) -> Unit,
) {
    constructor(context: Context, secrets: SecretStore = SecretStore(context, durableWrites = true)) : this(context, secrets, { source, target ->
        Files.move(source.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    })

    private val file = File(context.filesDir, "profiles.json")
    private val certificates = CertificateStore(context)
    private val settings = AppSettings(context)

    private fun readStored(): List<Map<*, *>> =
        (Json.parseOrNull(if (file.exists()) file.readText() else null) as? List<*>).orEmpty().filterIsInstance<Map<*, *>>()

    fun load(): List<Profile> = synchronized(profileFileLock) {
        val all = readStored()
        // Aether's Private mode (the user's own server) is gone: a profile of it cannot connect any more and leaves with its secrets
        val (removed, stored) = all.partition { it["type"] == "aether" && it["ae_mode"] == "private" }
        val loaded = stored.map(::fromStored)
        var converted = false
        var geoIpUpdateUrl: String? = null
        val profiles = loaded.map { profile ->
            if (!profile.hasLegacyWaterWallSettings) return@map profile
            // A WaterWall profile made with the former form becomes its node chain, once
            val chain = profile.convertedFromLegacyWaterWall()
            if (chain != null) {
                converted = true
                // The GeoIP update link is app-wide now (Settings → GeoIP Database): the first profile that had one gives it
                if (geoIpUpdateUrl == null) geoIpUpdateUrl = profile.legacyGeoIpUpdateUrl
            }
            // One that cannot be converted starts as the empty chain, its former settings kept beside it
            val result = chain ?: profile.copy(chainJson = profile.chainJson.ifEmpty { NodeChain.emptyJson })
            // Even an unsaved empty chain needs a reference to distinguish it from the former form.
            if (result.isWaterWall && result.chainRef.isEmpty()) result.copy(chainRef = UUID.randomUUID().toString()) else result
        }
        // Re-save profiles that still contain a plaintext credential or WireGuard key, and an Aether profile an older build saved
        // (it wrote "ae_mode"): the save takes the WireGuard keys such a profile kept from Private mode out of the store.
        if (converted || removed.isNotEmpty() || stored.any { item -> listOf("password", "ww_outer_secret", "wg_conf", "wg_private_key", "wg_preshared_key", "wg_header_protection_key", "proxy_password", "cert_p12", "ovpn_profile", "ae_license", "ae_mode").any { it in item } }) {
            val committed = try {
                saveProfiles(profiles, all)
            } catch (_: IOException) {
                ConnectionLog.m("Profile migration could not be saved. It will be retried.")
                return@synchronized loaded
            }
            if (settings.geoIpUpdateUrl.isEmpty()) geoIpUpdateUrl?.let { settings.geoIpUpdateUrl = it }
            return@synchronized committed.map(::fromStored)
        }
        profiles
    }

    fun save(profiles: List<Profile>) {
        synchronized(profileFileLock) { saveProfiles(profiles, readStored()) }
    }

    private fun saveProfiles(profiles: List<Profile>, previous: List<Map<*, *>>): List<Map<String, Any?>> {
        val staged = mutableSetOf<String>()
        fun stageSecret(reference: String, value: String): String {
            val existing = reference.takeIf { it.isNotEmpty() }?.let(secrets::get)
            // A secret the Keystore cannot read also loads as empty. Preserve that reference.
            if (value.isEmpty()) return if (existing == null) reference else ""
            if (value == existing) return reference
            val replacement = UUID.randomUUID().toString()
            staged.add(replacement)
            secrets.set(replacement, value)
            return replacement
        }
        val temporary = File(file.path + ".tmp")
        val stored = try {
            val entries = profiles.map { toStored(it, ::stageSecret) }
            FileOutputStream(temporary).use { output ->
                output.write(Json.write(entries, pretty = true, sortedKeys = true).toByteArray(Charsets.UTF_8))
                output.fd.sync()
            }
            replaceFile(temporary, file)
            entries
        } catch (error: Exception) {
            staged.forEach { ref -> runCatching { secrets.delete(ref) }.exceptionOrNull()?.let(error::addSuppressed) }
            throw IOException("Could not save profiles", error)
        } finally {
            runCatching { if (temporary.isFile) temporary.delete() }
        }
        for (reference in secretReferences(previous) - secretReferences(stored)) {
            runCatching { secrets.delete(reference) }.onFailure {
                ConnectionLog.m("A retired profile credential could not be removed.")
            }
        }
        return stored
    }

    private fun secretReferences(profiles: List<Map<*, *>>): Set<String> = profiles.flatMap { profile ->
        secretFields.mapNotNull { field -> (profile[field] as? String)?.takeIf { it.isNotEmpty() } }
    }.toSet()

    private fun toStored(saved: Profile, stageSecret: (String, String) -> String): Map<String, Any?> {
        if (saved.isTlsVpn || saved.isSsh || saved.isOpenVpn) return sstpStored(saved, stageSecret)
        if (saved.isAether) {
            // CheckConnectData's keys for an Aether profile; the WARP+ license goes to the store
            val licenseRef = stageSecret(saved.aetherLicenseRef, saved.aetherLicense)
            val stored = linkedMapOf<String, Any?>(
                "type" to "aether", "desc" to saved.desc, "node_id" to saved.nodeId, "address" to saved.server, "port" to saved.port,
                "ae_transport" to saved.aetherTransport, "ae_scan" to saved.aetherScan, "ae_tor" to saved.aetherTor,
                "tls_frag" to saved.tlsFragMode.toLong(), "tls_frag_first" to saved.tlsFragFirst.toLong(), "tls_frag_following" to saved.tlsFragFollowing.toLong(),
                "auto_reconnect" to saved.autoReconnect, "retry_times" to saved.retryTimes.toLong(),
                "on_sleep" to listOf("off", "pause", "stay")[saved.onSleep], "log_level" to listOf("normal", "expert", "debug")[saved.logLevel],
            )
            if (licenseRef.isNotEmpty()) stored["ae_license_ref"] = licenseRef
            stored["custom_sni_enabled"] = saved.customSniEnabled
            if (saved.customSni.isNotEmpty()) stored["sni"] = saved.customSni
            // The handshake proxy, in the other protocols' proxy keys; its password goes to the store
            val proxyPasswordRef = stageSecret(saved.proxyPasswordRef, saved.proxyPassword)
            stored["proxy_mode"] = if (saved.proxyMode == 1) "manual" else "none"
            if (saved.proxyAddress.isNotEmpty()) stored["proxy_host"] = saved.proxyAddress
            if (saved.proxyPort.isNotEmpty()) stored["proxy_port"] = saved.proxyPort
            if (saved.proxyUsername.isNotEmpty()) stored["proxy_user"] = saved.proxyUsername
            if (proxyPasswordRef.isNotEmpty()) stored["proxy_pass_ref"] = proxyPasswordRef
            stored["proxy_type"] = saved.proxyType
            return stored
        }
        if (saved.isWireGuard) {
            val keys = LinkedHashMap<String, Any?>()
            if (saved.wgConfig.isNotEmpty()) keys["conf"] = saved.wgConfig
            if (saved.wgPrivateKey.isNotEmpty()) keys["private_key"] = saved.wgPrivateKey
            if (saved.wgPresharedKey.isNotEmpty()) keys["preshared_key"] = saved.wgPresharedKey
            if (saved.wgHeaderProtectionKey.isNotEmpty()) keys["header_protection_key"] = saved.wgHeaderProtectionKey
            val wgRef = stageSecret(saved.wgSecretRef, if (keys.isEmpty()) "" else Json.write(keys))
            // CheckConnectData's keys for a WireGuard or AmneziaWG profile; the keys and the imported file went to the store above
            val stored = linkedMapOf<String, Any?>(
                "type" to saved.protocolType, "desc" to saved.desc, "node_id" to saved.nodeId, "address" to saved.server, "port" to saved.port,
                "auto_reconnect" to saved.autoReconnect, "retry_times" to saved.retryTimes.toLong(),
                "on_sleep" to listOf("off", "pause", "stay")[saved.onSleep], "log_level" to listOf("normal", "expert", "debug")[saved.logLevel],
                "wg_peer_public_key" to saved.wgPeerPublicKey, "wg_address" to saved.wgAddress, "wg_dns" to saved.wgDns,
                "wg_allowed_ips" to saved.wgAllowedIps, "wg_keepalive" to saved.wgKeepalive.toLong(), "wg_secret_ref" to wgRef,
            )
            if (saved.isAmnezia) {
                // The AmneziaWG fields under CheckConnectData's keys (the header protection key went to the store with the keys)
                listOf("wg_jc" to saved.wgJc, "wg_jmin" to saved.wgJmin, "wg_jmax" to saved.wgJmax, "wg_s1" to saved.wgS1, "wg_s2" to saved.wgS2,
                    "wg_s3" to saved.wgS3, "wg_s4" to saved.wgS4).filter { it.second > 0 }.forEach { stored[it.first] = it.second.toLong() }
                listOf("wg_h1" to saved.wgH1, "wg_h2" to saved.wgH2, "wg_h3" to saved.wgH3, "wg_h4" to saved.wgH4, "wg_i1" to saved.wgI1,
                    "wg_i2" to saved.wgI2, "wg_i3" to saved.wgI3, "wg_i4" to saved.wgI4, "wg_i5" to saved.wgI5,
                    "wg_content_padding" to saved.wgContentPaddingAddition, "wg_rekey_after_time" to saved.wgRekeyAfterTime,
                    "wg_rekey_timeout" to saved.wgRekeyTimeout, "wg_reject_after_time" to saved.wgRejectAfterTime,
                    "wg_keepalive_timeout" to saved.wgKeepaliveTimeout, "wg_max_handshake_attempts" to saved.wgMaxHandshakeAttempts)
                    .filter { it.second.isNotEmpty() }.forEach { stored[it.first] = it.second }
                if (saved.wgRandomTrailers) stored["wg_random_trailers"] = true
                if (saved.wgDisableCookies) stored["wg_disable_cookies"] = true
            }
            return stored
        }
        // The chain holds UUIDs and passwords, so it goes to the store and the list keeps its reference (an entry the Keystore cannot
        // read now loads as an empty chain and stays as it is)
        val chainRef = if (saved.chainJson.isEmpty()) saved.chainRef else stageSecret(saved.chainRef, saved.chainJson)
        val stored = linkedMapOf<String, Any?>(
            "type" to "waterwall", "desc" to saved.desc, "node_id" to saved.nodeId, "address" to saved.server, "port" to saved.port,
            "ww_chain_ref" to chainRef, "ww_probe_ip" to saved.probeIp, "ww_dns_probe_ip" to saved.dnsProbeIp,
            "ww_fake_dns" to saved.fakeDns, "ww_auto_switch" to saved.autoSwitch,
            "auto_reconnect" to saved.autoReconnect, "retry_times" to saved.retryTimes.toLong(), "switch_to_wifi" to saved.switchToWifi,
            "on_sleep" to listOf("off", "pause", "stay")[saved.onSleep], "log_level" to listOf("normal", "expert", "debug")[saved.logLevel],
        )
        if (saved.hasLegacyWaterWallSettings) {
            // A profile whose conversion failed keeps its former settings until a chain is saved for it
            val passwordKey = stageSecret(saved.passwordKey, saved.password)
            val outerRef = if (saved.outerSecret.isEmpty()) saved.outerSecretRef else stageSecret(saved.outerSecretRef, saved.outerSecret)
            stored.putAll(linkedMapOf("ww_config" to saved.configJson, "username" to saved.username, "allowInsecure" to saved.allowInsecure,
                "password_key" to passwordKey, "ww_outer_secret_ref" to outerRef, "ww_smart_routing" to saved.smartRouting,
                "tls_frag" to saved.tlsFragMode.toLong(), "tls_frag_first" to saved.tlsFragFirst.toLong(),
                "tls_frag_following" to saved.tlsFragFollowing.toLong(), "sni" to saved.customSni))
        }
        return stored
    }

    /** CheckConnectData's keys for an SSTP, SoftEther, SSL VPN, SSH or OpenVPN profile; the proxy password and the .ovpn go to the store like the main one. */
    private fun sstpStored(saved: Profile, stageSecret: (String, String) -> String): Map<String, Any?> {
        val passwordKey = stageSecret(saved.passwordKey, saved.password)
        val proxyPasswordRef = stageSecret(saved.proxyPasswordRef, saved.proxyPassword)
        val eap = saved.eap
        val stored = linkedMapOf<String, Any?>(
            "type" to saved.protocolType, "desc" to saved.desc, "node_id" to saved.nodeId, "username" to saved.username, "address" to saved.server,
            "port" to saved.effectivePort, "password_key" to passwordKey,
            "chap_enable" to saved.allowLegacyPapChap, "mschap2_enable" to saved.mschap2, "pap_enable" to saved.allowLegacyPapChap,
            "allowInsecure" to saved.allowInsecure, "allow_legacy_papchap" to saved.allowLegacyPapChap, "auth_method" to saved.authMethod,
            "eapmschapv2_enable" to eap.eapMschapv2Enabled, "peap_enable" to eap.peapEnabled, "peap_require_cb" to eap.peapRequireCryptoBinding,
            "eapttls_enable" to (eap.ttlsInnerMethod != 0), "eapttls_inner" to ttlsInnerName(eap.ttlsInnerMethod), "eapteap_enable" to eap.teapEnabled,
            "eap_identity_privacy" to eap.identityPrivacyEnabled, "eap_anonymous_identity" to eap.anonymousIdentity,
            "eap_tls13" to eap.eapTls13Enabled, "eap_disable_legacy_tls" to eap.disableLegacyEapTls, "eap_config" to eap.toMap(),
            "cert_auth" to (saved.certificateMode && saved.certKey.isNotEmpty()),
            "proxy_mode" to listOf("none", "manual", "auto")[saved.proxyMode.coerceIn(0, 2)],
            "disable_legacy_outer_tls" to saved.disableLegacyOuterTls, "tls_frag" to saved.tlsFragMode.toLong(),
            "auto_reconnect" to saved.autoReconnect, "retry_times" to saved.retryTimes.toLong(), "switch_to_wifi" to saved.switchToWifi,
            "on_sleep" to listOf("off", "pause", "stay")[saved.onSleep], "log_level" to listOf("normal", "expert", "debug")[saved.logLevel],
            "custom_sni_enabled" to saved.customSniEnabled,
        )
        if (saved.certKey.isNotEmpty()) stored["cert_key"] = saved.certKey
        if (saved.certName.isNotEmpty()) stored["cert_name"] = saved.certName
        if (saved.proxyAddress.isNotEmpty()) stored["proxy_host"] = saved.proxyAddress
        if (saved.proxyPort.isNotEmpty()) stored["proxy_port"] = saved.proxyPort
        if (saved.proxyUsername.isNotEmpty()) stored["proxy_user"] = saved.proxyUsername
        if (proxyPasswordRef.isNotEmpty()) stored["proxy_pass_ref"] = proxyPasswordRef
        if (saved.pacUrl.isNotEmpty()) stored["pac_url"] = saved.pacUrl
        if (saved.tlsFragFirst > 0) stored["tls_frag_first"] = saved.tlsFragFirst.toLong()
        if (saved.tlsFragFollowing > 0) stored["tls_frag_following"] = saved.tlsFragFollowing.toLong()
        if (saved.customSni.isNotEmpty()) stored["sni"] = saved.customSni
        if (saved.isSoftEther) {
            stored["se_auth_method"] = saved.seAuthMethod
            stored["hub"] = saved.hubName.ifEmpty { "DEFAULT" }
            stored["se_connections"] = saved.seConnections.coerceIn(1, 32).toLong()
            stored["se_udp_accel"] = saved.seUdpAcceleration
            stored["se_natt"] = saved.seNatTraversal
            if (saved.seNatTHint.isNotEmpty()) stored["se_natt_hint"] = saved.seNatTHint
            if (saved.hostnameOverride.isNotEmpty()) stored["hostname_override"] = saved.hostnameOverride
            stored["proxy_type"] = saved.proxyType
        }
        if (saved.isOpenConnect) {
            stored["oc_protocol"] = saved.ocProtocol.ifEmpty { "anyconnect" }
            if (saved.ocPath.isNotEmpty()) stored["oc_path"] = saved.ocPath
        }
        if (saved.isSsh) {
            // CheckConnectData's keys for an SSH profile
            stored["ssh_udp"] = saved.sshUdpRelay
            if (saved.sshHostKey.isNotEmpty()) stored["hostkey"] = saved.sshHostKey
        }
        if (saved.isOpenVpn) {
            // CheckConnectData's keys for an OpenVPN profile; the .ovpn itself goes to the store (it holds the private key)
            if (saved.ovpnProfile.isNotEmpty()) {
                stored["ovpn_profile_ref"] = stageSecret(saved.ovpnProfileRef, saved.ovpnProfile)
            }
            stored["stunnel"] = saved.ovpnStunnelEnabled
            if (saved.ovpnStunnelHost.isNotEmpty()) stored["stunnel_host"] = saved.ovpnStunnelHost
            if (saved.ovpnStunnelPort.isNotEmpty()) stored["stunnel_port"] = saved.ovpnStunnelPort
            if (saved.ovpnStunnelSni.isNotEmpty()) stored["stunnel_sni"] = saved.ovpnStunnelSni
            if (saved.ovpnStunnelCa.isNotEmpty()) stored["stunnel_ca"] = saved.ovpnStunnelCa
        }
        return stored
    }

    private fun fromStored(item: Map<*, *>): Profile {
        fun text(key: String) = item[key] as? String ?: ""
        fun flag(key: String, default: Boolean) = item[key] as? Boolean ?: default
        fun number(key: String) = (item[key] as? Number)?.toInt() ?: 0
        fun header(key: String) = when (val value = item[key]) {
            is Number -> if (value.toLong() > 0) value.toLong().toString() else ""
            is String -> value
            else -> ""
        }
        val defaults = Profile()
        // Password: prefer the store through password_key; a plaintext one moves there on the next save.
        val passwordKey = text("password_key")
        val outerRef = text("ww_outer_secret_ref")
        val chainRef = text("ww_chain_ref")
        val wgRef = text("wg_secret_ref")
        val wg = (if (wgRef.isNotEmpty()) secrets.get(wgRef) else null)?.let { Json.parseOrNull(it) as? Map<*, *> }
        // A certificate written into the file as a PKCS#12 moves to the certificate store, as plaintext secrets move to theirs
        val imported = text("cert_p12").takeIf { it.isNotEmpty() }?.let { p12 ->
            runCatching { Base64.decode(p12, Base64.NO_WRAP) }.getOrNull()?.let { certificates.import(it, text("cert_passphrase")).getOrNull() }
        }
        return Profile(
            nodeId = text("node_id").ifEmpty { defaults.nodeId },
            desc = text("desc"),
            username = text("username"),
            password = text("password").ifEmpty { if (passwordKey.isNotEmpty()) secrets.get(passwordKey).orEmpty() else "" },
            passwordKey = passwordKey,
            server = text("address"),
            port = text("port"),
            allowInsecure = flag("allowInsecure", false),
            // The former form's configuration, read only to convert the profile
            configJson = text("ww_config"),
            outerSecret = text("ww_outer_secret").ifEmpty { if (outerRef.isNotEmpty()) secrets.get(outerRef).orEmpty() else "" },
            outerSecretRef = outerRef,
            chainJson = if (chainRef.isNotEmpty()) secrets.get(chainRef).orEmpty() else "",
            chainRef = chainRef,
            probeIp = text("ww_probe_ip"),
            dnsProbeIp = text("ww_dns_probe_ip"),
            fakeDns = flag("ww_fake_dns", true),
            smartRouting = flag("ww_smart_routing", false),
            autoSwitch = flag("ww_auto_switch", true),
            tlsFragMode = number("tls_frag"),
            tlsFragFirst = number("tls_frag_first"),
            tlsFragFollowing = number("tls_frag_following"),
            autoReconnect = flag("auto_reconnect", true),
            retryTimes = number("retry_times"),
            switchToWifi = flag("switch_to_wifi", true),
            onSleep = when (item["on_sleep"]) { "off" -> 0; "pause" -> 1; else -> 2 },
            logLevel = when (item["log_level"]) { "debug" -> 2; "expert" -> 1; else -> 0 },
            customSni = text("sni"),
            wgConfig = (wg?.get("conf") as? String) ?: text("wg_conf"),
            wgPrivateKey = (wg?.get("private_key") as? String) ?: text("wg_private_key"),
            wgPeerPublicKey = text("wg_peer_public_key"),
            wgPresharedKey = (wg?.get("preshared_key") as? String) ?: text("wg_preshared_key"),
            wgAddress = text("wg_address"),
            wgDns = text("wg_dns"),
            wgAllowedIps = text("wg_allowed_ips"),
            wgKeepalive = number("wg_keepalive"),
            wgSecretRef = wgRef,
            wgJc = number("wg_jc"),
            wgJmin = number("wg_jmin"),
            wgJmax = number("wg_jmax"),
            wgS1 = number("wg_s1"),
            wgS2 = number("wg_s2"),
            wgS3 = number("wg_s3"),
            wgS4 = number("wg_s4"),
            // H1-H4 were numbers on iPhone before ranges were possible
            wgH1 = header("wg_h1"),
            wgH2 = header("wg_h2"),
            wgH3 = header("wg_h3"),
            wgH4 = header("wg_h4"),
            wgI1 = text("wg_i1"),
            wgI2 = text("wg_i2"),
            wgI3 = text("wg_i3"),
            wgI4 = text("wg_i4"),
            wgI5 = text("wg_i5"),
            wgHeaderProtectionKey = (wg?.get("header_protection_key") as? String) ?: text("wg_header_protection_key"),
            wgContentPaddingAddition = text("wg_content_padding"),
            wgRekeyAfterTime = text("wg_rekey_after_time"),
            wgRekeyTimeout = text("wg_rekey_timeout"),
            wgRejectAfterTime = text("wg_reject_after_time"),
            wgKeepaliveTimeout = text("wg_keepalive_timeout"),
            wgMaxHandshakeAttempts = text("wg_max_handshake_attempts"),
            wgRandomTrailers = flag("wg_random_trailers", false),
            wgDisableCookies = flag("wg_disable_cookies", false),
            protocolType = text("type").takeIf { it == "sstp" || it == "softether" || it == "openconnect" || it == "ssh" || it == "openvpn" || it == "wireguard" || it == "amnezia" || it == "aether" } ?: "waterwall",
            mschap2 = flag("mschap2_enable", true),
            allowLegacyPapChap = flag("allow_legacy_papchap", false),
            authMethod = text("auth_method").ifEmpty { "password" },
            certKey = imported?.ref ?: text("cert_key"),
            certName = imported?.name ?: text("cert_name"),
            eap = EapConfig.fromMap(item["eap_config"] as? Map<*, *>),
            proxyMode = when (item["proxy_mode"]) { "manual" -> 1; "auto" -> 2; else -> 0 },
            proxyAddress = text("proxy_host"),
            proxyPort = text("proxy_port"),
            proxyUsername = text("proxy_user"),
            proxyPassword = text("proxy_password").ifEmpty { text("proxy_pass_ref").let { if (it.isNotEmpty()) secrets.get(it).orEmpty() else "" } },
            proxyPasswordRef = text("proxy_pass_ref"),
            pacUrl = text("pac_url"),
            disableLegacyOuterTls = flag("disable_legacy_outer_tls", false),
            customSniEnabled = flag("custom_sni_enabled", false),
            seAuthMethod = text("se_auth_method").ifEmpty { "standardPassword" },
            hubName = text("hub").ifEmpty { "DEFAULT" },
            hostnameOverride = text("hostname_override"),
            seConnections = number("se_connections").coerceIn(1, 32),
            seUdpAcceleration = flag("se_udp_accel", false),
            seNatTraversal = flag("se_natt", false),
            seNatTHint = text("se_natt_hint"),
            proxyType = if (text("proxy_type") == "socks5") "socks5" else "http",
            ocProtocol = text("oc_protocol").takeIf { it == "f5" || it == "gp" } ?: "anyconnect",
            ocPath = text("oc_path"),
            sshHostKey = text("hostkey"),
            sshUdpRelay = flag("ssh_udp", false),
            // a plaintext .ovpn (written by an older build or a test) moves to the store on the next save
            ovpnProfile = text("ovpn_profile").ifEmpty { text("ovpn_profile_ref").let { if (it.isNotEmpty()) secrets.get(it).orEmpty() else "" } },
            ovpnProfileRef = text("ovpn_profile_ref"),
            ovpnStunnelEnabled = flag("stunnel", false),
            ovpnStunnelHost = text("stunnel_host"),
            ovpnStunnelPort = text("stunnel_port"),
            ovpnStunnelSni = text("stunnel_sni"),
            ovpnStunnelCa = text("stunnel_ca"),
            aetherTransport = text("ae_transport").takeIf { it in setOf("masque-h2", "masque-both", "wg") } ?: "masque",
            aetherScan = text("ae_scan").takeIf { it == "turbo" } ?: "balanced",
            aetherTor = text("ae_tor").takeIf { it == "reverse" || it == "only" } ?: "off",
            aetherLicense = text("ae_license").ifEmpty { text("ae_license_ref").let { if (it.isNotEmpty()) secrets.get(it).orEmpty() else "" } },
            aetherLicenseRef = text("ae_license_ref"),
        )
    }

    private companion object {
        val profileFileLock = Any()
        val secretFields = listOf("password_key", "ww_outer_secret_ref", "wg_secret_ref", "proxy_pass_ref", "ovpn_profile_ref",
            "ae_license_ref", "ww_chain_ref")
    }
}

/** The tunnel's name for a TTLS inner method, as CheckConnectData sends it: MSCHAPv2 runs as inner EAP. */
fun ttlsInnerName(method: Int) = when (method) {
    2 -> "pap"
    3 -> "chap"
    else -> "eap"
}

/** WireGuard keys as base64, as in wg-quick files. */
object WireGuardKeys {
    fun generatePrivateKey(): String {
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        key[0] = (key[0].toInt() and 248).toByte()
        key[31] = ((key[31].toInt() and 127) or 64).toByte()
        return Base64.encodeToString(key, Base64.NO_WRAP)
    }

    fun publicKey(privateKey: String): String? {
        val key = runCatching { Base64.decode(privateKey, Base64.DEFAULT) }.getOrNull()?.takeIf { it.size == 32 } ?: return null
        return WaterWall.x25519PublicKey(key)?.let { Base64.encodeToString(it, Base64.NO_WRAP) }
    }
}
