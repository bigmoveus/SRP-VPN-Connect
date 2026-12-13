
#import <Foundation/Foundation.h>

@class SRPEapConfig;

NS_ASSUME_NONNULL_BEGIN

@interface NodeModel : NSObject <NSCopying>

@property (nonatomic,copy) NSString * nodeName;
@property (nonatomic,copy) NSString * server;
@property (nonatomic,copy) NSString * port;
@property (nonatomic,copy) NSString * password;
@property (nonatomic,copy) NSString * desc;
@property (nonatomic,copy) NSString * username;
@property (nonatomic,copy) NSString * udpgw;
@property (nonatomic,copy) NSString * udpgw_port;
@property (nonatomic,assign) BOOL TLS;
@property (nonatomic,assign) BOOL PAP;
@property (nonatomic,assign) BOOL CHAP;
@property (nonatomic,assign) BOOL MSCHAP2;

/// New single switch semantics: legacy direct PAP/CHAP allowed
@property (nonatomic,assign) BOOL allowLegacyPapChap;

/// Authentication method: "password" (default) or "certificate" (future)
@property (nonatomic,copy) NSString * authMethod;

/// VPN protocol: "sstp" (default) or "softether"
@property (nonatomic,copy) NSString * protocolType;

/// SoftEther authentication method: "standardPassword" (default),
/// "radiusNT", "certificate" or "anonymous"
@property (nonatomic,copy) NSString * seAuthMethod;

/// SoftEther Virtual Hub (default "DEFAULT")
@property (nonatomic,copy,nullable) NSString * hubName;

/// OpenConnect sub-protocol: "anyconnect" (default), "f5" (BIG-IP) or "gp" (Palo Alto GlobalProtect)
@property (nonatomic,copy,nullable) NSString * ocProtocol;

/// OpenConnect: what follows the server in its URL, such as ocserv camouflage's "?secret" (optional)
@property (nonatomic,copy,nullable) NSString * ocPath;

/// SSH engine: pinned server host key, OpenSSH "SHA256:...." form (optional;
/// empty = accept any — TOFU is left to the administrator)
@property (nonatomic,copy,nullable) NSString * sshHostKey;
/// SSH engine: HEV UDP relay on the server (default OFF; no extra credentials)
@property (nonatomic,assign) BOOL sshUdpRelay;

/// OpenVPN: full text of the imported .ovpn profile (inline keys)
@property (nonatomic,copy,nullable) NSString * ovpnProfile;
@property (nonatomic,copy,nullable) NSString * ovpnProfileRef;
/// OpenVPN stunnel (outer TLS) transport: OpenVPN TCP inside TLS to the
/// server's stunnel listener (default OFF)
@property (nonatomic,assign) BOOL ovpnStunnelEnabled;
/// stunnel listener host (empty = the Server field)
@property (nonatomic,copy,nullable) NSString * ovpnStunnelHost;
/// stunnel listener port (empty = 443)
@property (nonatomic,copy,nullable) NSString * ovpnStunnelPort;
/// Outer-TLS SNI / verification hostname (empty = stunnel host)
@property (nonatomic,copy,nullable) NSString * ovpnStunnelSNI;
/// PEM of the CA that signs the stunnel server certificate (empty = system trust)
@property (nonatomic,copy,nullable) NSString * ovpnStunnelCA;

/// WireGuard: full text of the imported .conf (wg-quick format; holds the
/// private key, so it is saved in the Keychain under wgSecretRef)
@property (nonatomic,copy,nullable) NSString * wgConfig;
/// Keychain entry with this profile's WireGuard private key, preshared key and imported .conf
@property (nonatomic,copy,nullable) NSString * wgSecretRef;

/// WireGuard manual entry (used when no .conf is imported). The effective
/// config is generated from these + server/port — see wgEffectiveConfig.
@property (nonatomic,copy,nullable) NSString * wgPrivateKey;
@property (nonatomic,copy,nullable) NSString * wgPeerPublicKey;
@property (nonatomic,copy,nullable) NSString * wgPresharedKey;
@property (nonatomic,copy,nullable) NSString * wgAddress;      // CIDR, e.g. 10.88.0.2/24
@property (nonatomic,copy,nullable) NSString * wgDNS;          // comma-separated, optional
@property (nonatomic,copy,nullable) NSString * wgAllowedIPs;   // default 0.0.0.0/0
@property (nonatomic,assign) NSInteger wgKeepalive;            // seconds, 0 = off

/// AmneziaWG obfuscation ([Interface] extras; 0 / empty = unset). Only meaningful when protocolType is "amnezia".
/// S1-S4, H1-H4, the header protection key and RandomTrailers must match the server; the rest is this device's own.
@property (nonatomic,assign) NSInteger wgJc, wgJmin, wgJmax;
@property (nonatomic,assign) NSInteger wgS1, wgS2, wgS3, wgS4;
/// Message headers: a number or a range ("1100000000-1199999999")
@property (nonatomic,copy,nullable) NSString * wgH1, * wgH2, * wgH3, * wgH4;
/// Junk-packet signature chains (verbatim strings, e.g. "<b 0x6d792e2e>")
@property (nonatomic,copy,nullable) NSString * wgI1, * wgI2, * wgI3, * wgI4, * wgI5;
/// AmneziaWG 3: the header protection key (base64; a secret, kept in the Keychain like the private key)
@property (nonatomic,copy,nullable) NSString * wgHeaderProtectionKey;
/// AmneziaWG 3: the content padding and the timings, each a number or a range ("4-6")
@property (nonatomic,copy,nullable) NSString * wgContentPaddingAddition, * wgRekeyAfterTime, * wgRekeyTimeout,
                                               * wgRejectAfterTime, * wgKeepaliveTimeout, * wgMaxHandshakeAttempts;
/// AmneziaWG 3.1: random trailers on every packet (must match the server) and no cookie replies under load
@property (nonatomic,assign) BOOL wgRandomTrailers, wgDisableCookies;

/// The imported .conf if present, otherwise a wg-quick config generated
/// from the manual fields; nil when neither is complete.
-(nullable NSString*)wgEffectiveConfig;

/// Forgets the WireGuard keys and settings, so that another protocol does not use them.
-(void)clearWireGuardSettings;
-(void)replaceContentsWithProfile:(NodeModel *)profile;
/// Server and Port of a WaterWall profile follow its chain (the address of its last connector) for the home screen,
/// the latency test and Auto Switch; a chain without a server of its own leaves them empty
-(void)syncWaterWallServer;

/// Aether transport: "masque" (HTTP/3), "masque-h2" (HTTP/2),
/// "masque-both" (HTTP/3 with HTTP/2 fallback), or "wg" (WireGuard)
@property (nonatomic,copy,nullable) NSString * aetherTransport;
/// Endpoint scan mode: "balanced" (default) or "turbo"
@property (nonatomic,copy,nullable) NSString * aetherScan;

/// Aether: optional WARP+ license key, bound to the device
/// registration at connect time (empty = free WARP)
@property (nonatomic,copy,nullable) NSString * aetherLicense;
/// Keychain key of the WARP+ license: the profile list holds only this key, never the license
@property (nonatomic,copy,nullable) NSString * aetherLicenseRef;

/// Aether Tor routing: "off" (default), "reverse" (the MASQUE
/// tunnel is dialled through the Tor network — hides WARP from the ISP), or
/// "only" (pure Tor exit, no WARP)
@property (nonatomic,copy,nullable) NSString * aetherTor;

/// Legacy WaterWall preset, read only to migrate existing profiles.
@property (nonatomic,copy,nullable) NSString * waterwallPreset;
/// Versioned general chain configuration. Credentials stay in the shared
/// Keychain and only their reference is stored in the profile.
@property (nonatomic,copy,nullable) NSString * waterwallConfigJSON;
@property (nonatomic,copy,nullable) NSString * waterwallSecretRef;
@property (nonatomic,copy,nullable) NSString * waterwallOuterSecret;
@property (nonatomic,copy,nullable) NSString * waterwallOuterSecretRef;
@property (nonatomic,copy,nullable) NSString * waterwallProbeIP;
@property (nonatomic,copy,nullable) NSString * waterwallDNSProbeIP;
@property (nonatomic,assign) BOOL waterwallFakeDNS;
@property (nonatomic,assign) BOOL waterwallSmartRouting;
/// Lets a failing or lossy connection move to another WaterWall profile of the same server.
@property (nonatomic,assign) BOOL waterwallAutoSwitch;
/// The WaterWall profile: WaterWall JSON nodes whose chain starts with an input hint (SRPWaterWallNodeChain). The
/// Keychain keeps it under waterwallChainRef, because node settings hold UUIDs and passwords. The former form's
/// settings above (waterwallConfigJSON, waterwallPreset, the secrets) are read only to convert an older profile.
@property (nonatomic,copy,nullable) NSString * waterwallChainJSON;
@property (nonatomic,copy,nullable) NSString * waterwallChainRef;

/// SoftEther "Hostname" field: optional TLS SNI / certificate-verification
/// hostname override (empty = use the Server field)
@property (nonatomic,copy,nullable) NSString * hostnameOverride;

/// SoftEther parallel TCP connections (1...32, default 1)
@property (nonatomic,assign) NSInteger seConnections;
/// SoftEther UDP acceleration (default OFF)
@property (nonatomic,assign) BOOL seUdpAcceleration;
/// SoftEther NAT traversal / NAT-T (default OFF)
@property (nonatomic,assign) BOOL seNatTraversal;
/// NAT-T hint: private IP of the server when several share one public IP
@property (nonatomic,copy,nullable) NSString * seNatTHint;

/// Proxy protocol for SoftEther manual proxy: "http" (default) or "socks5"
/// (SSTP auto-detects the proxy protocol and ignores this)
@property (nonatomic,copy,nullable) NSString * proxyType;

/// EAP configuration (modeled only — unsupported by the lwIP backend).
/// Lazily created with defaults.
@property (nonatomic,strong) SRPEapConfig * eapConfig;

/// Keychain account (UUID) holding this node's password.
/// nil for legacy profiles until migration runs.
@property (nonatomic,copy,nullable) NSString * passwordKey;

/// Keychain reference (UUID) of the imported client certificate
/// (certificate authentication). The .p12 blob lives in the shared
/// Keychain; only the reference is persisted in the profile.
@property (nonatomic,copy,nullable) NSString * certKey;

/// Display name (subject CN) of the selected certificate, persisted for
/// display so the profile row does not need a Keychain read.
@property (nonatomic,copy,nullable) NSString * certName;

/// Proxy for the outer connection: 0 = none (default), 1 = manual,
/// 2 = auto (PAC). Details in proxyAddress/proxyPort/proxyUsername/
/// proxyPasswordRef/pacURL.
@property (nonatomic,assign) NSInteger proxyMode;
@property (nonatomic,copy,nullable) NSString * proxyAddress;
@property (nonatomic,copy,nullable) NSString * proxyPort;
@property (nonatomic,copy,nullable) NSString * proxyUsername;
/// In-memory proxy password (never persisted; the Keychain holds it under
/// proxyPasswordRef).
@property (nonatomic,copy,nullable) NSString * proxyPassword;
/// Keychain account (UUID) holding the proxy password.
@property (nonatomic,copy,nullable) NSString * proxyPasswordRef;
@property (nonatomic,copy,nullable) NSString * pacURL;

/// OPTIONS section
/// Require TLS >= 1.2 on the outer SSTP TLS connection (default OFF)
@property (nonatomic,assign) BOOL disableLegacyOuterTls;
/// TLS fragmentation: TCP write splitting of the handshake, in the order of
/// the editor's choices — 0 = Off (default), 1 = Auto (computed from the
/// access network and the ClientHello structure), 2 = Manual (custom chunk sizes)
@property (nonatomic,assign) NSInteger tlsFragMode;
@property (nonatomic,assign) NSInteger tlsFragFirst;       // bytes, 0 = 32
@property (nonatomic,assign) NSInteger tlsFragFollowing;   // bytes, 0 = 256
/// Auto-reconnect 2s after a drop (default ON)
@property (nonatomic,assign) BOOL autoReconnect;
/// Max failed reconnect attempts before giving up (0/empty = unlimited)
@property (nonatomic,assign) NSInteger retryTimes;
/// Reconnect when Wi-Fi becomes available (default ON)
@property (nonatomic,assign) BOOL switchToWifi;
/// 0 = off, 1 = pause, 2 = stay (default)
@property (nonatomic,assign) NSInteger onSleep;
/// 0 = normal, 1 = expert, 2 = debug (default normal)
@property (nonatomic,assign) NSInteger logLevel;

/// Custom SNI (OPTIONS): when enabled, the TLS ClientHello carries
/// customSni in the server_name extension (and the certificate is verified
/// against it) while the TCP destination stays the Host field. Never
/// DNS-resolved for connecting. Aether puts it in the MASQUE handshakes'
/// ClientHello in place of www.cloudflare.com (AETHER_MASQUE_SNI).
@property (nonatomic,assign) BOOL customSniEnabled;
@property (nonatomic,copy,nullable) NSString * customSni;

@property (nonatomic,assign) BOOL isSelected;
@property (nonatomic,strong) NodeModel * selectNode;

/// Stable unique identity for selection/persistence (generated once,
/// persisted in the profile dict). Selection must never rely on
/// server:port — multiple profiles may share them.
@property (nonatomic,copy) NSString * nodeId;

+(instancetype)shareInstance;

/// Custom SNI validation: a bare DNS hostname — no scheme ("://"), no port
/// (":"), no path ("/"), no whitespace.
+(BOOL)isValidCustomSni:(NSString*)sni;
/// Aether's Custom SNI must be a domain name, or several separated by commas: the engine refuses an IP address or anything else at its start
+(BOOL)isValidAetherSni:(NSString*)sni;
/// Aether's handshake proxy: a host name or IP address (no scheme, path, user or space) and a port from 1 to 65535
+(BOOL)isValidAetherProxyAddress:(NSString*)address port:(NSString*)port;

@end

NS_ASSUME_NONNULL_END
