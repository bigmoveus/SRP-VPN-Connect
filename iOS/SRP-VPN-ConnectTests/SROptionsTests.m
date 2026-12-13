//
//  SROptionsTests.m
//  SRP-VPN-ConnectTests / SRP-VPN-ConnectTestsMac
//
//  OPTIONS section: model defaults, serialization round-trip, migration,
//  and the pure path-switch / retry decision helpers.
//

#import <XCTest/XCTest.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import "NodeModel.h"
#import "CheckConnectData.h"
#import "SRPEapConfig.h"
#import "SSNetOptions.h"
#import "SRPWaterWallChainConfig.h"
#import "SRPKeychain.h"
#import "SSFragTLSChannel.h"
#import "SRPOpenVPNClient.h"
#import "SRPWireGuardClient.h"
#import <NetworkExtension/NetworkExtension.h>
#import "SRPCertificateStore.h"
#import "SRPGeoIPDatabase.h"
#import "SRPProfileLatencyTester.h"
#import <SRPParser/PDVPNManager.h>
#import <CommonCrypto/CommonDigest.h>
#include "../LwIP/lwip/include/netif/ppp/srp_utf16le.h"

@interface SRPGeoIPTestStore : SRPGeoIPDatabase
@property (nonatomic, strong) NSURL *fixtureURL;
@end

@implementation SRPGeoIPTestStore
- (NSURL *)bundledDatabaseURL {
    return _fixtureURL;
}
@end

#import <TargetConditionals.h>
#if TARGET_OS_IPHONE
#import <CoreImage/CoreImage.h>
#import "CreateVC.h"
#import "HomeProtocolView.h"
#import "SRPProtocolViewController.h"
#import "SRPAetherClient.h"
#import "userNodeData.h"
#import "SRPLogViewController.h"
#import "SSLog.h"
#import "SRPWaterWallClient.h"
#import "SRPWaterWallBridge.h"
#import <SRPParser/SRPParser.h>
#import <Network/Network.h>
#import <CommonCrypto/CommonDigest.h>
#import <dispatch/data.h>
#import <fcntl.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <sys/socket.h>
#import <unistd.h>

@interface UIViewController (SRPProfileEditorTesting)
- (NSString *)validationMessage;
- (UIAlertController *)remoteDNSOffAlertForSwitch:(UISwitch *)sw;
@end

@interface UIViewController (SRPHomeScreenTesting)
- (void)pingAllProfiles;
- (void)editNode;
- (void)saveTrustForProfile:(NodeModel *)profile response:(YDUnsafeAuthResponse)response;
@end

@interface UIViewController (SRPWaterWallNodeTesting)
- (instancetype)initWithModel:(NodeModel *)model nodeName:(NSString *)name insertingAfter:(NSString *)previous;
- (instancetype)initWithModel:(NodeModel *)model;
- (void)loadFileAtURL:(NSURL *)url;
- (void)loadShareText:(NSString *)text source:(NSString *)source;
- (void)save;
- (void)import;
- (void)typeChanged;
@end

@interface SRPWaterWallClient (SRPLifecycleTesting)
- (void)startRuntimeLocked;
- (void)stopRuntimeLocked;
- (void)handleRuntimeFailure:(NSString *)reason;
- (void)drainInjectedPacketsLocked;
- (void)submitProbePacket:(NSData *)packet;
- (void)beginDataPlaneProbe;
- (void)finishProbe;
- (void)handleProbePacket:(NSData *)packet;
- (void)startHealthMonitor;
- (void)startQualityMonitor;
- (void)stopProbe;
- (void)healthProbeFailed:(NSString *)reason;
- (BOOL)runtimeCanAcceptPackets;
- (int)submitPacketToRuntime:(NSData *)packet;
- (SRPWaterWallCandidate *)currentCandidate;
@end

@interface SRPWaterWallLifecycleTestClient : SRPWaterWallClient
@property (nonatomic) NSInteger runtimeStarts;
@property (nonatomic) NSInteger runtimeStops;
@property (nonatomic) NSInteger failuresBeforeSuccess;
@property (nonatomic) NSInteger submittedPackets;
@property (nonatomic, strong) NSData *lastProbePacket;
@end

@implementation SRPWaterWallLifecycleTestClient
- (void)startRuntimeLocked {
    self.runtimeStarts++;
    if (self.runtimeStarts <= self.failuresBeforeSuccess) {
        [self handleRuntimeFailure:@"Injected runtime failure"];
        return;
    }
    [self setValue:@YES forKey:@"up"];
    [self setValue:@3 forKey:@"probeStage"];
}

- (void)stopRuntimeLocked {
    self.runtimeStops++;
    [super stopRuntimeLocked];
}

- (BOOL)runtimeCanAcceptPackets {
    return ![[self valueForKey:@"closed"] boolValue] &&
           ![[self valueForKey:@"sleepPaused"] boolValue] &&
           [[self valueForKey:@"up"] boolValue];
}

- (int)submitPacketToRuntime:(NSData *)packet {
    (void)packet;
    self.submittedPackets++;
    return 0;
}

- (void)submitProbePacket:(NSData *)packet {
    self.lastProbePacket = packet;
    self.submittedPackets++;
}
@end

// Lifecycle tests never start a bridge; the app test bundle has no engine linkage.
static SRPWaterWallCallbacks SRPTestWWCallbacks;

__attribute__((weak)) SRPWaterWallBridge *SRPWaterWallBridgeStart(const SRPWaterWallConfig *config,
                                                                 const SRPWaterWallCallbacks *callbacks) {
    SRPTestWWCallbacks = *callbacks;
    return (SRPWaterWallBridge *)config;
}

static int SRPTestWWSubmitResult;
static NSUInteger SRPTestWWSubmitCalls;

__attribute__((weak)) int SRPWaterWallBridgeSubmitPacket(SRPWaterWallBridge *bridge, const void *packet, size_t length) {
    (void)bridge;
    (void)packet;
    (void)length;
    SRPTestWWSubmitCalls++;
    return SRPTestWWSubmitResult;
}

__attribute__((weak)) int SRPWaterWallBridgeStop(SRPWaterWallBridge *bridge) {
    (void)bridge;
    return 0;
}

// Every reading adds the growth, like the traffic of one interval on the outer connections.
static SRPWaterWallLinkCounters SRPTestWWQuality;
static SRPWaterWallLinkCounters SRPTestWWQualityGrowth;

__attribute__((weak)) void SRPWaterWallBridgeReadLinkCounters(SRPWaterWallLinkCounters *quality) {
    SRPTestWWQuality.tx_packets += SRPTestWWQualityGrowth.tx_packets;
    SRPTestWWQuality.retransmitted_packets += SRPTestWWQualityGrowth.retransmitted_packets;
    SRPTestWWQuality.timed_out_connections += SRPTestWWQualityGrowth.timed_out_connections;
    *quality = SRPTestWWQuality;
}

static UILabel *SRPLatencyLabel(UIView *view, NSString *text) {
    if ([view isKindOfClass:UILabel.class] && [((UILabel *)view).text isEqualToString:text]) {
        return (UILabel *)view;
    }
    for (UIView *subview in view.subviews) {
        UILabel *result = SRPLatencyLabel(subview, text);
        if (result) return result;
    }
    return nil;
}
#endif

@interface PDVPNManager (SRPManagerTesting)
+ (NSSet<NSString *> *)credentialReferencesInProviderConfiguration:(NSDictionary *)configuration;
- (NSDictionary *)configurationForServer:(NSDictionary *)server;
- (NSUInteger)beginConnectionForNode:(NSString *)nodeID;
- (BOOL)queueConnectionWithTrustForServer:(NSDictionary *)server remember:(BOOL)remember generation:(NSUInteger)generation;
- (void)loadVPNManager:(YDProviderManagerCompletion)completion;
- (void)createVPNConfiguration:(YDProviderManagerCompletion)completion;
- (void)handlePreferences:(NSArray *)managers completion:(YDProviderManagerCompletion)completion;
@end

// Hold the two system callbacks separately to exercise cancellation and supersession without a VPN entitlement.
@interface SRPTestVPNPreferences : NSObject
@property (nonatomic) BOOL enabled;
@property (nonatomic, strong) NETunnelProviderProtocol *protocolConfiguration;
@property (nonatomic, copy) NSString *localizedDescription;
@property (nonatomic, copy) void (^saved)(NSError *);
@property (nonatomic, copy) void (^reloaded)(NSError *);
@property (nonatomic) NSUInteger saves;
@property (nonatomic, strong) NSMutableArray<NSDictionary *> *starts;
@end

@implementation SRPTestVPNPreferences
- (void)saveToPreferencesWithCompletionHandler:(void (^)(NSError *))completion {
    self.saves++;
    self.saved = completion;
}
- (void)loadFromPreferencesWithCompletionHandler:(void (^)(NSError *))completion { self.reloaded = completion; }
- (id)connection { return self; }
- (NEVPNStatus)status { return NEVPNStatusDisconnected; }
- (void)stopVPNTunnel {}
- (BOOL)startVPNTunnelWithOptions:(NSDictionary *)options andReturnError:(NSError **)error {
    [self.starts addObject:options];
    return YES;
}
@end

@interface SRPTestVPNManager : PDVPNManager
@property (nonatomic, strong) SRPTestVPNPreferences *preferences;
@property (nonatomic) NSUInteger creations;
@property (nonatomic) NSUInteger loads;
@property (nonatomic) BOOL deferEmptyLoad;
@property (nonatomic, copy) void (^completeEmptyLoad)(void);
@end

@implementation SRPTestVPNManager
- (instancetype)init {
    if ((self = [super init])) {
        self.preferences = [SRPTestVPNPreferences new];
        self.preferences.protocolConfiguration = [NETunnelProviderProtocol new];
        self.preferences.starts = [NSMutableArray new];
    }
    return self;
}
- (void)loadVPNManager:(YDProviderManagerCompletion)completion {
    self.loads++;
    if (self.deferEmptyLoad) {
        self.completeEmptyLoad = ^{ [self handlePreferences:@[] completion:completion]; };
    } else {
        completion((id)self.preferences);
    }
}
- (void)createVPNConfiguration:(YDProviderManagerCompletion)completion {
    self.creations++;
    completion((id)self.preferences);
}
@end

@interface SRPTestVPNConnection : NEVPNConnection
@property (nonatomic) NEVPNStatus status;
@end

@implementation SRPTestVPNConnection {
    NEVPNStatus _testStatus;
}

- (NEVPNStatus)status {
    return _testStatus;
}

- (void)setStatus:(NEVPNStatus)status {
    _testStatus = status;
}
@end

@interface SROptionsTests : XCTestCase <NSURLSessionDelegate>
@end

// The example profile of the node editor's specification: its array puts uplink before tls
static NSString *const SRPWWExampleJSON = @"{\"name\": \"Example TLS chain\", \"nodes\": ["
    "{\"name\": \"input\", \"type\": \"HintConnectionIN\", \"settings\": {}, \"next\": \"tls\"},"
    "{\"name\": \"uplink\", \"type\": \"TcpConnector\", \"settings\": {\"address\": \"vpn.example.com\", \"port\": 443}},"
    "{\"name\": \"tls\", \"type\": \"TlsClient\", \"settings\": {\"sni\": \"vpn.example.com\", \"verify\": true}, \"next\": \"uplink\"}]}";

static NSDictionary *SRPWWExampleDocument(void) {
    return [SRPWaterWallNodeChain documentWithJSON:SRPWWExampleJSON error:nil];
}

static NSDictionary *SRPWWDocumentWithNodes(NSArray *nodes) {
    return @{@"name": @"Test", @"nodes": nodes};
}

// WaterWall's "striped RTMP and Reality" example with the hint in place of its listener and SOCKS5 server: the chain ends at
// the HalfDuplexClient, whose settings name the upload and the download branch
static NSDictionary *SRPWWBranchedDocument(void) {
    NSDictionary *connector = @{@"address": @"203.0.113.20", @"port": @1935, @"nodelay": @YES, @"fastopen": @NO};
    NSMutableDictionary *reality = [connector mutableCopy];
    reality[@"port"] = @443;
    return SRPWWDocumentWithNodes(@[
        @{@"name": @"input", @"type": @"HintConnectionIN", @"settings": @{}, @"next": @"trojan"},
        @{@"name": @"reality-connector", @"type": @"TcpConnector", @"settings": reality},
        @{@"name": @"trojan", @"type": @"TrojanClient", @"next": @"mux",
          @"settings": @{@"password": @"trojan-secret", @"address": @"dest_context->address", @"port": @"dest_context->port",
                         @"protocol": @"dest_context->protocol"}},
        @{@"name": @"mux", @"type": @"MuxClient", @"next": @"half-duplex",
          @"settings": @{@"mode": @"fixed-connections-count", @"per-worker-connections-count": @1}},
        @{@"name": @"half-duplex", @"type": @"HalfDuplexClient", @"settings": @{@"upload": @"up", @"download": @"down"}},
        @{@"name": @"up", @"type": @"ConnectionStripeClient", @"settings": @{@"connections": @8}, @"next": @"obfuscator"},
        @{@"name": @"obfuscator", @"type": @"ObfuscatorClient", @"settings": @{@"method": @"xor", @"xor_key": @90}, @"next": @"rtmp"},
        @{@"name": @"rtmp", @"type": @"RtmpClient", @"settings": @{@"tc-url": @"rtmp://203.0.113.20:1935/waterwall"},
          @"next": @"rtmp-connector"},
        @{@"name": @"rtmp-connector", @"type": @"TcpConnector", @"settings": connector},
        @{@"name": @"down", @"type": @"RealityClient", @"next": @"reality-connector",
          @"settings": @{@"sni": @"example.com", @"password": @"reality-secret", @"verify": @YES}},
    ]);
}

static NSString *SRPWWImportProblem(NSArray *nodes) {
    NSData *data = [NSJSONSerialization dataWithJSONObject:SRPWWDocumentWithNodes(nodes) options:0 error:nil];
    NSString *problem = nil;
    NSDictionary *document = [SRPWaterWallNodeChain documentWithJSON:[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding]
                                                               error:&problem];
    return document == nil ? problem : nil;
}

@implementation SROptionsTests

- (void)testVPNStatusUsesNotifyingConnection {
    PDVPNManager *manager = PDVPNManager.sharedManager;
    YDVPNStatus originalStatus = manager.status;
    @try {
        [manager setValue:@(YDVPNStatusConnected) forKey:@"status"];
        SRPTestVPNConnection *connection = [SRPTestVPNConnection new];
        connection.status = NEVPNStatusDisconnected;
        NSNotification *notification = [NSNotification notificationWithName:NEVPNStatusDidChangeNotification object:connection];
        [manager performSelector:@selector(connectionStatusDidChangeNotification:) withObject:notification];
        XCTAssertEqual(manager.status, YDVPNStatusDisconnected);
    } @finally {
        [manager setValue:@(originalStatus) forKey:@"status"];
    }
}

- (void)testPendingVPNStartHonorsDisconnectAndSupersedingProfiles {
    SRPTestVPNManager *manager = [SRPTestVPNManager new];
    SRPTestVPNPreferences *store = manager.preferences;
    NSDictionary *(^profile)(NSString *, NSString *) = ^NSDictionary *(NSString *type, NSString *nodeID) {
        return @{@"type": type, @"node_id": nodeID, @"username": @"", @"password": @"", @"address": @"vpn.example", @"port": @"443"};
    };
    YDUnsafeAuthRequest unexpected = ^(YDUnsafeAuthResponse reply) { XCTFail(@"Unexpected certificate preflight"); };
    [manager connectUsing:profile(@"wireguard", @"cancelled") auth:unexpected];
    XCTAssertEqual(manager.status, YDVPNStatusConnecting);
    [manager disconnect];
    store.saved(nil);
    XCTAssertNil(store.reloaded);
    XCTAssertEqual(store.starts.count, 0U);

    [manager connectUsing:profile(@"waterwall", @"old") auth:unexpected];
    store.saved(nil);
    void (^oldReload)(NSError *) = store.reloaded;
    [manager connectUsing:profile(@"ssh", @"new") auth:unexpected];
    XCTAssertEqual(store.saves, 2U);
    oldReload(nil);
    XCTAssertEqual(store.starts.count, 0U);
    XCTAssertEqual(store.saves, 3U);
    store.saved(nil);
    store.reloaded(nil);
    XCTAssertEqual(store.starts.count, 1U);
    XCTAssertEqualObjects(store.starts.firstObject[@"node_id"], @"new");
    XCTAssertTrue([store.starts.firstObject[@"uri"] hasPrefix:@"ssh://"]);
    XCTAssertEqualObjects(store.protocolConfiguration.providerConfiguration[@"configuration"], store.starts.firstObject);
}

- (void)testOneTimeTLSApprovalOnlyReachesLaunchOptions {
    SRPTestVPNManager *manager = [SRPTestVPNManager new];
    SRPTestVPNPreferences *store = manager.preferences;
    NSDictionary *profile = @{@"type": @"sstp", @"node_id": @"tls", @"address": @"vpn.example", @"port": @"443",
                              @"username": @"", @"password": @"", @"allowInsecure": @NO};
    NSUInteger generation = [manager beginConnectionForNode:profile[@"node_id"]];
    XCTAssertTrue([manager queueConnectionWithTrustForServer:profile remember:NO generation:generation]);
    store.saved(nil);
    store.reloaded(nil);

    NSString *savedURI = store.protocolConfiguration.providerConfiguration[@"configuration"][@"uri"];
    NSString *launchURI = store.starts.firstObject[@"uri"];
    XCTAssertTrue([savedURI containsString:@"&allowInsecure=0"]);
    XCTAssertTrue([launchURI containsString:@"&allowInsecure=1"]);
}

// Save and Continue: the profile now trusts the server, so a start from Settings or on demand must too
- (void)testSavedTLSApprovalReachesTheInstalledConfiguration {
    SRPTestVPNManager *manager = [SRPTestVPNManager new];
    SRPTestVPNPreferences *store = manager.preferences;
    NSDictionary *profile = @{@"type": @"sstp", @"node_id": @"tls", @"address": @"vpn.example", @"port": @"443",
                              @"username": @"", @"password": @"", @"allowInsecure": @NO};
    NSUInteger generation = [manager beginConnectionForNode:profile[@"node_id"]];
    XCTAssertTrue([manager queueConnectionWithTrustForServer:profile remember:YES generation:generation]);
    store.saved(nil);
    store.reloaded(nil);

    XCTAssertTrue([store.protocolConfiguration.providerConfiguration[@"configuration"][@"uri"] containsString:@"&allowInsecure=1"]);
    XCTAssertTrue([store.starts.firstObject[@"uri"] containsString:@"&allowInsecure=1"]);
}

- (void)testTunnelConfigurationKeepsOnlyReferencesForSavedCredentials {
    PDVPNManager *manager = [PDVPNManager new];
    NSMutableDictionary *profile = [@{@"type": @"sstp", @"address": @"vpn.example", @"port": @"443", @"username": @"vpnuser",
                                     @"password": @"dummy-secret", @"password_key": @"account-ref"} mutableCopy];
    NSDictionary *options = [manager configurationForServer:profile];
    XCTAssertEqualObjects(options[@"password_key"], @"account-ref");
    NSURL *url = [NSURL URLWithString:options[@"uri"]];
    XCTAssertEqualObjects([PDVPNManager credentialsFromTunnelURIUser:url.user], (@[@"vpnuser", @""]));

    profile[@"type"] = @"aether";
    profile[@"ae_license"] = @"dummy-license";
    profile[@"ae_license_ref"] = @"license-ref";
    options = [manager configurationForServer:profile];
    XCTAssertEqualObjects(options[@"ae_license_ref"], @"license-ref");
    XCTAssertFalse([options[@"uri"] containsString:@"ae_license="]);
    XCTAssertEqualObjects([PDVPNManager credentialReferencesInProviderConfiguration:@{@"configuration": options}],
                          ([NSSet setWithArray:@[@"account-ref", @"license-ref"]]));

    profile[@"type"] = @"waterwall";
    profile[@"ww_chain_ref"] = @"chain-ref";
    profile[@"ww_outer_secret"] = @"dummy-outer-secret";
    profile[@"wg_conf"] = @"dummy-wireguard-config";
    options = [manager configurationForServer:profile][@"waterwall"];
    XCTAssertEqualObjects(options[@"ww_chain_ref"], @"chain-ref");
    XCTAssertNil(options[@"password"]);
    XCTAssertNil(options[@"ww_outer_secret"]);
    XCTAssertNil(options[@"wg_conf"]);
}

- (void)testInstalledVPNReferencesIncludeLegacyURLsAndWaterWallFallbacks {
    NSDictionary *options = @{@"configuration": @{
        @"uri": @"openvpn://private@2001:db8::1:443?profile_ref=ovpn%2Dold&profile=inline&proxy_pass_ref=proxy-old#ignore",
        @"waterwall": @{@"ww_chain_ref": @"chain", @"password": @"inline",
                        @"ww_fallbacks": @[@{@"ww_secret_ref": @"inner", @"ww_outer_secret_ref": @"outer"}, @{@"password_key": @"old-password"}]}
    }};
    XCTAssertEqualObjects([PDVPNManager credentialReferencesInProviderConfiguration:options],
                          [NSSet setWithArray:(@[@"ovpn-old", @"proxy-old", @"chain", @"inner", @"outer", @"old-password"])]);
    XCTAssertEqual([PDVPNManager credentialReferencesInProviderConfiguration:@{@"uri": @"openvpn://user@host?profile=inline"}].count, 0U);
}

- (void)testInitialSetupAndConnectSharePreferenceCreation {
    SRPTestVPNManager *manager = [SRPTestVPNManager new];
    manager.deferEmptyLoad = YES;
    [manager setupVPNManager];
    [manager connect:@"ssh://test@vpn.example:22"];
    XCTAssertEqual(manager.loads, 1U);
    manager.completeEmptyLoad();
    manager.completeEmptyLoad = nil;
    XCTAssertEqual(manager.creations, 1U);
    XCTAssertEqual(manager.preferences.saves, 1U);
    manager.preferences.saved(nil);
    manager.preferences.reloaded(nil);
    XCTAssertEqual(manager.preferences.starts.count, 1U);
}

- (void)testVPNPreferencesRecoverRenamedManagerOrCreateWhenMissing {
    SRPTestVPNManager *manager = [SRPTestVPNManager new];
    SRPTestVPNPreferences *renamed = [SRPTestVPNPreferences new];
    renamed.localizedDescription = @"Renamed VPN";
    renamed.protocolConfiguration = [NETunnelProviderProtocol new];
    renamed.protocolConfiguration.serverAddress = @"com.md.vpn.x.work";
    __block NETunnelProviderManager *result = nil;
    [manager handlePreferences:@[renamed] completion:^(NETunnelProviderManager *found) { result = found; }];
    XCTAssertEqual((id)result, renamed);
    XCTAssertEqual(manager.creations, 0U);
    renamed.protocolConfiguration.serverAddress = @"other.invalid";
    renamed.protocolConfiguration.providerBundleIdentifier = @"other.provider";
    [manager handlePreferences:@[renamed] completion:^(NETunnelProviderManager *found) { result = found; }];
    XCTAssertEqual((id)result, manager.preferences);
    XCTAssertEqual(manager.creations, 1U);
}

- (void)testTunnelURIFormatsIPv6AndPrefersOpenVPNKeychainReference {
    PDVPNManager *manager = [PDVPNManager new];
    for (NSString *host in @[@"vpn.example", @"192.0.2.1", @"2001:db8::7", @"[2001:db8::7]"]) {
        NSDictionary *profile = @{@"type": @"openvpn", @"address": host, @"port": @"8443", @"username": @"", @"password": @"",
                                  @"ovpn_profile": @"sensitive-inline-test-config", @"ovpn_profile_ref": @"test-id"};
        NSString *uri = [manager configurationForServer:profile][@"uri"];
        XCTAssertTrue([uri containsString:@"&profile_ref=test-id"]);
        XCTAssertFalse([uri containsString:@"sensitive-inline-test-config"]);
        NSString *authority = [host containsString:@":"] ? @"[2001:db8::7]" : host;
        XCTAssertTrue(([uri containsString:[NSString stringWithFormat:@"@%@:8443?", authority]]));
        XCTAssertEqualObjects([NSURL URLWithString:uri].port, @8443);
    }
}

- (void)testOptionDefaults {
    NodeModel *m = [NodeModel new];
    XCTAssertFalse(m.disableLegacyOuterTls);
    XCTAssertTrue(m.autoReconnect);
    XCTAssertEqual(m.retryTimes, 0);
    XCTAssertTrue(m.switchToWifi);
    XCTAssertEqual(m.onSleep, 2);    // stay
    XCTAssertEqual(m.logLevel, 0);   // normal
}

- (void)testOptionsRoundTrip {
    NodeModel *m = [NodeModel new];
    m.server = @"vpn.example.com";
    m.disableLegacyOuterTls = YES;
    m.autoReconnect = NO;
    m.retryTimes = 3;
    m.switchToWifi = NO;
    m.onSleep = 1;    // pause
    m.logLevel = 2;   // debug

    NSDictionary *d = [CheckConnectData checkConnectParmer:m];
    XCTAssertEqualObjects(d[@"disable_legacy_outer_tls"], @1);
    XCTAssertEqualObjects(d[@"auto_reconnect"], @0);
    XCTAssertEqualObjects(d[@"retry_times"], @3);
    XCTAssertEqualObjects(d[@"switch_to_wifi"], @0);
    XCTAssertEqualObjects(d[@"on_sleep"], @"pause");
    XCTAssertEqualObjects(d[@"log_level"], @"debug");

    NodeModel *r = [CheckConnectData getModalForDic:d];
    XCTAssertTrue(r.disableLegacyOuterTls);
    XCTAssertFalse(r.autoReconnect);
    XCTAssertEqual(r.retryTimes, 3);
    XCTAssertFalse(r.switchToWifi);
    XCTAssertEqual(r.onSleep, 1);
    XCTAssertEqual(r.logLevel, 2);
}

- (void)testOptionsMigrationDefaults {
    // Legacy stored profile without any OPTIONS keys gets fresh defaults
    NSDictionary *legacy = @{
        @"type": @"sstp",
        @"username": @"u",
        @"address": @"vpn.example.com",
        @"port": @"443",
    };
    NodeModel *m = [CheckConnectData getModalForDic:legacy];
    XCTAssertFalse(m.disableLegacyOuterTls);
    XCTAssertTrue(m.autoReconnect);
    XCTAssertEqual(m.retryTimes, 0);
    XCTAssertTrue(m.switchToWifi);
    XCTAssertEqual(m.onSleep, 2);
    XCTAssertEqual(m.logLevel, 0);
}

- (void)testOnSleepAndLogLevelEncodings {
    NodeModel *m = [NodeModel new];
    NSDictionary *d;
    m.onSleep = 0;
    d = [CheckConnectData checkConnectParmer:m];
    XCTAssertEqualObjects(d[@"on_sleep"], @"off");
    m.onSleep = 2;
    d = [CheckConnectData checkConnectParmer:m];
    XCTAssertEqualObjects(d[@"on_sleep"], @"stay");
    m.logLevel = 1;
    d = [CheckConnectData checkConnectParmer:m];
    XCTAssertEqualObjects(d[@"log_level"], @"expert");
}

#pragma mark - copy of a profile

/// Gives every property a value a new object does not start with, so a field a copy misses shows.
static void SRPFillEveryField(id object) {
    unsigned int count = 0;
    objc_property_t *properties = class_copyPropertyList([object class], &count);
    for (unsigned int i = 0; i < count; i++) {
        NSString *name = @(property_getName(properties[i]));
        NSString *attributes = @(property_getAttributes(properties[i]));
        if ([attributes hasPrefix:@"T@\"NSString\""]) {
            [object setValue:[@"value of " stringByAppendingString:name] forKey:name];
        } else if ([attributes hasPrefix:@"T@"]) {
            SRPFillEveryField([object valueForKey:name]);
        } else if ([attributes hasPrefix:@"Tq"]) {
            [object setValue:@(100 + i) forKey:name];
        } else {
            [object setValue:@(![[object valueForKey:name] boolValue]) forKey:name];
        }
    }
    free(properties);
}

/// What a profile holds, to compare two of them field by field.
static NSDictionary *SRPFieldsOfProfile(NodeModel *profile) {
    NSMutableDictionary *fields = [NSMutableDictionary new];
    unsigned int count = 0;
    objc_property_t *properties = class_copyPropertyList(NodeModel.class, &count);
    for (unsigned int i = 0; i < count; i++) {
        NSString *name = @(property_getName(properties[i]));
        fields[name] = [profile valueForKey:name] ?: NSNull.null;
    }
    free(properties);
    fields[@"eapConfig"] = [profile.eapConfig toDictionary];
    return fields;
}

- (void)testProfileCopyCarriesEveryField {
    NodeModel *model = [NodeModel new];
    SRPFillEveryField(model);
    model.selectNode = [NodeModel new];
    NSDictionary *fields = SRPFieldsOfProfile(model);
    NSDictionary *fresh = SRPFieldsOfProfile([NodeModel new]);
    for (NSString *name in fields) {
        XCTAssertNotEqualObjects(fields[name], fresh[name], @"%@ must be set for this test to see it", name);
    }
    NodeModel *copy = [model copy];
    XCTAssertFalse(copy == model);
    XCTAssertEqualObjects(SRPFieldsOfProfile(copy), fields);
    // EAP settings are edited inside their own object
    copy.eapConfig.peapEnabled = !copy.eapConfig.peapEnabled;
    XCTAssertEqualObjects(SRPFieldsOfProfile(model), fields);
}

// An empty field keeps following the protocol instead of storing the fallback its getter shows
- (void)testProfileCopyKeepsEmptyFieldsEmpty {
    NodeModel *copy = [[NodeModel new] copy];
    copy.protocolType = @"waterwall";
    copy.waterwallConfigJSON = [SRPWaterWallChainConfig JSONWithConfiguration:@{@"version": @3, @"mode": @"wireguard", @"node-options": @{}}];
    XCTAssertEqualObjects(copy.nodeName, @"WaterWall VPN");
    XCTAssertEqualObjects(copy.port, @"51820");
}

#pragma mark - decision helpers

- (void)testPathSwitchDecision {
    // Wi-Fi appears while the tunnel is up -> reconnect
    XCTAssertTrue(SSShouldReconnectForPathChange(NO, YES, YES, YES));
    // already on Wi-Fi -> nothing
    XCTAssertFalse(SSShouldReconnectForPathChange(YES, YES, YES, YES));
    // Wi-Fi lost -> no forced reconnect (the socket dies by itself)
    XCTAssertFalse(SSShouldReconnectForPathChange(YES, NO, YES, YES));
    // tunnel not up -> nothing
    XCTAssertFalse(SSShouldReconnectForPathChange(NO, YES, YES, NO));
    // new path unusable -> nothing
    XCTAssertFalse(SSShouldReconnectForPathChange(NO, YES, NO, YES));
}

- (void)testRetryBudget {
    XCTAssertTrue(SSReconnectAttemptAllowed(0, 2));
    XCTAssertTrue(SSReconnectAttemptAllowed(1, 2));
    XCTAssertFalse(SSReconnectAttemptAllowed(2, 2));
    // 0 = unlimited
    XCTAssertTrue(SSReconnectAttemptAllowed(100, 0));
}

#pragma mark - Custom SNI

- (void)testCustomSniDefaults {
    NodeModel *m = [NodeModel new];
    XCTAssertFalse(m.customSniEnabled);
    XCTAssertNil(m.customSni);
    NSDictionary *d = [CheckConnectData checkConnectParmer:m];
    XCTAssertEqualObjects(d[@"custom_sni_enabled"], @0);
    XCTAssertNil(d[@"sni"]);
}

- (void)testCustomSniValidation {
    // valid bare hostnames
    XCTAssertTrue([NodeModel isValidCustomSni:@"vpn.example.com"]);
    XCTAssertTrue([NodeModel isValidCustomSni:@"edge.example.net"]);
    XCTAssertTrue([NodeModel isValidCustomSni:@"gateway.company.tld"]);
    // invalid: scheme, port, path, spaces, empty
    XCTAssertFalse([NodeModel isValidCustomSni:@"https://vpn.example.com"]);
    XCTAssertFalse([NodeModel isValidCustomSni:@"vpn.example.com:443"]);
    XCTAssertFalse([NodeModel isValidCustomSni:@"vpn.example.com/sstp"]);
    XCTAssertFalse([NodeModel isValidCustomSni:@"vpn example.com"]);
    XCTAssertFalse([NodeModel isValidCustomSni:@""]);
    XCTAssertFalse([NodeModel isValidCustomSni:nil]);
}

// The privacy notice (guideline 5.4): what goes where, kept once agreed, not dismissed by a swipe
- (void)testPrivacyNoticeNamesWhatGoesWhereAndAgreeingIsKept {
    Class notice = NSClassFromString(@"SRPPrivacyNoticeViewController");
    XCTAssertNotNil(notice);
    NSString *text = ((NSString *(*)(id, SEL))objc_msgSend)(notice, @selector(noticeText));
    for (NSString *part in @[@"What we collect: nothing", @"sends nothing to us", @"Keychain", @"registers a free WARP device with Cloudflare",
                             @"gstatic.com", @"the camera is used only to read the QR code", @"No picture is stored or sent", @"Tap I Agree"]) {
        XCTAssertTrue([text containsString:part], @"%@", part);
    }
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    id before = [defaults objectForKey:@"SRPPrivacyNoticeAccepted"];
    [defaults removeObjectForKey:@"SRPPrivacyNoticeAccepted"];
    UIViewController *screen = [notice new];
    __block BOOL agreed = NO;
    [screen setValue:^{ agreed = YES; } forKey:@"onAgree"];
    UIWindowScene *scene = (UIWindowScene *)UIApplication.sharedApplication.connectedScenes.anyObject;
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
    window.frame = scene.coordinateSpace.bounds;
    window.rootViewController = screen;
    window.hidden = NO;
    [window layoutIfNeeded];
    XCTAssertTrue(screen.modalInPresentation);
    UIButton *agree = nil;
    for (UIView *view in screen.view.subviews) {
        if ([view isKindOfClass:UIButton.class]) agree = (UIButton *)view;
    }
    XCTAssertEqualObjects(agree.configuration.title, @"I Agree");
    if (NSProcessInfo.processInfo.environment[@"SRP_PRIVACY_SCREENSHOT"]) {
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithBounds:window.bounds];
        NSData *png = [renderer PNGDataWithActions:^(UIGraphicsImageRendererContext *context) {
            [window drawViewHierarchyInRect:window.bounds afterScreenUpdates:YES];
        }];
        [png writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:@"srp-privacy.png"] atomically:YES];
    }
    [agree sendActionsForControlEvents:UIControlEventTouchUpInside];
    XCTAssertTrue(agreed);
    XCTAssertTrue([defaults boolForKey:@"SRPPrivacyNoticeAccepted"]);
    window.hidden = YES;
    if (before) [defaults setObject:before forKey:@"SRPPrivacyNoticeAccepted"]; else [defaults removeObjectForKey:@"SRPPrivacyNoticeAccepted"];
}

// The HANDSHAKE PROXY section: only over HTTP/3 with Tor off, None or Manual, the rows of SoftEther's proxy
- (void)testAetherHandshakeProxySection {
    NodeModel *model = [NodeModel new];
    [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"aether" toModel:model];
    model.aetherTransport = @"masque";
    model.aetherTor = @"off";
    CreateVC *host = [self profileEditorHostForModel:model saved:[NSMutableArray new]];
    UITableViewController *editor = (UITableViewController *)[self profileEditorOfHost:host];
    NodeModel *draft = [editor valueForKey:@"modal"];
    UITableView *table = editor.tableView;
    XCTAssertEqualObjects([editor tableView:table titleForHeaderInSection:3], @"HANDSHAKE PROXY");
    XCTAssertEqual([editor tableView:table numberOfRowsInSection:3], 1);
    XCTAssertTrue([[editor tableView:table titleForFooterInSection:3] hasPrefix:@"The handshake proxy carries only the first handshake"]);
    UITableViewCell *modeCell = [editor tableView:table cellForRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:3]];
    UISegmentedControl *mode = nil;
    for (UIView *view in @[modeCell.accessoryView ?: UIView.new, modeCell.contentView]) {
        if ([view isKindOfClass:UISegmentedControl.class]) mode = (UISegmentedControl *)view;
        for (UIView *sub in view.subviews) if ([sub isKindOfClass:UISegmentedControl.class]) mode = (UISegmentedControl *)sub;
    }
    XCTAssertEqual(mode.numberOfSegments, 2U);   // no PAC for the handshake

    draft.proxyMode = 1;
    XCTAssertEqual([editor tableView:table numberOfRowsInSection:3], 6);
    NSMutableArray *titles = [NSMutableArray new];
    for (NSInteger row = 0; row < 6; row++) {
        UITableViewCell *cell = [editor tableView:table cellForRowAtIndexPath:[NSIndexPath indexPathForRow:row inSection:3]];
        [titles addObject:cell.textLabel.text ?: @""];
    }
    XCTAssertEqualObjects(titles, (@[@"Mode", @"Address", @"Port", @"Type", @"Username", @"Password"]));
    XCTAssertEqualObjects([editor validationMessage], @"Enter the proxy address and port.");
    draft.proxyAddress = @"socks5://proxy.example.com";
    draft.proxyPort = @"1080";
    XCTAssertEqualObjects([editor validationMessage], @"Enter the proxy's host name or IP address without a scheme, and a port between 1 and 65535.");
    draft.proxyAddress = @"proxy.example.com";
    XCTAssertNil([editor validationMessage]);

    // H2, Both, WireGuard and Tor send no handshake through it: the section goes and its rows are not checked
    for (NSArray *setting in @[@[@"masque-h2", @"off"], @[@"masque-both", @"off"], @[@"wg", @"off"], @[@"masque", @"reverse"], @[@"masque", @"only"]]) {
        draft.aetherTransport = setting[0];
        draft.aetherTor = setting[1];
        draft.proxyAddress = @"";
        XCTAssertNil([editor tableView:table titleForHeaderInSection:3], @"%@", setting);
        XCTAssertEqual([editor tableView:table numberOfRowsInSection:3], 0, @"%@", setting);
        XCTAssertNil([editor validationMessage], @"%@", setting);
    }
}

- (void)testAetherHandshakeProxyAddressAndURL {
    XCTAssertTrue([NodeModel isValidAetherProxyAddress:@"proxy.example.com" port:@"1080"]);
    XCTAssertTrue([NodeModel isValidAetherProxyAddress:@"192.0.2.1" port:@"65535"]);
    XCTAssertTrue([NodeModel isValidAetherProxyAddress:@"2001:db8::1" port:@"1"]);
    // The engine takes a scheme from the type row, so the address is a host only; the port is 1 to 65535
    NSArray *bad = @[@[@"socks5://proxy.example.com", @"1080"], @[@"proxy.example.com/", @"80"], @[@"user@proxy.example.com", @"80"],
                     @[@"proxy example.com", @"80"], @[@"[2001:db8::1]", @"80"], @[@"", @"80"], @[@"proxy.example.com", @""],
                     @[@"proxy.example.com", @"0"], @[@"proxy.example.com", @"65536"], @[@"proxy.example.com", @"80a"], @[@"proxy.example.com", @"-1"]];
    for (NSArray *pair in bad) {
        XCTAssertFalse([NodeModel isValidAetherProxyAddress:pair[0] port:pair[1]], @"%@", pair);
    }
    XCTAssertEqualObjects([SRPAetherClient handshakeProxyURLWithType:@"socks5" host:@"proxy.example.com" port:@"1080" username:nil password:nil],
                          @"socks5://proxy.example.com:1080");
    XCTAssertEqualObjects([SRPAetherClient handshakeProxyURLWithType:@"http" host:@"192.0.2.1" port:@"8080" username:@"u s" password:@"p@ss:w/rd#1%"],
                          @"http://u%20s:p%40ss%3Aw%2Frd%231%25@192.0.2.1:8080");
    XCTAssertEqualObjects([SRPAetherClient handshakeProxyURLWithType:nil host:@"2001:db8::1" port:@"1080" username:@"me" password:nil],
                          @"http://me@[2001:db8::1]:1080");
    // A password without a username is not sent: SOCKS5 and HTTP both need the name
    XCTAssertEqualObjects([SRPAetherClient handshakeProxyURLWithType:@"socks5" host:@"proxy.example.com" port:@"1080" username:@"" password:@"secret"],
                          @"socks5://proxy.example.com:1080");
}

- (void)testAetherSniIsADomainName {
    for (NSString *name in @[@"www.example.com", @"consumer-masque.cloudflareclient.com", @"a.b", @"x1.example.com",
                             @"www.example.com,cdnjs.cloudflare.com"]) {
        XCTAssertTrue([NodeModel isValidAetherSni:name], @"%@", name);
    }
    // The engine refuses these at its start: an address, a single label, a scheme, a port, spaces, a bad label
    for (NSString *name in @[@"1.1.1.1", @"104.16.0.1", @"localhost", @"https://www.example.com", @"www.example.com:443",
                             @"www.example.com/", @"www example.com", @"-a.example.com", @"a..example.com", @"www.example.com.", @"",
                             @"www.example.com,", @",www.example.com", @"a.example.com,,b.example.com", @"www.example.com,1.1.1.1",
                             @"www.example.com,auto", @"www.example.com, cdnjs.cloudflare.com"]) {
        XCTAssertFalse([NodeModel isValidAetherSni:name], @"%@", name);
    }
    XCTAssertFalse([NodeModel isValidAetherSni:nil]);
}

- (void)testCustomSniRoundTrip {
    NodeModel *m = [NodeModel new];
    m.server = @"203.0.113.10";
    m.customSniEnabled = YES;
    m.customSni = @"vpn.example.com";

    NSDictionary *d = [CheckConnectData checkConnectParmer:m];
    XCTAssertEqualObjects(d[@"custom_sni_enabled"], @1);
    XCTAssertEqualObjects(d[@"sni"], @"vpn.example.com");
    // the TCP destination is untouched by the SNI
    XCTAssertEqualObjects(d[@"address"], @"203.0.113.10");

    NodeModel *r = [CheckConnectData getModalForDic:d];
    XCTAssertTrue(r.customSniEnabled);
    XCTAssertEqualObjects(r.customSni, @"vpn.example.com");
}

- (void)testCustomSniMigration {
    // legacy profile without the keys: disabled, no SNI
    NSDictionary *legacy = @{
        @"type": @"sstp",
        @"username": @"u",
        @"address": @"vpn.example.com",
        @"port": @"443",
    };
    NodeModel *m = [CheckConnectData getModalForDic:legacy];
    XCTAssertFalse(m.customSniEnabled);
    XCTAssertNil(m.customSni);
}

- (NSDictionary *)waterWallConfigurationWithInput:(NSString *)input
                                      application:(NSString *)application
                                              mux:(BOOL)mux
                                            outer:(NSString *)outer
                                      nodeOptions:(NSDictionary *)nodeOptions {
    return @{@"version": @3, @"mode": @"chain", @"input": input, @"application": application,
             @"mux": @(mux), @"outer": outer, @"http": @"off", @"http-version": @1,
             @"obfuscator": @NO, @"carrier": @"tcp", @"quic-carrier": @"datagram", @"node-options": nodeOptions};
}

- (NSDictionary *)waterWallConfigurationWithApplication:(NSString *)application
                                                    mux:(BOOL)mux
                                                  outer:(NSString *)outer {
    return [self waterWallConfigurationWithInput:@"connections" application:application mux:mux outer:outer nodeOptions:@{}];
}

- (NSArray *)waterWallLegacyCases {
    NSArray *definitions = @[
        @[@"direct", @"direct", @"", @"", @NO, @""],
        @[@"vless-tls", @"chain", @"connections", @"vless", @NO, @"tls"],
        @[@"trojan-tls", @"chain", @"connections", @"trojan", @NO, @"tls"],
        @[@"vless-mux-tls", @"chain", @"connections", @"vless", @YES, @"tls"],
        @[@"trojan-mux-tls", @"chain", @"connections", @"trojan", @YES, @"tls"],
        @[@"vless-reality", @"chain", @"connections", @"vless", @NO, @"reality"],
        @[@"trojan-reality", @"chain", @"connections", @"trojan", @NO, @"reality"],
        @[@"vless-mux-reality", @"chain", @"connections", @"vless", @YES, @"reality"],
        @[@"trojan-mux-reality", @"chain", @"connections", @"trojan", @YES, @"reality"],
        @[@"vless-aead", @"chain", @"connections", @"vless", @NO, @"aead"],
        @[@"vless-mux-aead", @"chain", @"connections", @"vless", @YES, @"aead"],
        @[@"trojan-aead", @"chain", @"connections", @"trojan", @NO, @"aead"],
        @[@"trojan-mux-aead", @"chain", @"connections", @"trojan", @YES, @"aead"],
        @[@"rawip-tls", @"chain", @"raw-ipv4", @"", @NO, @"tls"],
        @[@"rawip-reality", @"chain", @"raw-ipv4", @"", @NO, @"reality"],
        @[@"rawip-aead", @"chain", @"raw-ipv4", @"", @NO, @"aead"],
        @[@"vless-quic", @"chain", @"connections", @"vless", @NO, @"quic"],
        @[@"trojan-quic", @"chain", @"connections", @"trojan", @NO, @"quic"],
        @[@"rawip-quic", @"chain", @"raw-ipv4", @"", @NO, @"quic"],
        @[@"wireguard", @"wireguard", @"", @"", @NO, @""],
    ];
    NSMutableArray *cases = [NSMutableArray new];
    for (NSArray *definition in definitions) {
        NSString *mode = definition[1];
        NSDictionary *configuration;
        if (![mode isEqualToString:@"chain"]) {
            configuration = @{@"version": @3, @"mode": mode, @"node-options": @{}};
        } else {
            configuration = [self waterWallConfigurationWithInput:definition[2]
                                                      application:definition[3]
                                                              mux:[definition[4] boolValue]
                                                            outer:definition[5]
                                                      nodeOptions:@{}];
        }
        [cases addObject:@{@"name": definition[0], @"configuration": configuration}];
    }
    return cases;
}

- (NSDictionary *)waterWallJSONObject:(NSString *)json {
    XCTAssertNotNil(json);
    if (json == nil) return nil;
    return [NSJSONSerialization JSONObjectWithData:[json dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
}

- (NSDictionary *)waterWallRootForConfiguration:(NSDictionary *)configuration options:(NSDictionary *)options {
    NSString *secret = [configuration[@"application"] isEqualToString:@"vless"] ?
        @"00112233-4455-6677-8899-aabbccddeeff" : @"app-secret";
    NSString *json = [SRPWaterWallChainConfig nodesJSONForConfiguration:configuration
                                                                server:@"waterwall.example.com"
                                                                  port:18443
                                                                   sni:@"edge.example.com"
                                                             verifyTLS:YES
                                                                secret:secret
                                                           outerSecret:@"outer-secret"
                                                               options:options];
    return [self waterWallJSONObject:json];
}

- (NSDictionary *)waterWallNodesByName:(NSArray *)nodes {
    NSMutableDictionary *byName = [NSMutableDictionary new];
    for (NSDictionary *node in nodes) byName[node[@"name"]] = node;
    return byName;
}

// A profile from the former WaterWall form becomes the chain the app built for it, once, when it is first read
- (void)testWaterWallLegacyProfileBecomesItsNodeChain {
    NodeModel *m = [NodeModel new];
    m.protocolType = @"waterwall";
    m.server = @"waterwall.example.com";
    m.port = @"8443";
    NSDictionary *configuration = [self waterWallConfigurationWithApplication:@"vless" mux:YES outer:@"reality"];
    m.waterwallConfigJSON = [SRPWaterWallChainConfig JSONWithConfiguration:configuration];
    m.password = @"00112233-4455-6677-8899-aabbccddeeff";
    m.passwordKey = [@"srp-test-" stringByAppendingString:NSUUID.UUID.UUIDString];
    m.waterwallOuterSecret = @"outer-secret";
    m.waterwallOuterSecretRef = [@"srp-test-" stringByAppendingString:NSUUID.UUID.UUIDString];
    XCTAssertTrue([SRPKeychain setPassword:m.waterwallOuterSecret forKey:m.waterwallOuterSecretRef]);
    NSString *passwordKey = m.passwordKey, *outerRef = m.waterwallOuterSecretRef;
    m.waterwallProbeIP = @"1.1.1.1";
    m.waterwallDNSProbeIP = @"192.0.2.1";
    m.waterwallFakeDNS = YES;
    m.waterwallSmartRouting = YES;
    @try {
        NSDictionary *d = [CheckConnectData checkConnectParmer:m];
        for (NSString *key in @[@"ww_config", @"ww_preset", @"ww_secret_ref", @"ww_outer_secret_ref", @"ww_outer_secret"]) {
            XCTAssertNil(d[key], @"%@", key);
        }
        XCTAssertEqualObjects(d[@"password"], @"", @"The UUID travels in the chain only");
        XCTAssertGreaterThan([d[@"ww_chain_ref"] length], 0U);
        XCTAssertEqualObjects([SRPKeychain passwordForKey:d[@"ww_chain_ref"]], m.waterwallChainJSON);
        NSString *problem = nil;
        NSDictionary *document = [SRPWaterWallNodeChain documentWithJSON:m.waterwallChainJSON error:&problem];
        XCTAssertNotNil(document, @"%@", problem);
        NSArray<NSDictionary *> *chain = [SRPWaterWallNodeChain chainOfDocument:document];
        XCTAssertEqualObjects(chain.firstObject[@"type"], SRPWaterWallHintConnection);
        NSDictionary *byType = [NSDictionary dictionaryWithObjects:chain forKeys:[chain valueForKey:@"type"]];
        XCTAssertEqualObjects(byType[@"VlessClient"][@"settings"][@"uuid"], @"00112233-4455-6677-8899-aabbccddeeff");
        XCTAssertNotNil(byType[@"MuxClient"]);
        XCTAssertNotNil(byType[@"RealityClient"]);
        XCTAssertNotNil(byType[@"Router"], @"Smart routing stays a Router on the chain");
        XCTAssertNil(byType[@"NEPacketDevice"]);
        XCTAssertNil(byType[@"PacketsToConnection"]);
        XCTAssertEqualObjects(chain.lastObject[@"settings"][@"address"], @"waterwall.example.com");
        XCTAssertEqualObjects(m.server, @"waterwall.example.com");
        XCTAssertEqualObjects(m.port, @"8443");
        // Preparing connection parameters must keep the original saved profile usable.
        XCTAssertNil(m.waterwallConfigJSON);
        XCTAssertNil(m.password);
        XCTAssertNil(m.passwordKey);
        XCTAssertNil(m.waterwallOuterSecretRef);
        XCTAssertNil([SRPKeychain passwordForKey:passwordKey]);
        XCTAssertEqualObjects([SRPKeychain passwordForKey:outerRef], @"outer-secret");
        XCTAssertFalse([CheckConnectData convertLegacyWaterWallProfile:m], @"A profile is converted once");

        NodeModel *r = [CheckConnectData getModalForDic:d];
        XCTAssertEqualObjects(r.waterwallChainJSON, m.waterwallChainJSON);
        XCTAssertEqualObjects(r.waterwallProbeIP, m.waterwallProbeIP);
        XCTAssertEqualObjects(r.waterwallDNSProbeIP, m.waterwallDNSProbeIP);
        XCTAssertTrue(r.waterwallFakeDNS);
        XCTAssertFalse([CheckConnectData convertLegacyWaterWallProfile:r]);
    } @finally {
        [CheckConnectData deleteStoredSecretsOfProfile:m];
        [SRPKeychain deletePasswordForKey:outerRef];
    }
}

// WaterWall's WireGuard mode cannot start with an input hint: such a profile becomes a WireGuard profile
- (void)testWaterWallWireGuardModeProfileBecomesAWireGuardProfile {
    NodeModel *m = [NodeModel new];
    m.protocolType = @"waterwall";
    m.server = @"edited.example.com";
    m.port = @"443";
    m.waterwallConfigJSON = [SRPWaterWallChainConfig JSONWithConfiguration:@{@"version": @3, @"mode": @"wireguard", @"node-options": @{}}];
    m.wgConfig = @"[Interface]\nPrivateKey = aW1wb3J0ZWQ=\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = cGVlcg==\nEndpoint = wg.example.com:51820\nAllowedIPs = 0.0.0.0/0\n";
    XCTAssertTrue([CheckConnectData convertLegacyWaterWallProfile:m]);
    XCTAssertEqualObjects(m.protocolType, @"wireguard");
    XCTAssertEqualObjects(m.nodeName, @"WireGuard VPN");
    XCTAssertEqualObjects(m.server, @"wg.example.com", @"The imported file's Endpoint, as WaterWall used it");
    XCTAssertEqualObjects(m.port, @"51820");
    XCTAssertNil(m.waterwallConfigJSON);
    XCTAssertNil(m.waterwallChainJSON);
    XCTAssertEqualObjects(m.wgConfig, @"[Interface]\nPrivateKey = aW1wb3J0ZWQ=\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = cGVlcg==\nEndpoint = wg.example.com:51820\nAllowedIPs = 0.0.0.0/0\n");
}

// The GeoIP update link moved from each profile to the app's settings: a converted profile gives it once
- (void)testWaterWallConversionMovesTheGeoIPUpdateLinkToTheSettings {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    id before = [defaults objectForKey:@"SRPGeoIPUpdateURL"];
    @try {
        [defaults removeObjectForKey:@"SRPGeoIPUpdateURL"];
        NSMutableDictionary *configuration = [[SRPWaterWallChainConfig defaultConfiguration] mutableCopy];
        configuration[@"geoip"] = @{@"countries": @[@"IR"], @"update-url": @"https://example.com/first.mmdb"};
        NodeModel *first = [self waterWallProfileWithConfiguration:configuration];
        configuration[@"geoip"] = @{@"countries": @[@"IR"], @"update-url": @"https://example.com/second.mmdb"};
        NodeModel *second = [self waterWallProfileWithConfiguration:configuration];
        XCTAssertTrue([CheckConnectData convertLegacyWaterWallProfile:first]);
        XCTAssertTrue([CheckConnectData convertLegacyWaterWallProfile:second]);
        XCTAssertEqualObjects([defaults stringForKey:@"SRPGeoIPUpdateURL"], @"https://example.com/first.mmdb");
        NSDictionary *document = [SRPWaterWallNodeChain documentWithJSON:first.waterwallChainJSON error:nil];
        XCTAssertTrue([SRPWaterWallNodeChain documentUsesGeoIP:document]);
        XCTAssertFalse([first.waterwallChainJSON containsString:@"geoip-db-path"], @"The phone's own database path is set when it connects");
    } @finally {
        if (before) [defaults setObject:before forKey:@"SRPGeoIPUpdateURL"];
        else [defaults removeObjectForKey:@"SRPGeoIPUpdateURL"];
    }
}

- (NodeModel *)waterWallProfileWithConfiguration:(NSDictionary *)configuration {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"waterwall";
    model.server = @"waterwall.example.com";
    model.port = @"443";
    model.password = @"00112233-4455-6677-8899-aabbccddeeff";
    model.waterwallConfigJSON = [SRPWaterWallChainConfig JSONWithConfiguration:configuration];
    return model;
}

#pragma mark - WaterWall node chain

- (void)testWaterWallExampleImportFollowsNextAndEndsAtTheTerminalNode {
    NSString *problem = nil;
    NSDictionary *document = [SRPWaterWallNodeChain documentWithJSON:SRPWWExampleJSON error:&problem];
    XCTAssertNotNil(document, @"%@", problem);
    NSArray<NSDictionary *> *chain = [SRPWaterWallNodeChain chainOfDocument:document];
    XCTAssertEqualObjects([chain valueForKey:@"type"], (@[@"HintConnectionIN", @"TlsClient", @"TcpConnector"]));
    XCTAssertEqualObjects([chain valueForKey:@"name"], (@[@"input", @"tls", @"uplink"]));
    XCTAssertEqualObjects(chain[1][@"next"], @"uplink");
    XCTAssertNil(chain.lastObject[@"next"], @"The terminal node has no next key");
    XCTAssertEqualObjects(chain[1][@"settings"], (@{@"sni": @"vpn.example.com", @"verify": @YES}));
    XCTAssertEqualObjects([SRPWaterWallNodeChain summaryOfDocument:document], @"Example TLS chain");
    XCTAssertEqualObjects([SRPWaterWallNodeChain endpointsOfDocument:document], (@[@{@"host": @"vpn.example.com", @"port": @443}]));
}

- (void)testWaterWallEditInsertDeleteAndRenameKeepTheChain {
    NSDictionary *document = SRPWWExampleDocument();
    // Edit: a new SNI; verify and next stay as they were
    NSMutableDictionary *tls = [[SRPWaterWallNodeChain chainOfDocument:document][1] mutableCopy];
    tls[@"settings"] = @{@"sni": @"edge.example.net", @"verify": @YES};
    NSDictionary *edited = [SRPWaterWallNodeChain document:document replacingNodeNamed:@"tls" withNode:tls];
    XCTAssertNil([SRPWaterWallNodeChain validationErrorForDocument:edited]);
    NSDictionary *reopened = [SRPWaterWallNodeChain documentWithJSON:[SRPWaterWallNodeChain JSONWithDocument:edited] error:nil];
    NSDictionary *saved = [SRPWaterWallNodeChain chainOfDocument:reopened][1];
    XCTAssertEqualObjects(saved[@"settings"], (@{@"sni": @"edge.example.net", @"verify": @YES}));
    XCTAssertEqualObjects(saved[@"next"], @"uplink");
    XCTAssertEqualObjects([SRPWaterWallNodeChain chainOfDocument:reopened].lastObject, [SRPWaterWallNodeChain chainOfDocument:document].lastObject);

    // Insert after tls, then delete: the link comes back
    NSDictionary *fragmenter = @{@"name": @"split", @"type": @"StreamFragmenter", @"settings": @{}, @"next": @"uplink"};
    NSDictionary *inserted = [SRPWaterWallNodeChain document:document insertingNode:fragmenter afterNodeNamed:@"tls"];
    XCTAssertNil([SRPWaterWallNodeChain validationErrorForDocument:inserted]);
    XCTAssertEqualObjects([[SRPWaterWallNodeChain chainOfDocument:inserted] valueForKey:@"name"], (@[@"input", @"tls", @"split", @"uplink"]));
    NSDictionary *deleted = [SRPWaterWallNodeChain document:inserted deletingNodeNamed:@"split"];
    XCTAssertEqualObjects([SRPWaterWallNodeChain chainOfDocument:deleted][1][@"next"], @"uplink");
    XCTAssertEqualObjects([[SRPWaterWallNodeChain chainOfDocument:deleted] valueForKey:@"name"], (@[@"input", @"tls", @"uplink"]));

    // After the terminal node a new node ends the chain; deleting the terminal node ends it at its predecessor
    NSDictionary *tail = [SRPWaterWallNodeChain document:document insertingNode:@{@"name": @"last", @"type": @"StreamFragmenter", @"settings": @{}}
                                          afterNodeNamed:@"uplink"];
    XCTAssertEqualObjects([SRPWaterWallNodeChain chainOfDocument:tail].lastObject[@"name"], @"last");
    XCTAssertEqualObjects([SRPWaterWallNodeChain chainOfDocument:tail][2][@"next"], @"last");
    NSDictionary *shortened = [SRPWaterWallNodeChain document:document deletingNodeNamed:@"uplink"];
    XCTAssertNil([SRPWaterWallNodeChain chainOfDocument:shortened].lastObject[@"next"]);
    XCTAssertEqualObjects([SRPWaterWallNodeChain chainOfDocument:shortened].lastObject[@"name"], @"tls");

    // Rename: the next that named the node follows the new name
    NSMutableDictionary *renamed = [tls mutableCopy];
    renamed[@"name"] = @"outer-tls";
    NSDictionary *afterRename = [SRPWaterWallNodeChain document:document replacingNodeNamed:@"tls" withNode:renamed];
    XCTAssertEqualObjects([SRPWaterWallNodeChain chainOfDocument:afterRename][0][@"next"], @"outer-tls");
    XCTAssertNil([SRPWaterWallNodeChain validationErrorForDocument:afterRename]);

    // An edit that leaves no leading hint cannot be saved
    NSDictionary *noHint = [SRPWaterWallNodeChain document:document replacingNodeNamed:@"input"
                                                  withNode:@{@"name": @"input", @"type": @"TlsClient", @"settings": @{}, @"next": @"tls"}];
    XCTAssertEqualObjects([SRPWaterWallNodeChain validationErrorForDocument:noHint],
                          @"The chain must start with an input hint: HintConnectionIN or HintPacketIN.");
}

- (void)testWaterWallImportBlocksForbiddenAndBrokenFilesWithTheirReason {
    NSDictionary *hint = @{@"name": @"input", @"type": @"HintConnectionIN", @"settings": @{}, @"next": @"out"};
    NSDictionary *out = @{@"name": @"out", @"type": @"TcpConnector", @"settings": @{@"address": @"vpn.example.com", @"port": @443}};
    XCTAssertNil(SRPWWImportProblem(@[hint, out]));
    XCTAssertEqualObjects(SRPWWImportProblem(@[out]), @"The chain must start with an input hint: HintConnectionIN or HintPacketIN.");
    // A raw socket anywhere, on the chain or off it
    NSDictionary *raw = @{@"name": @"raw", @"type": @"RawSocket", @"settings": @{}};
    XCTAssertEqualObjects(SRPWWImportProblem((@[hint, out, raw])), @"Node \"raw\" is a RawSocket node: raw socket nodes cannot be imported.");
    NSString *tun = SRPWWImportProblem((@[hint, out, @{@"name": @"tun", @"type": @"TunDevice", @"settings": @{}, @"next": @"input"}]));
    XCTAssertTrue([tun hasPrefix:@"Node \"tun\" is a TunDevice node: SRP supplies TunDevice and PacketsToConnection itself"], @"%@", tun);
    NSString *ptc = SRPWWImportProblem((@[hint, out, @{@"name": @"ptc", @"type": @"PacketsToConnection", @"settings": @{}}]));
    XCTAssertTrue([ptc hasPrefix:@"Node \"ptc\" is a PacketsToConnection node"], @"%@", ptc);
    XCTAssertEqualObjects(SRPWWImportProblem((@[hint, out, @{@"name": @"server", @"type": @"TlsServer"}])),
                          @"Node \"server\" is a TlsServer node, which the app's WaterWall does not include.");
    NSString *missing = SRPWWImportProblem(@[hint]);
    XCTAssertTrue([missing containsString:@"\"out\""], @"The missing target is named: %@", missing);
    NSString *cycle = SRPWWImportProblem((@[hint, @{@"name": @"out", @"type": @"TlsClient", @"settings": @{}, @"next": @"input"}]));
    XCTAssertNotNil(cycle);
    NSString *twice = SRPWWImportProblem((@[hint, out, @{@"name": @"out", @"type": @"TlsClient", @"settings": @{}}]));
    XCTAssertTrue([twice containsString:@"\"out\""], @"%@", twice);
    NSMutableDictionary *withSettings = [hint mutableCopy];
    withSettings[@"settings"] = @{@"mtu": @1400};
    XCTAssertNotNil(SRPWWImportProblem((@[withSettings, out])), @"A hint has no settings");
    XCTAssertNotNil(SRPWWImportProblem((@[hint, out, @{@"name": @"second", @"type": @"HintPacketIN", @"settings": @{}}])));
    NSString *problem = nil;
    XCTAssertNil([SRPWaterWallNodeChain documentWithJSON:@"{\"nodes\": [" error:&problem]);
    XCTAssertGreaterThan(problem.length, 0U);
}

// The saved profile keeps its hint; what WaterWall runs starts with the input Settings → WaterWall Input chooses
- (void)testWaterWallRuntimeInputPrefixFollowsTheHintAndTheInputSetting {
    NSDictionary *document = SRPWWExampleDocument();
    NSDictionary *(^runtime)(NSDictionary *, NSString *, NSString **) = ^NSDictionary *(NSDictionary *profile, NSString *input, NSString **error) {
        return [SRPWaterWallNodeChain runtimeDocumentForDocument:profile input:input fakeDNS:YES geoIPDatabasePath:nil
                                                       addresses:@{@"vpn.example.com": @"192.0.2.10"} error:error];
    };
    NSString *error = nil;
    NSDictionary *tun = runtime(document, SRPWaterWallInputTUN, &error);
    XCTAssertNil(error);
    NSArray *nodes = tun[@"nodes"];
    XCTAssertEqualObjects([nodes valueForKey:@"type"], (@[@"NEPacketDevice", @"PacketsToConnection", @"TcpConnector", @"TlsClient"]));
    XCTAssertEqualObjects(nodes[0][@"next"], nodes[1][@"name"]);
    XCTAssertEqualObjects(nodes[1][@"next"], @"tls", @"PacketsToConnection takes over the hint's successor");
    XCTAssertNotNil(nodes[1][@"settings"][@"fake-dns"]);
    XCTAssertEqualObjects(nodes[2][@"settings"][@"address"], @"192.0.2.10", @"The address the routes leave out");
    XCTAssertEqualObjects([SRPWaterWallNodeChain chainOfDocument:document].firstObject[@"type"], @"HintConnectionIN", @"The profile keeps its hint");

    NSMutableArray *packetNodes = [document[@"nodes"] mutableCopy];
    packetNodes[0] = @{@"name": @"input", @"type": @"HintPacketIN", @"settings": @{}, @"next": @"tls"};
    NSDictionary *packets = SRPWWDocumentWithNodes(packetNodes);
    NSArray *packetRuntime = runtime(packets, SRPWaterWallInputTUN, &error)[@"nodes"];
    XCTAssertEqualObjects([packetRuntime valueForKey:@"type"], (@[@"NEPacketDevice", @"TcpConnector", @"TlsClient"]));
    XCTAssertEqualObjects(packetRuntime[0][@"next"], @"tls");

    NSArray *socks = runtime(document, SRPWaterWallInputSOCKS5, &error)[@"nodes"];
    XCTAssertEqualObjects([[socks subarrayWithRange:NSMakeRange(0, 2)] valueForKey:@"type"], (@[@"TcpUdpListener", @"Socks5Server"]));
    XCTAssertEqualObjects(socks[0][@"settings"][@"address"], @"127.0.0.1");
    XCTAssertEqualObjects(socks[0][@"settings"][@"port"], @1080);
    XCTAssertEqualObjects(socks[1][@"settings"], (@{@"no-auth": @YES, @"connect": @YES, @"udp": @YES, @"ipv4": @"127.0.0.1"}));
    XCTAssertEqualObjects(socks[1][@"next"], @"tls");
    NSArray *http = runtime(document, SRPWaterWallInputHTTP, &error)[@"nodes"];
    XCTAssertEqualObjects([[http subarrayWithRange:NSMakeRange(0, 2)] valueForKey:@"type"], (@[@"TcpListener", @"HttpProxyServer"]));
    XCTAssertEqualObjects(http[0][@"settings"][@"port"], @8080);
    XCTAssertEqualObjects(http[1][@"settings"], (@{@"no-auth": @YES}));
    XCTAssertEqualObjects(http[1][@"next"], @"tls");

    // A packet hint never becomes a connection input, and never falls back to the system VPN
    for (NSString *input in @[SRPWaterWallInputSOCKS5, SRPWaterWallInputHTTP]) {
        error = nil;
        XCTAssertNil(runtime(packets, input, &error));
        XCTAssertTrue([error hasPrefix:@"This profile starts with HintPacketIN, which takes IP packets"], @"%@", error);
    }

    // A node type the app's WaterWall does not include stops the connection at once, naming the node
    NSMutableArray *unknown = [document[@"nodes"] mutableCopy];
    [unknown addObject:@{@"name": @"meter", @"type": @"SpeedTestClient", @"settings": @{}}];
    error = nil;
    XCTAssertNil(runtime(SRPWWDocumentWithNodes(unknown), SRPWaterWallInputTUN, &error));
    XCTAssertEqualObjects(error, @"Node \"meter\" is a SpeedTestClient node, which the app's WaterWall does not include.");

    // A generated name never takes one the profile already uses
    NSMutableArray *clash = [document[@"nodes"] mutableCopy];
    [clash addObject:@{@"name": @"srp-device", @"type": @"StreamFragmenter", @"settings": @{}}];
    NSArray *unique = runtime(SRPWWDocumentWithNodes(clash), SRPWaterWallInputTUN, &error)[@"nodes"];
    XCTAssertEqualObjects(unique[0][@"name"], @"srp-device-2");
}

// WaterWall 1.6 refuses QuicClient's carrier-mode: a profile saved for 1.5 loses it, and QUIC over TCP gets the UdpOverTcp framing
- (void)testWaterWallQuicProfilesOfVersion15TakeTheFormOfVersion16 {
    NSDictionary *(^profile)(NSString *, NSString *) = ^NSDictionary *(NSString *mode, NSString *connector) {
        return SRPWWDocumentWithNodes(@[
            @{@"name": @"input", @"type": @"HintConnectionIN", @"settings": @{}, @"next": @"vless"},
            @{@"name": @"vless", @"type": @"VlessClient", @"settings": @{@"uuid": @"id"}, @"next": @"quic"},
            @{@"name": @"quic", @"type": @"QuicClient", @"next": @"connector",
              @"settings": @{@"sni": @"vpn.example.com", @"protocol": @"h3", @"carrier-mode": mode}},
            @{@"name": @"connector", @"type": connector, @"settings": @{@"address": @"vpn.example.com", @"port": @443}}]);
    };
    NSDictionary *datagram = [SRPWaterWallNodeChain currentDocumentForDocument:profile(@"datagram", @"UdpConnector")];
    XCTAssertEqualObjects([[SRPWaterWallNodeChain chainOfDocument:datagram] valueForKey:@"type"],
                          (@[@"HintConnectionIN", @"VlessClient", @"QuicClient", @"UdpConnector"]));
    XCTAssertEqualObjects(datagram[@"nodes"][2][@"settings"], (@{@"sni": @"vpn.example.com", @"protocol": @"h3"}));

    NSMutableArray *taken = [profile(@"stream", @"TcpConnector")[@"nodes"] mutableCopy];
    [taken addObject:@{@"name": @"udp-over-tcp", @"type": @"StreamFragmenter", @"settings": @{}}];
    NSDictionary *stream = [SRPWaterWallNodeChain currentDocumentForDocument:SRPWWDocumentWithNodes(taken)];
    NSArray<NSDictionary *> *chain = [SRPWaterWallNodeChain chainOfDocument:stream];
    XCTAssertEqualObjects([chain valueForKey:@"type"],
                          (@[@"HintConnectionIN", @"VlessClient", @"QuicClient", @"UdpOverTcpClient", @"TcpConnector"]));
    XCTAssertNil(chain[2][@"settings"][@"carrier-mode"]);
    XCTAssertEqualObjects(chain[3][@"name"], @"udp-over-tcp-2", @"the profile already has a node of the plain name");
    XCTAssertEqualObjects(chain[3][@"settings"], @{});
    XCTAssertNil([SRPWaterWallNodeChain validationErrorForDocument:stream]);

    // A profile of the present form is returned as it is, and reading a saved one or starting it brings the form up to date
    XCTAssertTrue([SRPWaterWallNodeChain currentDocumentForDocument:stream] == stream);
    NSDictionary *example = SRPWWExampleDocument();
    XCTAssertTrue([SRPWaterWallNodeChain currentDocumentForDocument:example] == example);
    NSString *saved = [SRPWaterWallNodeChain JSONWithDocument:profile(@"stream", @"TcpConnector")];
    XCTAssertEqual([[SRPWaterWallNodeChain documentWithJSON:saved error:nil][@"nodes"] count], 5);
    NSDictionary *runtime = [SRPWaterWallNodeChain runtimeDocumentForDocument:profile(@"stream", @"TcpConnector") input:SRPWaterWallInputTUN
                                                                     fakeDNS:YES geoIPDatabasePath:nil addresses:@{} error:nil];
    XCTAssertEqualObjects([runtime[@"nodes"] valueForKey:@"type"],
                          (@[@"NEPacketDevice", @"PacketsToConnection", @"VlessClient", @"QuicClient", @"UdpOverTcpClient", @"TcpConnector"]));
    XCTAssertFalse([[SRPWaterWallNodeChain JSONWithDocument:runtime] containsString:@"carrier-mode"]);
}

// A file in WaterWall's own config syntax: // comments go, and each $name$ takes its value from the "variables" block
- (void)testWaterWallImportTakesCommentsAndVariables {
    NSString *file = @"{\n  // the values to change\n  \"variables\": {\"server_address\": \"203.0.113.20\", \"port\": 8443,"
        " \"tls\": {\"sni\": \"vpn.example.com\", \"verify\": true}},\n  \"name\": \"price $5 // not a comment\",\n  \"nodes\": [\n"
        "    {\"name\": \"input\", \"type\": \"HintConnectionIN\", \"next\": \"tls\"}, // the app's input\n"
        "    {\"name\": \"tls\", \"type\": \"TlsClient\", \"settings\": $tls$, \"next\": \"out\"},\n"
        "    {\"name\": \"out\", \"type\": \"TcpConnector\", \"settings\": {\"address\": $server_address$, \"port\": $port$}}\n  ]\n}\n";
    NSString *problem = nil;
    NSDictionary *document = [SRPWaterWallNodeChain documentWithJSON:file error:&problem];
    XCTAssertNil(problem);
    XCTAssertNil(document[@"variables"], @"the values are in the nodes now");
    XCTAssertEqualObjects(document[@"name"], @"price $5 // not a comment");
    NSArray<NSDictionary *> *chain = [SRPWaterWallNodeChain chainOfDocument:document];
    XCTAssertEqualObjects(chain[1][@"settings"], (@{@"sni": @"vpn.example.com", @"verify": @YES}));
    XCTAssertEqualObjects(chain[2][@"settings"], (@{@"address": @"203.0.113.20", @"port": @8443}));

    XCTAssertNil([SRPWaterWallNodeChain documentWithJSON:[file stringByReplacingOccurrencesOfString:@"$port$" withString:@"$missing$"]
                                                   error:&problem]);
    XCTAssertEqualObjects(problem, @"The file uses the variable $missing$, but its \"variables\" block does not define it.");
    // Of several undefined variables the message names the first by name, whatever their order in the file
    NSString *two = [[file stringByReplacingOccurrencesOfString:@"$tls$" withString:@"$zeta$"]
                     stringByReplacingOccurrencesOfString:@"$port$" withString:@"$alpha$"];
    XCTAssertNil([SRPWaterWallNodeChain documentWithJSON:two error:&problem]);
    XCTAssertEqualObjects(problem, @"The file uses the variable $alpha$, but its \"variables\" block does not define it.");
    for (NSString *broken in @[@"$port", @"$$"]) {
        XCTAssertNil([SRPWaterWallNodeChain documentWithJSON:[file stringByReplacingOccurrencesOfString:@"$port$" withString:broken]
                                                       error:&problem]);
        XCTAssertEqualObjects(problem, @"The file is not valid JSON.", @"%@", broken);
    }

    // A value named many times must not grow the profile past what a file may hold: 1,048,576 characters of values
    NSString *(^repeated)(NSUInteger) = ^NSString *(NSUInteger count) {
        NSMutableArray *uses = [NSMutableArray new];
        for (NSUInteger index = 0; index < count; index++) [uses addObject:@"$big$"];
        return [NSString stringWithFormat:@"{\"variables\": {\"big\": \"%@\"}, \"nodes\": ["
                "{\"name\": \"input\", \"type\": \"HintConnectionIN\", \"next\": \"out\"}, "
                "{\"name\": \"out\", \"type\": \"TcpConnector\", \"settings\": {\"address\": \"203.0.113.20\", \"port\": 443, \"notes\": [%@]}}]}",
                [@"" stringByPaddingToLength:1024 withString:@"x" startingAtIndex:0], [uses componentsJoinedByString:@","]];
    };
    XCTAssertNotNil([SRPWaterWallNodeChain documentWithJSON:repeated(1024) error:&problem]);
    XCTAssertNil([SRPWaterWallNodeChain documentWithJSON:repeated(1025) error:&problem]);
    XCTAssertEqualObjects(problem, @"The file is larger than 1 MB with its variables filled in.");

    // A number no double can hold could not be written back; a key written twice keeps its first value, as WaterWall reads
    // it; a byte order mark is not part of the JSON
    for (NSString *number in @[@"1e999", @"-1e999"]) {
        NSString *text = [SRPWWExampleJSON stringByReplacingCharactersInRange:[SRPWWExampleJSON rangeOfString:@"{"]
                                                                   withString:[NSString stringWithFormat:@"{\"limit\": %@, ", number]];
        XCTAssertNil([SRPWaterWallNodeChain documentWithJSON:text error:&problem], @"%@", number);
        XCTAssertEqualObjects(problem, @"The file is not valid JSON.", @"%@", number);
    }
    NSString *twice = [SRPWWExampleJSON stringByReplacingCharactersInRange:[SRPWWExampleJSON rangeOfString:@"}" options:NSBackwardsSearch]
                                                                withString:@", \"nodes\": []}"];
    XCTAssertEqualObjects([SRPWaterWallNodeChain documentWithJSON:twice error:&problem], SRPWWExampleDocument());
    XCTAssertEqualObjects([SRPWaterWallNodeChain documentWithJSON:[@"﻿" stringByAppendingString:SRPWWExampleJSON] error:&problem],
                          SRPWWExampleDocument());
}

// Nodes that are not on the path from the hint, such as the ones another node names in its settings, follow the chain branch by branch
- (void)testWaterWallBranchesFollowTheChain {
    NSDictionary *document = SRPWWBranchedDocument();
    XCTAssertNil([SRPWaterWallNodeChain validationErrorForDocument:document]);
    XCTAssertEqualObjects([[SRPWaterWallNodeChain chainOfDocument:document] valueForKey:@"name"],
                          (@[@"input", @"trojan", @"mux", @"half-duplex"]));
    XCTAssertEqualObjects([[SRPWaterWallNodeChain branchNodesOfDocument:document] valueForKey:@"name"],
                          (@[@"up", @"obfuscator", @"rtmp", @"rtmp-connector", @"down", @"reality-connector"]));
    XCTAssertEqualObjects([SRPWaterWallNodeChain branchNodesOfDocument:SRPWWExampleDocument()], @[]);
    NSSet *endpoints = [NSSet setWithArray:[SRPWaterWallNodeChain endpointsOfDocument:document]];
    XCTAssertEqualObjects(endpoints, ([NSSet setWithArray:@[@{@"host": @"203.0.113.20", @"port": @1935}, @{@"host": @"203.0.113.20", @"port": @443}]]));

    NSString *problem = nil;
    NSDictionary *runtime = [SRPWaterWallNodeChain runtimeDocumentForDocument:document input:SRPWaterWallInputSOCKS5 fakeDNS:NO
                                                           geoIPDatabasePath:nil addresses:@{@"203.0.113.20": @"198.51.100.7"} error:&problem];
    XCTAssertNil(problem);
    XCTAssertEqual([runtime[@"nodes"] count], 11, @"the two input nodes and the nine nodes after the hint");
    for (NSDictionary *node in runtime[@"nodes"]) {
        if ([node[@"type"] isEqual:@"TcpConnector"]) XCTAssertEqualObjects(node[@"settings"][@"address"], @"198.51.100.7", @"%@", node[@"name"]);
    }
    // A cycle among the other nodes still lists each of them once
    NSMutableArray *cycle = [SRPWWExampleDocument()[@"nodes"] mutableCopy];
    [cycle addObject:@{@"name": @"a", @"type": @"BlackHole", @"settings": @{}, @"next": @"b"}];
    [cycle addObject:@{@"name": @"b", @"type": @"BlackHole", @"settings": @{}, @"next": @"a"}];
    XCTAssertEqualObjects([[SRPWaterWallNodeChain branchNodesOfDocument:SRPWWDocumentWithNodes(cycle)] valueForKey:@"name"], (@[@"a", @"b"]));
}

// A WaterWall client config for a computer starts at its own listener and proxy server: without a hint, SRP's input takes
// their place, as it does when it adds the same pair for its local SOCKS5 input
- (void)testWaterWallImportReplacesTheFilesOwnLocalProxyWithTheHint {
    NSArray *rest = @[
        @{@"name": @"trojan", @"type": @"TrojanClient", @"settings": @{@"password": @"secret"}, @"next": @"out"},
        @{@"name": @"out", @"type": @"TcpConnector", @"settings": @{@"address": @"vpn.example.com", @"port": @443}}];
    NSDictionary *(^imported)(NSArray *, NSString **) = ^NSDictionary *(NSArray *head, NSString **problem) {
        NSDictionary *file = SRPWWDocumentWithNodes([head arrayByAddingObjectsFromArray:rest]);
        return [SRPWaterWallNodeChain documentWithJSON:[SRPWaterWallNodeChain JSONWithDocument:file] error:problem];
    };
    NSDictionary *listener = @{@"name": @"socks-listener", @"type": @"TcpUdpListener", @"next": @"socks",
                               @"settings": @{@"address": @"127.0.0.1", @"port": @1080}};
    NSDictionary *socks = @{@"name": @"socks", @"type": @"Socks5Server", @"settings": @{@"no-auth": @YES}, @"next": @"trojan"};
    NSString *problem = nil;
    NSDictionary *document = imported(@[listener, socks], &problem);
    XCTAssertNil(problem);
    XCTAssertEqualObjects([[SRPWaterWallNodeChain chainOfDocument:document] valueForKey:@"name"], (@[@"input", @"trojan", @"out"]));
    XCTAssertEqualObjects([SRPWaterWallNodeChain hintOfDocument:document], (@{@"name": @"input", @"type": @"HintConnectionIN", @"settings": @{},
                                                                             @"next": @"trojan"}));
    NSMutableDictionary *http = [socks mutableCopy];
    http[@"type"] = @"HttpProxyServer";
    NSMutableDictionary *tcp = [listener mutableCopy];
    tcp[@"type"] = @"TcpListener";
    XCTAssertEqual([imported(@[tcp, http], &problem)[@"nodes"] count], 3);

    // A listener that forwards to one fixed service is no proxy input, and a second proxy head leaves the choice to the file
    NSMutableDictionary *forward = [listener mutableCopy];
    forward[@"next"] = @"trojan";
    XCTAssertNil(imported(@[forward], &problem));
    XCTAssertEqualObjects(problem, @"The chain must start with an input hint: HintConnectionIN or HintPacketIN.");
    NSDictionary *secondListener = @{@"name": @"http-listener", @"type": @"TcpListener", @"settings": @{}, @"next": @"http"};
    NSMutableDictionary *secondServer = [http mutableCopy];
    secondServer[@"name"] = @"http";
    XCTAssertNil(imported(@[listener, socks, secondListener, secondServer], &problem));
    XCTAssertEqualObjects(problem, @"The chain must start with an input hint: HintConnectionIN or HintPacketIN.");
    // A listener without a next leads nowhere, so a proxy server without a name is not its pair
    NSMutableDictionary *open = [listener mutableCopy], *nameless = [socks mutableCopy];
    open[@"next"] = NSNull.null;
    nameless[@"name"] = NSNull.null;
    XCTAssertNil(imported(@[open, nameless], &problem));
    XCTAssertEqualObjects(problem, @"The next of node \"socks-listener\" is not a node name.");
    // A file that has a hint keeps its other nodes as they are
    NSDictionary *hint = @{@"name": @"start", @"type": @"HintConnectionIN", @"settings": @{}, @"next": @"trojan"};
    XCTAssertEqual([imported(@[hint, listener, socks], &problem)[@"nodes"] count], 5);
}

// The names a node holds in its settings are links too: a missing one blocks the file, a rename follows, a delete is refused
- (void)testWaterWallSettingsThatNameANodeAreKeptWhole {
    NSDictionary *document = SRPWWBranchedDocument();
    NSDictionary *(^without)(NSString *) = ^NSDictionary *(NSString *name) {
        return [SRPWaterWallNodeChain document:document deletingNodeNamed:name];
    };
    XCTAssertEqualObjects([SRPWaterWallNodeChain validationErrorForDocument:without(@"down")],
                          @"Node \"half-duplex\" names \"down\" as its download, but no node has that name.");
    XCTAssertNil([SRPWaterWallNodeChain validationErrorForDocument:without(@"obfuscator")], @"next closes the gap");

    NSMutableDictionary *renamed = [[SRPWaterWallNodeChain branchNodesOfDocument:document][0] mutableCopy];
    renamed[@"name"] = @"striped";
    NSDictionary *after = [SRPWaterWallNodeChain document:document replacingNodeNamed:@"up" withNode:renamed];
    XCTAssertNil([SRPWaterWallNodeChain validationErrorForDocument:after]);
    XCTAssertEqualObjects([SRPWaterWallNodeChain chainOfDocument:after].lastObject[@"settings"], (@{@"upload": @"striped", @"download": @"down"}));

    NSDictionary *(^routed)(NSDictionary *) = ^NSDictionary *(NSDictionary *router) {
        return SRPWWDocumentWithNodes(@[
            @{@"name": @"input", @"type": @"HintConnectionIN", @"settings": @{}, @"next": @"router"}, router,
            @{@"name": @"proxy", @"type": @"TcpConnector", @"settings": @{@"address": @"vpn.example.com", @"port": @443,
                                                                         @"dns-behaviour": @{@"resolve": @YES, @"dns-next": @"dns"}}},
            @{@"name": @"direct", @"type": @"TcpUdpConnector", @"settings": @{@"address": @"dest_context->address", @"port": @"dest_context->port"}},
            @{@"name": @"dns", @"type": @"TcpUdpConnector", @"settings": @{@"address": @"1.1.1.1", @"port": @53}}]);
    };
    NSDictionary *router = @{@"name": @"router", @"type": @"Router", @"next": @"proxy",
                             @"settings": @{@"rules": @[@{@"destination-ip": @[@"10.0.0.0/8"], @"target": @"direct"}]}};
    XCTAssertNil([SRPWaterWallNodeChain validationErrorForDocument:routed(router)]);
    XCTAssertEqualObjects([SRPWaterWallNodeChain validationErrorForDocument:[SRPWaterWallNodeChain document:routed(router) deletingNodeNamed:@"direct"]],
                          @"Node \"router\" names \"direct\" as its rules target, but no node has that name.");
    XCTAssertEqualObjects([SRPWaterWallNodeChain validationErrorForDocument:[SRPWaterWallNodeChain document:routed(router) deletingNodeNamed:@"dns"]],
                          @"Node \"proxy\" names \"dns\" as its dns-next, but no node has that name.");
    // A rule that is not an object names no node: the file is read, and WaterWall is the one to refuse the rule
    NSDictionary *oddRule = @{@"name": @"router", @"type": @"Router", @"next": @"proxy", @"settings": @{@"rules": @[@5, @{@"target": @"direct"}]}};
    XCTAssertNil([SRPWaterWallNodeChain validationErrorForDocument:routed(oddRule)]);
    XCTAssertEqualObjects([SRPWaterWallNodeChain documentWithJSON:[SRPWaterWallNodeChain JSONWithDocument:routed(oddRule)] error:nil], routed(oddRule));
    NSDictionary *toHint = @{@"name": @"router", @"type": @"Router", @"next": @"proxy", @"settings": @{@"rules": @[@{@"target": @"input"}]}};
    XCTAssertEqualObjects([SRPWaterWallNodeChain validationErrorForDocument:routed(toHint)],
                          @"Node \"router\" names the input hint \"input\" as its rules target, but the hint must start the chain.");

    // Only an IPv4 host of the profile's own is a server to look up; country rules count by source and when negated too
    NSMutableArray *nodes = [routed(router)[@"nodes"] mutableCopy];
    for (NSString *address in @[@"src_context->address", @"2001:db8::1", @"203.0.113.0/24"]) {
        [nodes addObject:@{@"name": address, @"type": @"TcpConnector", @"settings": @{@"address": address, @"port": @443}}];
    }
    XCTAssertEqualObjects([[SRPWaterWallNodeChain endpointsOfDocument:SRPWWDocumentWithNodes(nodes)] valueForKey:@"host"],
                          (@[@"vpn.example.com", @"1.1.1.1"]));
    XCTAssertFalse([SRPWaterWallNodeChain documentUsesGeoIP:routed(router)]);
    for (NSDictionary *rule in @[@{@"source-ips": @[@"geoip:ir"], @"target": @"direct"}, @{@"destination-ip": @[@"!GeoIP:IR"], @"target": @"direct"}]) {
        NSDictionary *byCountry = @{@"name": @"router", @"type": @"Router", @"next": @"proxy", @"settings": @{@"rules": @[rule]}};
        XCTAssertTrue([SRPWaterWallNodeChain documentUsesGeoIP:routed(byCountry)], @"%@", rule);
    }
}

- (void)testWaterWallStandaloneResolverTracksDNSBranch {
    NSDictionary *connectorSettings = @{@"address": @"dest_context->address", @"port": @"dest_context->port"};
    NSDictionary *dns = @{@"name": @"dns", @"type": @"TcpUdpConnector", @"settings": connectorSettings};
    NSDictionary *document = SRPWWDocumentWithNodes(@[
        @{@"name": @"input", @"type": @"HintConnectionIN", @"next": @"resolve"},
        @{@"name": @"resolve", @"type": @"DomainResolver", @"next": @"app",
          @"settings": @{@"mode": @"chain", @"servers": @[@"192.0.2.53"], @"dns-next": @"dns"}},
        @{@"name": @"app", @"type": @"TcpUdpConnector", @"settings": connectorSettings},
        dns
    ]);
    XCTAssertNil([SRPWaterWallNodeChain validationErrorForDocument:document]);

    NSMutableDictionary *renamed = [dns mutableCopy];
    renamed[@"name"] = @"dns-out";
    NSDictionary *edited = [SRPWaterWallNodeChain document:document replacingNodeNamed:@"dns" withNode:renamed];
    NSDictionary *resolver = [self waterWallNodesByName:edited[@"nodes"]][@"resolve"];
    XCTAssertEqualObjects(resolver[@"settings"][@"dns-next"], @"dns-out");
    XCTAssertEqualObjects(resolver[@"next"], @"app");
    XCTAssertNil([SRPWaterWallNodeChain validationErrorForDocument:edited]);

    NSDictionary *missing = [SRPWaterWallNodeChain document:edited deletingNodeNamed:@"dns-out"];
    XCTAssertEqualObjects([SRPWaterWallNodeChain validationErrorForDocument:missing],
                          @"Node \"resolve\" names \"dns-out\" as its dns-next, but no node has that name.");
}

// A profile is checked against the node types WaterWall/CMakeLists.txt builds into the app
- (void)testWaterWallNodeTypesAreTheOnesOfTheBuild {
    NSString *path = [[@(__FILE__) stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"../../WaterWall/CMakeLists.txt"];
    NSString *cmake = [NSString stringWithContentsOfFile:path.stringByStandardizingPath encoding:NSUTF8StringEncoding error:nil];
    if (cmake == nil) XCTSkip(@"The source tree is not on this device.");
    NSRange list = [cmake rangeOfString:@"set(SRP_NODES"];
    XCTAssertNotEqual(list.location, NSNotFound);
    NSString *body = [cmake substringFromIndex:NSMaxRange(list)];
    body = [body substringToIndex:[body rangeOfString:@"\n)"].location];
    NSMutableSet<NSString *> *built = [NSMutableSet new];
    NSRegularExpression *entry = [NSRegularExpression regularExpressionWithPattern:@"^\\s+[A-Z0-9_]+:([A-Za-z0-9]+)$"
                                                                           options:NSRegularExpressionAnchorsMatchLines error:nil];
    for (NSTextCheckingResult *match in [entry matchesInString:body options:0 range:NSMakeRange(0, body.length)]) {
        [built addObject:[body substringWithRange:[match rangeAtIndex:1]]];
    }
    XCTAssertGreaterThan(built.count, 40);
    // SRP supplies these two itself, so a profile may not hold them
    [built minusSet:[NSSet setWithArray:@[@"NEPacketDevice", @"PacketsToConnection"]]];
    XCTAssertEqualObjects(SRPWaterWallNodeChain.includedNodeTypes, built);
}

// One choice for all WaterWall profiles: the profiles hold no input of their own
- (void)testWaterWallInputIsOneAppWideSetting {
    NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:@"group.tr.com.srp.vpn"];
    id before = [shared objectForKey:@"SRPWaterWallInput"];
    @try {
        [shared removeObjectForKey:@"SRPWaterWallInput"];
        XCTAssertEqualObjects(SRPWaterWallNodeChain.currentInput, SRPWaterWallInputTUN);
        NodeModel *first = [NodeModel new], *second = [NodeModel new];
        first.protocolType = second.protocolType = @"waterwall";
        first.waterwallChainJSON = SRPWWExampleJSON;
        second.waterwallChainJSON = [SRPWaterWallNodeChain JSONWithDocument:[SRPWaterWallNodeChain emptyDocument]];
        NSDictionary *firstBefore = [CheckConnectData checkConnectParmer:first];
        for (NSString *input in @[SRPWaterWallInputSOCKS5, SRPWaterWallInputHTTP, SRPWaterWallInputTUN]) {
            SRPWaterWallNodeChain.currentInput = input;
            XCTAssertEqualObjects(SRPWaterWallNodeChain.currentInput, input);
            XCTAssertEqualObjects([shared stringForKey:@"SRPWaterWallInput"], input);
            NSDictionary *a = [CheckConnectData checkConnectParmer:first], *b = [CheckConnectData checkConnectParmer:second];
            XCTAssertEqualObjects(a, firstBefore, @"Changing the input changes no profile");
            for (NSDictionary *parameters in @[a, b]) {
                for (NSString *key in parameters) XCTAssertFalse([key containsString:@"input"], @"%@", key);
            }
        }
        XCTAssertEqual([SRPWaterWallNodeChain portForInput:SRPWaterWallInputSOCKS5], 1080);
        XCTAssertEqual([SRPWaterWallNodeChain portForInput:SRPWaterWallInputHTTP], 8080);
        [shared setObject:@"something-else" forKey:@"SRPWaterWallInput"];
        XCTAssertEqualObjects(SRPWaterWallNodeChain.currentInput, SRPWaterWallInputTUN);
        [CheckConnectData deleteStoredSecretsOfProfile:first];
        [CheckConnectData deleteStoredSecretsOfProfile:second];
    } @finally {
        if (before) [shared setObject:before forKey:@"SRPWaterWallInput"];
        else [shared removeObjectForKey:@"SRPWaterWallInput"];
    }
}

- (void)testWaterWallMigrationDefaultsAndLegacyConfigurations {
    NodeModel *empty = [CheckConnectData getModalForDic:@{@"type": @"waterwall"}];
    XCTAssertNotNil(empty);
    XCTAssertTrue(empty.waterwallFakeDNS);
    XCTAssertNil(empty.waterwallSecretRef);
    XCTAssertNil(empty.waterwallConfigJSON);
    // Stored without settings or a UUID, the form could not connect it either: it starts as an empty chain
    XCTAssertFalse([CheckConnectData convertLegacyWaterWallProfile:empty]);
    XCTAssertEqualObjects(empty.waterwallChainJSON, [SRPWaterWallNodeChain JSONWithDocument:[SRPWaterWallNodeChain emptyDocument]]);
    XCTAssertFalse([CheckConnectData convertLegacyWaterWallProfile:empty]);

    for (NSDictionary *testCase in [self waterWallLegacyCases]) {
        NSString *name = testCase[@"name"];
        NSDictionary *expected = testCase[@"configuration"];
        NSDictionary *migrated = [SRPWaterWallChainConfig configurationFromLegacyPreset:name];
        XCTAssertEqualObjects(migrated, expected, @"%@", name);
        XCTAssertEqualObjects(migrated[@"version"], @3, @"%@", name);
        NodeModel *stored = [CheckConnectData getModalForDic:@{@"type": @"waterwall", @"ww_preset": name}];
        XCTAssertEqualObjects(stored.waterwallPreset, name);
        stored.server = @"waterwall.example.com";
        stored.password = @"00112233-4455-6677-8899-aabbccddeeff";
        stored.waterwallOuterSecret = @"outer-secret";
        XCTAssertTrue([CheckConnectData convertLegacyWaterWallProfile:stored], @"%@", name);
        XCTAssertNil(stored.waterwallPreset, @"%@", name);
        if ([SRPWaterWallChainConfig isWireGuardConfiguration:expected]) {
            XCTAssertEqualObjects(stored.protocolType, @"wireguard", @"%@", name);
        } else {
            XCTAssertNil([SRPWaterWallNodeChain validationErrorForDocument:
                [SRPWaterWallNodeChain documentWithJSON:stored.waterwallChainJSON error:nil] ?: @{}], @"%@", name);
        }
    }
}

- (void)testWaterWallChainJSONForMigratedConfigurations {
    NSDictionary *outerTypes = @{@"tls": @"TlsClient", @"reality": @"RealityClient",
                                 @"aead": @"EncryptionClient", @"quic": @"QuicClient"};
    for (NSDictionary *testCase in [self waterWallLegacyCases]) {
        NSString *name = testCase[@"name"];
        NSDictionary *configuration = [SRPWaterWallChainConfig configurationFromLegacyPreset:name];
        if ([SRPWaterWallChainConfig isWireGuardConfiguration:configuration]) {
            XCTAssertNil([SRPWaterWallChainConfig nodesJSONForConfiguration:configuration server:@"waterwall.example.com"
                                                                       port:51820 sni:nil verifyTLS:YES secret:nil outerSecret:nil options:nil]);
            continue;
        }
        NSDictionary *root = [self waterWallRootForConfiguration:configuration options:nil];
        NSArray *nodes = root[@"nodes"];
        NSDictionary *byName = [self waterWallNodesByName:nodes];
        XCTAssertEqualObjects(nodes.firstObject[@"type"], @"NEPacketDevice", @"%@", name);
        if ([SRPWaterWallChainConfig isDirectConfiguration:configuration]) {
            XCTAssertEqual(nodes.count, 3, @"%@", name);
            XCTAssertEqualObjects(nodes.firstObject[@"next"], @"ptc");
            XCTAssertEqualObjects(byName[@"ptc"][@"type"], @"PacketsToConnection");
            XCTAssertEqualObjects(byName[@"ptc"][@"next"], @"connector");
            XCTAssertEqualObjects(nodes.lastObject[@"type"], @"TcpUdpConnector");
            XCTAssertEqualObjects(nodes.lastObject[@"settings"][@"address"], @"dest_context->address");
            continue;
        }

        BOOL raw = [configuration[@"input"] isEqualToString:@"raw-ipv4"];
        BOOL mux = [configuration[@"mux"] boolValue];
        NSString *application = configuration[@"application"];
        NSString *outer = configuration[@"outer"];
        BOOL quic = [outer isEqualToString:@"quic"];
        if (raw) {
            XCTAssertNil(byName[@"ptc"], @"%@", name);
            XCTAssertEqualObjects(nodes.firstObject[@"next"], @"pts", @"%@", name);
            XCTAssertEqualObjects(byName[@"pts"][@"type"], @"PacketsToStream", @"%@", name);
            XCTAssertEqualObjects(byName[@"pts"][@"next"], outer, @"%@", name);
        } else {
            XCTAssertEqualObjects(byName[@"ptc"][@"type"], @"PacketsToConnection", @"%@", name);
            XCTAssertEqualObjects(byName[@"ptc"][@"next"], @"router", @"%@", name);
            NSDictionary *applicationNode = byName[application];
            XCTAssertEqualObjects(applicationNode[@"type"], [application isEqualToString:@"vless"] ? @"VlessClient" : @"TrojanClient", @"%@", name);
            XCTAssertEqualObjects(applicationNode[@"next"], mux ? @"mux" : outer, @"%@", name);
            NSString *credentialKey = [application isEqualToString:@"vless"] ? @"uuid" : @"password";
            NSString *expectedSecret = [application isEqualToString:@"vless"] ?
                @"00112233-4455-6677-8899-aabbccddeeff" : @"app-secret";
            XCTAssertEqualObjects(applicationNode[@"settings"][credentialKey], expectedSecret, @"%@", name);
            XCTAssertNotEqualObjects(applicationNode[@"settings"][credentialKey], @"outer-secret", @"%@", name);
        }
        if (mux) {
            XCTAssertEqualObjects(byName[@"mux"][@"type"], @"MuxClient", @"%@", name);
            XCTAssertEqualObjects(byName[@"mux"][@"next"], outer, @"%@", name);
            XCTAssertEqualObjects(byName[@"mux"][@"settings"][@"parent-write-buffer-limit"], @16777216, @"%@", name);
            XCTAssertEqualObjects(byName[@"mux"][@"settings"][@"child-buffer-limit"], @4194304, @"%@", name);
        } else {
            XCTAssertNil(byName[@"mux"], @"%@", name);
        }
        NSDictionary *outerNode = byName[outer];
        XCTAssertEqualObjects(outerNode[@"type"], outerTypes[outer], @"%@", name);
        if ([SRPWaterWallChainConfig configurationNeedsOuterSecret:configuration]) {
            XCTAssertEqualObjects(outerNode[@"settings"][@"password"], @"outer-secret", @"%@", name);
            XCTAssertNotEqualObjects(outerNode[@"settings"][@"password"], @"app-secret", @"%@", name);
        }
        if (quic) XCTAssertNil(outerNode[@"settings"][@"carrier-mode"], @"%@: WaterWall 1.6 has no carrier-mode", name);

        BOOL dynamicTCPUDP = !raw && !mux && [outer isEqualToString:@"tls"];
        XCTAssertEqualObjects(nodes.lastObject[@"type"], quic ? @"UdpConnector" : dynamicTCPUDP ? @"TcpUdpConnector" : @"TcpConnector", @"%@", name);
        XCTAssertEqualObjects(nodes.lastObject[@"settings"][@"address"], @"waterwall.example.com", @"%@", name);
        XCTAssertEqualObjects(nodes.lastObject[@"settings"][@"port"], @18443, @"%@", name);
        XCTAssertNil(nodes.lastObject[@"settings"][@"protocol"], @"%@", name);
    }
}

- (void)testWaterWallGeneralJSONRoundTripAndSummaries {
    NSArray *configurations = @[
        [self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"tls"],
        [self waterWallConfigurationWithApplication:@"trojan" mux:YES outer:@"reality"],
        [self waterWallConfigurationWithInput:@"raw-ipv4" application:@"" mux:NO outer:@"aead" nodeOptions:@{}],
        [self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"quic"],
    ];
    NSArray *summaries = @[@"VLESS + TLS", @"Trojan + MUX + REALITY", @"Raw IPv4 + AEAD", @"VLESS + QUIC"];
    [configurations enumerateObjectsUsingBlock:^(NSDictionary *configuration, NSUInteger index, BOOL *stop) {
        NSString *json = [SRPWaterWallChainConfig JSONWithConfiguration:configuration];
        XCTAssertNotNil(json);
        XCTAssertEqualObjects([SRPWaterWallChainConfig configurationWithJSON:json], configuration);
        XCTAssertEqualObjects([SRPWaterWallChainConfig summaryForConfiguration:configuration], summaries[index]);
    }];
    XCTAssertEqualObjects([SRPWaterWallChainConfig summaryForConfiguration:@{@"mode": @"direct"}], @"Direct (diagnostics)");
    XCTAssertEqualObjects([SRPWaterWallChainConfig summaryForConfiguration:@{@"mode": @"wireguard"}], @"WireGuard");
}

- (void)testWaterWallRejectsMalformedAndIncompatibleConfigurations {
    NSMutableDictionary *unknownAdvanced = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"tls"] mutableCopy];
    unknownAdvanced[@"node-options"] = @{@"outer": @{@"unknown-setting": @1}};
    NSArray *invalid = @[
        [self waterWallConfigurationWithApplication:@"vless" mux:YES outer:@"quic"],
        [self waterWallConfigurationWithInput:@"raw-ipv4" application:@"vless" mux:NO outer:@"tls" nodeOptions:@{}],
        [self waterWallConfigurationWithInput:@"raw-ipv4" application:@"" mux:YES outer:@"tls" nodeOptions:@{}],
        unknownAdvanced,
        (@{@"version": @1, @"mode": @"direct", @"node-options": @{}}),
    ];
    for (NSDictionary *configuration in invalid) {
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
        XCTAssertNil([SRPWaterWallChainConfig JSONWithConfiguration:configuration]);
        NSString *json = [[NSString alloc] initWithData:[NSJSONSerialization dataWithJSONObject:configuration options:0 error:nil]
                                               encoding:NSUTF8StringEncoding];
        XCTAssertNil([SRPWaterWallChainConfig configurationWithJSON:json]);
    }
    XCTAssertNil([SRPWaterWallChainConfig configurationWithJSON:@"not-json"]);
}

- (void)testWaterWallRejectsInvalidEndpointsAndMissingSecrets {
    NSDictionary *vless = [self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"tls"];
    NSDictionary *reality = [self waterWallConfigurationWithApplication:@"trojan" mux:NO outer:@"reality"];
    XCTAssertNil([SRPWaterWallChainConfig nodesJSONForConfiguration:vless server:@"host" port:0 sni:nil verifyTLS:YES secret:@"id" outerSecret:nil options:nil]);
    XCTAssertNil([SRPWaterWallChainConfig nodesJSONForConfiguration:vless server:@"host" port:65536 sni:nil verifyTLS:YES secret:@"id" outerSecret:nil options:nil]);
    XCTAssertNil([SRPWaterWallChainConfig nodesJSONForConfiguration:vless server:@"host" port:443 sni:nil verifyTLS:YES secret:nil outerSecret:nil options:nil]);
    XCTAssertNil([SRPWaterWallChainConfig nodesJSONForConfiguration:reality server:@"host" port:443 sni:nil verifyTLS:YES secret:@"id" outerSecret:nil options:nil]);
    XCTAssertNil([SRPWaterWallChainConfig nodesJSONForConfiguration:vless server:@"" port:443 sni:nil verifyTLS:YES secret:@"id" outerSecret:nil options:nil]);
}

- (void)testWaterWallAdvancedNodeOptionsAndRequiredFields {
    NSDictionary *nodeOptions = @{
        @"packet": @{@"udp-idle-timeout-ms": @30000, @"mtu": @1500, @"max-pending-bytes": @2048},
        @"application": @{@"first-payload-timeout-ms": @1500, @"protocol": @"tcp"},
        @"mux": @{@"parent-write-buffer-resume-threshold": @2, @"parent-write-buffer-pause-threshold": @3,
                  @"parent-write-buffer-limit": @4, @"child-buffer-limit": @1000},
        @"outer": @{@"kdf-iterations": @24000, @"x25519mlkem768": @YES},
    };
    NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless"
                                                                    mux:YES outer:@"reality" nodeOptions:nodeOptions];
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    NSDictionary *root = [self waterWallRootForConfiguration:configuration options:nil];
    NSDictionary *byName = [self waterWallNodesByName:root[@"nodes"]];
    NSDictionary *packet = byName[@"ptc"][@"settings"];
    XCTAssertEqualObjects(packet[@"udp-idle-timeout-ms"], @30000);
    XCTAssertEqualObjects(packet[@"mtu"], @1500);
    XCTAssertEqualObjects(packet[@"max-pending-bytes"], @2048);
    NSDictionary *application = byName[@"vless"][@"settings"];
    XCTAssertEqualObjects(application[@"first-payload-timeout-ms"], @1500);
    XCTAssertEqualObjects(application[@"protocol"], @"tcp");
    XCTAssertEqualObjects(application[@"address"], @"dest_context->address");
    XCTAssertEqualObjects(application[@"port"], @"dest_context->port");
    XCTAssertEqualObjects(application[@"uuid"], @"00112233-4455-6677-8899-aabbccddeeff");
    NSDictionary *mux = byName[@"mux"][@"settings"];
    XCTAssertEqualObjects(mux[@"parent-write-buffer-resume-threshold"], @2);
    XCTAssertEqualObjects(mux[@"parent-write-buffer-pause-threshold"], @3);
    XCTAssertEqualObjects(mux[@"parent-write-buffer-limit"], @4);
    XCTAssertEqualObjects(mux[@"child-buffer-limit"], @1000);
    XCTAssertEqualObjects(mux[@"max-children"], @256);
    NSDictionary *outer = byName[@"reality"][@"settings"];
    XCTAssertEqualObjects(outer[@"kdf-iterations"], @24000);
    XCTAssertEqualObjects(outer[@"x25519mlkem768"], @YES);
    XCTAssertEqualObjects(outer[@"password"], @"outer-secret");
    XCTAssertEqualObjects(outer[@"sni"], @"edge.example.com");
    XCTAssertEqualObjects(outer[@"verify"], @YES);

    NSDictionary *tls = [self waterWallConfigurationWithInput:@"connections" application:@"trojan" mux:NO outer:@"tls"
                                                  nodeOptions:@{@"outer": @{@"x25519mlkem768": @YES}}];
    NSDictionary *tlsRoot = [self waterWallRootForConfiguration:tls options:nil];
    NSDictionary *tlsByName = [self waterWallNodesByName:tlsRoot[@"nodes"]];
    XCTAssertEqualObjects(tlsByName[@"tls"][@"settings"][@"x25519mlkem768"], @YES);
    XCTAssertEqualObjects(tlsByName[@"trojan"][@"settings"][@"password"], @"app-secret");
    XCTAssertEqualObjects(tlsRoot[@"nodes"][0][@"type"], @"NEPacketDevice");
}

- (void)testWaterWallRejectsInvalidAdvancedRanges {
    NSArray *invalid = @[
        [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                  nodeOptions:@{@"packet": @{@"udp-idle-timeout-ms": @0}}],
        [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                  nodeOptions:@{@"application": @{@"first-payload-timeout-ms": @-1}}],
        [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:YES outer:@"tls"
                                  nodeOptions:@{@"mux": @{@"parent-write-buffer-resume-threshold": @9,
                                                           @"parent-write-buffer-pause-threshold": @8,
                                                           @"parent-write-buffer-limit": @10}}],
        [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"reality"
                                  nodeOptions:@{@"outer": @{@"kdf-iterations": @0}}],
        [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"aead"
                                  nodeOptions:@{@"outer": @{@"max-frame-size": @16357}}],
    ];
    for (NSDictionary *configuration in invalid) {
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
        XCTAssertNil([SRPWaterWallChainConfig nodesJSONForConfiguration:configuration server:@"host" port:443
                                                                    sni:nil verifyTLS:YES secret:@"app-secret" outerSecret:@"outer-secret" options:nil]);
    }
}

- (void)testWaterWallFragmentationFakeDNSAndRouter {
    NSDictionary *options = @{@"tls_frag": @1, @"ww_fake_dns": @YES, @"ww_smart_routing": @YES};
    NSArray *testCases = @[
        @{@"configuration": [self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"tls"], @"outer": @"tls", @"cuts": @64},
        @{@"configuration": [self waterWallConfigurationWithApplication:@"trojan" mux:YES outer:@"reality"], @"outer": @"reality", @"cuts": @64},
        @{@"configuration": [self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"quic"], @"outer": @"quic", @"cuts": @0},
    ];
    for (NSDictionary *testCase in testCases) {
        NSDictionary *configuration = testCase[@"configuration"];
        NSDictionary *root = [self waterWallRootForConfiguration:configuration options:options];
        NSDictionary *byName = [self waterWallNodesByName:root[@"nodes"]];
        XCTAssertNotNil(byName[@"ptc"][@"settings"][@"fake-dns"]);
        XCTAssertEqualObjects(byName[@"ptc"][@"next"], @"router");
        XCTAssertEqualObjects(byName[@"router"][@"next"], configuration[@"application"]);
        XCTAssertEqualObjects(byName[@"router"][@"type"], @"Router");
        XCTAssertNotNil(byName[@"direct-local"]);
        NSArray *cuts = byName[testCase[@"outer"]][@"settings"][@"fragment"][@"cuts"];
        XCTAssertEqual(cuts.count, [testCase[@"cuts"] unsignedIntegerValue]);
        if (cuts.count > 0) {
            XCTAssertEqualObjects(cuts[0][0], @32);
            XCTAssertEqualObjects(cuts[1][0], @288);
        }
    }
}

- (void)testWaterWallFragmentationAutoKeepsTheDefaultSizes {
    NSDictionary *configuration = [self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"tls"];
    NSDictionary<NSNumber *, NSArray *> *expected = @{@1: @[@32, @288], @2: @[@100, @150]};
    for (NSNumber *mode in expected) {
        NSDictionary *options = @{@"tls_frag": mode, @"tls_frag_first": @100, @"tls_frag_following": @50};
        NSDictionary *byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration options:options][@"nodes"]];
        NSArray *cuts = byName[@"tls"][@"settings"][@"fragment"][@"cuts"];
        XCTAssertEqualObjects(cuts[0][0], expected[mode][0], @"mode %@", mode);
        XCTAssertEqualObjects(cuts[1][0], expected[mode][1], @"mode %@", mode);
    }
}

- (void)testWaterWallEmptySNIUsesTheServerOrTheRealityCover {
    NSMutableDictionary *configuration = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"tls"] mutableCopy];
    configuration[@"http"] = @"websocket";
    for (NSString *outer in @[@"tls", @"reality"]) {
        configuration[@"outer"] = outer;
        NSString *json = [SRPWaterWallChainConfig nodesJSONForConfiguration:configuration server:@"waterwall.example.com" port:18447
                                                                        sni:@"" verifyTLS:YES
                                                                     secret:@"00112233-4455-6677-8899-aabbccddeeff"
                                                                outerSecret:@"outer-secret" options:@{}];
        NSDictionary *byName = [self waterWallNodesByName:[self waterWallJSONObject:json][@"nodes"]];
        NSString *expected = [outer isEqualToString:@"reality"] ? @"www.cloudflare.com" : @"waterwall.example.com";
        XCTAssertEqualObjects(byName[outer][@"settings"][@"sni"], expected);
        XCTAssertEqualObjects(byName[@"http"][@"settings"][@"host"], expected, @"%@", outer);
    }
}

- (void)testWaterWallBGP4FramingWrapsTheHTTPLayer {
    NSMutableDictionary *configuration = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"tls"] mutableCopy];
    configuration[@"obfuscator"] = @YES;
    configuration[@"http"] = @"http";
    configuration[@"bgp4"] = @YES;
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    NSDictionary *byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration options:@{}][@"nodes"]];
    XCTAssertEqualObjects(byName[@"vless"][@"next"], @"obfuscator");
    XCTAssertEqualObjects(byName[@"obfuscator"][@"next"], @"http");
    XCTAssertEqualObjects(byName[@"http"][@"next"], @"bgp4");
    XCTAssertEqualObjects(byName[@"bgp4"][@"next"], @"tls");
    XCTAssertEqualObjects(byName[@"tls"][@"next"], @"connector");
}

- (void)testWaterWallKCPInitialWindowFitsTheBuilderSendWindow {
    NSMutableDictionary *configuration = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"none"] mutableCopy];
    configuration[@"carrier"] = @"kcp";
    configuration[@"node-options"] = @{@"kcp": @{@"kcp-initial-cwnd": @200}};
    XCTAssertEqualObjects([SRPWaterWallChainConfig validationErrorForConfiguration:configuration],
                          @"kcp.kcp-initial-cwnd must be positive and no greater than kcp-send-window.");
    configuration[@"node-options"] = @{@"kcp": @{@"kcp-initial-cwnd": @200, @"kcp-send-window": @256}};
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
}

- (void)testOlderSavedWireGuardProfilesKeepTheirManualFieldsEditable {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"wireguard";
    model.server = @"wg.example.com";
    model.port = @"51820";
    model.wgPrivateKey = @"cHJpdmF0ZQ==";
    model.wgPeerPublicKey = @"cGVlcg==";
    model.wgAddress = @"10.88.0.2/24";
    // Saves before the Keychain move kept every key, with the generated config under wg_conf.
    NSMutableDictionary *saved = [[CheckConnectData checkConnectParmer:model] mutableCopy];
    XCTAssertEqualObjects(saved[@"wg_conf"], [model wgEffectiveConfig]);
    NodeModel *loaded = [CheckConnectData getModalForDic:saved];
    XCTAssertNil(loaded.wgConfig, @"A generated config must not come back as an imported one");
    XCTAssertEqualObjects(loaded.wgPrivateKey, @"cHJpdmF0ZQ==");
    loaded.wgKeepalive = 25;
    XCTAssertTrue([[loaded wgEffectiveConfig] containsString:@"PersistentKeepalive = 25"]);
    saved[@"wg_conf"] = @"[Interface]\nPrivateKey = aW1wb3J0ZWQ=\n";
    XCTAssertEqualObjects([CheckConnectData getModalForDic:saved].wgConfig, saved[@"wg_conf"]);
}

- (void)testWaterWallWireGuardModeDefaultsToTheWireGuardPort {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"waterwall";
    model.port = @"";
    model.waterwallConfigJSON = [SRPWaterWallChainConfig JSONWithConfiguration:@{@"version": @3, @"mode": @"wireguard", @"node-options": @{}}];
    XCTAssertEqualObjects(model.port, @"51820");
    model.waterwallConfigJSON = [SRPWaterWallChainConfig JSONWithConfiguration:[SRPWaterWallChainConfig defaultConfiguration]];
    XCTAssertEqualObjects(model.port, @"443");
}

- (void)testGeoIPConfigurationBuildsDirectIranRuleAndKeepsFakeDNS {
    NSMutableDictionary *configuration = [[SRPWaterWallChainConfig defaultConfiguration] mutableCopy];
    configuration[@"geoip"] = @{@"countries": @[@"IR"], @"update-url": @"https://example.com/GeoLite2-Country.mmdb"};
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    NSString *roundTrip = [SRPWaterWallChainConfig JSONWithConfiguration:configuration];
    XCTAssertEqualObjects([SRPWaterWallChainConfig configurationWithJSON:roundTrip], configuration);
    NSString *path = @"/tmp/GeoLite2-Country.mmdb";
    NSDictionary *root = [self waterWallRootForConfiguration:configuration options:@{
        @"ww_fake_dns": @YES, @"ww_smart_routing": @YES, @"ww_geoip_db_path": path,
    }];
    NSDictionary *byName = [self waterWallNodesByName:root[@"nodes"]];
    NSDictionary *router = byName[@"router"][@"settings"];
    XCTAssertEqualObjects(byName[@"ptc"][@"next"], @"router");
    XCTAssertNotNil(byName[@"ptc"][@"settings"][@"fake-dns"]);
    XCTAssertEqualObjects(router[@"dns-behaviour"], (@{@"resolve": @YES}));
    XCTAssertEqualObjects(router[@"geoip-db-path"], path);
    NSArray *rules = router[@"rules"];
    XCTAssertEqual(rules.count, 2u);
    XCTAssertEqualObjects(router[@"rules"][1][@"destination-ip"], @[@"geoip:ir"]);
    XCTAssertEqualObjects(router[@"rules"][1][@"target"], @"direct-local");
    XCTAssertEqualObjects(byName[@"direct-local"][@"type"], @"TcpUdpConnector");
    XCTAssertNil([SRPWaterWallChainConfig nodesJSONForConfiguration:configuration
                                                            server:@"waterwall.example.com"
                                                              port:18443
                                                               sni:@"edge.example.com"
                                                         verifyTLS:YES
                                                            secret:@"00112233-4455-6677-8899-aabbccddeeff"
                                                       outerSecret:@"outer-secret"
                                                           options:@{@"ww_fake_dns": @YES}]);

    root = [self waterWallRootForConfiguration:[SRPWaterWallChainConfig defaultConfiguration] options:nil];
    router = [self waterWallNodesByName:root[@"nodes"]][@"router"][@"settings"];
    XCTAssertNil(router[@"rules"]);
    XCTAssertNil(router[@"dns-behaviour"]);
    configuration[@"mode"] = @"direct";
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    configuration = [[SRPWaterWallChainConfig defaultConfiguration] mutableCopy];
    configuration[@"geoip"] = @{@"update-url": @"http://example.com/GeoLite2-Country.mmdb"};
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
}

- (void)testGeoIPMultipleCountriesAndLegacyMigration {
    NSMutableDictionary *configuration = [[SRPWaterWallChainConfig defaultConfiguration] mutableCopy];
    configuration[@"geoip"] = @{@"iran-direct": @YES};
    NSString *legacyJSON = [SRPWaterWallChainConfig JSONWithConfiguration:configuration];
    NSDictionary *migrated = [SRPWaterWallChainConfig configurationWithJSON:legacyJSON];
    XCTAssertEqualObjects(migrated[@"geoip"][@"countries"], (@[@"IR"]));
    XCTAssertNil(migrated[@"geoip"][@"iran-direct"]);

    configuration[@"geoip"] = @{@"countries": @[@"us", @"IR", @"us"]};
    NSDictionary *normalized = [SRPWaterWallChainConfig configurationWithJSON:
        [SRPWaterWallChainConfig JSONWithConfiguration:configuration]];
    XCTAssertEqualObjects(normalized[@"geoip"][@"countries"], (@[@"IR", @"US"]));
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:normalized]);
    NSDictionary *root = [self waterWallRootForConfiguration:normalized options:@{
        @"ww_geoip_db_path": @"/tmp/GeoLite2-Country.mmdb",
    }];
    NSDictionary *byName = [self waterWallNodesByName:root[@"nodes"]];
    NSDictionary *router = byName[@"router"][@"settings"];
    XCTAssertEqualObjects(router[@"dns-behaviour"][@"resolve"], @YES);
    XCTAssertEqual(CFGetTypeID((__bridge CFTypeRef)router[@"dns-behaviour"][@"resolve"]), CFBooleanGetTypeID());
    XCTAssertEqual([router[@"rules"] count], 2u);
    XCTAssertEqualObjects(router[@"rules"][0][@"destination-ip"], (@[@"geoip:ir"]));
    XCTAssertEqualObjects(router[@"rules"][1][@"destination-ip"], (@[@"geoip:us"]));
    XCTAssertNotNil(byName[@"ptc"][@"settings"][@"fake-dns"]);

    for (id invalid in @[@"I", @"1A", @[@"IR", @1], @"IR"]) {
        configuration[@"geoip"] = @{@"countries": invalid};
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }
    configuration[@"geoip"] = @{@"countries": @[]};
    root = [self waterWallRootForConfiguration:configuration options:nil];
    byName = [self waterWallNodesByName:root[@"nodes"]];
    router = byName[@"router"][@"settings"];
    XCTAssertNil(router[@"dns-behaviour"]);
    XCTAssertNil(router[@"rules"]);
    XCTAssertNil(byName[@"direct-local"]);
}

- (void)testWaterWallDNSResolverOptionAndDNSBehaviourMigration {
    // Profiles saved before WaterWall 1.5.4 keep their resolution under dns-behaviour, which replaced domain-strategy
    NSDictionary *legacy = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                      nodeOptions:@{@"application": @{@"domain-strategy": @"resolve-domains-and-use-only-ipv4", @"verbose": @YES}}];
    NSDictionary *migrated = [SRPWaterWallChainConfig configurationWithJSON:[SRPWaterWallChainConfig JSONWithConfiguration:legacy]];
    XCTAssertEqualObjects(migrated[@"node-options"][@"application"], (@{@"dns-behaviour": @{@"resolve": @YES, @"strategy": @"only-ipv4"}, @"verbose": @YES}));
    NSDictionary *byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:legacy options:nil][@"nodes"]];
    XCTAssertEqualObjects(byName[@"vless"][@"settings"][@"dns-behaviour"], (@{@"resolve": @YES, @"strategy": @"only-ipv4"}));
    NSDictionary *plain = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                     nodeOptions:@{@"application": @{@"domain-strategy": @"do-not-resolve-domains"}}];
    XCTAssertNil([SRPWaterWallChainConfig configurationWithJSON:[SRPWaterWallChainConfig JSONWithConfiguration:plain]][@"node-options"][@"application"]);
    NSMutableDictionary *geoIP = [[SRPWaterWallChainConfig defaultConfiguration] mutableCopy];
    geoIP[@"geoip"] = @{@"countries": @[@"IR"]};
    NSString *nodes = [SRPWaterWallChainConfig nodesJSONForConfiguration:geoIP server:@"waterwall.example.com" port:443 sni:nil verifyTLS:YES
                                                                  secret:@"00112233-4455-6677-8899-aabbccddeeff" outerSecret:nil
                                                                 options:@{@"ww_smart_routing": @YES, @"ww_geoip_db_path": @"/tmp/GeoLite2-Country.mmdb"}];
    XCTAssertFalse([nodes containsString:@"domain-strategy"]);
    XCTAssertFalse([nodes containsString:@"resolve-domains"]);

    // Through the VPN: the resolver sits before the Router, whose first rule sends its queries to the application
    NSMutableDictionary *configuration = [geoIP mutableCopy];
    configuration[@"domain-resolver"] = @{@"mode": @"chain", @"strategy": @"prefer-ipv4", @"servers": @[@"1.1.1.1", @"[2606:4700:4700::1111]:53"]};
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    XCTAssertEqualObjects([SRPWaterWallChainConfig configurationWithJSON:[SRPWaterWallChainConfig JSONWithConfiguration:configuration]], configuration);
    byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration options:@{@"ww_geoip_db_path": @"/tmp/GeoLite2-Country.mmdb"}][@"nodes"]];
    XCTAssertEqualObjects(byName[@"ptc"][@"next"], @"resolver");
    XCTAssertEqualObjects(byName[@"resolver"][@"type"], @"DomainResolver");
    XCTAssertEqualObjects(byName[@"resolver"][@"next"], @"router");
    XCTAssertEqualObjects(byName[@"resolver"][@"settings"], configuration[@"domain-resolver"]);
    NSDictionary *router = byName[@"router"][@"settings"];
    XCTAssertNil(router[@"dns-behaviour"]);
    XCTAssertEqualObjects(router[@"rules"][0], (@{@"resolver-dns": @YES, @"target": @"vless"}));
    XCTAssertEqualObjects(router[@"rules"][1][@"destination-ip"], (@[@"geoip:ir"]));
    // Direct DNS needs no Router rule, and nothing goes to the direct connector without routing
    [configuration removeObjectForKey:@"geoip"];
    configuration[@"domain-resolver"] = @{@"mode": @"direct", @"servers": @[@"9.9.9.9"]};
    byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration options:nil][@"nodes"]];
    XCTAssertNil(byName[@"router"][@"settings"][@"rules"]);
    XCTAssertNil(byName[@"direct-local"]);
    XCTAssertEqualObjects(byName[@"resolver"][@"settings"], configuration[@"domain-resolver"]);

    for (NSDictionary *resolver in @[@{@"mode": @"native", @"servers": @[@"1.1.1.1"]}, @{@"mode": @"direct"}, @{@"mode": @"chain", @"servers": @[@"dns.google"]},
                                     @{@"mode": @"chain", @"servers": @[@"fe80::1%en0"]}, @{@"mode": @"chain", @"servers": @[@"01.1.1.1"]},
                                     @{@"mode": @"direct", @"servers": @[@"1.1.1.1:0"]}, @{@"mode": @"chain", @"servers": @[@"1.1.1.1"], @"dns-next": @"vless"},
                                     @{@"mode": @"other"}, @{@"strategy": @"ipv4"}]) {
        configuration[@"domain-resolver"] = resolver;
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration], @"%@", resolver);
    }
    NSMutableDictionary *raw = [[SRPWaterWallChainConfig defaultConfiguration] mutableCopy];
    raw[@"input"] = @"raw-ipv4";
    raw[@"application"] = @"";
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:raw]);
    raw[@"domain-resolver"] = @{@"mode": @"native"};
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:raw]);
    NSMutableDictionary *httpProxy = [[self waterWallConfigurationWithApplication:@"http-proxy" mux:NO outer:@"tls"] mutableCopy];
    httpProxy[@"domain-resolver"] = @{@"mode": @"chain", @"servers": @[@"1.1.1.1"]};
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:httpProxy]);
    httpProxy[@"domain-resolver"] = @{@"mode": @"direct", @"servers": @[@"1.1.1.1"]};
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:httpProxy]);
}

- (void)testGeoIPDatabaseValidationAndAtomicReplacement {
    NSURL *fixture = [NSBundle.mainBundle URLForResource:@"GeoLite2-Country" withExtension:@"mmdb" subdirectory:@"GeoIP"];
    if (fixture == nil) {
        fixture = [NSURL fileURLWithPath:[[NSString stringWithUTF8String:__FILE__].stringByDeletingLastPathComponent
            stringByAppendingPathComponent:@"../../WaterWall/GeoIP/GeoLite2-Country.mmdb"]];
    }
    NSString *directory = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:nil]);
    SRPGeoIPTestStore *store = [[SRPGeoIPTestStore alloc] initWithDirectory:[NSURL fileURLWithPath:directory isDirectory:YES]];
    store.fixtureURL = fixture;
    NSError *error = nil;
    XCTAssertTrue([store validateDatabaseAtURL:fixture error:&error], @"%@", error);
    XCTAssertTrue([store installBundledDatabaseIfNeeded:&error], @"%@", error);
    XCTAssertEqualObjects(store.currentDatabaseURL, store.databaseURL);
    NSData *original = [NSData dataWithContentsOfURL:store.databaseURL];
    XCTAssertNotNil(original);
    XCTAssertEqualObjects([store databaseInfo][@"source"], @"Updated");
    XCTAssertTrue([[store databaseInfo][@"type"] containsString:@"Country"]);

    NSMutableData *unsupportedData = [original mutableCopy];
    NSData *countryType = [@"GeoLite2-Country" dataUsingEncoding:NSUTF8StringEncoding];
    NSRange typeRange = [unsupportedData rangeOfData:countryType options:0 range:NSMakeRange(0, unsupportedData.length)];
    XCTAssertNotEqual(typeRange.location, NSNotFound);
    if (typeRange.location == NSNotFound) return;
    NSData *unsupportedType = [@"GeoLite2-ASNxxxx" dataUsingEncoding:NSUTF8StringEncoding];
    XCTAssertEqual(unsupportedType.length, countryType.length);
    [unsupportedData replaceBytesInRange:typeRange withBytes:unsupportedType.bytes length:unsupportedType.length];
    NSURL *unsupported = [NSURL fileURLWithPath:[directory stringByAppendingPathComponent:@"unsupported.mmdb"]];
    XCTAssertTrue([unsupportedData writeToURL:unsupported atomically:YES]);
    error = nil;
    XCTAssertFalse([store validateDatabaseAtURL:unsupported error:&error]);
    XCTAssertTrue([error.localizedDescription containsString:@"GeoLite2-ASNxxxx"]);
    XCTAssertTrue([error.localizedDescription containsString:@"Country MMDB"]);

    NSURL *invalid = [NSURL fileURLWithPath:[directory stringByAppendingPathComponent:@"invalid.mmdb"]];
    XCTAssertTrue([@"not a MaxMind database" writeToURL:invalid atomically:YES encoding:NSUTF8StringEncoding error:nil]);
    error = nil;
    XCTAssertFalse([store installDatabaseAtURL:invalid error:&error]);
    XCTAssertNotNil(error);
    XCTAssertEqualObjects([NSData dataWithContentsOfURL:store.databaseURL], original);

    NSURL *oversized = [NSURL fileURLWithPath:[directory stringByAppendingPathComponent:@"oversized.mmdb"]];
    XCTAssertTrue([NSFileManager.defaultManager createFileAtPath:oversized.path contents:nil attributes:nil]);
    NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:oversized.path];
    [handle truncateFileAtOffset:129ULL * 1024ULL * 1024ULL];
    [handle closeFile];
    XCTAssertFalse([store installDatabaseAtURL:oversized error:nil]);
    XCTAssertEqualObjects([NSData dataWithContentsOfURL:store.databaseURL], original);
    [NSFileManager.defaultManager removeItemAtPath:directory error:nil];
}

- (void)testGeoIPRejectsInvalidDownloadLink {
    for (NSString *value in @[@"http://example.com/db.mmdb", @"https://username@example.com/db.mmdb"]) {
        SRPGeoIPDatabase *store = [[SRPGeoIPDatabase alloc] initWithDirectory:[NSURL fileURLWithPath:NSTemporaryDirectory()]];
        XCTestExpectation *expectation = [self expectationWithDescription:@"Reject unsafe GeoIP URL"];
        [store downloadDatabaseFromURLString:value completion:^(NSError *error) {
            XCTAssertEqualObjects(error.domain, SRPGeoIPDatabaseErrorDomain);
            XCTAssertEqual(error.code, SRPGeoIPDatabaseErrorInvalidURL);
            [expectation fulfill];
        }];
        [self waitForExpectations:@[expectation] timeout:2];
    }
}

- (void)testGeoIPDownloadFromConfiguredHTTPS {
    NSString *url = NSProcessInfo.processInfo.environment[@"SRP_GEOIP_TEST_URL"];
    XCTSkipIf(url.length == 0, @"Set SRP_GEOIP_TEST_URL to run the real HTTPS download test.");
    NSString *directory = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    SRPGeoIPDatabase *store = [[SRPGeoIPDatabase alloc] initWithDirectory:[NSURL fileURLWithPath:directory isDirectory:YES]];
    XCTestExpectation *expectation = [self expectationWithDescription:@"Download and validate country MMDB"];
    [store downloadDatabaseFromURLString:url completion:^(NSError *error) {
        XCTAssertNil(error, @"%@", error);
        [expectation fulfill];
    }];
    [self waitForExpectations:@[expectation] timeout:45];
    NSError *error = nil;
    XCTAssertTrue([store validateDatabaseAtURL:store.databaseURL error:&error], @"%@", error);
    [NSFileManager.defaultManager removeItemAtPath:directory error:nil];
}

- (void)testWaterWallLogLevelsAndSeparateAEADOuterSecret {
    for (NSInteger level = 0; level <= 2; level++) {
        NSString *json = [SRPWaterWallChainConfig coreJSONWithLogLevel:level];
        NSDictionary *core = [self waterWallJSONObject:json];
        NSString *expected = level == 2 ? @"DEBUG" : level == 1 ? @"INFO" : @"WARN";
        XCTAssertEqualObjects(core[@"log"][@"network"][@"loglevel"], expected);
    }
    NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"aead"
                                                            nodeOptions:@{@"outer": @{@"kdf-iterations": @24000, @"max-frame-size": @16000}}];
    NSDictionary *root = [self waterWallRootForConfiguration:configuration options:nil];
    NSDictionary *byName = [self waterWallNodesByName:root[@"nodes"]];
    XCTAssertEqualObjects(byName[@"vless"][@"settings"][@"uuid"], @"00112233-4455-6677-8899-aabbccddeeff");
    XCTAssertEqualObjects(byName[@"aead"][@"settings"][@"password"], @"outer-secret");
    XCTAssertEqualObjects(byName[@"aead"][@"settings"][@"kdf-iterations"], @24000);
    XCTAssertEqualObjects(byName[@"aead"][@"settings"][@"max-frame-size"], @16000);
}

- (void)testWaterWallValidationRejectsWrongJSONTypesWithFieldErrors {
    NSMutableArray<NSDictionary *> *cases = [NSMutableArray arrayWithArray:@[
        @{@"configuration": (@{@"version": @3, @"mode": @1, @"node-options": @{}}), @"field": @"mode"},
        @{@"configuration": [self waterWallConfigurationWithInput:(NSString *)(id)@[] application:@"vless" mux:NO outer:@"tls" nodeOptions:@{}], @"field": @"input"},
        @{@"configuration": [self waterWallConfigurationWithInput:@"connections" application:(NSString *)(id)@{} mux:NO outer:@"tls" nodeOptions:@{}], @"field": @"application"},
        @{@"configuration": [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:(NSString *)(id)NSNull.null nodeOptions:@{}], @"field": @"outer"},
    ]];
    NSArray *layerCases = @[
        @[@"tls", @"mux", @"mode", @1, @"mode"],
        @[@"quic", @"outer", @"protocol", @YES, @"protocol"],
        @[@"quic", @"outer", @"carrier-mode", @[], @"carrier-mode"],
        @[@"tls", @"application", @"protocol", @{}, @"protocol"],
        @[@"tls", @"application", @"proto", @1, @"proto"],
        @[@"tls", @"application", @"dns-behaviour", @[], @"dns-behaviour"],
        @[@"reality", @"outer", @"algorithm", @YES, @"algorithm"],
        @[@"reality", @"outer", @"method", @{}, @"method"],
        @[@"aead", @"outer", @"salt", @[], @"salt"],
        @[@"tls", @"outer", @"ech-config-list", @1, @"ech-config-list"],
        @[@"tls", @"outer", @"ech-sni-trick", @[], @"ech-sni-trick"],
        @[@"quic", @"outer", @"ca-file", @{}, @"ca-file"],
    ];
    for (NSArray *testCase in layerCases) {
        NSMutableDictionary *configuration = [[self waterWallConfigurationWithApplication:@"vless" mux:YES outer:testCase[0]] mutableCopy];
        if ([testCase[0] isEqualToString:@"quic"]) configuration[@"mux"] = @NO;
        configuration[@"node-options"] = @{testCase[1]: @{testCase[2]: testCase[3]}};
        [cases addObject:@{@"configuration": configuration, @"field": testCase[4]}];
    }
    for (NSDictionary *testCase in cases) {
        NSString *error = [SRPWaterWallChainConfig validationErrorForConfiguration:testCase[@"configuration"]];
        XCTAssertNotNil(error, @"%@", testCase);
        XCTAssertTrue([error.lowercaseString containsString:[testCase[@"field"] lowercaseString]], @"%@", error);
    }
}

- (void)testWaterWallValidatesALPNs {
    NSArray *valid = @[@[], @[@"h2"], @[@"h2", @"http/1.1"]];
    for (NSArray *alpns in valid) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                                  nodeOptions:@{@"outer": @{@"alpns": alpns}}];
        XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }
    NSString *tooLong = [@"" stringByPaddingToLength:128 withString:@"é" startingAtIndex:0];
    NSMutableArray *overBudget = [NSMutableArray new];
    for (NSInteger index = 0; index < 256; index++) {
        NSString *prefix = [NSString stringWithFormat:@"%03ld", (long)index];
        [overBudget addObject:[prefix stringByPaddingToLength:255 withString:@"a" startingAtIndex:0]];
    }
    NSArray *invalid = @[@{}, @[@""], @[@"h2", @"h2"], @[tooLong], overBudget, @[@1]];
    for (id alpns in invalid) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                                  nodeOptions:@{@"outer": @{@"alpns": alpns}}];
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }
}

- (void)testWaterWallApplicationProtocolsAndFixedGeneration {
    NSArray *protocols = @[@"tcp", @"connect", @"udp", @"udp-associate", @"dest_context->protocol", @"line->dest_ctx->protocol"];
    for (NSString *key in @[@"protocol", @"proto"]) {
        for (NSString *protocol in protocols) {
            NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"trojan" mux:NO outer:@"tls"
                                                                      nodeOptions:@{@"application": @{key: protocol}}];
            XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration], @"%@=%@", key, protocol);
        }
        for (id protocol in @[@"http", @"", @1]) {
            NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"trojan" mux:NO outer:@"tls"
                                                                      nodeOptions:@{@"application": @{key: protocol}}];
            XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
        }
    }
    NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"trojan" mux:NO outer:@"tls"
                                                              nodeOptions:@{@"application": @{@"protocol": @"udp"}}];
    NSDictionary *byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration options:nil][@"nodes"]];
    XCTAssertEqualObjects(byName[@"trojan"][@"settings"][@"protocol"], @"udp");
    XCTAssertEqualObjects(byName[@"connector"][@"type"], @"TcpConnector");
    XCTAssertNil(byName[@"connector"][@"settings"][@"protocol"]);
    NSDictionary *aliasOnly = [self waterWallConfigurationWithInput:@"connections" application:@"trojan" mux:NO outer:@"tls"
                                                          nodeOptions:@{@"application": @{@"proto": @"udp"}}];
    byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:aliasOnly options:nil][@"nodes"]];
    XCTAssertEqualObjects(byName[@"trojan"][@"settings"][@"protocol"], @"udp");
    XCTAssertEqualObjects(byName[@"connector"][@"type"], @"TcpConnector");
    XCTAssertNil(byName[@"connector"][@"settings"][@"protocol"]);
    NSDictionary *dynamicPrimary = [self waterWallConfigurationWithInput:@"connections" application:@"trojan" mux:NO outer:@"tls"
                                                               nodeOptions:@{@"application": @{@"protocol": @"dest_context->protocol", @"proto": @"udp"}}];
    byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:dynamicPrimary options:nil][@"nodes"]];
    XCTAssertEqualObjects(byName[@"connector"][@"type"], @"TcpUdpConnector");
    XCTAssertNil(byName[@"connector"][@"settings"][@"protocol"]);
}

- (void)testWaterWallCanonicalizesOuterMethodAlias {
    NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"trojan" mux:NO outer:@"reality"
                                                              nodeOptions:@{@"outer": @{@"method": @"aes-256-gcm"}}];
    NSDictionary *byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration options:nil][@"nodes"]];
    XCTAssertEqualObjects(byName[@"reality"][@"settings"][@"algorithm"], @"aes-256-gcm");
}

- (void)testWaterWallGlobalFakeDNSRemovesLegacyAliases {
    for (NSString *alias in @[@"mapdns", @"fake_dns"]) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                                  nodeOptions:@{@"packet": @{alias: @NO}}];
        NSDictionary *byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration
                                                                                     options:@{@"ww_fake_dns": @YES}][@"nodes"]];
        NSDictionary *packet = byName[@"ptc"][@"settings"];
        XCTAssertEqualObjects(packet[@"fake-dns"][@"enabled"], @YES);
        XCTAssertEqualObjects(packet[@"fake-dns"][@"ttl"], @60);
        XCTAssertEqualObjects(packet[@"fake-dns"][@"cache-size"], @10000);
        XCTAssertNil(packet[alias], @"%@ must not coexist with required fake-dns", alias);
    }
}

- (void)testWaterWallPacketValidationAndFakeDNS {
    for (NSString *level in @[@"none", @"loose", @"hard"]) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"raw-ipv4" application:@"" mux:NO outer:@"tls"
                                                                  nodeOptions:@{@"packet": @{@"packet-validation-level": level}}];
        XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }
    for (id level in @[@"strict", @1]) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"raw-ipv4" application:@"" mux:NO outer:@"tls"
                                                                  nodeOptions:@{@"packet": @{@"packet-validation-level": level}}];
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }
    NSDictionary *validObject = @{@"enabled": @YES, @"address": @"198.18.0.2", @"network": @"100.64.0.0",
                                  @"netmask": @"255.192.0.0", @"port": @53, @"cache-size": @262144, @"ttl": @0};
    for (NSString *alias in @[@"fake-dns", @"mapdns", @"fake_dns"]) {
        for (id value in @[@NO, validObject]) {
            NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                                      nodeOptions:@{@"packet": @{alias: value}}];
            XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
        }
    }
    NSArray *invalidValues = @[@"yes", @{@"unknown": @1}, @{@"enabled": @1}, @{@"address": @1},
                               @{@"network": @YES}, @{@"netmask": @[]}, @{@"port": @0}, @{@"port": @65536},
                               @{@"cache-size": @0}, @{@"cache-size": @262145}, @{@"ttl": @-1}, @{@"ttl": @2147483648LL}];
    for (id value in invalidValues) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                                  nodeOptions:@{@"packet": @{@"fake-dns": value}}];
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration], @"%@", value);
    }
    for (NSArray *aliases in @[@[@"fake-dns", @"mapdns"], @[@"fake_dns", @"mapdns"]]) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                                  nodeOptions:@{@"packet": @{aliases[0]: @NO, aliases[1]: @NO}}];
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }
}

- (void)testWaterWallNestedTLSOptions {
    NSDictionary *counter = @{@"mode": @"counter", @"count": @1, @"cuts": @[@[@32, @0, @100]],
                              @"wait-for-est": @YES, @"tls-hello-fragment": @YES, @"tls-hello-timeout-ms": @1000};
    NSDictionary *timed = @{@"mode": @"timed", @"duration-ms": @100, @"cuts": @[], @"bypass_chance": @20};
    for (NSDictionary *fragment in @[counter, timed]) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                                  nodeOptions:@{@"outer": @{@"fragment": fragment,
                                                                                            @"tls13-record-shaping": @{@"scope": @{@"first-application-records": @1},
                                                                                                                       @"outcomes": @[@{@"probability": @100, @"padding-bytes": @32}]}}}];
        XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }
    NSArray *invalidFragments = @[@{}, @[], @"counter",
        @{@"mode": @"other", @"cuts": @[]}, @{@"mode": @"counter", @"cuts": @[]},
        @{@"mode": @"timed", @"duration-ms": @100, @"count": @1, @"cuts": @[]},
        @{@"mode": @"counter", @"count": @1, @"cuts": @{}},
        @{@"mode": @"counter", @"count": @1, @"cuts": @[@[@32, @0]]},
        @{@"mode": @"counter", @"count": @1, @"cuts": @[@[@32, @-1, @100]]},
        @{@"mode": @"counter", @"count": @1, @"cuts": @[@[@32, @0, @100], @[@32, @0, @100]]},
        @{@"mode": @"counter", @"count": @1, @"cuts": @[], @"tls-hello-fragment": @1},
        @{@"mode": @"counter", @"count": @1, @"cuts": @[], @"tls-hello-timeout-ms": @0},
        @{@"mode": @"counter", @"count": @1, @"cuts": @[], @"unknown": @NO}];
    for (id fragment in invalidFragments) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                                  nodeOptions:@{@"outer": @{@"fragment": fragment}}];
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration], @"%@", fragment);
    }
    for (id shaping in @[@{}, @[], @NO]) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                                  nodeOptions:@{@"outer": @{@"tls13-record-shaping": shaping}}];
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }
}

- (void)testWaterWallNonemptyAdvancedStringsAndDomainStrategy {
    for (NSString *key in @[@"algorithm", @"method", @"salt"]) {
        for (id value in @[@"", @1]) {
            NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"reality"
                                                                      nodeOptions:@{@"outer": @{key: value}}];
            XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
        }
    }
    for (NSString *key in @[@"ech-config-list", @"ech-sni-trick"]) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                                  nodeOptions:@{@"outer": @{key: @""}}];
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }
    NSDictionary *ca = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"quic"
                                                  nodeOptions:@{@"outer": @{@"ca-file": @""}}];
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:ca]);
    for (NSString *strategy in @[@"do-not-resolve-domains", @"resolve-domains-and-prefer-ipv4",
                                 @"resolve-domains-and-prefer-ipv6", @"resolve-domains-with-core-settings",
                                 @"resolve-domains-and-accept-dns-returned-order", @"resolve-domains-and-use-only-ipv4",
                                 @"resolve-domains-and-use-only-ipv6"]) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                                  nodeOptions:@{@"application": @{@"domain-strategy": strategy}}];
        XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }
    for (NSString *strategy in @[@"accept-dns-returned-order", @"prefer-ipv4", @"prefer-ipv6", @"only-ipv4", @"only-ipv6", @"resolve-domains"]) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                                  nodeOptions:@{@"application": @{@"domain-strategy": strategy}}];
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }
    NSDictionary *combinedECH = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                            nodeOptions:@{@"outer": @{@"ech-config-list": @"AA==", @"ech-sni-trick": @"cover.example"}}];
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:combinedECH]);
}

- (void)testWaterWallDirectAndWireGuardOptionRules {
    NSDictionary *validDirect = @{@"version": @3, @"mode": @"direct",
                                  @"node-options": @{@"packet": @{@"mtu": @1400, @"fake-dns": @NO}}};
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:validDirect]);
    NSArray *invalidDirect = @[
        @{@"version": @3, @"mode": @"direct", @"node-options": @{@"application": @{}}},
        @{@"version": @3, @"mode": @"direct", @"node-options": @{@"packet": @{@"mtu": @1}}},
        @{@"version": @3, @"mode": @"direct", @"node-options": @{@"packet": @{@"packet-validation-level": @"hard"}}},
        @{@"version": @3, @"mode": @"direct", @"node-options": @{@"packet": @{@"fake-dns": @{@"port": @0}}}},
    ];
    for (NSDictionary *configuration in invalidDirect) {
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:(@{@"version": @3, @"mode": @"wireguard", @"node-options": @{}})]);
    NSDictionary *wireGuard = @{@"version": @3, @"mode": @"wireguard", @"node-options": @{@"packet": @{@"mtu": @1400}}};
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:wireGuard]);
}

- (void)testWaterWallQUICUsesEffectiveReceiveWindowAndBudgetDefaults {
    NSDictionary *implicitReceive = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"quic"
                                                                nodeOptions:@{@"outer": @{@"max-buffered-bytes": @65536}}];
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:implicitReceive]);
    NSDictionary *smallReceive = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"quic"
                                                             nodeOptions:@{@"outer": @{@"max-buffered-bytes": @65536, @"receive-window-bytes": @16384}}];
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:smallReceive]);
    NSDictionary *implicitBudget = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"quic"
                                                               nodeOptions:@{@"outer": @{@"receive-window-bytes": @2097153}}];
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:implicitBudget]);
}

- (void)testWaterWallCredentialValidationAndStartupGuard {
    NSDictionary *vless = [self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"tls"];
    NSDictionary *trojan = [self waterWallConfigurationWithApplication:@"trojan" mux:NO outer:@"tls"];
    for (NSString *uuid in @[@"00112233-4455-6677-8899-aabbccddeeff", @"00112233445566778899AABBCCDDEEFF"]) {
        XCTAssertNil([SRPWaterWallChainConfig validationErrorForApplicationSecret:uuid forConfiguration:vless]);
        XCTAssertNotNil([SRPWaterWallChainConfig nodesJSONForConfiguration:vless server:@"host" port:443 sni:nil
                                                                verifyTLS:YES secret:uuid outerSecret:nil options:nil]);
    }
    for (id uuid in @[@"", @"app-secret", @"00112233-4455-6677-8899-aabbccddeezz", @1, NSNull.null]) {
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForApplicationSecret:uuid forConfiguration:vless]);
        XCTAssertNil([SRPWaterWallChainConfig nodesJSONForConfiguration:vless server:@"host" port:443 sni:nil
                                                              verifyTLS:YES secret:uuid outerSecret:nil options:nil]);
    }
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForApplicationSecret:@"" forConfiguration:trojan]);
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForApplicationSecret:@"password" forConfiguration:trojan]);
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForApplicationSecret:nil forConfiguration:(@{@"mode": @"direct"})]);

    NSDictionary *reality = [self waterWallConfigurationWithApplication:@"trojan" mux:NO outer:@"reality"];
    NSDictionary *aead = [self waterWallConfigurationWithApplication:@"trojan" mux:NO outer:@"aead"];
    NSString *thirtyTwo = [@"" stringByPaddingToLength:16 withString:@"é" startingAtIndex:0];
    NSString *thirtyThree = [thirtyTwo stringByAppendingString:@"x"];
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForOuterSecret:thirtyTwo forConfiguration:reality]);
    for (id secret in @[@"", thirtyThree, @1]) {
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForOuterSecret:secret forConfiguration:reality]);
        XCTAssertNil([SRPWaterWallChainConfig nodesJSONForConfiguration:reality server:@"host" port:443 sni:nil
                                                              verifyTLS:YES secret:@"password" outerSecret:secret options:nil]);
    }
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForOuterSecret:@"" forConfiguration:aead]);
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForOuterSecret:@"a much longer AEAD password is allowed" forConfiguration:aead]);
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForOuterSecret:nil forConfiguration:vless]);
}

- (void)testWaterWallVersion3DefaultsAndV2Migration {
    NSDictionary *expected = @{@"version": @3, @"mode": @"chain", @"input": @"connections", @"application": @"vless",
                               @"mux": @NO, @"outer": @"tls", @"http": @"off", @"http-version": @1,
                               @"obfuscator": @NO, @"carrier": @"tcp", @"quic-carrier": @"datagram", @"node-options": @{}};
    XCTAssertEqualObjects([SRPWaterWallChainConfig defaultConfiguration], expected);
    NSDictionary *v2 = @{@"version": @2, @"mode": @"chain", @"input": @"connections", @"application": @"vless",
                         @"mux": @NO, @"outer": @"tls", @"node-options": @{}};
    NSData *data = [NSJSONSerialization dataWithJSONObject:v2 options:0 error:nil];
    NSString *json = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    XCTAssertEqualObjects([SRPWaterWallChainConfig configurationWithJSON:json], expected);
    NSString *saved = [SRPWaterWallChainConfig JSONWithConfiguration:v2];
    XCTAssertEqualObjects([self waterWallJSONObject:saved], expected);

    NSMutableDictionary *direct = [NSMutableDictionary new];
    direct[@"version"] = @2;
    direct[@"mode"] = @"direct";
    direct[@"node-options"] = @{@"packet": @{@"mtu": @1400}};
    data = [NSJSONSerialization dataWithJSONObject:direct options:0 error:nil];
    json = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    direct[@"version"] = @3;
    XCTAssertEqualObjects([SRPWaterWallChainConfig configurationWithJSON:json], direct);
    NSMutableDictionary *missing = [expected mutableCopy];
    [missing removeObjectForKey:@"http"];
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:missing]);
}

- (void)testWaterWallOrderedExpandedGraph {
    NSMutableDictionary *configuration = [[self waterWallConfigurationWithApplication:@"vless" mux:YES outer:@"reality"] mutableCopy];
    configuration[@"http"] = @"websocket";
    configuration[@"http-version"] = @2;
    configuration[@"obfuscator"] = @YES;
    configuration[@"carrier"] = @"kcp";
    configuration[@"node-options"] = @{@"obfuscator": @{@"tls_record_header": @YES}, @"kcp": @{@"send-mtu": @1400}};
    NSDictionary *root = [self waterWallRootForConfiguration:configuration options:nil];
    NSArray *nodes = root[@"nodes"];
    NSArray *names = @[@"ne", @"ptc", @"vless", @"router", @"mux", @"obfuscator", @"http", @"reality", @"kcp", @"connector"];
    NSArray *types = @[@"NEPacketDevice", @"PacketsToConnection", @"VlessClient", @"Router", @"MuxClient", @"ObfuscatorClient",
                       @"HttpClient", @"RealityClient", @"KcpClient", @"UdpConnector"];
    XCTAssertEqual(nodes.count, names.count);
    for (NSUInteger index = 0; index < names.count; index++) {
        XCTAssertEqualObjects(nodes[index][@"name"], names[index]);
        XCTAssertEqualObjects(nodes[index][@"type"], types[index]);
        if (index + 1 < names.count) {
            NSString *expectedNext;
            if ([nodes[index][@"name"] isEqualToString:@"ptc"]) {
                expectedNext = names[index + 2];
            } else if ([nodes[index][@"name"] isEqualToString:@"router"]) {
                expectedNext = names[index - 1];
            } else if ([nodes[index][@"name"] isEqualToString:configuration[@"application"]]) {
                expectedNext = names[index + 2];
            } else {
                expectedNext = names[index + 1];
            }
            XCTAssertEqualObjects(nodes[index][@"next"], expectedNext);
        }
    }
    NSDictionary *http = nodes[6][@"settings"];
    XCTAssertEqualObjects(http[@"host"], @"edge.example.com");
    XCTAssertEqualObjects(http[@"path"], @"/");
    XCTAssertEqualObjects(http[@"scheme"], @"https");
    XCTAssertEqualObjects(http[@"port"], @18443);
    XCTAssertEqualObjects(http[@"http-version"], @2);
    XCTAssertEqualObjects(http[@"websocket"], @YES);
    XCTAssertEqualObjects(nodes[7][@"settings"][@"alpns"], (@[@"h2"]));
    XCTAssertEqualObjects(nodes[5][@"settings"][@"method"], @"xor");
    XCTAssertEqualObjects(nodes[5][@"settings"][@"xor_key"], @90);
    XCTAssertEqualObjects(nodes[5][@"settings"][@"skip"], @"none");
    XCTAssertEqualObjects(nodes[5][@"settings"][@"tls_record_header"], @YES);
    XCTAssertEqualObjects(nodes[8][@"settings"][@"send-mtu"], @1400);
    XCTAssertNil(nodes.lastObject[@"settings"][@"protocol"]);

    configuration[@"http-version"] = @1;
    configuration[@"carrier"] = @"tcp";
    configuration[@"node-options"] = @{@"obfuscator": @{@"tls_record_header": @YES}};
    root = [self waterWallRootForConfiguration:configuration options:nil];
    nodes = root[@"nodes"];
    XCTAssertEqualObjects(nodes[7][@"settings"][@"alpns"], (@[@"http/1.1"]));
    XCTAssertEqualObjects(nodes.lastObject[@"type"], @"TcpConnector");
}

- (void)testWaterWallNoneKCPAndQUICCarrierGraphs {
    NSMutableDictionary *none = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"none"] mutableCopy];
    NSArray *nodes = [self waterWallRootForConfiguration:none options:nil][@"nodes"];
    XCTAssertEqual(nodes.count, 5);
    XCTAssertEqualObjects(nodes[2][@"next"], @"connector");
    XCTAssertEqualObjects(nodes.lastObject[@"type"], @"TcpConnector");
    XCTAssertNil(nodes.lastObject[@"settings"][@"protocol"]);
    none[@"http"] = @"http";
    nodes = [self waterWallRootForConfiguration:none options:nil][@"nodes"];
    XCTAssertEqualObjects(nodes[4][@"type"], @"HttpClient");
    XCTAssertEqualObjects(nodes[4][@"settings"][@"scheme"], @"http");

    NSMutableDictionary *rawKCP = [[self waterWallConfigurationWithInput:@"raw-ipv4" application:@"" mux:NO outer:@"none" nodeOptions:@{}] mutableCopy];
    rawKCP[@"carrier"] = @"kcp";
    nodes = [self waterWallRootForConfiguration:rawKCP options:nil][@"nodes"];
    XCTAssertEqual(nodes.count, 4);
    XCTAssertEqualObjects(nodes[1][@"next"], @"kcp");
    XCTAssertEqualObjects(nodes[2][@"type"], @"KcpClient");
    XCTAssertEqualObjects(nodes.lastObject[@"type"], @"UdpConnector");

    NSMutableDictionary *stream = [[self waterWallConfigurationWithApplication:@"vless" mux:YES outer:@"quic"] mutableCopy];
    stream[@"quic-carrier"] = @"stream";
    nodes = [self waterWallRootForConfiguration:stream options:nil][@"nodes"];
    // QUIC over TCP: its datagrams travel in UdpOverTcp frames
    XCTAssertNil(nodes[5][@"settings"][@"carrier-mode"]);
    XCTAssertEqualObjects(nodes[5][@"next"], @"udp-over-tcp");
    XCTAssertEqualObjects(nodes[6], (@{@"name": @"udp-over-tcp", @"type": @"UdpOverTcpClient", @"settings": @{}, @"next": @"connector"}));
    XCTAssertEqualObjects(nodes.lastObject[@"type"], @"TcpConnector");
    stream[@"mux"] = @NO;
    stream[@"quic-carrier"] = @"datagram";
    nodes = [self waterWallRootForConfiguration:stream options:nil][@"nodes"];
    XCTAssertNil(nodes[4][@"settings"][@"carrier-mode"]);
    XCTAssertEqualObjects(nodes[4][@"next"], @"connector");
    XCTAssertEqualObjects(nodes.lastObject[@"type"], @"UdpConnector");
    stream[@"http"] = @"http";
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:stream]);
    stream[@"http"] = @"off";
    stream[@"mux"] = @YES;
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:stream]);
}

- (void)testWaterWallExpandedHTTPObfuscatorAndKCPValidation {
    NSMutableDictionary *http = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"none"] mutableCopy];
    http[@"http"] = @"http";
    http[@"node-options"] = @{@"http": @{@"path": @"/tunnel", @"scheme": @"http", @"method": @"POST", @"user-agent": @"test",
        @"http-version": @"h2", @"upgrade": @NO, @"upgrade-protocol": @"h2c",
        @"upgrade-request-headers": @{@"x-upgrade": @"yes"}, @"upgrade-response-headers": @{@"x-response": @"yes"},
        @"headers": @{@"x-client": @"waterwall"}, @"content-type": @"application/octet-stream",
        @"websocket-origin": @"https://origin.example", @"websocket-subprotocol": @"tunnel", @"websocket-extensions": @"",
        @"http1-mode": @"single", @"split": @{}, @"verbose": @NO}};
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:http]);
    NSArray *invalidHTTP = @[
        @{@"scheme": @"ftp"}, @{@"http-version": @3}, @{@"headers": @{@"x": @1}}, @{@"upgrade": @1},
        @{@"http1-mode": @"other"}, @{@"split": @[]}, @{@"websocket-extensions": @"permessage-deflate"}, @{@"path": @1},
        @{@"websocket": @NO}
    ];
    for (NSDictionary *settings in invalidHTTP) {
        NSMutableDictionary *configuration = [http mutableCopy];
        configuration[@"node-options"] = @{@"http": settings};
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration], @"%@", settings);
    }
    for (NSString *layer in @[@"http", @"obfuscator", @"kcp"]) {
        NSMutableDictionary *configuration = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"tls"] mutableCopy];
        configuration[@"node-options"] = @{layer: @{}};
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }

    NSMutableDictionary *obfuscator = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"tls"] mutableCopy];
    obfuscator[@"obfuscator"] = @YES;
    obfuscator[@"node-options"] = @{@"obfuscator": @{@"method": @"xor", @"xor_key": @0, @"skip": @"none",
                                                       @"tls_record_header": @YES, @"tls_header": @NO}};
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:obfuscator]);
    for (NSDictionary *settings in @[@{@"method": @"aes"}, @{@"xor_key": @256}, @{@"skip": @"other"}, @{@"tls_header": @1},
                                     @{@"skip": @"ipv4"}, @{@"skip": @"transport"}]) {
        NSMutableDictionary *configuration = [obfuscator mutableCopy];
        configuration[@"node-options"] = @{@"obfuscator": settings};
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }

    NSDictionary *validKCP = @{@"send-mtu": @126, @"fec": @YES, @"fec-data-shards": @10, @"fec-parity-shards": @3,
        @"kcp-nodelay": @YES, @"kcp-interval-ms": @10, @"kcp-resend": @0, @"kcp-no-congestion-control": @YES,
        @"kcp-send-window": @100, @"kcp-recv-window": @100, @"kcp-initial-cwnd": @50, @"kcp-rx-minrto-ms": @1,
        @"kcp-send-buffer-limit": @0, @"ping-interval-ms": @1000, @"no-recv-timeout-ms": @2000};
    NSMutableDictionary *kcp = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"none"] mutableCopy];
    kcp[@"carrier"] = @"kcp";
    kcp[@"node-options"] = @{@"kcp": validKCP};
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:kcp]);
    NSDictionary *kcpByName = [self waterWallNodesByName:[self waterWallRootForConfiguration:kcp options:nil][@"nodes"]];
    XCTAssertEqualObjects(kcpByName[@"kcp"][@"settings"][@"kcp-recv-window"], @100);
    XCTAssertEqualObjects(kcpByName[@"kcp"][@"settings"][@"kcp-send-buffer-limit"], @0);
    kcp[@"node-options"] = @{};
    kcpByName = [self waterWallNodesByName:[self waterWallRootForConfiguration:kcp options:nil][@"nodes"]];
    XCTAssertEqualObjects(kcpByName[@"kcp"][@"settings"][@"kcp-send-window"], @128);
    XCTAssertEqualObjects(kcpByName[@"kcp"][@"settings"][@"kcp-recv-window"], @128);
    XCTAssertEqualObjects(kcpByName[@"kcp"][@"settings"][@"kcp-initial-cwnd"], @16);
    XCTAssertEqualObjects(kcpByName[@"kcp"][@"settings"][@"kcp-send-buffer-limit"], @512);
    kcp[@"node-options"] = @{@"kcp": validKCP};
    NSArray *invalidKCP = @[@{@"send-mtu": @117}, @{@"send-mtu": @125, @"fec": @YES}, @{@"fec-data-shards": @0},
        @{@"fec-data-shards": @255, @"fec-parity-shards": @1}, @{@"kcp-interval-ms": @9}, @{@"kcp-resend": @-1},
        @{@"kcp-send-window": @0}, @{@"kcp-initial-cwnd": @9000}, @{@"kcp-rx-minrto-ms": @0},
        @{@"kcp-send-buffer-limit": @-1}, @{@"ping-interval-ms": @0},
        @{@"ping-interval-ms": @1000, @"no-recv-timeout-ms": @1000}, @{@"kcp-nodelay": @1}];
    for (NSDictionary *settings in invalidKCP) {
        NSMutableDictionary *configuration = [kcp mutableCopy];
        configuration[@"node-options"] = @{@"kcp": settings};
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration], @"%@", settings);
    }
}

- (void)testWaterWallMUXModeAndKeepaliveValidation {
    NSArray *valid = @[
        @{@"mode": @"counter", @"connection-capacity": @10, @"keepalive": @NO, @"ping-interval": @1, @"tolerance-ms": @1},
        @{@"mode": @"counter", @"connection-capacity": @10, @"ping-interval": @60, @"tolerance-ms": @1},
        @{@"mode": @"timer", @"connection-duration-ms": @61}, @{@"mode": @"fixed-connections-count", @"per-worker-connections-count": @2}
    ];
    for (NSDictionary *settings in valid) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:YES outer:@"tls"
                                                                  nodeOptions:@{@"mux": settings}];
        XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
        NSDictionary *byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration options:nil][@"nodes"]];
        if ([settings[@"mode"] isEqualToString:@"timer"]) XCTAssertNil(byName[@"mux"][@"settings"][@"connection-capacity"]);
    }
    NSArray *invalid = @[
        @{@"mode": @"counter", @"connection-capacity": @10, @"connection-duration-ms": @61},
        @{@"mode": @"timer", @"connection-duration-ms": @61, @"connection-capacity": @10},
        @{@"mode": @"fixed-connections-count", @"per-worker-connections-count": @2, @"connection-capacity": @10},
        @{@"ping-interval": @0}, @{@"keepalive": @1}
    ];
    for (NSDictionary *settings in invalid) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:YES outer:@"tls"
                                                                  nodeOptions:@{@"mux": settings}];
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration], @"%@", settings);
    }
}

- (void)testWaterWallCarrierSplitAndBuilderOwnedValidation {
    NSMutableDictionary *quicKCP = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"quic"] mutableCopy];
    quicKCP[@"carrier"] = @"kcp";
    quicKCP[@"node-options"] = @{@"kcp": @{}};
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:quicKCP]);
    quicKCP[@"carrier"] = @"tcp";
    quicKCP[@"node-options"] = @{@"outer": @{@"carrier-mode": @"datagram"}};
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:quicKCP]);

    NSMutableDictionary *split = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"none"] mutableCopy];
    split[@"http"] = @"http";
    split[@"http-version"] = @2;
    split[@"node-options"] = @{@"http": @{@"http-version": @"http1", @"http1-mode": @"split"}};
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:split]);
    split[@"node-options"] = @{@"http": @{@"http-version": @"h2", @"http1-mode": @"split"}};
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:split]);
    split[@"node-options"] = @{@"http": @{@"http1-mode": @"split"}};
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:split]);
    split[@"http"] = @"websocket";
    split[@"http-version"] = @1;
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:split]);

    for (NSString *outer in @[@"tls", @"reality"]) {
        NSMutableDictionary *configuration = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:outer] mutableCopy];
        configuration[@"http"] = @"http";
        configuration[@"node-options"] = @{@"outer": @{@"alpns": @[@"h2"]}};
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    }
}

- (void)testWaterWallWireGuardKeepaliveRange {
    NSString *maximum = @"[Interface]\nPrivateKey=x\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=p\nEndpoint=host:51820\nPersistentKeepalive=65535\n";
    NSDictionary *result = [SRPWaterWallChainConfig wireGuardConfigurationWithConfig:maximum];
    NSArray *peers = [self waterWallJSONObject:result[@"nodesJSON"]][@"nodes"][1][@"settings"][@"peers"];
    XCTAssertEqualObjects(peers[0][@"persistentkeepalive"], @65535);
    NSString *overflow = @"[Interface]\nPrivateKey=x\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=p\nEndpoint=host:51820\nPersistentKeepalive=65536\n";
    XCTAssertNil([SRPWaterWallChainConfig wireGuardConfigurationWithConfig:overflow]);
    XCTAssertNotNil([SRPWaterWallChainConfig wireGuardConfigurationWithPrivateKey:@"private" serverPublicKey:@"public"
                                                                         server:@"host" port:51820 clientAddress:@"10.0.0.2/32" keepalive:65535]);
    XCTAssertNil([SRPWaterWallChainConfig wireGuardConfigurationWithPrivateKey:@"private" serverPublicKey:@"public"
                                                                      server:@"host" port:51820 clientAddress:@"10.0.0.2/32" keepalive:65536]);
    XCTAssertNil([SRPWaterWallChainConfig wireGuardConfigurationWithPrivateKey:@"private" serverPublicKey:@"public"
                                                                      server:@"host" port:51820 clientAddress:@"10.0.0.2/32" keepalive:-1]);
}

- (void)testWaterWallTLS13SaltAndAlgorithmValidation {
    NSDictionary *shaping = @{@"scope": @{@"first-application-records": @8}, @"outcomes": @[
        @{@"probability": @50, @"padding-bytes": @[@1, @100], @"delay": @{@"probability": @75, @"ms": @[@0, @10]}},
        @{@"probability": @50, @"padding-bytes": @4096}
    ]};
    NSDictionary *tls = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                  nodeOptions:@{@"outer": @{@"tls13-record-shaping": shaping}}];
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:tls]);
    NSDictionary *delayOnly = @{@"scope": @{@"first-application-records": @1}, @"outcomes": @[
        @{@"probability": @100, @"delay": @{@"probability": @1, @"ms": @1}}
    ]};
    NSDictionary *delayConfiguration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                                   nodeOptions:@{@"outer": @{@"tls13-record-shaping": delayOnly}}];
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:delayConfiguration]);
    NSDictionary *reality = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"reality"
                                                      nodeOptions:@{@"outer": @{@"tls13-record-shaping": shaping}}];
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:reality]);
    NSArray *invalidShapes = @[
        @{@"scope": @{@"first-application-records": @1}},
        @{@"scope": @{@"first-application-records": @0}, @"outcomes": @[]},
        @{@"scope": @{@"first-application-records": @1025}, @"outcomes": @[@{@"probability": @1}]},
        @{@"scope": @{@"first-application-records": @1}, @"outcomes": @[@{@"probability": @60}, @{@"probability": @60}]},
        @{@"scope": @{@"first-application-records": @1}, @"outcomes": @[@{@"probability": @100, @"padding-bytes": @0}]},
        @{@"scope": @{@"first-application-records": @1}, @"outcomes": @[@{@"probability": @100, @"padding-bytes": @4097}]},
        @{@"scope": @{@"first-application-records": @1}, @"outcomes": @[@{@"probability": @100, @"delay": @{@"probability": @100, @"ms": @1001}}]},
        @{@"scope": @{@"first-application-records": @1}, @"outcomes": @[@{@"probability": @0, @"padding-bytes": @1}]},
        @{@"scope": @{@"first-application-records": @1}, @"outcomes": @[@{@"probability": @100}]},
        @{@"scope": @{@"first-application-records": @1}, @"outcomes": @[@{@"probability": @100, @"delay": @{@"probability": @0, @"ms": @100}}]},
        @{@"scope": @{@"first-application-records": @1}, @"outcomes": @[@{@"probability": @100, @"delay": @{@"probability": @100, @"ms": @0}}]},
        @{@"scope": @{@"first-application-records": @1}, @"outcomes": @[@{@"probability": @100, @"delay": @{@"probability": @100, @"ms": @[@0, @0]}}]}
    ];
    for (NSDictionary *shape in invalidShapes) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:@"tls"
                                                                  nodeOptions:@{@"outer": @{@"tls13-record-shaping": shape}}];
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration], @"%@", shape);
    }
    NSString *salt32 = [@"" stringByPaddingToLength:16 withString:@"é" startingAtIndex:0];
    NSString *salt33 = [salt32 stringByAppendingString:@"x"];
    for (NSString *outer in @[@"reality", @"aead"]) {
        NSArray *algorithms = [outer isEqualToString:@"reality"] ?
            @[@"chacha20-poly1305", @"chacha20poly1305", @"aes-gcm", @"aes-256-gcm", @"aes256gcm"] :
            @[@"chacha20-poly1305", @"chacha20poly1305", @"chacha20", @"chacha", @"aes-gcm", @"aes256gcm", @"aes-256-gcm", @"aes256-gcm"];
        for (NSString *algorithm in algorithms) {
            NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:outer
                                                                      nodeOptions:@{@"outer": @{@"algorithm": algorithm, @"salt": salt32}}];
            XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration], @"%@ %@", outer, algorithm);
        }
        for (NSDictionary *settings in @[@{@"salt": salt33}, @{@"algorithm": @"unknown"}]) {
            NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vless" mux:NO outer:outer
                                                                      nodeOptions:@{@"outer": settings}];
            XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
        }
    }
}

- (void)testWaterWallWireGuardTakesOnePeerAndRefusesInvalidInputs {
    NSString *interface = @"[Interface]\nPrivateKey = private=\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1, 9.9.9.9\n";
    NSString *first = @"[Peer]\nPublicKey = first=\nAllowedIPs = 10.0.0.0/8, 192.168.0.0/16\nEndpoint = first.example:51820\n"
        "PersistentKeepalive = 10\nPresharedKey = first-psk=\n";
    NSString *second = @"[Peer]\nPublicKey = second=\nAllowedIPs = 172.16.0.0/12\nEndpoint = second.example:51821\nPersistentKeepalive = 25\n";
    NSDictionary *result = [SRPWaterWallChainConfig wireGuardConfigurationWithConfig:[interface stringByAppendingString:first]];
    XCTAssertNotNil(result);
    XCTAssertEqualObjects(result[@"allowedIPs"], @"10.0.0.0/8, 192.168.0.0/16");
    XCTAssertEqualObjects(result[@"endpointIP"], @"first.example");
    XCTAssertEqualObjects(result[@"endpointIPs"], (@[@"first.example"]));
    XCTAssertEqualObjects(result[@"dnsServers"], (@[@"1.1.1.1", @"9.9.9.9"]));
    NSArray *peers = [self waterWallJSONObject:result[@"nodesJSON"]][@"nodes"][1][@"settings"][@"peers"];
    XCTAssertEqualObjects(peers, (@[@{@"publickey": @"first=", @"endpoint": @"first.example:51820", @"allowedips": @"10.0.0.0/8, 192.168.0.0/16",
                                     @"persistentkeepalive": @10, @"presharedkey": @"first-psk="}]));
    // WaterWall 1.6's WireGuardClient talks to one server: a file with a second peer gives no chain
    XCTAssertNil([SRPWaterWallChainConfig wireGuardConfigurationWithConfig:[[interface stringByAppendingString:first] stringByAppendingString:second]]);
    XCTAssertNil([SRPWaterWallChainConfig wireGuardConfigurationWithConfig:@"[Interface]\nPrivateKey=x\nAddress=10.0.0.2/32\n"]);
    XCTAssertNil([SRPWaterWallChainConfig wireGuardConfigurationWithConfig:@"[Interface]\nPrivateKey=x\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=x\n"]);
    XCTAssertNil([SRPWaterWallChainConfig wireGuardConfigurationWithConfig:@"[Interface]\nPrivateKey=x\nAddress=10.0.0.2/32\n[Peer]\nEndpoint=host:1\n"]);
    NSMutableString *tooMany = [NSMutableString stringWithString:@"[Interface]\nPrivateKey=x\nAddress=10.0.0.2/32\n"];
    for (NSInteger index = 0; index < 33; index++) {
        [tooMany appendFormat:@"[Peer]\nPublicKey=k%ld\nEndpoint=host:51820\n", (long)index];
    }
    XCTAssertNil([SRPWaterWallChainConfig wireGuardConfigurationWithConfig:tooMany]);
}

- (void)testWaterWallWireGuardAllowedIPsPreservationAndDefaults {
    NSString *config = @"[Interface]\nPrivateKey = private\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = public\nAllowedIPs =   10.0.0.0/8, 192.168.0.0/16   \nEndpoint = host:51820\n";
    NSDictionary *result = [SRPWaterWallChainConfig wireGuardConfigurationWithConfig:config];
    XCTAssertEqualObjects(result[@"allowedIPs"], @"10.0.0.0/8, 192.168.0.0/16");
    XCTAssertEqualObjects(result[@"endpointIPs"], (@[@"host"]));
    NSDictionary *root = [self waterWallJSONObject:result[@"nodesJSON"]];
    XCTAssertEqualObjects(root[@"nodes"][1][@"settings"][@"peers"][0][@"allowedips"], result[@"allowedIPs"]);

    NSString *defaultConfig = @"[Interface]\nPrivateKey = private\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = public\nEndpoint = host:51820\n";
    NSDictionary *defaultResult = [SRPWaterWallChainConfig wireGuardConfigurationWithConfig:defaultConfig];
    XCTAssertEqualObjects(defaultResult[@"allowedIPs"], @"0.0.0.0/0");
    NSDictionary *defaultRoot = [self waterWallJSONObject:defaultResult[@"nodesJSON"]];
    XCTAssertEqualObjects(defaultRoot[@"nodes"][1][@"settings"][@"peers"][0][@"allowedips"], @"0.0.0.0/0");

    NSDictionary *manual = [SRPWaterWallChainConfig wireGuardConfigurationWithPrivateKey:@"private" serverPublicKey:@"public"
                                                                                  server:@"host" port:51820 clientAddress:@"10.0.0.2/32" keepalive:25];
    XCTAssertEqualObjects(manual[@"allowedIPs"], @"0.0.0.0/0");
    NSDictionary *manualRoot = [self waterWallJSONObject:manual[@"nodesJSON"]];
    XCTAssertEqualObjects(manualRoot[@"nodes"][1][@"settings"][@"peers"][0][@"allowedips"], @"0.0.0.0/0");
}

- (void)testWaterWallWireGuardConfigPreservesBase64Padding {
    NSString *config = @"[Interface]\nPrivateKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nAddress = 10.44.0.3/32\nDNS = 192.0.2.1, 1.1.1.1\n\n[Peer]\nPublicKey = pLnfn9hJm8k6Dzld7mZnlfonFug3wy9iOkrFZPdcWRM=\nPresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAllowedIPs = 0.0.0.0/0\nEndpoint = waterwall.example.com:51820\nPersistentKeepalive = 25\n";
    NSDictionary *result = [SRPWaterWallChainConfig wireGuardConfigurationWithConfig:config];
    XCTAssertNotNil(result);
    XCTAssertEqualObjects(result[@"tunnelAddress"], @"10.44.0.3");
    XCTAssertEqualObjects(result[@"dnsServers"], (@[@"192.0.2.1", @"1.1.1.1"]));
    NSDictionary *root = [NSJSONSerialization JSONObjectWithData:[result[@"nodesJSON"] dataUsingEncoding:NSUTF8StringEncoding]
                                                        options:0 error:nil];
    NSDictionary *wg = root[@"nodes"][1];
    // WaterWall 1.6: the packets enter WireGuardClient, and its datagrams leave by a connector to the peer's endpoint
    XCTAssertEqualObjects([root[@"nodes"] valueForKey:@"type"], (@[@"NEPacketDevice", @"WireGuardClient", @"UdpConnector"]));
    XCTAssertEqualObjects(root[@"nodes"][2][@"settings"], (@{@"address": @"dest_context->address", @"port": @"dest_context->port"}));
    XCTAssertNil(root[@"nodes"][2][@"next"]);
    XCTAssertEqualObjects(wg[@"settings"][@"privatekey"], @"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
    XCTAssertEqualObjects(wg[@"settings"][@"peers"][0][@"publickey"], @"pLnfn9hJm8k6Dzld7mZnlfonFug3wy9iOkrFZPdcWRM=");
    XCTAssertEqualObjects(wg[@"settings"][@"peers"][0][@"presharedkey"], @"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    XCTAssertEqualObjects(wg[@"settings"][@"peers"][0][@"persistentkeepalive"], @25);
}

- (void)testWaterWallVMessComposableGraphAndCredentials {
    NSMutableDictionary *configuration = [[self waterWallConfigurationWithApplication:@"vmess" mux:YES outer:@"tls"] mutableCopy];
    configuration[@"http"] = @"websocket";
    configuration[@"http-version"] = @1;
    configuration[@"node-options"] = @{@"application": @{@"security": @"chacha20-poly1305"}};
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    XCTAssertEqualObjects([SRPWaterWallChainConfig summaryForConfiguration:configuration], @"VMess + MUX + WebSocket + TLS");

    NSString *uuid = @"5783a3e7-e373-51cd-8642-c83782b807c5";
    NSString *json = [SRPWaterWallChainConfig nodesJSONForConfiguration:configuration
                                                               server:@"waterwall.example.com" port:443 sni:nil
                                                            verifyTLS:YES secret:uuid outerSecret:nil options:nil];
    NSArray *nodes = [self waterWallJSONObject:json][@"nodes"];
    XCTAssertEqualObjects([nodes valueForKey:@"type"], (@[@"NEPacketDevice", @"PacketsToConnection", @"VmessClient", @"Router",
                                                           @"MuxClient", @"HttpClient", @"TlsClient", @"TcpConnector"]));
    XCTAssertEqualObjects(nodes[2][@"settings"][@"uuid"], uuid);
    XCTAssertEqualObjects(nodes[2][@"settings"][@"security"], @"chacha20-poly1305");
    XCTAssertEqualObjects(nodes[2][@"settings"][@"protocol"], @"dest_context->protocol");
    XCTAssertEqualObjects(nodes[3][@"next"], @"vmess");
    XCTAssertEqualObjects(nodes[4][@"next"], @"http");
    XCTAssertEqualObjects(nodes[6][@"settings"][@"alpns"], (@[@"http/1.1"]));

    XCTAssertNil([SRPWaterWallChainConfig validationErrorForApplicationSecret:uuid forConfiguration:configuration]);
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForApplicationSecret:@"waterwall" forConfiguration:configuration]);
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForApplicationSecret:[@"" stringByPaddingToLength:31 withString:@"x" startingAtIndex:0]
                                                              forConfiguration:configuration]);
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForApplicationSecret:@"" forConfiguration:configuration]);
}

- (void)testWaterWallVMessSecurityAndFramingValidation {
    for (NSString *security in @[@"aes-128-gcm", @"chacha20-poly1305", @"auto", @"none"]) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vmess" mux:NO outer:@"tls"
                                                                nodeOptions:@{@"application": @{@"security": security}}];
        XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration], @"%@", security);
    }
    NSDictionary *padding = [self waterWallConfigurationWithInput:@"connections" application:@"vmess" mux:NO outer:@"tls"
                                                      nodeOptions:@{@"application": @{@"global-padding": @YES}}];
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:padding]);

    NSArray *invalidApplications = @[
        @{@"security": @"unknown"}, @{@"security": @"zero"},
        @{@"security": @"zero", @"protocol": @"udp"},
        @{@"security": @"aes-128-gcm", @"global-padding": @YES, @"chunk-masking": @NO},
        @{@"security": @"none", @"authenticated-length": @YES},
        @{@"security": @"zero", @"protocol": @"tcp", @"chunk-masking": @YES},
        @{@"packet-encoding": @"packetaddr"},
        @{@"encrypted-counter-policy": @"invalid"},
        @{@"packet-encoding": @"invalid"}
    ];
    for (NSDictionary *application in invalidApplications) {
        NSDictionary *configuration = [self waterWallConfigurationWithInput:@"connections" application:@"vmess" mux:NO outer:@"tls"
                                                                nodeOptions:@{@"application": application}];
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration], @"%@", application);
    }
    NSDictionary *zeroTCP = [self waterWallConfigurationWithInput:@"connections" application:@"vmess" mux:NO outer:@"tls"
                                                      nodeOptions:@{@"application": @{@"security": @"zero", @"protocol": @"tcp"}}];
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:zeroTCP]);
    NSDictionary *packetaddr = [self waterWallConfigurationWithInput:@"connections" application:@"vmess" mux:NO outer:@"tls"
                                                         nodeOptions:@{@"application": @{@"packet-encoding": @"packetaddr",
                                                                                        @"domain-strategy": @"resolve-domains-and-prefer-ipv4"}}];
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:packetaddr]);
}

- (void)testWaterWallSOCKS5AndHTTPProxyApplications {
    NSDictionary *socks = [self waterWallConfigurationWithApplication:@"socks5" mux:NO outer:@"none"];
    NSString *json = [SRPWaterWallChainConfig nodesJSONForConfiguration:socks
                                                                server:@"proxy.example.com"
                                                                  port:11080
                                                                   sni:nil
                                                             verifyTLS:YES
                                                                secret:@"test-password"
                                                           outerSecret:nil
                                                               options:@{@"username": @"test-user"}];
    NSDictionary *byName = [self waterWallNodesByName:[self waterWallJSONObject:json][@"nodes"]];
    XCTAssertEqualObjects(byName[@"ptc"][@"next"], @"router");
    XCTAssertEqualObjects(byName[@"socks5"][@"type"], @"Socks5Client");
    XCTAssertEqualObjects(byName[@"socks5"][@"settings"][@"address"], @"dest_context->address");
    XCTAssertEqualObjects(byName[@"socks5"][@"settings"][@"port"], @"dest_context->port");
    XCTAssertEqualObjects(byName[@"socks5"][@"settings"][@"protocol"], @"dest_context->protocol");
    XCTAssertEqualObjects(byName[@"socks5"][@"settings"][@"user"], @"test-user");
    XCTAssertEqualObjects(byName[@"socks5"][@"settings"][@"pass"], @"test-password");
    XCTAssertEqualObjects(byName[@"connector"][@"type"], @"TcpUdpConnector");
    XCTAssertEqualObjects(byName[@"connector"][@"settings"][@"address"], @"proxy.example.com");
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForApplicationUsername:nil secret:nil forConfiguration:socks]);
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForApplicationUsername:@"user" secret:nil forConfiguration:socks]);
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForApplicationUsername:nil secret:@"password" forConfiguration:socks]);

    NSDictionary *http = [self waterWallConfigurationWithApplication:@"http-proxy" mux:NO outer:@"tls"];
    json = [SRPWaterWallChainConfig nodesJSONForConfiguration:http
                                                      server:@"proxy.example.com"
                                                        port:8088
                                                         sni:@"proxy.example.com"
                                                   verifyTLS:YES
                                                      secret:@"test-password"
                                                 outerSecret:nil
                                                     options:@{@"username": @"test-user"}];
    byName = [self waterWallNodesByName:[self waterWallJSONObject:json][@"nodes"]];
    XCTAssertEqualObjects(byName[@"http-proxy"][@"type"], @"HttpProxyClient");
    XCTAssertEqualObjects(byName[@"http-proxy"][@"settings"][@"mode"], @"connect");
    XCTAssertEqualObjects(byName[@"http-proxy"][@"settings"][@"target-address"], @"dest_context->address");
    XCTAssertEqualObjects(byName[@"http-proxy"][@"settings"][@"username"], @"test-user");
    XCTAssertEqualObjects(byName[@"http-proxy"][@"settings"][@"password"], @"test-password");
    XCTAssertEqualObjects(byName[@"http-proxy"][@"next"], @"tls");
    XCTAssertEqualObjects(byName[@"connector"][@"type"], @"TcpConnector");
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForApplicationUsername:@"user" secret:@"password" forConfiguration:http]);
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForApplicationUsername:@"bad:user" secret:@"password" forConfiguration:http]);
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForApplicationUsername:@"user" secret:@"bad\npassword" forConfiguration:http]);

    NSMutableDictionary *split = [[self waterWallConfigurationWithApplication:@"vmess" mux:NO outer:@"tls"] mutableCopy];
    split[@"http"] = @"http";
    split[@"node-options"] = @{@"http": @{@"http1-mode": @"split"}};
    json = [SRPWaterWallChainConfig nodesJSONForConfiguration:split
                                                        server:@"proxy.example.com"
                                                          port:8088
                                                           sni:@"proxy.example.com"
                                                     verifyTLS:YES
                                                        secret:@"test-password"
                                                   outerSecret:nil
                                                       options:@{}];
    byName = [self waterWallNodesByName:[self waterWallJSONObject:json][@"nodes"]];
    XCTAssertEqualObjects(byName[@"http"][@"settings"][@"http1-mode"], @"split");
    XCTAssertEqualObjects(byName[@"connector"][@"type"], @"TcpConnector");

    for (NSString *application in @[@"socks5", @"http-proxy"]) {
        NSMutableDictionary *invalid = [[self waterWallConfigurationWithApplication:application mux:YES outer:@"tls"] mutableCopy];
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:invalid]);
        invalid[@"mux"] = @NO;
        invalid[@"http"] = @"http";
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:invalid]);
        invalid[@"http"] = @"off";
        invalid[@"carrier"] = @"kcp";
        XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:invalid]);
    }
    NSMutableDictionary *quic = [[self waterWallConfigurationWithApplication:@"http-proxy" mux:NO outer:@"quic"] mutableCopy];
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:quic]);
    quic[@"quic-carrier"] = @"stream";
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:quic]);
    XCTAssertEqualObjects([SRPWaterWallChainConfig summaryForConfiguration:socks], @"SOCKS5 + none");
    XCTAssertEqualObjects([SRPWaterWallChainConfig summaryForConfiguration:http], @"HTTP CONNECT + TLS");
}

- (void)testProfileLatencyEndpoints {
    NSArray<NSURL *> *urls = SRPProfileLatencyTester.endpointURLs;
    XCTAssertEqual(urls.count, 2u);
    XCTAssertEqualObjects(urls[0].absoluteString, @"https://gstatic.com/generate_204");
    XCTAssertEqualObjects(urls[1].absoluteString, @"https://connectivitycheck.gstatic.com/generate_204");
}

- (void)testProfileLatencyFormattingAndFailures {
    XCTAssertEqualObjects([SRPProfileLatencyTester textForMilliseconds:123.4], @"Ping: 123 ms");
    NSError *timeout = [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorTimedOut userInfo:nil];
    NSError *certificate = [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorServerCertificateUntrusted userInfo:nil];
    XCTAssertEqualObjects([SRPProfileLatencyTester textForFailure:timeout], @"Timeout");
    XCTAssertEqualObjects([SRPProfileLatencyTester textForFailure:certificate], @"Failed");
    XCTAssertEqualObjects([SRPProfileLatencyTester textForFailure:nil], @"Failed");
}

- (void)testProfileLatencyRequiresAnHTTPS204Response {
    NSURL *url = SRPProfileLatencyTester.endpointURLs.firstObject;
    NSHTTPURLResponse *noContent = [[NSHTTPURLResponse alloc] initWithURL:url statusCode:204 HTTPVersion:@"HTTP/2" headerFields:nil];
    NSHTTPURLResponse *ok = [[NSHTTPURLResponse alloc] initWithURL:url statusCode:200 HTTPVersion:@"HTTP/2" headerFields:nil];
    NSError *timeout = [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorTimedOut userInfo:nil];
    XCTAssertTrue([SRPProfileLatencyTester isSuccessfulResponse:noContent error:nil]);
    XCTAssertFalse([SRPProfileLatencyTester isSuccessfulResponse:ok error:nil]);
    XCTAssertFalse([SRPProfileLatencyTester isSuccessfulResponse:noContent error:timeout]);
    XCTAssertFalse([SRPProfileLatencyTester isSuccessfulResponse:nil error:nil]);
}

- (NodeModel *)pingProfileOfType:(NSString *)type server:(NSString *)server port:(NSString *)port {
    NodeModel *profile = [NodeModel new];
    profile.protocolType = type;
    profile.server = server;
    profile.port = port;
    return profile;
}

- (void)testProfileTCPPingEndpointsAndText {
    uint16_t port = 0;
    XCTAssertEqualObjects([SRPProfileTCPPinger endpointHostForProfile:[self pingProfileOfType:@"sstp" server:@" vpn.example.com \n" port:@""]
                                                                port:&port], @"vpn.example.com");
    XCTAssertEqual(port, 443);
    XCTAssertEqualObjects([SRPProfileTCPPinger endpointHostForProfile:[self pingProfileOfType:@"ssh" server:@"203.0.113.5" port:@"2222"]
                                                                port:&port], @"203.0.113.5");
    XCTAssertEqual(port, 2222);
    XCTAssertEqualObjects([SRPProfileTCPPinger endpointHostForProfile:[self pingProfileOfType:@"openconnect" server:@"203.0.113.6" port:@"8443"]
                                                                port:&port], @"203.0.113.6");
    XCTAssertEqual(port, 8443);
    for (NSString *type in @[@"wireguard", @"amnezia", @"aether"]) {
        XCTAssertNil([SRPProfileTCPPinger endpointHostForProfile:[self pingProfileOfType:type server:@"203.0.113.5" port:@"443"]
                                                            port:&port], @"%@", type);
    }
    XCTAssertNil([SRPProfileTCPPinger endpointHostForProfile:[self pingProfileOfType:@"sstp" server:@"" port:@"443"] port:&port]);
    XCTAssertNil([SRPProfileTCPPinger endpointHostForProfile:[self pingProfileOfType:@"sstp" server:@"203.0.113.5" port:@"70000"] port:&port]);

    // OpenVPN defaults to UDP; the first remote's protocol wins over a proto line
    NodeModel *openvpn = [self pingProfileOfType:@"openvpn" server:@"203.0.113.7" port:@"1194"];
    openvpn.ovpnProfile = @"client\nremote 203.0.113.7 1194\n";
    XCTAssertNil([SRPProfileTCPPinger endpointHostForProfile:openvpn port:&port]);
    openvpn.ovpnProfile = @"client\nproto tcp-client\nremote 203.0.113.7 1194\n";
    XCTAssertEqualObjects([SRPProfileTCPPinger endpointHostForProfile:openvpn port:&port], @"203.0.113.7");
    XCTAssertEqual(port, 1194);
    openvpn.ovpnProfile = @"client\nproto tcp\nremote 203.0.113.7 1194 udp\n";
    XCTAssertNil([SRPProfileTCPPinger endpointHostForProfile:openvpn port:&port]);
    openvpn.ovpnStunnelEnabled = YES;
    openvpn.ovpnStunnelHost = @"tls.example.com";
    XCTAssertEqualObjects([SRPProfileTCPPinger endpointHostForProfile:openvpn port:&port], @"tls.example.com");
    XCTAssertEqual(port, 443);

    NodeModel *waterwall = [self pingProfileOfType:@"waterwall" server:@"203.0.113.8" port:@"2083"];
    NSMutableDictionary *configuration = [@{@"version": @3, @"mode": @"chain", @"input": @"connections", @"application": @"vmess",
                                            @"mux": @NO, @"outer": @"none", @"http": @"off", @"http-version": @1,
                                            @"obfuscator": @NO, @"carrier": @"tcp", @"quic-carrier": @"datagram",
                                            @"node-options": @{}, @"bgp4": @NO} mutableCopy];
    // The chain the former form built for each carrier: one that ends in UDP has no TCP server to time
    void (^convert)(void) = ^{
        waterwall.password = @"00112233-4455-6677-8899-aabbccddeeff";
        waterwall.waterwallConfigJSON = [SRPWaterWallChainConfig JSONWithConfiguration:configuration];
        XCTAssertTrue([CheckConnectData convertLegacyWaterWallProfile:waterwall]);
    };
    convert();
    XCTAssertEqualObjects([SRPProfileTCPPinger endpointHostForProfile:waterwall port:&port], @"203.0.113.8");
    XCTAssertEqual(port, 2083);
    configuration[@"carrier"] = @"kcp";
    convert();
    XCTAssertNil([SRPProfileTCPPinger endpointHostForProfile:waterwall port:&port]);
    configuration[@"carrier"] = @"tcp";
    configuration[@"outer"] = @"quic";
    convert();
    XCTAssertNil([SRPProfileTCPPinger endpointHostForProfile:waterwall port:&port]);
    // QUIC's stream carrier runs over a TCP connection to the same port.
    configuration[@"quic-carrier"] = @"stream";
    convert();
    XCTAssertEqualObjects([SRPProfileTCPPinger endpointHostForProfile:waterwall port:&port], @"203.0.113.8");
    XCTAssertEqual(port, 2083);
    waterwall.waterwallChainJSON = SRPWWExampleJSON;
    [waterwall syncWaterWallServer];
    XCTAssertEqualObjects([SRPProfileTCPPinger endpointHostForProfile:waterwall port:&port], @"vpn.example.com");
    XCTAssertEqual(port, 443);

    XCTAssertEqualObjects([SRPProfileTCPPinger textForMilliseconds:85 timedOut:NO], @"TCP: 85 ms");
    XCTAssertEqualObjects([SRPProfileTCPPinger textForMilliseconds:-1 timedOut:YES], @"TCP: Timeout");
    XCTAssertEqualObjects([SRPProfileTCPPinger textForMilliseconds:-1 timedOut:NO], @"TCP: Failed");
}

- (void)testWaterWallPacketEncryptionSitsBetweenThePacketDeviceAndTheStream {
    NSMutableDictionary *configuration = [[self waterWallConfigurationWithInput:@"raw-ipv4" application:@"" mux:NO outer:@"none" nodeOptions:@{}] mutableCopy];
    configuration[@"packet-encryption"] = @YES;
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    XCTAssertTrue([SRPWaterWallChainConfig configurationNeedsOuterSecret:configuration]);
    XCTAssertEqualObjects([SRPWaterWallChainConfig summaryForConfiguration:configuration], @"Raw IPv4 + Packet encryption + none");
    XCTAssertEqualObjects([SRPWaterWallChainConfig validationErrorForOuterSecret:@"" forConfiguration:configuration], @"Enter the packet encryption password.");

    NSDictionary *byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration options:@{}][@"nodes"]];
    XCTAssertEqualObjects(byName[@"ne"][@"next"], @"packet-encryption");
    NSDictionary *encryption = byName[@"packet-encryption"];
    XCTAssertEqualObjects(encryption[@"type"], @"EncryptionClient");
    XCTAssertEqualObjects(encryption[@"next"], @"pts");
    XCTAssertEqualObjects(encryption[@"settings"][@"packet-mode"], @YES);
    XCTAssertEqualObjects(encryption[@"settings"][@"algorithm"], @"xchacha20-poly1305");
    XCTAssertEqualObjects(encryption[@"settings"][@"password"], @"outer-secret");

    for (NSString *outer in @[@"reality", @"aead"]) {
        configuration[@"outer"] = outer;
        XCTAssertEqualObjects([SRPWaterWallChainConfig validationErrorForConfiguration:configuration], @"Packet encryption cannot be combined with Reality or AEAD.");
    }
    NSMutableDictionary *connections = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"none"] mutableCopy];
    connections[@"packet-encryption"] = @YES;
    XCTAssertEqualObjects([SRPWaterWallChainConfig validationErrorForConfiguration:connections], @"Packet encryption requires Raw IPv4.");
}

- (void)testWaterWallMovesTheOldKCPMTUSettingToItsNewName {
    NSMutableDictionary *configuration = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"none"] mutableCopy];
    configuration[@"carrier"] = @"kcp";
    configuration[@"node-options"] = @{@"kcp": @{@"mtu": @1350}};
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    NSDictionary *kcp = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration options:@{}][@"nodes"]][@"kcp"];
    XCTAssertEqualObjects(kcp[@"settings"][@"send-mtu"], @1350);
    XCTAssertNil(kcp[@"settings"][@"mtu"]);
}

- (void)testWaterWallBGP4UsesTheRegisteredOuterChain {
    NSDictionary *configuration = [self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"bgp4"];
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    XCTAssertFalse([SRPWaterWallChainConfig configurationUsesTLS:configuration]);
    XCTAssertFalse([SRPWaterWallChainConfig configurationNeedsOuterSecret:configuration]);
    XCTAssertEqualObjects([SRPWaterWallChainConfig summaryForConfiguration:configuration], @"VLESS + BGP4");

    NSDictionary *root = [self waterWallRootForConfiguration:configuration options:@{@"ww_smart_routing": @YES}];
    NSDictionary *byName = [self waterWallNodesByName:root[@"nodes"]];
    XCTAssertEqualObjects(byName[@"ptc"][@"next"], @"router");
    XCTAssertEqualObjects(byName[@"ptc"][@"settings"][@"fake-dns"][@"enabled"], @YES);
    XCTAssertEqualObjects(byName[@"ptc"][@"settings"][@"fake-dns"][@"address"], @"198.18.0.2");
    XCTAssertNil(byName[@"router"][@"settings"][@"dns-behaviour"]);  // without it WaterWall 1.5.4 and later do not resolve
    XCTAssertEqualObjects(byName[@"router"][@"next"], @"vless");
    XCTAssertEqualObjects(byName[@"vless"][@"next"], @"bgp4");
    XCTAssertEqualObjects(byName[@"bgp4"][@"type"], @"Bgp4Client");
    XCTAssertEqualObjects(byName[@"bgp4"][@"next"], @"connector");
    XCTAssertEqualObjects(byName[@"connector"][@"type"], @"TcpConnector");
    XCTAssertNil(byName[@"bgp4"][@"settings"][@"sni"]);
    XCTAssertNil(byName[@"bgp4"][@"settings"][@"verify"]);
    XCTAssertNil(byName[@"bgp4"][@"settings"][@"password"]);
    XCTAssertEqual([byName[@"router"][@"settings"][@"rules"] count], 1u);

    root = [self waterWallRootForConfiguration:configuration options:nil];
    byName = [self waterWallNodesByName:root[@"nodes"]];
    XCTAssertEqualObjects(byName[@"ptc"][@"next"], @"router");
    XCTAssertEqualObjects(byName[@"router"][@"next"], @"vless");
    XCTAssertNil(byName[@"router"][@"settings"][@"rules"]);
    XCTAssertNil(byName[@"direct-local"]);

    root = [self waterWallRootForConfiguration:configuration options:@{@"ww_fake_dns": @NO}];
    byName = [self waterWallNodesByName:root[@"nodes"]];
    XCTAssertNil(byName[@"ptc"][@"settings"][@"fake-dns"]);

    NSMutableDictionary *kcp = [configuration mutableCopy];
    kcp[@"carrier"] = @"kcp";
    root = [self waterWallRootForConfiguration:kcp options:nil];
    byName = [self waterWallNodesByName:root[@"nodes"]];
    XCTAssertEqualObjects(byName[@"bgp4"][@"next"], @"kcp");
    XCTAssertEqualObjects(byName[@"kcp"][@"type"], @"KcpClient");
    XCTAssertEqualObjects(byName[@"connector"][@"type"], @"UdpConnector");
    XCTAssertEqualObjects([SRPWaterWallChainConfig summaryForConfiguration:kcp], @"VLESS + BGP4 + KCP");
}

- (void)testWaterWallBGP4IndependentComposition {
    NSMutableDictionary *configuration = [[self waterWallConfigurationWithApplication:@"vless" mux:NO outer:@"tls"] mutableCopy];
    configuration[@"bgp4"] = @YES;
    configuration[@"carrier"] = @"kcp";
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    XCTAssertEqualObjects([SRPWaterWallChainConfig summaryForConfiguration:configuration], @"VLESS + BGP4 + TLS + KCP");
    NSString *json = [SRPWaterWallChainConfig JSONWithConfiguration:configuration];
    XCTAssertEqualObjects([SRPWaterWallChainConfig configurationWithJSON:json][@"bgp4"], @YES);
    NSDictionary *byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration options:nil][@"nodes"]];
    XCTAssertEqualObjects(byName[@"vless"][@"next"], @"bgp4");
    XCTAssertEqualObjects(byName[@"bgp4"][@"type"], @"Bgp4Client");
    XCTAssertEqualObjects(byName[@"bgp4"][@"next"], @"tls");
    XCTAssertEqualObjects(byName[@"tls"][@"next"], @"kcp");
    XCTAssertEqualObjects(byName[@"connector"][@"type"], @"UdpConnector");
    XCTAssertEqual([byName.allValues filteredArrayUsingPredicate:[NSPredicate predicateWithBlock:^BOOL(NSDictionary *node, NSDictionary *bindings) {
        (void)bindings;
        return [node[@"type"] isEqualToString:@"Bgp4Client"];
    }]].count, 1u);

    configuration[@"outer"] = @"bgp4";
    byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration options:nil][@"nodes"]];
    XCTAssertEqual([byName.allValues filteredArrayUsingPredicate:[NSPredicate predicateWithBlock:^BOOL(NSDictionary *node, NSDictionary *bindings) {
        (void)bindings;
        return [node[@"type"] isEqualToString:@"Bgp4Client"];
    }]].count, 1u);

    configuration[@"outer"] = @"quic";
    configuration[@"carrier"] = @"tcp";
    configuration[@"quic-carrier"] = @"datagram";
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    configuration[@"quic-carrier"] = @"stream";
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    byName = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration options:nil][@"nodes"]];
    XCTAssertEqualObjects(byName[@"bgp4"][@"next"], @"quic");
    configuration[@"mode"] = @"direct";
    XCTAssertEqualObjects(configuration[@"mode"], @"direct");
    XCTAssertEqualObjects(configuration[@"bgp4"], @YES);
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    configuration[@"mode"] = @"wireguard";
    XCTAssertEqualObjects(configuration[@"mode"], @"wireguard");
    XCTAssertEqualObjects(configuration[@"bgp4"], @YES);
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    configuration[@"bgp4"] = @1;
    XCTAssertEqualObjects(configuration[@"bgp4"], @1);
    XCTAssertNotNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
}

- (void)testWaterWallTCPAggregateBudgetDefaults {
    NSMutableDictionary *configuration = [[self waterWallConfigurationWithApplication:@"vmess" mux:NO outer:@"none"] mutableCopy];
    NSDictionary *packet = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration options:nil][@"nodes"]][@"ptc"][@"settings"];
    XCTAssertEqualObjects(packet[@"max-pending-bytes"], @65536);
    XCTAssertEqualObjects(packet[@"max-total-pending-bytes"], @16777216);
    configuration[@"node-options"] = @{@"packet": @{@"max-pending-bytes": @8192, @"max-total-pending-bytes": @65536}};
    XCTAssertNil([SRPWaterWallChainConfig validationErrorForConfiguration:configuration]);
    packet = [self waterWallNodesByName:[self waterWallRootForConfiguration:configuration options:nil][@"nodes"]][@"ptc"][@"settings"];
    XCTAssertEqualObjects(packet[@"max-pending-bytes"], @8192);
    XCTAssertEqualObjects(packet[@"max-total-pending-bytes"], @65536);
}

#if TARGET_OS_IPHONE
- (BOOL)waitForLiveVPNManagerReady:(PDVPNManager *)manager {
    if ([manager valueForKey:@"providerManager"] == nil) [manager setupVPNManager];
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:30];
    while ([manager valueForKey:@"providerManager"] == nil && NSDate.date.timeIntervalSince1970 < deadline.timeIntervalSince1970) {
        [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.1]];
    }
    return [manager valueForKey:@"providerManager"] != nil;
}

- (BOOL)waitForLiveVPNConnection:(PDVPNManager *)manager server:(NSDictionary *)server error:(NSString **)error {
    if (![self waitForLiveVPNManagerReady:manager]) {
        if (error) *error = @"The Network Extension manager did not become ready";
        return NO;
    }
    __block BOOL issuedStart = NO;
    NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:@"group.tr.com.srp.vpn"];
    NSDate *startedAt = NSDate.date;
    XCTNSNotificationExpectation *stateChange =
        [[XCTNSNotificationExpectation alloc] initWithName:@"kApplicationVPNStatusDidChangeNotification" object:nil];
    stateChange.handler = ^BOOL(NSNotification *notification) {
        (void)notification;
        if (!issuedStart) return NO;
        if (manager.status == YDVPNStatusConnected) return YES;
        if (manager.status != YDVPNStatusDisconnected) return NO;
        NSDate *date = [shared objectForKey:@"SRPLastError"][@"date"];
        return [date isKindOfClass:NSDate.class] && [date compare:startedAt] != NSOrderedAscending;
    };
    issuedStart = YES;
    if (![manager connectUsing:server auth:^(YDUnsafeAuthResponse response) {
        // The app asks before trusting an unverified certificate; a test can answer as the user would.
        BOOL accept = [NSProcessInfo.processInfo.environment[@"SRP_ACCEPT_UNTRUSTED"] boolValue];
        NSLog(@"Live connection: untrusted certificate prompt %@", accept ? @"accepted" : @"declined");
        if (response) response(accept, NO);
    }]) {
        if (error) *error = @"The app rejected the generated profile.";
        return NO;
    }
    NSTimeInterval connectionTimeout = [NSProcessInfo.processInfo.environment[@"SRP_CONNECTION_TIMEOUT"] doubleValue] ?: 90;
    // XCTWaiter leaves a timeout to the caller, which may expect the connection not to come up
    [XCTWaiter waitForExpectations:@[stateChange] timeout:MAX(1, connectionTimeout)];
    if (manager.status == YDVPNStatusConnected) return YES;
    if (error) {
        NSDictionary *lastError = [shared objectForKey:@"SRPLastError"];
        NSDate *date = lastError[@"date"];
        NSString *message = [date isKindOfClass:NSDate.class] && [date compare:startedAt] != NSOrderedAscending
            ? lastError[@"message"] : nil;
        *error = message ?: @"Connection status timed out";
    }
    [manager disconnect];
    return NO;
}

- (BOOL)waitForLiveVPNDisconnectedStatus:(PDVPNManager *)manager timeout:(NSTimeInterval)timeout {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeout];
    while (NSDate.date.timeIntervalSince1970 < deadline.timeIntervalSince1970) {
        if (manager.status == YDVPNStatusDisconnected) return YES;
        [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.1]];
    }
    return manager.status == YDVPNStatusDisconnected;
}

- (void)waitForLiveVPNDisconnect:(PDVPNManager *)manager {
    if (![self waitForLiveVPNManagerReady:manager]) return;
    if (manager.status == YDVPNStatusDisconnected) return;
    // A test that never started the tunnel leaves the manager at IDLE, with no status change to come
    NETunnelProviderManager *provider = [manager valueForKey:@"providerManager"];
    NEVPNStatus actual = provider.connection.status;
    if (actual == NEVPNStatusDisconnected || actual == NEVPNStatusInvalid) return;
    [manager disconnect];
    if (manager.status == YDVPNStatusDisconnected) return;
    XCTNSNotificationExpectation *stateChange =
        [[XCTNSNotificationExpectation alloc] initWithName:@"kApplicationVPNStatusDidChangeNotification" object:nil];
    stateChange.handler = ^BOOL(NSNotification *notification) {
        (void)notification;
        return manager.status == YDVPNStatusDisconnected;
    };
    [self waitForExpectations:@[stateChange] timeout:30];
}

- (BOOL)performLiveStressDownloads:(PDVPNManager *)manager environment:(NSDictionary *)environment {
    long long stressBytes = [environment[@"SRP_WW_STRESS_BYTES"] longLongValue];
    if (stressBytes <= 0) return YES;
    NSString *urlString = environment[@"SRP_WW_STRESS_URL"];
    NSUInteger connections = [environment[@"SRP_WW_STRESS_CONNECTIONS"] integerValue] ?: 4;
    if (urlString.length == 0 || connections < 1 || connections > 32 || stressBytes > 512 * 1024 * 1024) return NO;
    NSURL *baseURL = [NSURL URLWithString:urlString];
    XCTestExpectation *load = [self expectationWithDescription:@"Parallel live downloads"];
    load.expectedFulfillmentCount = connections;
    __block unsigned long long downloaded = 0;
    __block NSMutableArray<NSString *> *errors = [NSMutableArray new];
    NSLock *resultsLock = [NSLock new];
    NSURLSessionConfiguration *configuration = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    configuration.HTTPMaximumConnectionsPerHost = connections;
    configuration.timeoutIntervalForResource = 120;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:configuration delegate:self delegateQueue:nil];
    id lostObserver = [NSNotificationCenter.defaultCenter addObserverForName:@"kApplicationVPNStatusDidChangeNotification"
                                                                      object:nil
                                                                       queue:nil
                                                                  usingBlock:^(NSNotification *notification) {
        (void)notification;
        if (manager.status == YDVPNStatusDisconnected) [session invalidateAndCancel];
    }];
    for (NSUInteger index = 0; index < connections; index++) {
        NSURLComponents *components = [NSURLComponents componentsWithURL:baseURL resolvingAgainstBaseURL:NO];
        components.queryItems = [components.queryItems ?: @[] arrayByAddingObject:
            [NSURLQueryItem queryItemWithName:@"srp-live" value:@(index).stringValue]];
        [[session downloadTaskWithURL:components.URL completionHandler:^(NSURL *location, NSURLResponse *response, NSError *error) {
            unsigned long long size = [(NSNumber *)[NSFileManager.defaultManager attributesOfItemAtPath:location.path error:nil][NSFileSize] unsignedLongLongValue];
            NSInteger statusCode = [response isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)response).statusCode : 0;
            NSLog(@"Live download %lu: %llu bytes, HTTP %ld, error: %@",
                  (unsigned long)index, size, (long)statusCode, error.localizedDescription ?: @"none");
            [resultsLock lock];
            downloaded += size;
            if (error != nil) [errors addObject:error.localizedDescription];
            else if (statusCode != 200) [errors addObject:[NSString stringWithFormat:@"HTTP %ld", (long)statusCode]];
            else if (size < (unsigned long long)stressBytes) [errors addObject:@"Short download"];
            [resultsLock unlock];
            [load fulfill];
        }] resume];
    }
    [self waitForExpectations:@[load] timeout:180];
    [NSNotificationCenter.defaultCenter removeObserver:lostObserver];
    [session invalidateAndCancel];
    if (manager.status != YDVPNStatusConnected || errors.count > 0) {
        NSLog(@"Live stress failed: %@; downloaded=%llu, status=%ld", errors, downloaded, (long)manager.status);
        return NO;
    }
    return downloaded >= (unsigned long long)(stressBytes * (long long)connections);
}

- (void)startSustainedDownloadForIndex:(NSUInteger)index
                             sequence:(NSUInteger)sequence
                              session:(NSURLSession *)session
                              baseURL:(NSURL *)baseURL
                             deadline:(NSDate *)deadline
                          stressBytes:(unsigned long long)stressBytes
                          expectation:(XCTestExpectation *)load
                               errors:(NSMutableArray<NSString *> *)errors
                          resultsLock:(NSLock *)resultsLock
                           statistics:(NSMutableArray<NSMutableDictionary *> *)statistics {
    if ([NSDate.date compare:deadline] != NSOrderedAscending) {
        [resultsLock lock];
        statistics[index][@"finished"] = @YES;
        [resultsLock unlock];
        [load fulfill];
        return;
    }
    NSURLComponents *components = [NSURLComponents componentsWithURL:baseURL resolvingAgainstBaseURL:NO];
    NSString *requestID = [NSString stringWithFormat:@"%lu-%lu", (unsigned long)index, (unsigned long)sequence];
    components.queryItems = [components.queryItems ?: @[] arrayByAddingObject:
        [NSURLQueryItem queryItemWithName:@"srp-live" value:requestID]];
    [[session downloadTaskWithURL:components.URL completionHandler:^(NSURL *location, NSURLResponse *response, NSError *error) {
        unsigned long long size = [(NSNumber *)[NSFileManager.defaultManager attributesOfItemAtPath:location.path error:nil][NSFileSize] unsignedLongLongValue];
        NSInteger statusCode = [response isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)response).statusCode : 0;
        NSString *failure = error.localizedDescription;
        if (!failure && statusCode != 200) failure = [NSString stringWithFormat:@"HTTP %ld", (long)statusCode];
        if (!failure && size != stressBytes) failure = @"Short download";
        [resultsLock lock];
        NSMutableDictionary *statistic = statistics[index];
        statistic[@"requests"] = @([statistic[@"requests"] unsignedIntegerValue] + 1);
        if (failure) {
            [errors addObject:failure];
            statistic[@"errors"] = @([statistic[@"errors"] unsignedIntegerValue] + 1);
            if (error.code == NSURLErrorTimedOut) {
                statistic[@"timeouts"] = @([statistic[@"timeouts"] unsignedIntegerValue] + 1);
            }
            statistic[@"finished"] = @YES;
        } else {
            statistic[@"bytes"] = @([statistic[@"bytes"] unsignedLongLongValue] + size);
        }
        [resultsLock unlock];
        if (failure) {
            [load fulfill];
            return;
        }
        [self startSustainedDownloadForIndex:index
                                    sequence:sequence + 1
                                     session:session
                                     baseURL:baseURL
                                    deadline:deadline
                                 stressBytes:stressBytes
                                 expectation:load
                                      errors:errors
                                 resultsLock:resultsLock
                                  statistics:statistics];
    }] resume];
}

- (void)startSustainedUploadForIndex:(NSUInteger)index
                           sequence:(NSUInteger)sequence
                            session:(NSURLSession *)session
                            baseURL:(NSURL *)baseURL
                           deadline:(NSDate *)deadline
                            payload:(NSData *)payload
                    expectedDigest:(NSString *)expectedDigest
                        expectation:(XCTestExpectation *)load
                             errors:(NSMutableArray<NSString *> *)errors
                        resultsLock:(NSLock *)resultsLock
                         statistics:(NSMutableArray<NSMutableDictionary *> *)statistics {
    if ([NSDate.date compare:deadline] != NSOrderedAscending) {
        [resultsLock lock];
        statistics[index][@"finished"] = @YES;
        [resultsLock unlock];
        [load fulfill];
        return;
    }
    NSURLComponents *components = [NSURLComponents componentsWithURL:baseURL resolvingAgainstBaseURL:NO];
    NSString *requestID = [NSString stringWithFormat:@"upload-%lu-%lu", (unsigned long)index, (unsigned long)sequence];
    components.queryItems = [components.queryItems ?: @[] arrayByAddingObject:
        [NSURLQueryItem queryItemWithName:@"srp-live" value:requestID]];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:components.URL];
    request.HTTPMethod = @"POST";
    [[session uploadTaskWithRequest:request fromData:payload completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        (void)data;
        NSHTTPURLResponse *httpResponse = [response isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse *)response : nil;
        NSString *actualDigest = [httpResponse.allHeaderFields[@"X-Upload-SHA256"] description];
        unsigned long long actualBytes = [httpResponse.allHeaderFields[@"X-Upload-Bytes"] longLongValue];
        NSString *failure = error.localizedDescription;
        if (!failure && httpResponse.statusCode != 200) failure = [NSString stringWithFormat:@"HTTP %ld", (long)httpResponse.statusCode];
        if (!failure && actualBytes != payload.length) failure = @"Short upload";
        if (!failure && [actualDigest caseInsensitiveCompare:expectedDigest] != NSOrderedSame) failure = @"Upload digest mismatch";
        [resultsLock lock];
        NSMutableDictionary *statistic = statistics[index];
        statistic[@"requests"] = @([statistic[@"requests"] unsignedIntegerValue] + 1);
        if (failure) {
            [errors addObject:failure];
            statistic[@"errors"] = @([statistic[@"errors"] unsignedIntegerValue] + 1);
            if (error.code == NSURLErrorTimedOut) {
                statistic[@"timeouts"] = @([statistic[@"timeouts"] unsignedIntegerValue] + 1);
            }
            statistic[@"finished"] = @YES;
        } else {
            statistic[@"bytes"] = @([statistic[@"bytes"] unsignedLongLongValue] + actualBytes);
        }
        [resultsLock unlock];
        if (failure) {
            [load fulfill];
            return;
        }
        [self startSustainedUploadForIndex:index
                                  sequence:sequence + 1
                                   session:session
                                   baseURL:baseURL
                                  deadline:deadline
                                   payload:payload
                           expectedDigest:expectedDigest
                               expectation:load
                                    errors:errors
                               resultsLock:resultsLock
                                statistics:statistics];
    }] resume];
}

- (BOOL)performSustainedLiveFullDuplex:(PDVPNManager *)manager environment:(NSDictionary *)environment {
    unsigned long long stressBytes = [environment[@"SRP_WW_STRESS_BYTES"] longLongValue];
    NSUInteger connections = [environment[@"SRP_WW_STRESS_CONNECTIONS"] integerValue] ?: 4;
    NSTimeInterval duration = [environment[@"SRP_STRESS_DURATION"] doubleValue];
    NSURL *baseURL = [NSURL URLWithString:environment[@"SRP_WW_STRESS_URL"] ?: @""];
    if (baseURL == nil || connections < 1 || connections > 16 || stressBytes == 0 ||
        stressBytes > 64 * 1024 * 1024 || duration < 1 || duration > 3600) return NO;
    NSData *payload = [NSMutableData dataWithLength:(NSUInteger)stressBytes];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(payload.bytes, (CC_LONG)payload.length, digest);
    NSMutableString *expectedDigest = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (NSUInteger index = 0; index < CC_SHA256_DIGEST_LENGTH; index++) {
        [expectedDigest appendFormat:@"%02x", digest[index]];
    }
    // Upload-only leaves the server silent apart from each upload's reply, so the
    // health monitor keeps probing while the uploads run.
    BOOL uploadOnly = [environment[@"SRP_WW_UPLOAD_ONLY"] boolValue];
    NSUInteger transfers = connections * (uploadOnly ? 1 : 2);
    NSDate *startedAt = NSDate.date;
    NSDate *deadline = [startedAt dateByAddingTimeInterval:duration];
    XCTestExpectation *load = [self expectationWithDescription:@"Sustained parallel live downloads and verified uploads"];
    load.expectedFulfillmentCount = transfers;
    NSMutableArray<NSString *> *errors = [NSMutableArray new];
    NSLock *resultsLock = [NSLock new];
    NSMutableArray<NSMutableDictionary *> *downloads = [NSMutableArray new];
    NSMutableArray<NSMutableDictionary *> *uploads = [NSMutableArray new];
    for (NSUInteger index = 0; index < connections; index++) {
        [downloads addObject:[@{@"bytes": @0, @"requests": @0, @"errors": @0, @"timeouts": @0, @"finished": @NO} mutableCopy]];
        [uploads addObject:[@{@"bytes": @0, @"requests": @0, @"errors": @0, @"timeouts": @0, @"finished": @NO} mutableCopy]];
    }
    NSURLSessionConfiguration *configuration = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    configuration.HTTPMaximumConnectionsPerHost = connections * 2;
    configuration.timeoutIntervalForRequest = 120;
    configuration.timeoutIntervalForResource = MAX(180, duration + 60);
    NSURLSession *session = [NSURLSession sessionWithConfiguration:configuration delegate:self delegateQueue:nil];
    id lostObserver = [NSNotificationCenter.defaultCenter addObserverForName:@"kApplicationVPNStatusDidChangeNotification"
                                                                      object:nil
                                                                       queue:nil
                                                                  usingBlock:^(NSNotification *notification) {
        (void)notification;
        if (manager.status == YDVPNStatusDisconnected) [session invalidateAndCancel];
    }];
    for (NSUInteger index = 0; index < connections; index++) {
        if (!uploadOnly) {
            [self startSustainedDownloadForIndex:index sequence:0 session:session baseURL:baseURL deadline:deadline
                                     stressBytes:stressBytes expectation:load errors:errors resultsLock:resultsLock statistics:downloads];
        }
        [self startSustainedUploadForIndex:index sequence:0 session:session baseURL:baseURL deadline:deadline
                                   payload:payload expectedDigest:expectedDigest expectation:load errors:errors
                               resultsLock:resultsLock statistics:uploads];
    }
    [self waitForExpectations:@[load] timeout:duration + 120];
    [NSNotificationCenter.defaultCenter removeObserver:lostObserver];
    [session finishTasksAndInvalidate];
    unsigned long long downloaded = 0;
    unsigned long long uploaded = 0;
    NSUInteger finished = 0;
    NSUInteger timeouts = 0;
    NSUInteger downloadRequests = 0;
    NSUInteger uploadRequests = 0;
    for (NSArray<NSMutableDictionary *> *statistics in @[downloads, uploads]) {
        for (NSMutableDictionary *statistic in statistics) {
            if (statistics == downloads) {
                downloaded += [statistic[@"bytes"] unsignedLongLongValue];
                downloadRequests += [statistic[@"requests"] unsignedIntegerValue];
            } else {
                uploaded += [statistic[@"bytes"] unsignedLongLongValue];
                uploadRequests += [statistic[@"requests"] unsignedIntegerValue];
            }
            finished += [statistic[@"finished"] boolValue] ? 1 : 0;
            timeouts += [statistic[@"timeouts"] unsignedIntegerValue];
        }
    }
    NSTimeInterval actualDuration = -startedAt.timeIntervalSinceNow;
    NSLog(@"Sustained full-duplex: %.2f seconds, downloaded=%llu, uploaded=%llu, download_requests=%lu, upload_requests=%lu, errors=%@, finished=%lu/%lu, timeouts=%lu, VPN status=%ld",
          actualDuration, downloaded, uploaded, (unsigned long)downloadRequests, (unsigned long)uploadRequests,
          errors, (unsigned long)finished, (unsigned long)transfers, (unsigned long)timeouts, (long)manager.status);
    BOOL passed = manager.status == YDVPNStatusConnected && errors.count == 0 && timeouts == 0 &&
                  actualDuration >= duration && finished == transfers && (uploadOnly || downloaded > 0) && uploaded > 0;
    if (!passed && [environment[@"SRP_FETCH_LOGS_ON_FAILURE"] boolValue]) {
        [self logWaterWallProviderFile:@"native-log" manager:manager];
        [self logWaterWallProviderFile:@"tunnel-log" manager:manager];
    }
    return passed;
}

- (BOOL)performSustainedLiveUDPProbes:(NSDictionary *)environment {
    NSURLComponents *components = [NSURLComponents componentsWithString:environment[@"SRP_WW_STRESS_URL"]];
    NSTimeInterval duration = [environment[@"SRP_STRESS_DURATION"] doubleValue];
    if (components.host.length == 0 || duration < 1 || duration > 3600) return NO;
    NSString *port = environment[@"SRP_WW_UDP_PORT"] ?: @"28481";
    nw_endpoint_t endpoint = nw_endpoint_create_host(components.host.UTF8String, port.UTF8String);
    nw_connection_t connection = nw_connection_create(endpoint,
        nw_parameters_create_secure_udp(NW_PARAMETERS_DISABLE_PROTOCOL, NW_PARAMETERS_DEFAULT_CONFIGURATION));
    dispatch_queue_t queue = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
    nw_connection_set_queue(connection, queue);
    XCTestExpectation *expectation = [self expectationWithDescription:@"Sustained real UDP/DNS responses"];
    NSDate *startedAt = NSDate.date;
    __block NSDate *firstResponseAt = nil;
    __block NSDate *deadline = nil;
    __block NSDate *lastSendAt = nil;
    NSLock *lock = [NSLock new];
    __block NSUInteger sent = 0;
    __block NSUInteger received = 0;
    __block NSUInteger errors = 0;
    __block NSUInteger timeouts = 0;
    __block NSUInteger retries = 0;
    __block BOOL completed = NO;
    __block BOOL succeeded = NO;
    __block NSUInteger inflightIdentifier = 0;
    __block NSUInteger inflightAttempts = 0;
    __block BOOL receiveOutstanding = NO;
    __block NSTimeInterval rttTotal = 0;
    __block NSTimeInterval jitterTotal = 0;
    __block NSTimeInterval previousRTT = -1;
    __block NSTimeInterval maximumRTT = 0;
    __block dispatch_block_t sendNext;
    void (^finish)(BOOL) = ^(BOOL success) {
        [lock lock];
        if (completed) {
            [lock unlock];
            return;
        }
        completed = YES;
        succeeded = success;
        NSTimeInterval elapsed = firstResponseAt != nil ? -firstResponseAt.timeIntervalSinceNow : -startedAt.timeIntervalSinceNow;
        BOOL passed = success && errors == 0 && sent == received && sent >= (NSUInteger)(duration * 10) && elapsed >= duration;
        NSTimeInterval averageRTT = received > 0 ? rttTotal / received * 1000 : 0;
        NSTimeInterval averageJitter = received > 1 ? jitterTotal / (received - 1) * 1000 : 0;
        NSLog(@"Sustained UDP: %.2f seconds, sent=%lu, received=%lu, errors=%lu, timeouts=%lu, passed=%d, rtt_ms=%.3f, jitter_ms=%.3f, max_rtt_ms=%.3f, retries=%lu",
              elapsed, (unsigned long)sent, (unsigned long)received, (unsigned long)errors, (unsigned long)timeouts, passed,
              averageRTT, averageJitter, maximumRTT * 1000, (unsigned long)retries);
        [lock unlock];
        nw_connection_cancel(connection);
        sendNext = nil;
        [expectation fulfill];
    };
    sendNext = ^{
        [lock lock];
        BOOL retrying = inflightIdentifier != 0 && inflightAttempts < 3;
        BOOL minimumComplete = !retrying && sent >= (NSUInteger)(duration * 10) && received >= sent;
        BOOL shouldStop = completed || (firstResponseAt != nil && NSDate.date.timeIntervalSince1970 >= deadline.timeIntervalSince1970 && minimumComplete);
        uint16_t identifier = retrying ? (uint16_t)inflightIdentifier : (uint16_t)(sent + 1);
        if (!shouldStop) {
            if (!retrying) {
                sent++;
                inflightIdentifier = identifier;
                inflightAttempts = 0;
            }
            inflightAttempts++;
            lastSendAt = NSDate.date;
        }
        [lock unlock];
        if (shouldStop) {
            finish(YES);
            return;
        }
        uint8_t query[29] = {
            identifier >> 8, identifier & 0xff, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            7, 'e','x','a','m','p','l','e', 3, 'c','o','m', 0, 0x00, 0x01, 0x00, 0x01
        };
        dispatch_data_t packet = dispatch_data_create(query, sizeof(query), NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
        nw_connection_send(connection, packet, NULL, true, ^(nw_error_t error) {
            if (error) {
                [lock lock];
                errors++;
                [lock unlock];
                finish(NO);
            }
        });
        [lock lock];
        BOOL startReceive = !receiveOutstanding;
        if (startReceive) receiveOutstanding = YES;
        [lock unlock];
        if (startReceive) nw_connection_receive_message(connection, ^(dispatch_data_t content, nw_content_context_t context, bool isComplete, nw_error_t error) {
            (void)context;
            (void)isComplete;
            [lock lock];
            receiveOutstanding = NO;
            [lock unlock];
            if (error) {
                [lock lock];
                errors++;
                [lock unlock];
                finish(NO);
                return;
            }
            if (content == NULL) {
                [lock lock];
                errors++;
                [lock unlock];
                finish(NO);
                return;
            }
            const uint8_t *bytes = NULL;
            size_t contentLength = 0;
            dispatch_data_t mapped = dispatch_data_create_map(content, (const void **)&bytes, &contentLength);
            BOOL valid = contentLength >= 12 && bytes[0] == (identifier >> 8) && bytes[1] == (identifier & 0xff) &&
                (bytes[2] & 0x80) && (bytes[3] & 0x0f) == 0;
            [lock lock];
            BOOL expectedResponse = valid && !completed && inflightIdentifier == identifier;
            if (expectedResponse) {
                inflightIdentifier = 0;
                if (firstResponseAt == nil) {
                    firstResponseAt = NSDate.date;
                    deadline = [firstResponseAt dateByAddingTimeInterval:duration];
                }
                received++;
                NSTimeInterval rtt = -lastSendAt.timeIntervalSinceNow;
                rttTotal += rtt;
                maximumRTT = MAX(maximumRTT, rtt);
                if (previousRTT >= 0) jitterTotal += ABS(rtt - previousRTT);
                previousRTT = rtt;
            }
            NSTimeInterval delay = lastSendAt != nil ? MAX(0, 0.1 + lastSendAt.timeIntervalSinceNow) : 0;
            int64_t delayNanoseconds = (int64_t)(delay * NSEC_PER_SEC);
            [lock unlock];
            if (expectedResponse) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delayNanoseconds), queue, sendNext);
            } else if (!valid) {
                [lock lock];
                errors++;
                [lock unlock];
                finish(NO);
            }
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC), queue, ^{
            [lock lock];
            BOOL timedOut = !completed && inflightIdentifier == identifier;
            BOOL retry = timedOut && inflightAttempts < 3;
            if (retry) retries++;
            if (timedOut && !retry) {
                timeouts++;
                errors++;
            }
            [lock unlock];
            if (retry) sendNext();
            else if (timedOut) finish(NO);
        });
    };
    nw_connection_set_state_changed_handler(connection, ^(nw_connection_state_t state, nw_error_t error) {
        if (state == nw_connection_state_ready) {
            sendNext();
        } else if (state == nw_connection_state_failed || state == nw_connection_state_cancelled) {
            if (error) {
                [lock lock];
                errors++;
                [lock unlock];
            }
            finish(NO);
        }
    });
    nw_connection_start(connection);
    // Every lost datagram costs a 5-second retry, and a direct path loses a few in a long run
    [self waitForExpectations:@[expectation] timeout:duration + 60];
    [lock lock];
    BOOL passed = completed && succeeded && errors == 0 && sent == received && sent >= (NSUInteger)(duration * 10);
    [lock unlock];
    return passed;
}

- (void)URLSession:(NSURLSession *)session
    didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
      completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition disposition, NSURLCredential *credential))completionHandler {
    (void)session;
    NSString *encoded = NSProcessInfo.processInfo.environment[@"SRP_WW_STRESS_TRUSTED_CERT"];
    if (![challenge.protectionSpace.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust] || encoded.length == 0) {
        completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
        return;
    }
    NSData *expected = [[NSData alloc] initWithBase64EncodedString:encoded options:NSDataBase64DecodingIgnoreUnknownCharacters];
    SecTrustRef trust = challenge.protectionSpace.serverTrust;
    NSArray *certificates = trust ? CFBridgingRelease(SecTrustCopyCertificateChain(trust)) : nil;
    NSData *actual = nil;
    if (certificates.count > 0) {
        SecCertificateRef certificate = (__bridge SecCertificateRef)certificates.firstObject;
        actual = (__bridge_transfer NSData *)SecCertificateCopyData(certificate);
    }
    BOOL matches = trust != NULL && expected != nil && [actual isEqualToData:expected];
    NSLog(@"Stress certificate pin: expectedLength=%lu actualLength=%lu accepted=%d",
          (unsigned long)expected.length, (unsigned long)actual.length, matches);
    if (matches) {
        completionHandler(NSURLSessionAuthChallengeUseCredential, [NSURLCredential credentialForTrust:trust]);
    } else {
        completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
    }
}

- (BOOL)performSustainedLiveStressDownloads:(PDVPNManager *)manager environment:(NSDictionary *)environment {
    long long stressBytes = [environment[@"SRP_WW_STRESS_BYTES"] longLongValue];
    NSUInteger connections = [environment[@"SRP_WW_STRESS_CONNECTIONS"] integerValue] ?: 4;
    NSTimeInterval duration = [environment[@"SRP_STRESS_DURATION"] doubleValue];
    NSString *urlString = environment[@"SRP_WW_STRESS_URL"];
    if (stressBytes <= 0 || stressBytes > 512 * 1024 * 1024 || connections < 1 || connections > 32 ||
        duration < 1 || duration > 3600 || urlString.length == 0) return NO;
    NSURL *baseURL = [NSURL URLWithString:urlString];
    NSDate *startedAt = NSDate.date;
    NSDate *deadline = [startedAt dateByAddingTimeInterval:duration];
    XCTestExpectation *load = [self expectationWithDescription:@"Sustained parallel live downloads"];
    load.expectedFulfillmentCount = connections;
    __block NSMutableArray<NSString *> *errors = [NSMutableArray new];
    NSLock *resultsLock = [NSLock new];
    NSMutableArray<NSMutableDictionary *> *statistics = [NSMutableArray new];
    for (NSUInteger index = 0; index < connections; index++) {
        [statistics addObject:[@{@"bytes": @0, @"requests": @0, @"errors": @0, @"timeouts": @0, @"finished": @NO} mutableCopy]];
    }
    NSURLSessionConfiguration *configuration = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    configuration.HTTPMaximumConnectionsPerHost = connections;
    configuration.timeoutIntervalForRequest = 45;
    configuration.timeoutIntervalForResource = MAX(120, duration + 60);
    NSURLSession *session = [NSURLSession sessionWithConfiguration:configuration delegate:self delegateQueue:nil];
    id lostObserver = [NSNotificationCenter.defaultCenter addObserverForName:@"kApplicationVPNStatusDidChangeNotification"
                                                                      object:nil
                                                                       queue:nil
                                                                  usingBlock:^(NSNotification *notification) {
        (void)notification;
        if (manager.status == YDVPNStatusDisconnected) [session invalidateAndCancel];
    }];
    BOOL requiresTCP = environment[@"SRP_WW_TCP_STRESS"] ? [environment[@"SRP_WW_TCP_STRESS"] boolValue] : YES;
    if (!requiresTCP && ![environment[@"SRP_WW_UDP_STRESS"] boolValue]) return NO;
    if (requiresTCP) {
        for (NSUInteger index = 0; index < connections; index++) {
            [self startSustainedDownloadForIndex:index
                                        sequence:0
                                         session:session
                                         baseURL:baseURL
                                        deadline:deadline
                                     stressBytes:(unsigned long long)stressBytes
                                     expectation:load
                                          errors:errors
                                     resultsLock:resultsLock
                                      statistics:statistics];
        }
    }
    XCTestExpectation *udpExpectation;
    __block BOOL udpPassed = YES;
    if ([environment[@"SRP_WW_UDP_STRESS"] boolValue]) {
        udpExpectation = [self expectationWithDescription:@"UDP transfer completes alongside TCP"];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            udpPassed = [self performSustainedLiveUDPProbes:environment];
            [udpExpectation fulfill];
        });
    }
    NSMutableArray<XCTestExpectation *> *expectations = [NSMutableArray new];
    if (requiresTCP) [expectations addObject:load];
    if (udpExpectation) [expectations addObject:udpExpectation];
    [self waitForExpectations:expectations timeout:duration + 120];
    [NSNotificationCenter.defaultCenter removeObserver:lostObserver];
    [session finishTasksAndInvalidate];
    NSTimeInterval actualDuration = -startedAt.timeIntervalSinceNow;
    unsigned long long downloaded = 0;
    NSUInteger requests = 0;
    NSUInteger finished = 0;
    NSUInteger timeouts = 0;
    for (NSUInteger index = 0; index < connections; index++) {
        NSDictionary *statistic = statistics[index];
        downloaded += [statistic[@"bytes"] unsignedLongLongValue];
        requests += [statistic[@"requests"] unsignedIntegerValue];
        finished += [statistic[@"finished"] boolValue] ? 1 : 0;
        timeouts += [statistic[@"timeouts"] unsignedIntegerValue];
        NSLog(@"Sustained connection %lu: %@ bytes, %@ requests, %@ errors, %@ timeouts",
              (unsigned long)(index + 1), statistic[@"bytes"], statistic[@"requests"], statistic[@"errors"], statistic[@"timeouts"]);
    }
    if (!requiresTCP) finished = connections;
    NSLog(@"Sustained stress: %.2f seconds, %llu bytes, %lu requests, errors: %@, VPN status: %ld, finished: %lu/%lu, timeouts: %lu",
          actualDuration, downloaded, (unsigned long)requests, errors, (long)manager.status,
          (unsigned long)finished, (unsigned long)connections, (unsigned long)timeouts);
    return manager.status == YDVPNStatusConnected && (!requiresTCP || errors.count == 0) &&
           actualDuration >= duration && finished == connections && udpPassed;
}

- (BOOL)runLiveConnectionRoundsForModel:(NodeModel *)model manager:(PDVPNManager *)manager environment:(NSDictionary *)environment {
    NSUInteger rounds = MAX(1, [environment[@"SRP_STRESS_ROUNDS"] integerValue] ?: 3);
    for (NSUInteger connectionRound = 0; connectionRound < rounds; connectionRound++) {
        NSLog(@"Live connection round %lu/%lu starting", (unsigned long)(connectionRound + 1), (unsigned long)rounds);
        NSString *error = nil;
        NSMutableDictionary *server = [[CheckConnectData checkConnectParmer:model] mutableCopy];
        if ([environment[@"SRP_WW_TEST_ID"] length] > 0) {
            server[@"ww_test_id"] = environment[@"SRP_WW_TEST_ID"];
        }
        if (![self waitForLiveVPNConnection:manager server:server error:&error]) {
            NSLog(@"Live connection failed: %@", error);
            if ([environment[@"SRP_FETCH_LOGS_ON_FAILURE"] boolValue]) {
                [self logWaterWallProviderFile:@"native-log" manager:manager];
                [self logWaterWallProviderFile:@"tunnel-log" manager:manager];
            }
            return NO;
        }
        if ([environment[@"SRP_LIVE_UDP_PROBE"] boolValue]) {
            NSLog(@"Live UDP DNS: %@", [self liveUDPDNSProbe]);
        }
        NSInteger idle = [environment[@"SRP_LIVE_IDLE_SECONDS"] integerValue];
        if (idle > 0) {
            // A session with no traffic: the server's keepalives must be answered, or it ends the session
            BOOL before = [self waterWallLiveHTTPS204:model];
            [NSThread sleepForTimeInterval:idle];
            BOOL after = manager.status == YDVPNStatusConnected && [self waterWallLiveHTTPS204:model];
            NSLog(@"Live idle: %ld seconds, HTTPS before=%d after=%d, VPN status %ld", (long)idle, before, after, (long)manager.status);
            if (!after) {
                if ([environment[@"SRP_FETCH_LOGS_ON_FAILURE"] boolValue]) [self logWaterWallProviderFile:@"tunnel-log" manager:manager];
                [self waitForLiveVPNDisconnect:manager];
                return NO;
            }
        }
        for (NSUInteger downloadRound = 0; downloadRound < rounds; downloadRound++) {
            BOOL stressPassed = [environment[@"SRP_STRESS_DURATION"] doubleValue] > 0
                ? [self performSustainedLiveStressDownloads:manager environment:environment]
                : [self performLiveStressDownloads:manager environment:environment];
            BOOL requiresTCP = environment[@"SRP_WW_TCP_STRESS"] ? [environment[@"SRP_WW_TCP_STRESS"] boolValue] : YES;
            BOOL connectivityPassed = requiresTCP
                ? [self waterWallLiveHTTPS204:model] && stressPassed && [self waterWallLiveHTTPS204:model]
                : stressPassed;
            if (!connectivityPassed) {
                if ([environment[@"SRP_FETCH_LOGS_ON_FAILURE"] boolValue]) {
                    [self logWaterWallProviderFile:@"native-log" manager:manager];
                    [self logWaterWallProviderFile:@"tunnel-log" manager:manager];
                }
                [self waitForLiveVPNDisconnect:manager];
                return NO;
            }
            if ([environment[@"SRP_FETCH_LOGS"] boolValue]) {
                [self logWaterWallProviderFile:@"native-log" manager:manager];
                [self logWaterWallProviderFile:@"tunnel-log" manager:manager];
            }
            NSLog(@"Live connection %lu, download round %lu passed; VPN remains connected",
                  (unsigned long)(connectionRound + 1), (unsigned long)(downloadRound + 1));
        }
        [self waitForLiveVPNDisconnect:manager];
        if (manager.status != YDVPNStatusDisconnected) {
            NSLog(@"Live disconnect failed after connection %lu", (unsigned long)(connectionRound + 1));
            return NO;
        }
    }
    NSLog(@"Live stress finished: %lu connections, %lu download rounds per connection",
          (unsigned long)rounds, (unsigned long)rounds);
    return YES;
}

// UDP through the tunnel: OpenDNS answers myip.opendns.com with the address the query came from, so the answer is
// the address the VPN sends UDP from. Three tries, two seconds each.
- (NSString *)liveUDPDNSProbe {
    NSDate *started = NSDate.date;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return @"no socket";
    struct timeval timeout = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    struct sockaddr_in server = {.sin_len = sizeof(server), .sin_family = AF_INET, .sin_port = htons(53)};
    inet_pton(AF_INET, "208.67.222.222", &server.sin_addr);
    uint8_t query[64];
    size_t length = 0;
    uint16_t identifier = (uint16_t)arc4random_uniform(65536);
    const uint8_t header[12] = {identifier >> 8, identifier & 0xff, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
    memcpy(query, header, sizeof(header));
    length = sizeof(header);
    for (NSString *label in @[@"myip", @"opendns", @"com"]) {
        query[length++] = (uint8_t)label.length;
        memcpy(query + length, label.UTF8String, label.length);
        length += label.length;
    }
    const uint8_t tail[5] = {0, 0, 1, 0, 1};   // end of name, type A, class IN
    memcpy(query + length, tail, sizeof(tail));
    length += sizeof(tail);
    NSString *result = nil;
    for (int attempt = 0; attempt < 3 && result == nil; attempt++) {
        sendto(fd, query, length, 0, (struct sockaddr *)&server, sizeof(server));
        uint8_t answer[512];
        ssize_t got = recv(fd, answer, sizeof(answer), 0);
        // the reply to this query, with an answer whose last record is an A record (4 bytes of address)
        if (got >= 16 && answer[0] == query[0] && answer[1] == query[1] && (answer[6] << 8 | answer[7]) > 0 &&
            answer[got - 6] == 0 && answer[got - 5] == 4) {
            result = [NSString stringWithFormat:@"%u.%u.%u.%u", answer[got - 4], answer[got - 3], answer[got - 2], answer[got - 1]];
        }
    }
    close(fd);
    return [NSString stringWithFormat:@"%@ after %.0f ms", result ?: @"no answer", -started.timeIntervalSinceNow * 1000];
}

- (BOOL)waterWallLiveHTTPS204:(NodeModel *)model {
    XCTestExpectation *expectation = [self expectationWithDescription:@"HTTPS 204 through WaterWall"];
    __block NSString *result;
    SRPProfileLatencyTester *tester = [SRPProfileLatencyTester new];
    [tester measureProfile:model update:^(NSString *nodeID, NSString *text, NSInteger milliseconds) {
        (void)nodeID;
        (void)milliseconds;
        result = text;
    } finished:^{
        [expectation fulfill];
    }];
    [self waitForExpectations:@[expectation] timeout:35];
    NSLog(@"Live HTTPS 204: %@", result ?: @"no result");
    return [result hasPrefix:@"Ping:"];
}

- (NodeModel *)liveWaterWallModelFromEnvironment {
    NSDictionary *environment = NSProcessInfo.processInfo.environment;
    NSString *address = environment[@"SRP_BGP4_SERVER"];
    NSString *port = environment[@"SRP_BGP4_PORT"];
    NSString *uuid = environment[@"SRP_BGP4_UUID"];
    NSString *carrier = environment[@"SRP_BGP4_CARRIER"] ?: @"tcp";
    NSString *application = environment[@"SRP_WW_APPLICATION"] ?: @"vless";
    NSString *outer = environment[@"SRP_WW_OUTER"] ?: @"bgp4";
    NSString *customConfig = environment[@"SRP_WW_CONFIG_JSON"];
    // A ww://js/ or ww://br/ link goes through the same reader as the import screen's Paste and QR rows
    NSString *chainJSON = environment[@"SRP_WW_CHAIN_JSON"] ?:
        (environment[@"SRP_WW_SHARE_LINK"] ? [SRPWaterWallNodeChain JSONFromShareText:environment[@"SRP_WW_SHARE_LINK"] error:nil] : nil);
    if (chainJSON.length > 0) {
        NSString *problem = nil;
        if ([SRPWaterWallNodeChain documentWithJSON:chainJSON error:&problem] == nil) {
            NSLog(@"Live chain diagnostics: %@", problem);
            return nil;
        }
        NodeModel *model = [NodeModel new];
        model.protocolType = @"waterwall";
        model.nodeId = environment[@"SRP_WW_TEST_ID"] ?: @"live-waterwall-test";
        model.desc = @"WaterWall live test";
        model.waterwallChainJSON = chainJSON;
        [model syncWaterWallServer];
        [self applyLiveWaterWallOptions:environment toModel:model];
        return model;
    }
    if (address.length == 0 || (!customConfig.length && uuid.length == 0) || port.integerValue < 1 || port.integerValue > 65535 ||
        (!customConfig.length && (![@[@"tcp", @"kcp"] containsObject:carrier] ||
         ![@[@"vless", @"vmess"] containsObject:application] || ![@[@"none", @"tls", @"bgp4"] containsObject:outer]))) {
        NSLog(@"Live model diagnostics: addressLength=%lu port=%@ credentialLength=%lu carrier=%@ application=%@ outer=%@ customConfig=%d",
              (unsigned long)address.length, port, (unsigned long)uuid.length, carrier, application, outer, customConfig.length > 0);
        return nil;
    }
    NodeModel *model = [NodeModel new];
    model.protocolType = @"waterwall";
    model.nodeId = environment[@"SRP_WW_TEST_ID"] ?: @"live-waterwall-test";
    model.desc = @"WaterWall live test";
    model.server = address;
    model.port = port;
    model.username = environment[@"SRP_WW_USERNAME"];
    BOOL unauthenticatedProxy = [@[@"socks5", @"http-proxy"] containsObject:application] && model.username.length == 0;
    model.password = unauthenticatedProxy ? nil : uuid;
    model.waterwallOuterSecret = environment[@"SRP_WW_OUTER_SECRET"];
    model.wgConfig = environment[@"SRP_WW_WG_CONFIG"];
    model.customSni = environment[@"SRP_WW_SNI"];
    model.TLS = [environment[@"SRP_WW_INSECURE"] boolValue];
    model.waterwallSmartRouting = YES;
    [self applyLiveWaterWallOptions:environment toModel:model];
    NSDictionary *nodeOptions = @{};
    NSString *nodeOptionsJSON = environment[@"SRP_WW_NODE_OPTIONS"];
    if (nodeOptionsJSON.length > 0) {
        NSError *parseError = nil;
        id parsed = [NSJSONSerialization JSONObjectWithData:[nodeOptionsJSON dataUsingEncoding:NSUTF8StringEncoding]
                                                    options:0
                                                      error:&parseError];
        if (![parsed isKindOfClass:NSDictionary.class]) return nil;
        nodeOptions = parsed;
    }
    model.waterwallConfigJSON = customConfig.length > 0 ? customConfig : [SRPWaterWallChainConfig JSONWithConfiguration:@{
        @"version": @3, @"mode": @"chain", @"input": @"connections", @"application": application,
        @"mux": @NO, @"outer": outer, @"http": @"off", @"http-version": @1,
        @"obfuscator": @NO, @"carrier": carrier, @"quic-carrier": @"datagram", @"node-options": nodeOptions,
        @"bgp4": @([environment[@"SRP_WW_BGP4"] boolValue])
    }];
    if ([SRPWaterWallChainConfig configurationWithJSON:model.waterwallConfigJSON] == nil) return nil;
    return model;
}

- (void)applyLiveWaterWallOptions:(NSDictionary *)environment toModel:(NodeModel *)model {
    model.logLevel = environment[@"SRP_WW_LOG_LEVEL"] ? [environment[@"SRP_WW_LOG_LEVEL"] integerValue] : 2;
    model.waterwallFakeDNS = environment[@"SRP_WW_FAKE_DNS"] ? [environment[@"SRP_WW_FAKE_DNS"] boolValue] : YES;
    model.waterwallProbeIP = environment[@"SRP_WW_PROBE_IP"];
    model.waterwallDNSProbeIP = environment[@"SRP_WW_DNS_PROBE_IP"];
    model.autoReconnect = environment[@"SRP_AUTO_RECONNECT"] ? [environment[@"SRP_AUTO_RECONNECT"] boolValue] : YES;
    model.retryTimes = [environment[@"SRP_RETRY_TIMES"] integerValue];
    model.switchToWifi = environment[@"SRP_SWITCH_WIFI"] ? [environment[@"SRP_SWITCH_WIFI"] boolValue] : YES;
    model.onSleep = environment[@"SRP_ON_SLEEP"] ? [environment[@"SRP_ON_SLEEP"] integerValue] : 2;
}

// The address Cloudflare's trace sees: directly, or through the local SOCKS5 or HTTP proxy the way an app uses one
- (NSString *)liveTraceAddressThroughProxy:(NSString *)proxy {
    NSURLSessionConfiguration *configuration = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    configuration.timeoutIntervalForRequest = 20;
    if ([proxy isEqualToString:SRPWaterWallInputSOCKS5]) {
        configuration.connectionProxyDictionary = @{@"SOCKSEnable": @1, (__bridge NSString *)kCFStreamPropertySOCKSProxyHost: @"127.0.0.1",
                                                    (__bridge NSString *)kCFStreamPropertySOCKSProxyPort: @1080};
    } else if ([proxy isEqualToString:SRPWaterWallInputHTTP]) {
        configuration.connectionProxyDictionary = @{@"HTTPEnable": @1, @"HTTPProxy": @"127.0.0.1", @"HTTPPort": @8080,
                                                    @"HTTPSEnable": @1, @"HTTPSProxy": @"127.0.0.1", @"HTTPSPort": @8080};
    } else {
        configuration.connectionProxyDictionary = @{};
    }
    NSURLSession *session = [NSURLSession sessionWithConfiguration:configuration];
    XCTestExpectation *done = [self expectationWithDescription:proxy ?: @"direct"];
    __block NSString *address = nil, *problem = nil;
    [[session dataTaskWithURL:[NSURL URLWithString:@"https://www.cloudflare.com/cdn-cgi/trace"]
            completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        NSString *text = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : nil;
        for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
            if ([line hasPrefix:@"ip="]) address = [line substringFromIndex:3];
        }
        problem = error.localizedDescription ?: [NSString stringWithFormat:@"HTTP %ld", (long)((NSHTTPURLResponse *)response).statusCode];
        [done fulfill];
    }] resume];
    [self waitForExpectations:@[done] timeout:30];
    [session invalidateAndCancel];
    if (address == nil) NSLog(@"Live trace through %@ failed: %@", proxy ?: @"no proxy", problem);
    return address;
}

// With SRP_WW_PROXY_TEST=socks5 or http: the profile of the environment connects with that WaterWall input. Apps reach
// the server through the local proxy, and the VPN carries nothing else: the proxy's exit is the server's, a direct
// request still leaves from the phone. SRP_WW_EXPECT_FAILURE names a failure the connection must end with instead.
- (void)testWaterWallLiveLocalProxyWhenConfigured {
    NSDictionary *environment = NSProcessInfo.processInfo.environment;
    NSString *input = environment[@"SRP_WW_PROXY_TEST"];
    if (![@[SRPWaterWallInputSOCKS5, SRPWaterWallInputHTTP] containsObject:input ?: @""]) return;
    PDVPNManager *manager = PDVPNManager.sharedManager;
    if (manager.status != YDVPNStatusDisconnected) XCTSkip(@"An existing VPN connection must be disconnected before running this test.");
    NodeModel *model = [self liveWaterWallModelFromEnvironment];
    XCTAssertNotNil(model);
    if (model == nil) return;
    NSString *inputBefore = SRPWaterWallNodeChain.currentInput;
    SRPWaterWallNodeChain.currentInput = input;
    @try {
        NSString *error = nil;
        NSMutableDictionary *server = [[CheckConnectData checkConnectParmer:model] mutableCopy];
        if ([environment[@"SRP_WW_TEST_ID"] length] > 0) server[@"ww_test_id"] = environment[@"SRP_WW_TEST_ID"];
        BOOL connected = [self waitForLiveVPNConnection:manager server:server error:&error];
        NSString *expectedFailure = environment[@"SRP_WW_EXPECT_FAILURE"];
        if (expectedFailure.length > 0) {
            NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:@"group.tr.com.srp.vpn"];
            NSString *reason = [shared objectForKey:@"SRPLastError"][@"message"] ?: error;
            NSLog(@"Live local proxy %@: expected failure, got %@", input, reason);
            XCTAssertFalse(connected);
            XCTAssertTrue([reason containsString:expectedFailure], @"%@", reason);
            return;
        }
        XCTAssertTrue(connected, @"%@", error);
        if (!connected) return;
        NSUInteger rounds = MAX(1, [environment[@"SRP_STRESS_ROUNDS"] integerValue] ?: 3);
        for (NSUInteger round = 0; round < rounds; round++) {
            NSString *proxied = [self liveTraceAddressThroughProxy:input];
            NSString *direct = [self liveTraceAddressThroughProxy:nil];
            NSLog(@"Live local proxy %@ round %lu: exit %@, direct %@, VPN status %ld", input, (unsigned long)(round + 1),
                  proxied ?: @"none", direct ?: @"none", (long)manager.status);
            XCTAssertNotNil(proxied);
            XCTAssertNotNil(direct);
            XCTAssertNotEqualObjects(proxied, direct, @"The proxy's traffic leaves through the server");
            if ([environment[@"SRP_WW_EXPECT_EXIT"] length] > 0) XCTAssertEqualObjects(proxied, environment[@"SRP_WW_EXPECT_EXIT"]);
            XCTAssertEqual(manager.status, YDVPNStatusConnected);
        }
    } @finally {
        if ([environment[@"SRP_FETCH_LOGS"] boolValue] || [environment[@"SRP_FETCH_LOGS_ON_FAILURE"] boolValue]) {
            [self logWaterWallProviderFile:@"tunnel-log" manager:manager];
        }
        if (manager.status != YDVPNStatusDisconnected) [self waitForLiveVPNDisconnect:manager];
        SRPWaterWallNodeChain.currentInput = inputBefore;
    }
}

- (void)testWaterWallLiveConnectionAndThroughputWhenConfigured {
    if (![NSProcessInfo.processInfo.environment[@"SRP_BGP4_LIVE_TEST"] isEqualToString:@"1"]) return;
    PDVPNManager *manager = PDVPNManager.sharedManager;
    if (manager.status == YDVPNStatusConnected || manager.status == YDVPNStatusConnecting ||
        manager.status == YDVPNStatusDisconnecting) {
        XCTSkip(@"An existing VPN connection must be disconnected before running this test.");
    }
    NodeModel *model = [self liveWaterWallModelFromEnvironment];
    XCTAssertNotNil(model);
    if (model == nil) return;
    XCTAssertTrue([self runLiveConnectionRoundsForModel:model manager:manager environment:NSProcessInfo.processInfo.environment]);
}

- (void)testWaterWallLiveFullDuplexWhenConfigured {
    NSDictionary *environment = NSProcessInfo.processInfo.environment;
    if (![environment[@"SRP_FULL_DUPLEX_TEST"] isEqualToString:@"1"]) return;
    PDVPNManager *manager = PDVPNManager.sharedManager;
    if (manager.status == YDVPNStatusConnected || manager.status == YDVPNStatusConnecting ||
        manager.status == YDVPNStatusDisconnecting) {
        XCTSkip(@"An existing VPN connection must be disconnected before running this test.");
    }
    NodeModel *model = [self liveWaterWallModelFromEnvironment];
    XCTAssertNotNil(model);
    if (model == nil) return;
    model.autoReconnect = NO;
    [self runLiveFullDuplexForModel:model manager:manager environment:environment];
}

- (void)runLiveFullDuplexForModel:(NodeModel *)model manager:(PDVPNManager *)manager environment:(NSDictionary *)environment {
    @try {
        NSString *error = nil;
        NSMutableDictionary *server = [[CheckConnectData checkConnectParmer:model] mutableCopy];
        if ([environment[@"SRP_WW_TEST_ID"] length] > 0) server[@"ww_test_id"] = environment[@"SRP_WW_TEST_ID"];
        BOOL connected = [self waitForLiveVPNConnection:manager server:server error:&error];
        NSString *expectedFailure = environment[@"SRP_WW_EXPECT_FAILURE"];
        if (expectedFailure.length > 0) {
            NSLog(@"Live expected failure: %@", error);
            XCTAssertFalse(connected);
            XCTAssertTrue([error containsString:expectedFailure], @"%@", error);
            return;
        }
        XCTAssertTrue(connected, @"%@", error);
        if (!connected) return;
        NSTimeInterval profileDelay = [environment[@"SRP_PROFILE_DELAY"] doubleValue];
        if (profileDelay > 0) {
            NSLog(@"Waiting %.0f seconds for allocation recording", profileDelay);
            [NSThread sleepForTimeInterval:profileDelay];
        }
        XCTAssertTrue([self waterWallLiveHTTPS204:model]);
        XCTAssertTrue([self performSustainedLiveFullDuplex:manager environment:environment]);
        XCTAssertTrue([self waterWallLiveHTTPS204:model]);
    } @finally {
        if (manager.status != YDVPNStatusDisconnected) [self waitForLiveVPNDisconnect:manager];
        if ([environment[@"SRP_FETCH_LOGS_ON_FAILURE"] boolValue]) {
            [NSThread sleepForTimeInterval:1];
            NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:@"group.tr.com.srp.vpn"];
            NSLog(@"WaterWall last error: %@; stop reason: %@", [shared objectForKey:@"SRPLastError"], [shared objectForKey:@"SRPStopReason"]);
            [self logWaterWallProviderFile:@"native-log" manager:manager];
            [self logWaterWallProviderFile:@"tunnel-log" manager:manager];
        }
    }
}

- (void)testStopAnyLiveVPNWhenConfigured {
    if (![NSProcessInfo.processInfo.environment[@"SRP_STOP_LIVE_VPN"] isEqualToString:@"1"]) return;
    [self waitForLiveVPNDisconnect:PDVPNManager.sharedManager];
    XCTAssertEqual(PDVPNManager.sharedManager.status, YDVPNStatusDisconnected);
}

#if DEBUG
- (NSDictionary *)waterWallProviderCommand:(NSString *)command manager:(PDVPNManager *)manager {
    NETunnelProviderManager *provider = [manager valueForKey:@"providerManager"];
    NETunnelProviderSession *session = (NETunnelProviderSession *)provider.connection;
    XCTestExpectation *response = [self expectationWithDescription:command];
    __block NSDictionary *result;
    __block NSError *sendError;
    [session sendProviderMessage:[NSJSONSerialization dataWithJSONObject:@{@"type": @100, @"command": command}
                                                                  options:0
                                                                    error:nil]
                    returnError:&sendError
                responseHandler:^(NSData *responseData) {
        if (responseData != nil) {
            result = [NSJSONSerialization JSONObjectWithData:responseData options:0 error:nil];
        }
        [response fulfill];
    }];
    [self waitForExpectations:@[response] timeout:10];
    XCTAssertNil(sendError);
    if ([command isEqualToString:@"state"] && [NSProcessInfo.processInfo.environment[@"SRP_TRACE_STATE"] boolValue]) {
        NSLog(@"WaterWall test state: %@", result);
    }
    return result;
}

- (BOOL)waitForWaterWallState:(NSString *)key value:(BOOL)value manager:(PDVPNManager *)manager timeout:(NSTimeInterval)timeout {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeout];
    while (NSDate.date.timeIntervalSince1970 < deadline.timeIntervalSince1970) {
        NSDictionary *state = [self waterWallProviderCommand:@"state" manager:manager];
        if ([state[key] boolValue] == value) return YES;
        [NSThread sleepForTimeInterval:0.1];
    }
    return NO;
}
#endif

- (void)logWaterWallProviderFile:(NSString *)command manager:(PDVPNManager *)manager {
#if DEBUG
    BOOL readFile = manager.status == YDVPNStatusDisconnected;
#else
    BOOL readFile = YES;   // a Release build's extension answers no debug commands; the app reads the shared file itself
#endif
    if (readFile) {
        NSURL *container = [NSFileManager.defaultManager containerURLForSecurityApplicationGroupIdentifier:@"group.tr.com.srp.vpn"];
        NSString *name = [command isEqualToString:@"native-log"] ? @"ww-native-current.log" : @"srptunnel.log";
        NSString *path = [(container ? container.path : NSHomeDirectory()) stringByAppendingPathComponent:[@"Library/" stringByAppendingString:name]];
        NSData *data = [NSData dataWithContentsOfFile:path];
        for (NSUInteger offset = 0; offset < data.length; offset += 2048) {
            NSData *chunk = [data subdataWithRange:NSMakeRange(offset, MIN((NSUInteger)2048, data.length - offset))];
            NSLog(@"%@:\n%@", command, [[NSString alloc] initWithData:chunk encoding:NSUTF8StringEncoding]);
        }
        return;
    }
    NETunnelProviderManager *provider = [manager valueForKey:@"providerManager"];
    NETunnelProviderSession *session = (NETunnelProviderSession *)provider.connection;
    XCTestExpectation *response = [self expectationWithDescription:command];
    [session sendProviderMessage:[NSJSONSerialization dataWithJSONObject:@{@"type": @100, @"command": command}
                                                                  options:0
                                                                    error:nil]
                    returnError:nil
                responseHandler:^(NSData *responseData) {
        const NSUInteger chunkSize = 2048;
        for (NSUInteger offset = 0; offset < responseData.length; offset += chunkSize) {
            NSData *chunk = [responseData subdataWithRange:NSMakeRange(offset, MIN(chunkSize, responseData.length - offset))];
            NSLog(@"%@:\n%@", command, [[NSString alloc] initWithData:chunk encoding:NSUTF8StringEncoding]);
        }
        [response fulfill];
    }];
    [self waitForExpectations:@[response] timeout:15];
}

- (void)testConnectionLogClearsActiveWriterAndReadsUTF8Tail {
    NSURL *url = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString]];
    @try {
        XCTAssertTrue(SRPBeginConnectionLog(url));
        SSLogM(@"old session");
        XCTAssertTrue(SRPClearConnectionLog(url, NULL));
        SSLogM(@"written after clearing");
        NSString *log = SRPReadConnectionLog(url, NULL);
        XCTAssertTrue([log containsString:@"written after clearing"]);
        XCTAssertFalse([log containsString:@"old session"]);

        NSString *longLine = [@"مرحبًا" stringByPaddingToLength:4000 withString:@" فارسی " startingAtIndex:0];
        for (NSUInteger i = 0; i < 400; i++) {
            SSLogMessage(@"%@ %lu", longLine, (unsigned long)i);
        }
        NSDictionary *attributes = [NSFileManager.defaultManager attributesOfItemAtPath:url.path error:NULL];
        XCTAssertLessThanOrEqual(attributes.fileSize, 2ULL * 1024 * 1024);
        log = SRPReadConnectionLog(url, NULL);
        XCTAssertTrue([log containsString:@"فارسی"]);
        XCTAssertTrue([log hasSuffix:@"399\n"]);
        XCTAssertFalse([log containsString:@"\uFFFD"]);
    } @finally {
        SRPEndConnectionLog();
        [NSFileManager.defaultManager removeItemAtURL:url error:NULL];
    }
}

- (NSString *)displayedConnectionLog {
    // By name: a Release test bundle cannot link the app's classes directly
    UIViewController *viewer = [NSClassFromString(@"SRPLogViewController") new];
    for (UIView *view in viewer.view.subviews) {
        if ([view isKindOfClass:UITextView.class]) return ((UITextView *)view).text;
    }
    XCTFail(@"The connection log viewer did not display its text.");
    return @"";
}

- (void)testNativeFatalCannotExposeConfiguredCredentials {
    SRPWaterWallClient *client = [SRPWaterWallClient new];
    client.coreJSON = @"{}";
    client.nodesJSON = @"{\"nodes\":[{\"settings\":{\"headers\":{\"Custom\":\"private-test-marker\",\"Upgrade\":\"websocket\"},"
                        "\"uuid\":\"0000-private-uuid\",\"user\":\"ab\"}}]}";
    [client startRuntimeLocked];
    @try {
        // The value is hidden, the reason stays readable, and ordinary words stay as they are
        const char *fatal = "2026-11-20 09:25:40.146 FATAL invalid setting: private-test-marker for 0000-private-uuid over websocket by ab";
        SRPTestWWCallbacks.log(SRPTestWWCallbacks.context, 5, fatal, strlen(fatal));
        XCTAssertEqualObjects([client valueForKey:@"startupProblem"],
                              @"invalid setting: <19 characters> for <17 characters> over websocket by ab");
    } @finally {
        [client closeAndWait];
    }
}

// Run on a signed device with the Release configuration and a working SRP_WW_CHAIN_JSON fixture.
- (void)testOrdinaryWaterWallConnectionLogWhenConfigured {
    if (![NSProcessInfo.processInfo.environment[@"SRP_WW_CONNECTION_LOG_TEST"] boolValue]) {
        XCTSkip(@"Set SRP_WW_CONNECTION_LOG_TEST and a working WaterWall profile on the test device.");
    }
    PDVPNManager *manager = PDVPNManager.sharedManager;
    XCTAssertTrue([self waitForLiveVPNManagerReady:manager]);
    if (manager.status != YDVPNStatusDisconnected) XCTSkip(@"A VPN is already active.");
    NodeModel *model = [self liveWaterWallModelFromEnvironment];
    XCTAssertNotNil(model);
    if (!model) return;
    model.nodeId = NSUUID.UUID.UUIDString;
    model.logLevel = SSLogLevelExpert;
    model.waterwallAutoSwitch = NO;
    NSMutableDictionary *server = [[CheckConnectData checkConnectParmer:model] mutableCopy];
    XCTAssertNotNil(server[@"ww_chain_ref"]);
    XCTAssertNil(server[@"ww_test_id"]);
    @try {
        NSString *error = nil;
        BOOL connected = [self waitForLiveVPNConnection:manager server:server error:&error];
        XCTAssertTrue(connected, @"%@", error);
        if (!connected) return;
        NSString *log = [self displayedConnectionLog];
        XCTAssertTrue([log containsString:@"WaterWall: starting connection (log level Expert)"]);
        XCTAssertTrue([log containsString:@"[WaterWall native]"]);
        XCTAssertTrue([log containsString:@"WaterWall: tunnel network settings applied"]);
        [self waitForLiveVPNDisconnect:manager];

        server[@"ww_chain_ref"] = NSUUID.UUID.UUIDString; // ordinary saved profile whose Keychain item is missing
        server[@"log_level"] = @"normal";
        XCTAssertFalse([self waitForLiveVPNConnection:manager server:server error:&error]);
        log = [self displayedConnectionLog];
        XCTAssertTrue([log containsString:@"WaterWall: starting connection (log level Normal)"]);
        XCTAssertTrue([log containsString:@"WaterWall: startup failed: The WaterWall profile is missing from the Keychain"]);
        XCTAssertFalse([log containsString:@"tunnel network settings applied"]);
    } @finally {
        if (manager.status != YDVPNStatusDisconnected) [self waitForLiveVPNDisconnect:manager];
        [SRPKeychain deletePasswordForKey:model.waterwallChainRef];
    }
}

- (void)testWaterWallLiveLogsWhenConfigured {
    if (![NSProcessInfo.processInfo.environment[@"SRP_FETCH_LOGS"] isEqualToString:@"1"]) return;
    PDVPNManager *manager = PDVPNManager.sharedManager;
    [self logWaterWallProviderFile:@"tunnel-log" manager:manager];
    [self logWaterWallProviderFile:@"native-log" manager:manager];
    if (manager.status != YDVPNStatusDisconnected) [self waitForLiveVPNDisconnect:manager];
}

- (void)testWaterWallLiveSleepAndRuntimeRecoveryWhenConfigured {
#if DEBUG
    if (![NSProcessInfo.processInfo.environment[@"SRP_RECOVERY_TEST"] isEqualToString:@"1"]) return;
    PDVPNManager *manager = PDVPNManager.sharedManager;
    XCTAssertTrue([self waitForLiveVPNManagerReady:manager]);
    if (manager.status != YDVPNStatusDisconnected) {
        XCTSkip(@"An existing VPN connection must be disconnected before running this test.");
    }
    @try {
        NodeModel *model = [self liveWaterWallModelFromEnvironment];
        XCTAssertNotNil(model);
        if (model == nil) return;
        model.onSleep = 1;
        model.autoReconnect = YES;
        model.retryTimes = 2;
        NSDictionary *environment = NSProcessInfo.processInfo.environment;
        NSString *error = nil;
        XCTAssertTrue([self waitForLiveVPNConnection:manager server:[CheckConnectData checkConnectParmer:model] error:&error], @"%@", error);
        if (manager.status != YDVPNStatusConnected) return;
        [self waterWallProviderCommand:@"sleep" manager:manager];
        XCTAssertTrue([self waitForWaterWallState:@"sleepPaused" value:YES manager:manager timeout:5]);
        XCTAssertTrue([self waitForWaterWallState:@"up" value:NO manager:manager timeout:2]);
        [self waterWallProviderCommand:@"wake" manager:manager];
        XCTAssertTrue([self waitForWaterWallState:@"up" value:YES manager:manager timeout:25]);
        XCTAssertTrue([self performSustainedLiveStressDownloads:manager environment:environment]);
        if ([environment[@"SRP_RECOVERY_SLEEP_ONLY"] boolValue]) return;
        [self waterWallProviderCommand:@"fail-runtime" manager:manager];
        // The runtime exits a moment after the command; until then the old one still reports up
        XCTAssertTrue([self waitForWaterWallState:@"up" value:NO manager:manager timeout:5]);
        XCTAssertTrue([self waitForWaterWallState:@"up" value:YES manager:manager timeout:30]);
        XCTAssertTrue([self performSustainedLiveStressDownloads:manager environment:environment]);
        [self waitForLiveVPNDisconnect:manager];
        [NSThread sleepForTimeInterval:3];
        XCTAssertEqual(manager.status, YDVPNStatusDisconnected);
    } @finally {
        if (manager.status != YDVPNStatusDisconnected) [self waitForLiveVPNDisconnect:manager];
    }
#else
    XCTSkip(@"Runtime recovery instrumentation requires a Debug build.");
#endif
}

- (void)testWaterWallLiveSleepModesWhenConfigured {
#if DEBUG
    if (![NSProcessInfo.processInfo.environment[@"SRP_SLEEP_MODES_TEST"] isEqualToString:@"1"]) return;
    PDVPNManager *manager = PDVPNManager.sharedManager;
    XCTAssertTrue([self waitForLiveVPNManagerReady:manager]);
    if (manager.status != YDVPNStatusDisconnected) {
        XCTSkip(@"An existing VPN connection must be disconnected before running this test.");
    }
    @try {
        // {On Sleep, Auto Reconnect}, each in its own VPN session
        for (NSArray<NSNumber *> *item in @[@[@2, @YES], @[@1, @NO], @[@0, @YES], @[@0, @NO]]) {
            NodeModel *model = [self liveWaterWallModelFromEnvironment];
            XCTAssertNotNil(model);
            if (model == nil) return;
            model.onSleep = item[0].integerValue;
            model.autoReconnect = item[1].boolValue;
            BOOL closes = model.onSleep != 2;
            BOOL resumes = model.onSleep != 0 || model.autoReconnect;
            NSString *error = nil;
            XCTAssertTrue([self waitForLiveVPNConnection:manager server:[CheckConnectData checkConnectParmer:model] error:&error], @"%@", error);
            if (manager.status != YDVPNStatusConnected) return;
            XCTAssertTrue([self waitForWaterWallState:@"up" value:YES manager:manager timeout:30]);
            NSLog(@"Sleep mode %ld with auto reconnect %d", (long)model.onSleep, model.autoReconnect);
            [self waterWallProviderCommand:@"sleep" manager:manager];
            XCTAssertTrue([self waitForWaterWallState:@"sleepPaused" value:closes manager:manager timeout:5]);
            XCTAssertTrue([self waitForWaterWallState:@"up" value:!closes manager:manager timeout:5]);
            [self waterWallProviderCommand:@"wake" manager:manager];
            if (resumes) {
                XCTAssertTrue([self waitForWaterWallState:@"up" value:YES manager:manager timeout:30]);
                XCTAssertTrue([self waterWallLiveHTTPS204:model]);
                [self waitForLiveVPNDisconnect:manager];
            } else {
                // Off without Auto Reconnect ends the tunnel with a reason
                XCTAssertTrue([self waitForLiveVPNDisconnectedStatus:manager timeout:15]);
                NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:@"group.tr.com.srp.vpn"];
                NSString *message = [shared objectForKey:@"SRPLastError"][@"message"];
                XCTAssertTrue([message containsString:@"closed while the device slept"], @"%@", message);
            }
            XCTAssertEqual(manager.status, YDVPNStatusDisconnected);
            [NSThread sleepForTimeInterval:2];
        }
    } @finally {
        if (manager.status != YDVPNStatusDisconnected) [self waitForLiveVPNDisconnect:manager];
    }
#else
    XCTSkip(@"Sleep instrumentation requires a Debug build.");
#endif
}

- (void)testWaterWallLiveAutoSwitchWhenConfigured {
#if DEBUG
    NSDictionary *environment = NSProcessInfo.processInfo.environment;
    if (![environment[@"SRP_AUTO_SWITCH_TEST"] isEqualToString:@"1"]) return;
    PDVPNManager *manager = PDVPNManager.sharedManager;
    XCTAssertTrue([self waitForLiveVPNManagerReady:manager]);
    if (manager.status != YDVPNStatusDisconnected) {
        XCTSkip(@"An existing VPN connection must be disconnected before running this test.");
    }
    NodeModel *selected = [self liveWaterWallModelFromEnvironment];
    NodeModel *working = [self liveWaterWallModelFromEnvironment];
    XCTAssertNotNil(selected);
    if (selected == nil || working == nil) return;
    // Nothing answers on the selected profile's port, so only the other profile can connect.
    // A failure moves to the next profile only through Auto Reconnect, which the harness turns off.
    selected.port = environment[@"SRP_AUTO_SWITCH_CLOSED_PORT"] ?: @"9";
    selected.autoReconnect = YES;
    selected.retryTimes = 3;
    working.nodeId = [working.nodeId stringByAppendingString:@"-fallback"];
    working.desc = @"WaterWall live fallback";
    NSMutableDictionary *server = [[CheckConnectData connectParametersForProfile:selected
                                                                    amongProfiles:@[selected, working]] mutableCopy];
    XCTAssertEqual([server[@"ww_fallbacks"] count], 1U);
    if ([environment[@"SRP_WW_TEST_ID"] length] > 0) server[@"ww_test_id"] = environment[@"SRP_WW_TEST_ID"];
    @try {
        NSString *error = nil;
        XCTAssertTrue([self waitForLiveVPNConnection:manager server:server error:&error], @"%@", error);
        if (manager.status != YDVPNStatusConnected) return;
        XCTAssertTrue([self waitForWaterWallState:@"up" value:YES manager:manager timeout:30]);
        NSDictionary *state = [self waterWallProviderCommand:@"state" manager:manager];
        XCTAssertEqualObjects(state[@"profileName"], working.desc);
        XCTAssertTrue([self waterWallLiveHTTPS204:working]);
        XCTAssertTrue([self waterWallLiveHTTPS204:working]);
        state = [self waterWallProviderCommand:@"state" manager:manager];
        NSLog(@"Auto Switch link counters: %@ packets sent, %@ retransmitted, %@ bytes received",
              state[@"linkSentPackets"], state[@"linkRetransmittedPackets"], state[@"linkReceivedBytes"]);
        XCTAssertGreaterThan([state[@"linkSentPackets"] unsignedLongLongValue], 0ULL,
                             @"The outer TCP connections must be measured");
    } @finally {
        if ([environment[@"SRP_FETCH_LOGS"] boolValue]) [self logWaterWallProviderFile:@"tunnel-log" manager:manager];
        if (manager.status != YDVPNStatusDisconnected) [self waitForLiveVPNDisconnect:manager];
    }
#else
    XCTSkip(@"Provider state requires a Debug build.");
#endif
}

- (void)testWaterWallLiveRetryBudgetWhenConfigured {
#if DEBUG
    NSDictionary *environment = NSProcessInfo.processInfo.environment;
    if (![environment[@"SRP_RETRY_LIVE_TEST"] isEqualToString:@"1"]) return;
    PDVPNManager *manager = PDVPNManager.sharedManager;
    XCTAssertTrue([self waitForLiveVPNManagerReady:manager]);
    if (manager.status != YDVPNStatusDisconnected) {
        XCTSkip(@"An existing VPN connection must be disconnected before running this test.");
    }
    @try {
        NodeModel *model = [self liveWaterWallModelFromEnvironment];
        XCTAssertNotNil(model);
        if (model == nil) return;
        model.retryTimes = 1;
        model.autoReconnect = ![environment[@"SRP_RETRY_DISABLE_AUTORECONNECT"] boolValue];
        NSString *error = nil;
        XCTAssertTrue([self waitForLiveVPNConnection:manager server:[CheckConnectData checkConnectParmer:model] error:&error], @"%@", error);
        if (manager.status != YDVPNStatusConnected) return;
        if ([environment[@"SRP_REAL_PEER_RETRY"] boolValue]) {
            NSLog(@"SRP peer-failure test ready");
            // Stopping the peer, 15 idle seconds and three health attempts take up to a minute.
            XCTAssertTrue([self waitForWaterWallState:@"up" value:NO manager:manager timeout:75]);
            if (!model.autoReconnect) {
                XCTAssertTrue([self waitForLiveVPNDisconnectedStatus:manager timeout:15]);
                return;
            }
            if (![environment[@"SRP_RETRY_NO_RECOVERY"] boolValue]) {
                XCTAssertTrue([self waitForWaterWallState:@"up" value:YES manager:manager timeout:45]);
                XCTAssertTrue([self waitForWaterWallState:@"up" value:NO manager:manager timeout:30]);
            }
        } else {
            [self waterWallProviderCommand:@"fail-runtime" manager:manager];
            XCTAssertTrue([self waitForWaterWallState:@"up" value:NO manager:manager timeout:30]);
            if (!model.autoReconnect) {
                XCTAssertTrue([self waitForLiveVPNDisconnectedStatus:manager timeout:15]);
                return;
            }
            XCTAssertTrue([self waitForWaterWallState:@"up" value:YES manager:manager timeout:30]);
            [self waterWallProviderCommand:@"fail-runtime" manager:manager];
            XCTAssertTrue([self waitForWaterWallState:@"up" value:NO manager:manager timeout:30]);
            XCTAssertTrue([self waitForWaterWallState:@"up" value:YES manager:manager timeout:30]);
            [self waitForLiveVPNDisconnect:manager];
            XCTAssertEqual(manager.status, YDVPNStatusDisconnected);
            return;
        }
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:90];
        while (manager.status != YDVPNStatusDisconnected && NSDate.date.timeIntervalSince1970 < deadline.timeIntervalSince1970) {
            [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.2]];
        }
        if ([environment[@"SRP_TRACE_STATE"] boolValue] && manager.status != YDVPNStatusDisconnected) {
            NSLog(@"Retry budget final provider state: %@", [self waterWallProviderCommand:@"state" manager:manager]);
        }
        XCTAssertEqual(manager.status, YDVPNStatusDisconnected);
        NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:@"group.tr.com.srp.vpn"];
        NSString *message = [shared objectForKey:@"SRPLastError"][@"message"];
        XCTAssertTrue([message containsString:@"after 1 attempts"], @"%@", message);
    } @finally {
        if (manager.status != YDVPNStatusDisconnected) [self waitForLiveVPNDisconnect:manager];
    }
#else
    XCTSkip(@"Runtime recovery instrumentation requires a Debug build.");
#endif
}

- (void)testWaterWallLivePeerRecoveryWhenConfigured {
#if DEBUG
    NSDictionary *environment = NSProcessInfo.processInfo.environment;
    if (![environment[@"SRP_PEER_RECOVERY_TEST"] isEqualToString:@"1"]) return;
    PDVPNManager *manager = PDVPNManager.sharedManager;
    XCTAssertTrue([self waitForLiveVPNManagerReady:manager]);
    if (manager.status != YDVPNStatusDisconnected) {
        XCTSkip(@"An existing VPN connection must be disconnected before running this test.");
    }
    @try {
        NodeModel *model = [self liveWaterWallModelFromEnvironment];
        XCTAssertNotNil(model);
        if (model == nil) return;
        model.retryTimes = 2;
        model.autoReconnect = YES;
        NSString *error = nil;
        XCTAssertTrue([self waitForLiveVPNConnection:manager server:[CheckConnectData checkConnectParmer:model] error:&error], @"%@", error);
        if (manager.status != YDVPNStatusConnected) return;
        NSLog(@"SRP peer-failure test ready");
        XCTAssertTrue([self waitForWaterWallState:@"up" value:NO manager:manager timeout:75]);
        // The harness restarts the stopped peer once the client has seen the failure.
        NSLog(@"SRP peer-failure observed");
        XCTAssertTrue([self waitForWaterWallState:@"up" value:YES manager:manager timeout:45]);
        XCTAssertTrue([self waterWallLiveHTTPS204:model]);
        XCTAssertTrue([self performSustainedLiveStressDownloads:manager environment:environment]);
        [self waitForLiveVPNDisconnect:manager];
        [NSThread sleepForTimeInterval:3];
        XCTAssertEqual(manager.status, YDVPNStatusDisconnected);
    } @finally {
        if (manager.status != YDVPNStatusDisconnected) [self waitForLiveVPNDisconnect:manager];
    }
#else
    XCTSkip(@"Runtime recovery instrumentation requires a Debug build.");
#endif
}

- (NSDictionary<NSString *, NSNumber *> *)tcpPingEndpoints:(NSArray<NSString *> *)endpoints {
    NSMutableArray<NodeModel *> *profiles = [NSMutableArray new];
    NSMutableDictionary<NSString *, NSString *> *names = [NSMutableDictionary new];
    for (NSString *endpoint in endpoints) {
        NSArray<NSString *> *parts = [endpoint componentsSeparatedByString:@":"];
        NodeModel *profile = [self pingProfileOfType:@"sstp" server:parts[0] port:parts[1]];
        names[profile.nodeId] = endpoint;
        [profiles addObject:profile];
    }
    NSMutableDictionary<NSString *, NSNumber *> *results = [NSMutableDictionary new];
    XCTestExpectation *finished = [self expectationWithDescription:@"TCP pings finish"];
    SRPProfileTCPPinger *pinger = [SRPProfileTCPPinger new];
    [pinger pingProfiles:profiles result:^(NSString *nodeID, NSInteger milliseconds, BOOL timedOut) {
        (void)timedOut;
        results[names[nodeID]] = @(milliseconds);
    } progress:nil finished:^{
        [finished fulfill];
    }];
    [self waitForExpectations:@[finished] timeout:10];
    NSLog(@"TCP ping results: %@", results);
    return results;
}

- (BOOL)defaultRouteAcceptsTCPHost:(NSString *)host port:(NSString *)port {
    nw_connection_t connection = nw_connection_create(nw_endpoint_create_host(host.UTF8String, port.UTF8String),
        nw_parameters_create_secure_tcp(NW_PARAMETERS_DISABLE_PROTOCOL, NW_PARAMETERS_DEFAULT_CONFIGURATION));
    XCTestExpectation *settled = [self expectationWithDescription:@"Default-route TCP connection settles"];
    __block BOOL ready = NO;
    __block BOOL done = NO;
    __block nw_connection_state_t lastState = nw_connection_state_invalid;
    __block int lastError = 0;
    nw_connection_set_queue(connection, dispatch_get_main_queue());
    nw_connection_set_state_changed_handler(connection, ^(nw_connection_state_t state, nw_error_t error) {
        if (done) return;
        lastState = state;
        lastError = error ? nw_error_get_error_code(error) : 0;
        if (state != nw_connection_state_ready && state != nw_connection_state_waiting &&
            state != nw_connection_state_failed) return;
        done = YES;
        ready = state == nw_connection_state_ready;
        [settled fulfill];
    });
    nw_connection_start(connection);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        if (done) return;
        done = YES;
        [settled fulfill];
    });
    [self waitForExpectations:@[settled] timeout:5];
    nw_connection_cancel(connection);
    NSLog(@"Default-route TCP %@:%@ settled in state %d, error %d", host, port, lastState, lastError);
    return ready;
}

- (void)testProfileTCPPingUsesThePhysicalNetworkWhenConfigured {
    if (![NSProcessInfo.processInfo.environment[@"SRP_TCP_PING_LIVE_TEST"] isEqualToString:@"1"]) return;
    PDVPNManager *manager = PDVPNManager.sharedManager;
    XCTAssertTrue([self waitForLiveVPNManagerReady:manager]);
    if (manager.status != YDVPNStatusDisconnected) {
        XCTSkip(@"An existing VPN connection must be disconnected before running this test.");
    }
    // 192.0.2.1 never answers on the physical network
    NSArray<NSString *> *endpoints = @[@"1.1.1.1:443", @"192.0.2.1:443"];
    NSDictionary<NSString *, NSNumber *> *direct = [self tcpPingEndpoints:endpoints];
    XCTAssertGreaterThanOrEqual(direct[@"1.1.1.1:443"].integerValue, 0);
    XCTAssertEqual(direct[@"192.0.2.1:443"].integerValue, -1);
    @try {
        NodeModel *model = [self liveWaterWallModelFromEnvironment];
        XCTAssertNotNil(model);
        if (model == nil) return;
        NSString *error = nil;
        XCTAssertTrue([self waitForLiveVPNConnection:manager server:[CheckConnectData checkConnectParmer:model] error:&error], @"%@", error);
        if (manager.status != YDVPNStatusConnected) return;
        // Through the tunnel its own TCP stack accepts the same connection at once
        XCTAssertTrue([self defaultRouteAcceptsTCPHost:@"192.0.2.1" port:@"443"]);
        NSDictionary<NSString *, NSNumber *> *connected = [self tcpPingEndpoints:endpoints];
        XCTAssertGreaterThanOrEqual(connected[@"1.1.1.1:443"].integerValue, 0);
        XCTAssertEqual(connected[@"192.0.2.1:443"].integerValue, -1);
    } @finally {
        if (manager.status != YDVPNStatusDisconnected) [self waitForLiveVPNDisconnect:manager];
    }
}

#if TARGET_OS_IPHONE
- (BOOL)waitForPhysicalWiFi:(BOOL)wifi currentPath:(id __strong *)currentPath timeout:(NSTimeInterval)timeout {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeout];
    while (NSDate.date.timeIntervalSince1970 < deadline.timeIntervalSince1970) {
        nw_path_t path = (nw_path_t)*currentPath;
        if (path != nil && nw_path_get_status(path) == nw_path_status_satisfied &&
            nw_path_uses_interface_type(path, nw_interface_type_wifi) == wifi &&
            (wifi || nw_path_uses_interface_type(path, nw_interface_type_cellular))) return YES;
        [NSThread sleepForTimeInterval:0.2];
    }
    return NO;
}
#if DEBUG
- (BOOL)waitForWaterWallSettingsAfter:(NSInteger)generation manager:(PDVPNManager *)manager timeout:(NSTimeInterval)timeout {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeout];
    while (NSDate.date.timeIntervalSince1970 < deadline.timeIntervalSince1970) {
        NSDictionary *state = [self waterWallProviderCommand:@"state" manager:manager];
        if ([state[@"settingsGeneration"] integerValue] > generation && [state[@"up"] boolValue]) return YES;
        [NSThread sleepForTimeInterval:0.1];
    }
    return NO;
}
#endif
#endif

- (void)testWaterWallLiveNetworkTransitionWhenConfigured {
#if TARGET_OS_IPHONE
    NSDictionary *environment = NSProcessInfo.processInfo.environment;
    if (![environment[@"SRP_NETWORK_TRANSITION_TEST"] isEqualToString:@"1"]) return;
    PDVPNManager *manager = PDVPNManager.sharedManager;
    XCTAssertTrue([self waitForLiveVPNManagerReady:manager]);
    if (manager.status != YDVPNStatusDisconnected) {
        XCTSkip(@"An existing VPN connection must be disconnected before running this test.");
    }
    nw_path_monitor_t monitor = nw_path_monitor_create();
    __block id currentPath;
    nw_path_monitor_set_queue(monitor, dispatch_queue_create("srp.live-network-path", DISPATCH_QUEUE_SERIAL));
    nw_path_monitor_set_update_handler(monitor, ^(nw_path_t path) {
        currentPath = path;
    });
    nw_path_monitor_start(monitor);
    @try {
        NodeModel *model = [self liveWaterWallModelFromEnvironment];
        XCTAssertNotNil(model);
        if (model == nil) return;
        model.autoReconnect = YES;
        model.retryTimes = 2;
        model.switchToWifi = YES;
        NSLog(@"Network transition: turn Wi-Fi OFF on the device; cellular data must remain available");
        if (![self waitForPhysicalWiFi:NO currentPath:&currentPath timeout:300]) {
            XCTFail(@"Physical Wi-Fi did not turn off");
            return;
        }
        NSString *error = nil;
        XCTAssertTrue([self waitForLiveVPNConnection:manager server:[CheckConnectData checkConnectParmer:model] error:&error], @"%@", error);
        if (manager.status != YDVPNStatusConnected) return;
        for (NSUInteger phase = 0; phase < 4; ++phase) {
            if (phase > 0) {
#if DEBUG
                NSInteger generation = [[self waterWallProviderCommand:@"state" manager:manager][@"settingsGeneration"] integerValue];
#endif
                BOOL wifi = phase % 2 == 1;
                NSLog(@"Network transition %lu/3: turn Wi-Fi %@", (unsigned long)phase, wifi ? @"ON" : @"OFF");
                if (![self waitForPhysicalWiFi:wifi currentPath:&currentPath timeout:300]) {
                    XCTFail(@"Physical Wi-Fi transition was not observed");
                    return;
                }
#if DEBUG
                if (![self waitForWaterWallSettingsAfter:generation manager:manager timeout:30]) {
                    XCTFail(@"The new tunnel network settings were not applied");
                    return;
                }
#endif
            }
            NSLog(@"Network traffic phase %lu/4 starting", (unsigned long)(phase + 1));
            if (![self performSustainedLiveStressDownloads:manager environment:environment]) {
                XCTFail(@"Traffic failed during a network transition phase");
                return;
            }
            if (manager.status != YDVPNStatusConnected) {
                XCTFail(@"VPN disconnected during a network transition phase");
                return;
            }
        }
        [self waitForLiveVPNDisconnect:manager];
        XCTAssertEqual(manager.status, YDVPNStatusDisconnected);
    } @finally {
        nw_path_monitor_cancel(monitor);
        currentPath = nil;
        if (manager.status != YDVPNStatusDisconnected) [self waitForLiveVPNDisconnect:manager];
    }
#else
    XCTSkip(@"Physical network-transition testing requires an iOS device.");
#endif
}

- (void)testAetherLiveConnectionAndThroughputWhenConfigured {
    NSDictionary *environment = NSProcessInfo.processInfo.environment;
    if (![environment[@"SRP_AETHER_LIVE_TEST"] isEqualToString:@"1"]) return;
    PDVPNManager *manager = PDVPNManager.sharedManager;
    if (manager.status == YDVPNStatusConnected || manager.status == YDVPNStatusConnecting ||
        manager.status == YDVPNStatusDisconnecting) {
        XCTSkip(@"An existing VPN connection must be disconnected before running this test.");
    }
    NodeModel *model = [NodeModel new];
    model.protocolType = @"aether";
    model.nodeId = @"live-aether-test";
    model.desc = @"Aether live test";
    model.server = @"public";
    model.port = @"443";
    model.aetherTransport = environment[@"SRP_AETHER_TRANSPORT"] ?: @"masque";
    model.aetherScan = environment[@"SRP_AETHER_SCAN"] ?: @"balanced";
    model.tlsFragMode = [environment[@"SRP_AETHER_TLS_FRAG"] integerValue];
    model.aetherTor = @"off";
    model.logLevel = 2;
    XCTAssertTrue([self runLiveConnectionRoundsForModel:model manager:manager environment:environment]);
}

// A profile of any protocol from SRP_LIVE_PROFILE_JSON (NodeModel keys, eapConfig as its dictionary).
// The secrets come in their own variables, so the JSON can be logged with the results.
- (NodeModel *)liveProfileModelFromEnvironment {
    NSDictionary *environment = NSProcessInfo.processInfo.environment;
    NSData *json = [environment[@"SRP_LIVE_PROFILE_JSON"] dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *fields = json ? [NSJSONSerialization JSONObjectWithData:json options:0 error:nil] : nil;
    if (![fields isKindOfClass:NSDictionary.class] || ![fields[@"protocolType"] isKindOfClass:NSString.class]) return nil;
    // Start from what the editor gives a new profile of this protocol
    NodeModel *model = [NodeModel new];
    model.MSCHAP2 = YES;
    model.authMethod = @"password";
    [NSClassFromString(@"SRPProtocolViewController") applyProtocol:fields[@"protocolType"] toModel:model];
    model.nodeId = environment[@"SRP_LIVE_TEST_ID"] ?: @"live-profile-test";
    model.desc = @"Live profile test";
    for (NSString *key in fields) {
        id value = fields[key];
        if ([@[@"password", @"proxyPassword", @"waterwallOuterSecret"] containsObject:key]) return nil;
        if ([key isEqualToString:@"eapConfig"]) {
            if (![value isKindOfClass:NSDictionary.class]) return nil;
            model.eapConfig = [SRPEapConfig fromDictionary:value];
            continue;
        }
        @try {
            [model setValue:value forKey:key];
        } @catch (NSException *exception) {
            NSLog(@"Live profile: %@ cannot be set: %@", key, exception.reason);
            return nil;
        }
    }
    model.password = environment[@"SRP_LIVE_PASSWORD"];
    model.proxyPassword = environment[@"SRP_LIVE_PROXY_PASSWORD"];
    // The length only: shows that a password with spaces, punctuation or other scripts arrived whole
    NSLog(@"Live profile: password of %lu characters", (unsigned long)model.password.length);
    // Certificate login: the PKCS#12 and its passphrase come in their own variables and are imported
    // as the editor imports a file; the import is removed when the test ends
    NSString *p12Base64 = environment[@"SRP_LIVE_CERT_P12_BASE64"];
    if (p12Base64.length > 0) {
        NSData *p12 = [[NSData alloc] initWithBase64EncodedString:p12Base64 options:NSDataBase64DecodingIgnoreUnknownCharacters];
        NSError *error = nil;
        SRPCertificateInfo *certificate = p12 ? [NSClassFromString(@"SRPCertificateStore") importP12:p12
                                                                    passphrase:environment[@"SRP_LIVE_CERT_PASSPHRASE"] ?: @""
                                                                         error:&error] : nil;
        if (certificate == nil) {
            NSLog(@"Live profile: the certificate could not be imported: %@", error.localizedDescription);
            return nil;
        }
        [self addTeardownBlock:^{
            [NSClassFromString(@"SRPCertificateStore") removeCertificateWithRef:certificate.ref];
        }];
        model.authMethod = @"certificate";
        model.certKey = certificate.ref;
        model.certName = certificate.name;
    }
    return model;
}

/// Aether's Retry Times cases: the Debug build's switch that leaves WARP without an endpoint that answers. A case that
/// does not ask for it clears it, as the end of every case does, so a run that was stopped leaves nothing behind.
- (void)setLiveAetherUnreachable:(BOOL)on {
    NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:@"group.tr.com.srp.vpn"];
    on ? [shared setBool:YES forKey:@"SRPDebugAetherUnreachable"] : [shared removeObjectForKey:@"SRPDebugAetherUnreachable"];
}

- (void)testProfileLiveConnectionAndThroughputWhenConfigured {
    NSDictionary *environment = NSProcessInfo.processInfo.environment;
    if (![environment[@"SRP_PROFILE_LIVE_TEST"] isEqualToString:@"1"]) return;
    [self setLiveAetherUnreachable:[environment[@"SRP_AETHER_UNREACHABLE"] boolValue]];
    [self addTeardownBlock:^{ [self setLiveAetherUnreachable:NO]; }];
    PDVPNManager *manager = PDVPNManager.sharedManager;
    if (manager.status == YDVPNStatusConnected || manager.status == YDVPNStatusConnecting ||
        manager.status == YDVPNStatusDisconnecting) {
        XCTSkip(@"An existing VPN connection must be disconnected before running this test.");
    }
    NodeModel *model = [self liveProfileModelFromEnvironment];
    XCTAssertNotNil(model);
    if (model == nil) return;
    if ([environment[@"SRP_LIVE_EXPECT_FAILURE"] isEqualToString:@"1"]) {
        // A setting the server refuses must end with a message instead of connecting or hanging
        NSString *error = nil;
        NSDate *startedAt = NSDate.date;
        BOOL connected = [self waitForLiveVPNConnection:manager server:[CheckConnectData checkConnectParmer:model] error:&error];
        NSLog(@"Live expected failure: connected=%d after %.1f seconds, error: %@",
              connected, -startedAt.timeIntervalSinceNow, error);
        [self waitForLiveVPNDisconnect:manager];
        if ([environment[@"SRP_FETCH_LOGS_ON_FAILURE"] boolValue]) [self logWaterWallProviderFile:@"tunnel-log" manager:manager];
        XCTAssertFalse(connected);
        return;
    }
    if ([environment[@"SRP_FULL_DUPLEX_TEST"] isEqualToString:@"1"]) {
        [self runLiveFullDuplexForModel:model manager:manager environment:environment];
        return;
    }
    XCTAssertTrue([self runLiveConnectionRoundsForModel:model manager:manager environment:environment]);
}

// Retries HTTPS through the tunnel until it answers, for a reconnect the tunnel makes on its own.
- (BOOL)waitForLiveHTTPS204:(NodeModel *)model timeout:(NSTimeInterval)timeout {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeout];
    while (NSDate.date.timeIntervalSince1970 < deadline.timeIntervalSince1970) {
        if (PDVPNManager.sharedManager.status == YDVPNStatusDisconnected) return NO;
        if ([self waterWallLiveHTTPS204:model]) return YES;
        [NSThread sleepForTimeInterval:1];
    }
    return NO;
}

- (NSString *)liveLastErrorSince:(NSDate *)date {
    NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:@"group.tr.com.srp.vpn"];
    NSDictionary *lastError = [shared objectForKey:@"SRPLastError"];
    NSDate *when = lastError[@"date"];
    return [when isKindOfClass:NSDate.class] && [when compare:date] != NSOrderedAscending ? lastError[@"message"] : nil;
}

// Recovery of any protocol: SRP_LIFECYCLE_STEP is sleep-modes, peer-drop, retry-exhausted or path-switch (SSL VPN).
// peer-drop and retry-exhausted log a marker on which the harness breaks the server side (ends the session, stops the
// server); path-switch logs one before it moves the session to the network path again. Aether has no server to break:
// with SRP_AETHER_UNREACHABLE=1 its retry-exhausted takes WARP's endpoints away and ends the session itself.
- (void)testProfileLiveLifecycleWhenConfigured {
#if DEBUG
    NSDictionary *environment = NSProcessInfo.processInfo.environment;
    NSString *step = environment[@"SRP_LIFECYCLE_STEP"];
    if (![environment[@"SRP_PROFILE_LIVE_TEST"] isEqualToString:@"1"] || step.length == 0) return;
    PDVPNManager *manager = PDVPNManager.sharedManager;
    XCTAssertTrue([self waitForLiveVPNManagerReady:manager]);
    if (manager.status != YDVPNStatusDisconnected) {
        XCTSkip(@"An existing VPN connection must be disconnected before running this test.");
    }
    [self setLiveAetherUnreachable:NO];
    [self addTeardownBlock:^{ [self setLiveAetherUnreachable:NO]; }];
    @try {
        BOOL sleepModes = [step isEqualToString:@"sleep-modes"];
        // A server that answers the handshake but none of the traffic (AmneziaWG with other S3, S4 or H4): no HTTPS answer
        // to wait for; the phone keeps trying until the VPN ends with its reason
        BOOL handshakeOnly = [step isEqualToString:@"handshake-only"];
        // {On Sleep, Auto Reconnect}, each in its own VPN session; the other steps use the profile as given
        NSArray<NSArray<NSNumber *> *> *items = sleepModes ? @[@[@2, @YES], @[@1, @NO], @[@0, @YES], @[@0, @NO]] : @[@[]];
        for (NSArray<NSNumber *> *item in items) {
            NodeModel *model = [self liveProfileModelFromEnvironment];
            XCTAssertNotNil(model);
            if (model == nil) return;
            if (sleepModes) {
                model.onSleep = item[0].integerValue;
                model.autoReconnect = item[1].boolValue;
            }
            NSString *error = nil;
            XCTAssertTrue([self waitForLiveVPNConnection:manager server:[CheckConnectData checkConnectParmer:model] error:&error], @"%@", error);
            if (manager.status != YDVPNStatusConnected) return;
            if (!handshakeOnly) XCTAssertTrue([self waterWallLiveHTTPS204:model]);
            NSDate *broken = NSDate.date;
            BOOL resumes;
            if (sleepModes) {
                [self waterWallProviderCommand:@"sleep" manager:manager];
                [NSThread sleepForTimeInterval:3];
                [self waterWallProviderCommand:@"wake" manager:manager];
                resumes = model.onSleep != 0 || model.autoReconnect;
            } else if ([step isEqualToString:@"path-switch"]) {
                // What Switch to Wi-Fi does when Wi-Fi appears, without changing the phone's network
                NSLog(@"SRP path switch test ready");
                [self waterWallProviderCommand:@"path-switch" manager:manager];
                resumes = YES;
            } else if ([step isEqualToString:@"session-drop"]) {
                // Aether: the engine's session ends as if WARP had closed it; Auto Reconnect sets up a new one, without
                // it the VPN ends with the reason
                NSLog(@"SRP session drop test ready");
                [self waterWallProviderCommand:@"aether-drop" manager:manager];
                resumes = model.autoReconnect;
            } else {
                NSLog(@"SRP peer-failure test ready");
                if ([environment[@"SRP_AETHER_UNREACHABLE"] boolValue]) {
                    // Aether's retry-exhausted: from here no WARP endpoint answers, and the session ends as if WARP had
                    // closed it, so Auto Reconnect's attempts all fail
                    [self setLiveAetherUnreachable:YES];
                    [self waterWallProviderCommand:@"aether-drop" manager:manager];
                }
                [NSThread sleepForTimeInterval:5];
                resumes = [step isEqualToString:@"peer-drop"] && model.autoReconnect;
            }
            NSString *label = sleepModes ? [NSString stringWithFormat:@"sleep mode %ld, auto reconnect %d",
                                            (long)model.onSleep, model.autoReconnect] : step;
            if (resumes) {
                BOOL recovered = [self waitForLiveHTTPS204:model timeout:60];
                NSLog(@"Live %@: recovered=%d after %.1f seconds", label, recovered, -broken.timeIntervalSinceNow);
                XCTAssertTrue(recovered, @"%@", label);
            } else {
                // A connection that is gone for good must end the VPN with a reason, not leave it up
                NSTimeInterval limit = [step isEqualToString:@"retry-exhausted"] ? 30 + 10.0 * MAX(1, model.retryTimes) : 30;
                // A dead path is noticed only when keepalives go unanswered: the case says how long that may take
                if ([environment[@"SRP_LIFECYCLE_END_SECONDS"] doubleValue] > 0) limit = [environment[@"SRP_LIFECYCLE_END_SECONDS"] doubleValue];
                NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:limit];
                while (handshakeOnly && manager.status != YDVPNStatusDisconnected && deadline.timeIntervalSinceNow > 0) {
                    BOOL answered = [self waterWallLiveHTTPS204:model];
                    NSLog(@"Live handshake-only: HTTPS answered=%d after %.1f seconds", answered, -broken.timeIntervalSinceNow);
                    [self waitForLiveVPNDisconnectedStatus:manager timeout:2];
                }
                BOOL ended = [self waitForLiveVPNDisconnectedStatus:manager timeout:MAX(0, deadline.timeIntervalSinceNow)];
                NSString *message = [self liveLastErrorSince:broken];
                NSLog(@"Live %@: disconnected=%d after %.1f seconds, error: %@", label, ended, -broken.timeIntervalSinceNow, message);
                XCTAssertTrue(ended, @"%@", label);
                XCTAssertTrue(message.length > 0, @"%@", label);
            }
            [self waitForLiveVPNDisconnect:manager];
            [NSThread sleepForTimeInterval:2];
        }
    } @finally {
        if (manager.status != YDVPNStatusDisconnected) [self waitForLiveVPNDisconnect:manager];
    }
#else
    XCTSkip(@"Sleep instrumentation requires a Debug build.");
#endif
}

// OpenVPN: the tunnel settings a server pushes (topology subnet and net30, routes around the tunnel, OpenVPN 2.6's dns
// option) and the remote lines the Server and Port fields start from
- (void)testOpenVPNPushedSettingsAndProfileRemotes {
    NEPacketTunnelNetworkSettings *subnet = [SRPOpenVPNClient settingsForPushedOptions:@[
        @[@"redirect-gateway", @"def1", @"bypass-dhcp"], @[@"dhcp-option", @"DNS", @"1.1.1.1"], @[@"route-gateway", @"10.8.0.1"],
        @[@"topology", @"subnet"], @[@"ifconfig", @"10.8.0.2", @"255.255.255.0"], @[@"route", @"192.0.2.0", @"255.255.255.0", @"net_gateway"],
        @[@"tun-mtu", @"1500"]] serverAddress:@"198.51.100.7"];
    XCTAssertEqualObjects(subnet.IPv4Settings.addresses, @[@"10.8.0.2"]);
    XCTAssertEqualObjects(subnet.IPv4Settings.subnetMasks, @[@"255.255.255.0"]);
    XCTAssertEqualObjects(subnet.IPv4Settings.includedRoutes.firstObject.destinationAddress, @"0.0.0.0");
    NSArray *excluded = [subnet.IPv4Settings.excludedRoutes valueForKey:@"destinationAddress"];
    XCTAssertEqualObjects(excluded, (@[@"192.0.2.0", @"198.51.100.7"]));
    XCTAssertEqualObjects(subnet.DNSSettings.servers, @[@"1.1.1.1"]);
    XCTAssertEqualObjects(subnet.MTU, @1500);
    // net30 (OpenVPN 2.6's default topology): the second ifconfig word is the peer, not a netmask
    NEPacketTunnelNetworkSettings *net30 = [SRPOpenVPNClient settingsForPushedOptions:@[
        @[@"route", @"10.8.6.1"], @[@"topology", @"net30"], @[@"ifconfig", @"10.8.6.6", @"10.8.6.5"],
        @[@"dns", @"server", @"0", @"address", @"9.9.9.9", @"[2620:fe::fe]:53"], @[@"dhcp-option", @"DOMAIN", @"corp.example"]]
                                                                       serverAddress:@"198.51.100.7"];
    XCTAssertEqualObjects(net30.IPv4Settings.subnetMasks, @[@"255.255.255.255"]);
    NSArray *included = [net30.IPv4Settings.includedRoutes valueForKey:@"destinationAddress"];
    XCTAssertEqualObjects(included, (@[@"10.8.6.1", @"10.8.6.5"]));
    XCTAssertEqualObjects(net30.DNSSettings.servers, (@[@"9.9.9.9", @"2620:fe::fe"]));
    XCTAssertEqualObjects(net30.DNSSettings.searchDomains, @[@"corp.example"]);

    NSString *profile = @"client\nproto tcp\nport 1195\n# remote commented.example 1\nremote a.example\nremote b.example 443 udp\n";
    XCTAssertEqualObjects([SRPOpenVPNClient firstRemoteOfProfile:profile], (@[@"a.example", @"1195", @"tcp"]));
    XCTAssertEqual([SRPOpenVPNClient remoteCountOfProfile:profile], 2);
    XCTAssertEqualObjects([SRPOpenVPNClient firstRemoteOfProfile:@"remote c.example 1194 udp\n"], (@[@"c.example", @"1194", @"udp"]));
    XCTAssertEqual([SRPOpenVPNClient remoteCountOfProfile:@"client\n"], 1);

    // stunnel carries TCP: a UDP profile is turned into TCP (the core's override only picks TCP remotes)
    XCTAssertEqualObjects([SRPOpenVPNClient profileText:@"client\nproto udp\nremote a.example 1194 udp\n<ca>\nx\n</ca>" withProtocol:@"tcp"],
                          @"client\nproto tcp\nremote a.example 1194 tcp\n<ca>\nx\n</ca>");
    XCTAssertEqualObjects([SRPOpenVPNClient profileText:@"remote a.example 1194" withProtocol:@"tcp"], @"proto tcp\nremote a.example 1194");
    // Reasons the core gives only in its log
    XCTAssertEqualObjects([SRPOpenVPNClient messageForLogLine:@"Transport Error: TCPv4 connect error on 'vpn.example:1199' (192.0.2.1:1199): Connection refused"],
                          @"The server refused the connection: no OpenVPN server answers on that port.");
    XCTAssertEqualObjects([SRPOpenVPNClient messageForLogLine:@"Transport Error: DNS resolve error on 'no.example' for UDP session: Host not found"],
                          @"The server name no.example could not be resolved.");
    XCTAssertTrue([[SRPOpenVPNClient messageForLogLine:@"Client exception in transport_recv: ERR_PROFILE_OPTION: option_error: Problem accepting server-pushed compressor 'lz4-v2': compressor_unavailable"]
                   containsString:@"compression (lz4-v2)"]);
    XCTAssertNil([SRPOpenVPNClient messageForLogLine:@"Contacting 192.0.2.1:1194 via UDP"]);
}

// The OpenVPN editor's imports (From Files and From URL both end in handleImportedText:mode:): Server and Port from the
// first remote line, files that are not profiles or whose certificates are damaged refused, the stunnel CA, and a
// commented-out auth-user-pass line that asks for nothing
- (void)testOpenVPNEditorImportsAProfileAndItsCA {
    NodeModel *model = [NodeModel new];
    [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"openvpn" toModel:model];
    CreateVC *create = [self profileEditorHostForModel:model saved:[NSMutableArray new]];
    UIViewController *editor = [self profileEditorOfHost:create];
    NodeModel *edited = [editor valueForKey:@"modal"];
    XCTAssertNotNil(edited);
    NSString *certificate = @"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    NSString *profile = [NSString stringWithFormat:@"client\ndev tun\nproto udp\nremote vpn.example.com 1195\nremote backup.example.com 1194\n<ca>\n%@</ca>\n# auth-user-pass\n", certificate];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
    SEL import = NSSelectorFromString(@"handleImportedText:mode:");
    [editor performSelector:import withObject:profile withObject:@"ovpn"];
    XCTAssertEqualObjects(edited.ovpnProfile, profile);
    XCTAssertEqualObjects(edited.server, @"vpn.example.com");
    XCTAssertEqualObjects(edited.port, @"1195");
    XCTAssertFalse([[editor valueForKey:@"ovpnNeedsAuth"] boolValue]);
    // Not a profile, or a damaged certificate inside: the imported profile stays
    [editor performSelector:import withObject:@"hello" withObject:@"ovpn"];
    [editor performSelector:import withObject:[profile stringByReplacingOccurrencesOfString:@"AAAA" withString:@"A!A"] withObject:@"ovpn"];
    XCTAssertEqualObjects(edited.ovpnProfile, profile);
    [editor performSelector:import withObject:[profile stringByAppendingString:@"auth-user-pass\n"] withObject:@"ovpn"];
    XCTAssertTrue([[editor valueForKey:@"ovpnNeedsAuth"] boolValue]);
    [editor performSelector:import withObject:certificate withObject:@"ca"];
    XCTAssertEqualObjects(edited.ovpnStunnelCA, certificate);
    [editor performSelector:import withObject:@"not a certificate" withObject:@"ca"];
    XCTAssertEqualObjects(edited.ovpnStunnelCA, certificate);
#pragma clang diagnostic pop
}

// WireGuard: what the client reads from the engine to see a handshake and a server that stopped answering
- (void)testWireGuardPeerStateFromEngine {
    NSString *uapi = @"private_key=0011\nlisten_port=51000\npublic_key=aabb\npreshared_key=ccdd\nprotocol_version=1\n"
                      "endpoint=192.0.2.7:51820\nlast_handshake_time_sec=1794170000\nlast_handshake_time_nsec=12\n"
                      "tx_bytes=1480\nrx_bytes=92\npersistent_keepalive_interval=25\nallowed_ip=0.0.0.0/0\nerrno=0\n";
    NSDictionary *state = [SRPWireGuardClient peerStateFromUAPI:uapi];
    XCTAssertEqualObjects(state, (@{@"last_handshake_time_sec": @1794170000, @"tx_bytes": @1480, @"rx_bytes": @92}));
    // No peer yet: nothing to judge by
    XCTAssertNil([SRPWireGuardClient peerStateFromUAPI:@"private_key=0011\nlisten_port=51000\nerrno=0\n"]);
}

// WireGuard and AmneziaWG: the editor's Server and Port replace an imported config's Endpoint (the import fills them from it)
- (void)testWireGuardServerAndPortReplaceTheImportedEndpoint {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"wireguard";
    model.wgConfig = @"[Interface]\nPrivateKey = a\nAddress = 10.66.66.2/32\n\n[Peer]\nPublicKey = b\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n";
    model.server = @"vpn.example.com";
    model.port = @"51820";
    XCTAssertEqualObjects([model wgEffectiveConfig], model.wgConfig);
    model.port = @"51821";
    XCTAssertTrue([[model wgEffectiveConfig] containsString:@"\nEndpoint = vpn.example.com:51821\n"]);
    model.server = @"203.0.113.9";
    XCTAssertTrue([[model wgEffectiveConfig] containsString:@"\nEndpoint = 203.0.113.9:51821\n"]);
    model.server = @"2001:db8::7";
    XCTAssertTrue([[model wgEffectiveConfig] containsString:@"\nEndpoint = [2001:db8::7]:51821\n"]);
    // Empty fields: the file's own Endpoint
    model.server = @"";
    model.port = @"";
    XCTAssertTrue([[model wgEffectiveConfig] containsString:@"\nEndpoint = vpn.example.com:51820\n"]);
    model.protocolType = @"amnezia";
    model.port = @"51821";
    XCTAssertTrue([[model wgEffectiveConfig] containsString:@"\nEndpoint = vpn.example.com:51821\n"]);
    // Manual configuration without a Port: WireGuard's own port, as the field's hint says (AmneziaWG's too)
    for (NSString *type in @[@"wireguard", @"amnezia"]) {
        NodeModel *manual = [NodeModel new];
        manual.protocolType = type;
        manual.server = @"vpn.example.com";
        manual.wgPrivateKey = @"a";
        manual.wgPeerPublicKey = @"b";
        manual.wgAddress = @"10.66.66.2/32";
        XCTAssertTrue([[manual wgEffectiveConfig] containsString:@"\nEndpoint = vpn.example.com:51820\n"], @"%@", type);
    }
}

// WireGuard's import (Import Config (.conf) ends in handleImportedText:mode: "wg"): Server and Port from the Endpoint line, a
// file without [Interface] and [Peer] refused
- (void)testWireGuardEditorImportsAConfig {
    NodeModel *model = [NodeModel new];
    [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"wireguard" toModel:model];
    CreateVC *create = [self profileEditorHostForModel:model saved:[NSMutableArray new]];
    UIViewController *editor = [self profileEditorOfHost:create];
    NodeModel *edited = [editor valueForKey:@"modal"];
    XCTAssertNotNil(edited);
    NSString *conf = @"[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.66.66.2/32\n\n"
                      "[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nEndpoint = vpn.example.com:51821\nAllowedIPs = 0.0.0.0/0\n";
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
    SEL import = NSSelectorFromString(@"handleImportedText:mode:");
    [editor performSelector:import withObject:conf withObject:@"wg"];
    XCTAssertEqualObjects(edited.wgConfig, conf);
    XCTAssertEqualObjects(edited.server, @"vpn.example.com");
    XCTAssertEqualObjects(edited.port, @"51821");
    [editor performSelector:import withObject:@"[Interface]\nPrivateKey = x\n" withObject:@"wg"];
    XCTAssertEqualObjects(edited.wgConfig, conf);
#pragma clang diagnostic pop
}

// WireGuard's and AmneziaWG's options: Auto Reconnect (+Retry Times), On Sleep and Log Level; no Switch to Wi-Fi (both follow
// the phone's network by themselves)
- (void)testWireGuardOptions {
    NodeModel *model = [NodeModel new];
    [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"wireguard" toModel:model];
    model.autoReconnect = YES;
    CreateVC *create = [self profileEditorHostForModel:model saved:[NSMutableArray new]];
    UITableViewController *editor = (UITableViewController *)[self profileEditorOfHost:create];
    XCTAssertEqualObjects([self optionTitlesOfEditor:editor], (@[@"Auto Reconnect", @"Retry Times", @"On Sleep", @"Log Level"]));
    NSString *footer = [editor tableView:editor.tableView titleForFooterInSection:4];
    XCTAssertTrue([footer containsString:@"no Switch to Wi-Fi option"]);
    UISwitch *reconnect = [self optionControlTitled:@"Auto Reconnect" inEditor:editor];
    reconnect.on = NO;
    [reconnect sendActionsForControlEvents:UIControlEventValueChanged];
    XCTAssertEqualObjects([self optionTitlesOfEditor:editor], (@[@"Auto Reconnect", @"On Sleep", @"Log Level"]));

    NodeModel *amnezia = [NodeModel new];
    [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"amnezia" toModel:amnezia];
    amnezia.autoReconnect = YES;
    CreateVC *other = [self profileEditorHostForModel:amnezia saved:[NSMutableArray new]];
    UITableViewController *amneziaEditor = (UITableViewController *)[self profileEditorOfHost:other];
    XCTAssertEqualObjects([self optionTitlesOfEditor:amneziaEditor], (@[@"Auto Reconnect", @"Retry Times", @"On Sleep", @"Log Level"]));
    NSString *amneziaFooter = [amneziaEditor tableView:amneziaEditor.tableView titleForFooterInSection:4];
    XCTAssertTrue([amneziaFooter hasPrefix:@"AmneziaWG counts as connected"]);
    XCTAssertTrue([amneziaFooter containsString:@"no Switch to Wi-Fi option"]);
}

// Aether's options: Auto Reconnect (+Retry Times), On Sleep, Log Level, and TLS Fragmentation only on the MASQUE-H2
// carrier; no Switch to Wi-Fi (Aether follows the phone's network). Its server rows: no Public or Private choice
- (void)testAetherOptions {
    NodeModel *model = [NodeModel new];
    [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"aether" toModel:model];
    model.aetherTransport = @"masque";
    model.autoReconnect = YES;
    CreateVC *create = [self profileEditorHostForModel:model saved:[NSMutableArray new]];
    UITableViewController *editor = (UITableViewController *)[self profileEditorOfHost:create];
    XCTAssertEqualObjects([self optionTitlesOfEditor:editor], (@[@"Auto Reconnect", @"Retry Times", @"On Sleep", @"Log Level", @"Enable Custom SNI"]));
    NSString *footer = [editor tableView:editor.tableView titleForFooterInSection:4];
    XCTAssertTrue([footer hasPrefix:@"Aether connects to Cloudflare WARP"]);
    XCTAssertTrue([footer containsString:@"no Switch to Wi-Fi option"]);
    UISwitch *reconnect = [self optionControlTitled:@"Auto Reconnect" inEditor:editor];
    reconnect.on = NO;
    [reconnect sendActionsForControlEvents:UIControlEventValueChanged];
    XCTAssertEqualObjects([self optionTitlesOfEditor:editor], (@[@"Auto Reconnect", @"On Sleep", @"Log Level", @"Enable Custom SNI"]));

    NodeModel *h2 = [NodeModel new];
    [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"aether" toModel:h2];
    h2.aetherTransport = @"masque-h2";
    h2.autoReconnect = YES;
    h2.tlsFragMode = 2;
    CreateVC *h2Host = [self profileEditorHostForModel:h2 saved:[NSMutableArray new]];
    UITableViewController *h2Editor = (UITableViewController *)[self profileEditorOfHost:h2Host];
    XCTAssertEqualObjects([self optionTitlesOfEditor:h2Editor], (@[@"Auto Reconnect", @"Retry Times", @"On Sleep", @"Log Level", @"Enable Custom SNI",
                                                                   @"TLS Fragmentation", @"Min Chunk (bytes)", @"Max Chunk (bytes)"]));

    // The server rows: what WARP takes, the first one opening the Transport screen; Tor Only keeps the Tor row alone
    NSArray<NSString *> *(^serverRows)(void) = ^NSArray<NSString *> *{
        NSMutableArray<NSString *> *titles = [NSMutableArray new];
        NSInteger rows = [h2Editor tableView:h2Editor.tableView numberOfRowsInSection:1];
        for (NSInteger row = 0; row < rows; row++) {
            UITableViewCell *cell = [h2Editor tableView:h2Editor.tableView cellForRowAtIndexPath:[NSIndexPath indexPathForRow:row inSection:1]];
            [titles addObject:cell.textLabel.text ?: @""];
        }
        return titles;
    };
    XCTAssertEqualObjects(serverRows(), (@[@"Transport", @"Endpoint Scan", @"WARP+ License", @"Tor"]));
    XCTAssertTrue([[h2Editor tableView:h2Editor.tableView titleForFooterInSection:1] hasPrefix:@"Aether connects to Cloudflare WARP"]);
    [h2Editor tableView:h2Editor.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:1]];
    XCTAssertEqualObjects(NSStringFromClass(h2Editor.navigationController.topViewController.class), @"SRPAetherTransportViewController");
    ((NodeModel *)[h2Editor valueForKey:@"modal"]).aetherTor = @"only";
    XCTAssertEqualObjects(serverRows(), @[@"Tor"]);
}

// Aether's Retry Times: before the first connection 1 attempt, or 1 + Retry Times with Auto Reconnect; after a drop Retry
// Times attempts (0 = no limit), one without Auto Reconnect
- (void)testAetherAttemptBudget {
    NSInteger (*budget)(id, SEL) = (NSInteger (*)(id, SEL))objc_msgSend;
    SEL selector = NSSelectorFromString(@"attemptBudgetLocked");
    SRPAetherClient *client = [SRPAetherClient new];
    XCTAssertTrue([client respondsToSelector:selector]);
    client.autoReconnect = YES;
    client.retryTimes = 2;
    XCTAssertEqual(budget(client, selector), 3);
    client.retryTimes = 0;
    XCTAssertEqual(budget(client, selector), 1);
    client.autoReconnect = NO;
    client.retryTimes = 2;
    XCTAssertEqual(budget(client, selector), 1);
    [client setValue:@YES forKey:@"up"];
    XCTAssertEqual(budget(client, selector), 1);
    client.autoReconnect = YES;
    XCTAssertEqual(budget(client, selector), 2);
    client.retryTimes = 0;
    XCTAssertEqual(budget(client, selector), NSIntegerMax);
}

// AmneziaWG's settings as the engine gets them: every key of the awg tool's files (AmneziaWG 1.0 to 3.1), ranges, the header
// protection key in hex, on/off booleans, a keepalive range; the MTU without one in the file, and the silence check's bound
- (void)testAmneziaWGEngineSettings {
    NSString *keys = @"PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.67.3.2/32\n";
    NSString *peer = @"\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nEndpoint = 192.0.2.7:51833\nAllowedIPs = 0.0.0.0/0\n";
    NSString *conf = [NSString stringWithFormat:@"[Interface]\n%@Jc = 4\njmin = 40\nJmax = 120\nS1 = 48\nS2 = 40\nS3 = 28\nS4 = 16\n"
        "H1 = 2100000000-2199999999\nH2 = 2200000000 - 2299999999\nH3 = 2300000000\nH4 = 2400000000-2499999999\n"
        "I1 = <b 0xc700000001><r 8><rc 8><t><rd 4>\nHeaderProtectionKey = AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=\n"
        "ContentPaddingAddition = 8-64\nRekeyAfterTime = 110-125\nRekeyTimeout = 4-6\nRejectAfterTime = 170-185\n"
        "KeepaliveTimeout = 9-11\nMaxHandshakeAttempts = 18-22\nRandomTrailers = on\nDisableCookies = 1\n%@PersistentKeepalive = 20-30\n",
        keys, peer];
    NSString *error = nil;
    NSDictionary *settings = [SRPWireGuardClient engineSettingsFromConfig:conf amnezia:YES error:&error];
    XCTAssertNil(error);
    NSString *uapi = settings[@"uapi"];
    for (NSString *line in @[@"jc=4", @"jmin=40", @"jmax=120", @"s1=48", @"s2=40", @"s3=28", @"s4=16", @"h1=2100000000-2199999999",
                             @"h2=2200000000-2299999999", @"h3=2300000000", @"h4=2400000000-2499999999", @"i1=<b 0xc700000001><r 8><rc 8><t><rd 4>",
                             [@"header_protection_key=" stringByPaddingToLength:22 + 64 withString:@"03" startingAtIndex:0],
                             @"content_padding_addition=8-64", @"rekey_after_time=110-125", @"rekey_timeout=4-6", @"reject_after_time=170-185",
                             @"keepalive_timeout=9-11", @"max_handshake_attempts=18-22", @"random_trailers=true", @"disable_cookies=true",
                             @"endpoint=192.0.2.7:51833", @"persistent_keepalive_interval=20-30"]) {
        XCTAssertTrue([uapi containsString:[line stringByAppendingString:@"\n"]], @"%@", line);
    }
    // The device's settings come before the peer's
    XCTAssertLessThan([uapi rangeOfString:@"random_trailers="].location, [uapi rangeOfString:@"public_key="].location);
    XCTAssertEqualObjects(settings[@"mtu"], @1404, @"1420 less S4 without an MTU in the file");
    // Keepalives can grow to S4 + 32 + MTU with padding and trailers: 30 s hold two at a 20-second interval, one passive, one more
    XCTAssertEqualObjects(settings[@"silenceBytes"], @(4 * (16 + 32 + 1404)));
    // An MTU in the file wins; without padding a keepalive is S4 + 32 bytes and the bound stays WireGuard's
    NSString *plain = [NSString stringWithFormat:@"[Interface]\n%@MTU = 1380\nS1 = 64\nS2 = 58\nS3 = 30\nS4 = 24\n%@PersistentKeepalive = 25\n", keys, peer];
    NSDictionary *simple = [SRPWireGuardClient engineSettingsFromConfig:plain amnezia:YES error:&error];
    XCTAssertEqualObjects(simple[@"mtu"], @1380);
    XCTAssertEqualObjects(simple[@"silenceBytes"], @296);
    XCTAssertTrue([simple[@"uapi"] containsString:@"persistent_keepalive_interval=25\n"]);
    // WireGuard's own file in an AmneziaWG profile: no obfuscation, WireGuard's MTU and bound
    NSString *wireguard = [NSString stringWithFormat:@"[Interface]\n%@%@PersistentKeepalive = off\n", keys, peer];
    NSDictionary *none = [SRPWireGuardClient engineSettingsFromConfig:wireguard amnezia:YES error:&error];
    XCTAssertEqualObjects(none[@"mtu"], @1420);
    XCTAssertFalse([none[@"uapi"] containsString:@"persistent_keepalive_interval"]);
    XCTAssertFalse([none[@"uapi"] containsString:@"s1="]);
}

// What AmneziaWG refuses before connecting, with the setting named; WireGuard refuses AmneziaWG's files
- (void)testAmneziaWGRefusesInvalidSettings {
    NSString *head = @"[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.67.0.2/32\n";
    NSString *peer = @"\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nEndpoint = 192.0.2.7:51830\nAllowedIPs = 0.0.0.0/0\n";
    NSDictionary<NSString *, NSString *> *cases = @{
        @"S1 = 70000": @"S1 must be a whole number from 0 to 65535.",
        @"Jc = -1": @"Jc must be a whole number from 0 to 65535.",
        @"H1 = abc": @"H1 must be a number or a range such as 1000000-1999999.",
        @"H2 = 300-200": @"H2 must be a number or a range such as 1000000-1999999.",
        @"H3 = 4294967296": @"H3 must be a number or a range such as 1000000-1999999.",
        @"RekeyTimeout = 1-2-3": @"RekeyTimeout must be a number or a range such as 10-20.",
        @"ContentPaddingAddition = 70000": @"ContentPaddingAddition must be a number or a range such as 10-20.",
        @"RandomTrailers = maybe": @"RandomTrailers must be on or off.",
        @"HeaderProtectionKey = not-a-key": @"the HeaderProtectionKey is not valid base64 (32 bytes).",
    };
    for (NSString *line in cases) {
        NSString *error = nil;
        NSString *conf = [NSString stringWithFormat:@"%@%@\n%@", head, line, peer];
        XCTAssertNil([SRPWireGuardClient engineSettingsFromConfig:conf amnezia:YES error:&error], @"%@", line);
        XCTAssertEqualObjects(error, cases[line], @"%@", line);
    }
    NSString *error = nil;
    NSString *awg = [NSString stringWithFormat:@"%@Jc = 4\nS1 = 48\nH1 = 2100000000-2199999999\n%@", head, peer];
    XCTAssertNil([SRPWireGuardClient engineSettingsFromConfig:awg amnezia:NO error:&error]);
    XCTAssertEqualObjects(error, @"This configuration has AmneziaWG settings (Jc, S1, H1): use the AmneziaWG VPN protocol for it.");
    NSString *range = [NSString stringWithFormat:@"%@%@PersistentKeepalive = 20-30\n", head, peer];
    XCTAssertNil([SRPWireGuardClient engineSettingsFromConfig:range amnezia:NO error:&error]);
    XCTAssertTrue([error containsString:@"a PersistentKeepalive range"]);
    XCTAssertNotNil([SRPWireGuardClient engineSettingsFromConfig:range amnezia:YES error:&error]);
}

// AmneziaWG's manual configuration: the AmneziaWG 3 fields and header ranges in the generated file; saved with the header
// protection key in the Keychain; older profiles' numeric headers read back as text
- (void)testAmneziaWGManualFieldsAndStorage {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"amnezia";
    model.server = @"vpn.example.com";
    model.wgPrivateKey = @"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    model.wgPeerPublicKey = @"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
    model.wgAddress = @"10.67.0.2/32";
    model.wgS1 = 64;
    model.wgS4 = 24;
    model.wgH1 = @"1100000000-1199999999";
    model.wgH4 = @" 1400000000 ";
    model.wgHeaderProtectionKey = @"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
    model.wgContentPaddingAddition = @"8-64";
    model.wgRekeyTimeout = @"4-6";
    model.wgMaxHandshakeAttempts = @"18-22";
    model.wgRandomTrailers = YES;
    NSString *effective = [model wgEffectiveConfig];
    for (NSString *line in @[@"S1 = 64", @"S4 = 24", @"H1 = 1100000000-1199999999", @"H4 = 1400000000",
                             @"HeaderProtectionKey = AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=", @"ContentPaddingAddition = 8-64",
                             @"RekeyTimeout = 4-6", @"MaxHandshakeAttempts = 18-22", @"RandomTrailers = on", @"Endpoint = vpn.example.com:51820"]) {
        XCTAssertTrue([effective containsString:[line stringByAppendingString:@"\n"]], @"%@", line);
    }
    XCTAssertFalse([effective containsString:@"DisableCookies"]);
    NSString *error = nil;
    XCTAssertNotNil([SRPWireGuardClient engineSettingsFromConfig:[effective stringByReplacingOccurrencesOfString:@"vpn.example.com" withString:@"192.0.2.7"]
                                                         amnezia:YES error:&error], @"%@", error);
    NSDictionary *stored = [CheckConnectData storedParametersForProfile:model];
    @try {
        XCTAssertNil(stored[@"wg_header_protection_key"]);
        XCTAssertFalse([[stored description] containsString:@"AwMDAwMD"], @"The header protection key stays in the Keychain");
        XCTAssertEqualObjects(stored[@"wg_h1"], @"1100000000-1199999999");
        NodeModel *loaded = [CheckConnectData getModalForDic:stored];
        XCTAssertEqualObjects(loaded.wgHeaderProtectionKey, model.wgHeaderProtectionKey);
        XCTAssertEqualObjects(loaded.wgH1, @"1100000000-1199999999");
        XCTAssertEqualObjects(loaded.wgContentPaddingAddition, @"8-64");
        XCTAssertEqualObjects(loaded.wgMaxHandshakeAttempts, @"18-22");
        XCTAssertTrue(loaded.wgRandomTrailers);
        XCTAssertFalse(loaded.wgDisableCookies);
        XCTAssertEqualObjects([loaded wgEffectiveConfig], effective);
        NSMutableDictionary *older = [stored mutableCopy];
        older[@"wg_h2"] = @1200000000;
        older[@"wg_h3"] = @0;
        NodeModel *old = [CheckConnectData getModalForDic:older];
        XCTAssertEqualObjects(old.wgH2, @"1200000000");
        XCTAssertNil(old.wgH3);
    } @finally {
        if (model.wgSecretRef.length > 0) [SRPKeychain deletePasswordForKey:model.wgSecretRef];
    }
    [model clearWireGuardSettings];
    XCTAssertNil(model.wgH1);
    XCTAssertNil(model.wgHeaderProtectionKey);
    XCTAssertFalse(model.wgRandomTrailers);
}

// AmneziaWG's Manual Configuration: every row of the four groups is its own field, and editing it sets that value
- (void)testAmneziaWGManualConfigurationRows {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"amnezia";
    UITableViewController *screen = [[NSClassFromString(@"SRPWGConfigViewController") alloc] initWithNodeModel:model];
    [screen loadViewIfNeeded];
    NSArray<NSArray<NSString *> *> *expected = @[
        @[@"Private Key", @"Public Key", @"Address", @"DNS"],
        @[@"Server Public Key", @"Preshared Key", @"AllowedIPs", @"Keepalive"],
        @[@"S1", @"S2", @"S3", @"S4", @"H1", @"H2", @"H3", @"H4", @"Header Protection Key", @"Random Trailers"],
        @[@"Jc", @"Jmin", @"Jmax", @"I1", @"I2", @"I3", @"I4", @"I5", @"Content Padding", @"Rekey After Time", @"Rekey Timeout",
          @"Reject After Time", @"Keepalive Timeout", @"Max Handshake Attempts", @"Disable Cookies"]];
    XCTAssertEqual([screen numberOfSectionsInTableView:screen.tableView], (NSInteger)expected.count);
    for (NSUInteger section = 0; section < expected.count; section++) {
        NSMutableArray<NSString *> *titles = [NSMutableArray new];
        NSInteger rows = [screen tableView:screen.tableView numberOfRowsInSection:section];
        for (NSInteger row = 0; row < rows; row++) {
            UITableViewCell *cell = [screen tableView:screen.tableView cellForRowAtIndexPath:[NSIndexPath indexPathForRow:row inSection:section]];
            [titles addObject:cell.textLabel.text ?: @""];
        }
        XCTAssertEqualObjects(titles, expected[section], @"section %lu", (unsigned long)section);
    }
    // Typing into the S1 and Jc rows sets S1 and Jc, not the server's key
    NSDictionary<NSIndexPath *, NSString *> *typed = @{[NSIndexPath indexPathForRow:0 inSection:2]: @"64",
                                                       [NSIndexPath indexPathForRow:0 inSection:3]: @"4",
                                                       [NSIndexPath indexPathForRow:4 inSection:2]: @"1100000000-1199999999"};
    for (NSIndexPath *path in typed) {
        UITableViewCell *cell = [screen tableView:screen.tableView cellForRowAtIndexPath:path];
        UITextField *field = (UITextField *)cell.accessoryView;
        XCTAssertTrue([field isKindOfClass:UITextField.class]);
        field.text = typed[path];
        [field sendActionsForControlEvents:UIControlEventEditingChanged];
    }
    XCTAssertEqual(model.wgS1, 64);
    XCTAssertEqual(model.wgJc, 4);
    XCTAssertEqualObjects(model.wgH1, @"1100000000-1199999999");
    XCTAssertNil(model.wgPeerPublicKey);
    // WireGuard's own profile: the two groups of keys only
    NodeModel *plain = [NodeModel new];
    plain.protocolType = @"wireguard";
    UITableViewController *wireguard = [[NSClassFromString(@"SRPWGConfigViewController") alloc] initWithNodeModel:plain];
    [wireguard loadViewIfNeeded];
    XCTAssertEqual([wireguard numberOfSectionsInTableView:wireguard.tableView], 2);
}

// The tunnel's name servers: the file's; without any, 1.1.1.1 and 1.0.0.1 for a file that sends all IPv4 traffic through the
// tunnel (iOS has no other server to ask then) and none for a split tunnel, for WireGuard and AmneziaWG alike
- (void)testWireGuardNameServersOfAFileWithoutDNS {
    NSString *(^conf)(NSString *, NSString *) = ^(NSString *dns, NSString *allowed) {
        return [NSString stringWithFormat:@"[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.66.66.2/32\n%@\n"
                "[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nEndpoint = 192.0.2.7:51820\n%@", dns, allowed];
    };
    NSArray *(^servers)(NSString *, BOOL) = ^NSArray *(NSString *text, BOOL amnezia) {
        NSString *error = nil;
        NSDictionary *settings = [SRPWireGuardClient engineSettingsFromConfig:text amnezia:amnezia error:&error];
        XCTAssertNotNil(settings, @"%@", error);
        return settings[@"dnsServers"];
    };
    NSArray *defaults = @[@"1.1.1.1", @"1.0.0.1"];
    XCTAssertEqualObjects(servers(conf(@"DNS = 9.9.9.9, 2620:fe::fe\n", @"AllowedIPs = 0.0.0.0/0\n"), NO), (@[@"9.9.9.9", @"2620:fe::fe"]));
    XCTAssertEqualObjects(servers(conf(@"", @"AllowedIPs = 0.0.0.0/0\n"), NO), defaults);
    XCTAssertEqualObjects(servers(conf(@"", @"AllowedIPs = 10.66.66.0/24, 0.0.0.0/0, ::/0\n"), NO), defaults);
    XCTAssertEqualObjects(servers(conf(@"", @""), NO), defaults, @"Without AllowedIPs the tunnel takes all IPv4 traffic");
    XCTAssertEqualObjects(servers(conf(@"", @"AllowedIPs = ::/0\n"), NO), defaults, @"Without an IPv4 entry too");
    XCTAssertEqualObjects(servers(conf(@"", @"AllowedIPs = 10.66.66.0/24\n"), NO), @[], @"A split tunnel keeps the phone's own servers");
    XCTAssertEqualObjects(servers(conf(@"", @"AllowedIPs = 0.0.0.0/1, 128.0.0.0/1\n"), NO), @[]);
    XCTAssertEqualObjects(servers(conf(@"", @"AllowedIPs = 0.0.0.0/0\n"), YES), defaults, @"AmneziaWG too");
    XCTAssertEqualObjects(servers(conf(@"", @"AllowedIPs = 10.66.66.0/24\n"), YES), @[]);
    XCTAssertEqualObjects(servers(conf(@"DNS = 9.9.9.9\n", @"AllowedIPs = 0.0.0.0/0\n"), YES), @[@"9.9.9.9"]);
    // Keys typed in Manual Configuration, with DNS and AllowedIPs left empty: the generated file sends all IPv4 traffic
    NodeModel *model = [NodeModel new];
    model.protocolType = @"wireguard";
    model.server = @"192.0.2.7";
    model.wgPrivateKey = @"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    model.wgPeerPublicKey = @"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
    model.wgAddress = @"10.66.66.2/32";
    XCTAssertEqualObjects(servers([model wgEffectiveConfig], NO), defaults);
    model.wgDNS = @"8.8.8.8";
    XCTAssertEqualObjects(servers([model wgEffectiveConfig], NO), @[@"8.8.8.8"]);
}

// A WireGuard profile refuses an AmneziaWG file at import, naming the protocol to use; an AmneziaWG profile takes it
- (void)testWireGuardImportRefusesAmneziaWGFiles {
    NSString *conf = @"[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.67.0.2/32\nS1 = 64\n\n"
                      "[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nEndpoint = vpn.example.com:51830\nAllowedIPs = 0.0.0.0/0\n";
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
    SEL import = NSSelectorFromString(@"handleImportedText:mode:");
    for (NSString *type in @[@"wireguard", @"amnezia"]) {
        NodeModel *model = [NodeModel new];
        [NSClassFromString(@"SRPProtocolViewController") applyProtocol:type toModel:model];
        CreateVC *create = [self profileEditorHostForModel:model saved:[NSMutableArray new]];
        UIViewController *editor = [self profileEditorOfHost:create];
        NodeModel *edited = [editor valueForKey:@"modal"];
        [editor performSelector:import withObject:conf withObject:@"wg"];
        if ([type isEqualToString:@"wireguard"]) {
            XCTAssertNil(edited.wgConfig);
        } else {
            XCTAssertEqualObjects(edited.wgConfig, conf);
            XCTAssertEqualObjects(edited.port, @"51830");
        }
    }
#pragma clang diagnostic pop
}

// An SSH profile without a port uses SSH's own port; other protocols keep theirs
- (void)testSSHProfileWithoutPortUsesPort22 {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"ssh";
    model.port = @"";
    XCTAssertEqualObjects(model.port, @"22");
    model.protocolType = @"sstp";
    XCTAssertEqualObjects(model.port, @"443");
}

// Every protocol that carries its login in the tunnel URI gets the password as typed: ":" and spaces at the ends
// survive, and "?" or letters outside ASCII (a "/" in plain base64) no longer end the URI's user part. The URI is the
// one sent in the provider configuration; the tunnel reads it with NSURL and credentialsFromTunnelURIUser:.
- (void)testTunnelURIKeepsPasswordsWithAnyCharacter {
    XCTAssertTrue([[PDBase64 encode:@"vpnuser:?"] containsString:@"/"]);
    NSArray<NSString *> *passwords = @[@"a:b:c", @"?", @"???", @"a/b", @"  edges  ", @" p:?/ ", @"ğüşİÖç", @"пароль",
                                       @"رمز عبور", @"密码?", @">"];
    for (NSString *type in @[@"sstp", @"softether", @"openconnect", @"ssh", @"openvpn", @"wireguard", @"amnezia", @"aether"]) {
        for (NSString *password in passwords) {
            PDVPNManager *manager = [PDVPNManager new];
            NSDictionary *server = @{@"type": type, @"username": @"vpnuser", @"password": password, @"address": @"vpn.example.com", @"port": @"443"};
            NSURL *url = [NSURL URLWithString:[manager configurationForServer:server][@"uri"]];
            XCTAssertEqualObjects(url.scheme, type);
            XCTAssertEqualObjects(url.host, @"vpn.example.com", @"%@ %@", type, password);
            XCTAssertNil(url.password, @"%@ %@", type, password);
            XCTAssertEqualObjects([PDVPNManager credentialsFromTunnelURIUser:url.user], (@[@"vpnuser", password]), @"%@ %@", type, password);
        }
    }
    // A URI saved by an older version carries plain base64 ("+" but never "-" or "_")
    NSString *plain = [PDBase64 encode:@" vpnuser  :>"];
    XCTAssertTrue([plain containsString:@"+"]);
    NSURL *saved = [NSURL URLWithString:[NSString stringWithFormat:@"sstp://%@@vpn.example.com:443?t=1", plain]];
    XCTAssertEqualObjects([PDVPNManager credentialsFromTunnelURIUser:saved.user], (@[@"vpnuser", @">"]));
    XCTAssertNil([PDVPNManager credentialsFromTunnelURIUser:nil]);
    XCTAssertNil([PDVPNManager credentialsFromTunnelURIUser:@"!!!"]);
    XCTAssertNil([PDVPNManager credentialsFromTunnelURIUser:[PDBase64 encode:@"no colon"]]);
}

/// MS-CHAP hashes the password as UTF-16LE (srp_utf16le.h, used by lwIP's chap_ms.c and by the SSTP crypto binding):
/// RFC 2759's example, a Persian password with a Latin-1 letter and an emoji (reference values from Python's
/// encode("utf-16-le") and MD4), bytes that are not UTF-8 (one character per byte, as before) and a full buffer.
- (void)testMsChapPasswordIsHashedAsUTF16LE {
    NSData *(^utf16)(NSData *, int) = ^NSData *(NSData *in, int room) {
        unsigned char out[512];
        int written = srp_utf8_to_utf16le(in.bytes, (int)in.length, out, MIN(room, (int)sizeof(out)));
        return [NSData dataWithBytes:out length:(NSUInteger)written];
    };
    NSString *(^hex)(NSData *) = ^NSString *(NSData *data) {
        NSMutableString *text = [NSMutableString new];
        const unsigned char *bytes = data.bytes;
        for (NSUInteger i = 0; i < data.length; i++) [text appendFormat:@"%02X", bytes[i]];
        return text;
    };
    NSString *(^ntHash)(NSString *) = ^NSString *(NSString *password) {
        NSData *unicode = utf16([password dataUsingEncoding:NSUTF8StringEncoding], 512);
        unsigned char digest[CC_MD4_DIGEST_LENGTH];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        CC_MD4(unicode.bytes, (CC_LONG)unicode.length, digest);
#pragma clang diagnostic pop
        return hex([NSData dataWithBytes:digest length:sizeof(digest)]);
    };
    XCTAssertEqualObjects(ntHash(@"clientPass"), @"44EBBA8D5312B8D611474411F56989AE");   // RFC 2759, section 9.2
    NSString *persian = @"پسورد-é\U0001F600";
    XCTAssertEqualObjects(hex(utf16([persian dataUsingEncoding:NSUTF8StringEncoding], 512)), @"7E063306480631062F062D00E9003DD800DE");
    XCTAssertEqualObjects(ntHash(persian), @"8084B844A55A83B712C19EC8B32A39A0");
    // A lone Latin-1 byte, an overlong "/" and a cut sequence: one character per byte
    const unsigned char raw[] = {0xE9, 0xC0, 0xAF, 0x41, 0xE2, 0x82};
    XCTAssertEqualObjects(hex(utf16([NSData dataWithBytes:raw length:sizeof(raw)], 512)), @"E900C000AF004100E2008200");
    // Only whole characters fit
    XCTAssertEqualObjects(hex(utf16([@"ab\U0001F600" dataUsingEncoding:NSUTF8StringEncoding], 6)), @"61006200");
    // Java's modified UTF-8 (the Android app's JNI) writes the emoji as two 3-byte surrogates: the same UTF-16 pair
    const unsigned char cesu[] = {0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80};
    XCTAssertEqualObjects(hex(utf16([NSData dataWithBytes:cesu length:sizeof(cesu)], 512)), @"3DD800DE");
    // The second attempt after a refusal: each byte widened, as SoftEther and pppd hash it
    unsigned char widened[16];
    int widenedLength = srp_mschap_password_unicode("\xC3\xA9" "a", 3, widened, sizeof(widened), 1);
    XCTAssertEqualObjects(hex([NSData dataWithBytes:widened length:(NSUInteger)widenedLength]), @"C300A9006100");
    XCTAssertEqualObjects(hex(utf16([@"éa" dataUsingEncoding:NSUTF8StringEncoding], 512)), @"E9006100");
}

/// Psiphon is no longer in the app: a stored Psiphon profile is dropped when the list loads, and the list is saved without it
- (void)testStoredPsiphonProfilesAreDroppedAndSavedAway {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    id original = [defaults objectForKey:@"nodeArray"];
    [defaults setObject:@[@{@"type": @"psiphon", @"desc": @"Old Psiphon", @"node_id": @"PSI-1", @"psi_entry": @"00"},
                          @{@"type": @"sstp", @"desc": @"Kept", @"node_id": @"SSTP-1", @"address": @"vpn.example.com", @"port": @"443"}]
                 forKey:@"nodeArray"];
    NSArray<NodeModel *> *profiles = [userNodeData shareInstance].nodeArray;
    NSArray *stored = [defaults objectForKey:@"nodeArray"];
    original ? [defaults setObject:original forKey:@"nodeArray"] : [defaults removeObjectForKey:@"nodeArray"];
    XCTAssertEqualObjects([profiles valueForKey:@"desc"], @[@"Kept"]);
    XCTAssertEqual(stored.count, 1u);
    XCTAssertEqualObjects(stored.firstObject[@"desc"], @"Kept");
}

/// Aether's Private mode is no longer in the app: a stored Private profile is dropped when the list loads, with its
/// Keychain entry, and the list is saved without it; the profile that stays loses the mode it was saved with
- (void)testStoredAetherPrivateProfilesAreDroppedAndSavedAway {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    id original = [defaults objectForKey:@"nodeArray"];
    NSString *keys = [@"srp-test-" stringByAppendingString:NSUUID.UUID.UUIDString];
    XCTAssertTrue([SRPKeychain setPassword:@"{\"private_key\":\"cHJpdmF0ZQ==\"}" forKey:keys]);
    [defaults setObject:@[@{@"type": @"aether", @"desc": @"Old Private", @"node_id": @"AE-1", @"ae_mode": @"private",
                            @"address": @"vpn.example.com", @"port": @"51820", @"wg_secret_ref": keys},
                          @{@"type": @"aether", @"desc": @"Kept", @"node_id": @"AE-2", @"ae_mode": @"public",
                            @"ae_transport": @"masque-h2"}]
                 forKey:@"nodeArray"];
    NSArray<NodeModel *> *profiles = [userNodeData shareInstance].nodeArray;
    NSArray *stored = [defaults objectForKey:@"nodeArray"];
    original ? [defaults setObject:original forKey:@"nodeArray"] : [defaults removeObjectForKey:@"nodeArray"];
    XCTAssertEqualObjects([profiles valueForKey:@"desc"], @[@"Kept"]);
    XCTAssertEqual(stored.count, 1u);
    XCTAssertEqualObjects(stored.firstObject[@"desc"], @"Kept");
    XCTAssertEqualObjects(stored.firstObject[@"ae_transport"], @"masque-h2");
    XCTAssertNil(stored.firstObject[@"ae_mode"]);
    XCTAssertTrue(![SRPKeychain passwordForKey:keys] ||
                  [[defaults arrayForKey:@"SRPRetiredCredentialKeys"] containsObject:keys]);
    [SRPKeychain deletePasswordForKey:keys];
}

- (void)testClearingProxyPasswordDropsReferenceFromSavedAndConnectionOptions {
    NodeModel *profile = [NodeModel new];
    profile.proxyMode = 1;
    profile.proxyAddress = @"proxy.example.com";
    profile.proxyPort = @"8080";
    profile.proxyPassword = @"dummy proxy password";
    NSDictionary *stored = [CheckConnectData storedParametersForProfile:profile];
    NSString *reference = stored[@"proxy_pass_ref"];
    XCTAssertGreaterThan(reference.length, 0U);
    if (!reference.length) return;
    @try {
        profile = [CheckConnectData getModalForDic:stored];
        XCTAssertEqualObjects(profile.proxyPassword, @"dummy proxy password");
        profile.proxyPassword = @"";
        NSDictionary *cleared = [CheckConnectData storedParametersForProfile:profile];
        XCTAssertNotNil(cleared);
        XCTAssertNil(cleared[@"proxy_pass_ref"]);
        XCTAssertEqualObjects([SRPKeychain passwordForKey:reference], @"dummy proxy password");

        NodeModel *reloaded = [CheckConnectData getModalForDic:cleared];
        XCTAssertNotNil(reloaded);
        XCTAssertNil([CheckConnectData checkConnectParmer:reloaded][@"proxy_pass_ref"]);
    } @finally {
        [SRPKeychain deletePasswordForKey:reference];
    }
}

/// The WARP+ license is a credential: the list keeps only its Keychain key, a license an older build saved with the
/// profile moves to the Keychain when the list loads, and the entry leaves with the license or with the profile
- (void)testAetherLicenseIsKeptInTheKeychain {
    NSString *license = @"00000000-00000000-00000000";
    NodeModel *model = [NodeModel new];
    [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"aether" toModel:model];
    model.aetherLicense = license;
    NSDictionary *stored = [CheckConnectData storedParametersForProfile:model];
    NSString *ref = stored[@"ae_license_ref"];
    @try {
        XCTAssertNil(stored[@"ae_license"], @"The list never holds the license itself");
        XCTAssertGreaterThan(ref.length, 0u);
        XCTAssertEqualObjects([SRPKeychain passwordForKey:ref], license);
        XCTAssertEqualObjects([CheckConnectData getModalForDic:stored].aetherLicense, license);
        XCTAssertEqualObjects([CheckConnectData checkConnectParmer:model][@"ae_license"], license, @"Connecting still gets it");
        XCTAssertEqualObjects([CheckConnectData connectParametersForProfile:model amongProfiles:@[model]][@"ae_license_ref"], ref);
        // The old entry remains usable until the list containing the cleared profile is committed.
        model.aetherLicense = @"";
        XCTAssertNil([CheckConnectData storedParametersForProfile:model][@"ae_license_ref"]);
        XCTAssertEqualObjects([SRPKeychain passwordForKey:ref], license);
    } @finally {
        if (ref.length > 0) [SRPKeychain deletePasswordForKey:ref];
    }

    // A list an older build saved, with the license in it: loading moves it to the Keychain and saves the list again
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    id original = [defaults objectForKey:@"nodeArray"];
    [defaults setObject:@[@{@"type": @"aether", @"desc": @"Older", @"node_id": @"AE-3", @"ae_license": license}] forKey:@"nodeArray"];
    NSArray<NodeModel *> *profiles = [userNodeData shareInstance].nodeArray;
    NSDictionary *saved = [defaults arrayForKey:@"nodeArray"].firstObject;
    original ? [defaults setObject:original forKey:@"nodeArray"] : [defaults removeObjectForKey:@"nodeArray"];
    NSString *moved = saved[@"ae_license_ref"];
    @try {
        XCTAssertEqualObjects(profiles.firstObject.aetherLicense, license);
        XCTAssertNil(saved[@"ae_license"]);
        XCTAssertGreaterThan(moved.length, 0u);
        XCTAssertEqualObjects([SRPKeychain passwordForKey:moved], license);
        // Deleting the profile takes the entry along
        [CheckConnectData deleteStoredSecretsOfProfile:profiles.firstObject];
        XCTAssertNil([SRPKeychain passwordForKey:moved]);
    } @finally {
        if (moved.length > 0) [SRPKeychain deletePasswordForKey:moved];
    }
}

- (void)testAetherCloseCanReleaseTheProviderOnItsWorker {
    __weak SRPAetherClient *weakClient;
    @autoreleasepool {
        SRPAetherClient *client = [SRPAetherClient new];
        weakClient = client;
        [client setValue:@[[NSData data]] forKey:@"pendingPackets"];
        [client setValue:^{ (void)[client description]; } forKey:@"injectionCompletion"];
        [client close];
    }
    XCTestExpectation *released = [self expectationWithDescription:@"Aether closes without reentering its worker synchronously"];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 300 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        XCTAssertNil(weakClient);
        [released fulfill];
    });
    [self waitForExpectations:@[released] timeout:2];
}

- (void)testWaterWallCloseCanReleaseTheProviderOnItsWorker {
    __weak SRPWaterWallClient *weakClient;
    @autoreleasepool {
        SRPWaterWallClient *client = [SRPWaterWallClient new];
        weakClient = client;
        [client setValue:@[[NSData data]] forKey:@"pendingPackets"];
        [client setValue:^{ (void)[client description]; } forKey:@"injectionCompletion"];
        [client close];
    }
    XCTestExpectation *released = [self expectationWithDescription:@"WaterWall closes without reentering its worker synchronously"];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 300 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        XCTAssertNil(weakClient);
        [released fulfill];
    });
    [self waitForExpectations:@[released] timeout:2];
}

- (void)startWaterWallLifecycleClient:(SRPWaterWallLifecycleTestClient *)client
                             failure:(SRPWaterWallFailureBlock)failure {
    client.switchToWifi = NO;
    [client startWithOutputCallback:^(NSData *packet, int family) {
        (void)packet;
        (void)family;
    } networkSettingsCallback:^(NEPacketTunnelNetworkSettings *setting, void (^completion)(NSError *error)) {
        (void)setting;
        completion(nil);
    } connectedCallback:nil failureCallback:failure];
}

- (void)testWaterWallRetryLimitAndManualDisconnect {
    SRPWaterWallLifecycleTestClient *limited = [SRPWaterWallLifecycleTestClient new];
    limited.retryTimes = 2;
    limited.failuresBeforeSuccess = NSIntegerMax;
    XCTestExpectation *terminal = [self expectationWithDescription:@"WaterWall exhausts its configured retry budget"];
    __block NSString *terminalReason;
    [self startWaterWallLifecycleClient:limited failure:^(NSString *reason) {
        terminalReason = reason;
        [terminal fulfill];
    }];
    [self waitForExpectations:@[terminal] timeout:7];
    XCTAssertEqual(limited.runtimeStarts, 3);
    XCTAssertTrue([terminalReason containsString:@"after 2 attempts"]);
    XCTAssertTrue([[limited valueForKey:@"closed"] boolValue]);

    SRPWaterWallLifecycleTestClient *manual = [SRPWaterWallLifecycleTestClient new];
    manual.retryTimes = 5;
    manual.failuresBeforeSuccess = NSIntegerMax;
    __block NSString *manualFailure;
    [self startWaterWallLifecycleClient:manual failure:^(NSString *reason) {
        manualFailure = reason;
    }];
    XCTestExpectation *pending = [self expectationWithDescription:@"A retry is pending before the user disconnects"];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        XCTAssertTrue([[manual valueForKey:@"reconnectPending"] boolValue]);
        [manual closeAndWait];
        [pending fulfill];
    });
    [self waitForExpectations:@[pending] timeout:2];
    XCTestExpectation *suppressed = [self expectationWithDescription:@"The pending retry is cancelled"];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2400 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        XCTAssertEqual(manual.runtimeStarts, 1);
        XCTAssertNil(manualFailure);
        [suppressed fulfill];
    });
    [self waitForExpectations:@[suppressed] timeout:4];
}

- (void)testWaterWallReconnectCanBeDisabled {
    SRPWaterWallLifecycleTestClient *client = [SRPWaterWallLifecycleTestClient new];
    client.autoReconnect = NO;
    client.retryTimes = 5;
    client.failuresBeforeSuccess = NSIntegerMax;
    XCTestExpectation *terminal = [self expectationWithDescription:@"Disabled auto-reconnect reports a terminal failure"];
    [self startWaterWallLifecycleClient:client failure:^(NSString *reason) {
        XCTAssertTrue([reason containsString:@"Injected runtime failure"]);
        [terminal fulfill];
    }];
    [self waitForExpectations:@[terminal] timeout:2];
    XCTAssertEqual(client.runtimeStarts, 1);
    XCTAssertTrue([[client valueForKey:@"closed"] boolValue]);
}

- (void)testWaterWallHealthProbeDoesNotDisconnectActiveTraffic {
    SRPWaterWallClient *client = [SRPWaterWallClient new];
    client.autoReconnect = NO;
    __block NSString *failure;
    [client setValue:[^(NSString *reason) { failure = reason; } copy] forKey:@"failureCb"];
    [client setValue:@YES forKey:@"up"];
    [client setValue:@4 forKey:@"probeStage"];
    [client setValue:@(NSProcessInfo.processInfo.systemUptime) forKey:@"lastOutputAt"];
    [client healthProbeFailed:@"synthetic probe failure"];
    XCTAssertNil(failure);
    XCTAssertEqual([[client valueForKey:@"probeStage"] integerValue], 3);

    [client setValue:@(NSProcessInfo.processInfo.systemUptime - 20) forKey:@"lastOutputAt"];
    [client setValue:@4 forKey:@"probeStage"];
    [client healthProbeFailed:@"idle probe failure"];
    XCTAssertEqualObjects(failure, @"idle probe failure");
    XCTAssertTrue([[client valueForKey:@"closed"] boolValue]);
}

// A chain WaterWall refuses when it builds it ends the VPN with WaterWall's reason instead of being retried for ever
- (void)testWaterWallRefusedProfileEndsWithWaterWallsReason {
    SRPWaterWallClient *client = [SRPWaterWallClient new];
    client.autoReconnect = YES;
    client.coreJSON = @"{}";
    client.nodesJSON = @"{}";
    __block NSString *failure = nil;
    XCTestExpectation *ended = [self expectationWithDescription:@"refused"];
    [client setValue:[^(NSString *reason) { failure = reason; [ended fulfill]; } copy] forKey:@"failureCb"];
    [client setValue:@[[client currentCandidate]] forKey:@"candidates"];
    [client startRuntimeLocked];
    const char *fatal = "2026-11-20 09:25:40.146 FATAL JSON Error: VlessClient->settings->target-address (string field) is required";
    SRPTestWWCallbacks.log(SRPTestWWCallbacks.context, 5, fatal, strlen(fatal));
    const char *next = "2026-11-20 09:25:40.147 FATAL NodeManager: node startup failure: node (\"<restricted>\") create() returned NULL handle";
    SRPTestWWCallbacks.log(SRPTestWWCallbacks.context, 5, next, strlen(next));
    SRPTestWWCallbacks.failure(SRPTestWWCallbacks.context, 1, "WaterWall runtime stopped with an error");
    [self waitForExpectations:@[ended] timeout:2];
    XCTAssertEqualObjects(failure, @"WaterWall refused the profile: JSON Error: VlessClient->settings->target-address (string field) is required");
    XCTAssertTrue([[client valueForKey:@"closed"] boolValue]);
    XCTAssertFalse([[client valueForKey:@"reconnectPending"] boolValue]);
    [client closeAndWait];
}

- (void)testWaterWallLocalHandshakesDoNotHideAStalledServer {
    SRPWaterWallClient *client = [SRPWaterWallClient new];
    client.coreJSON = @"{}";
    client.nodesJSON = @"{}";
    [client startRuntimeLocked];
    // A SYN-ACK or reset comes from the device's own TCP stack, not the server
    NSMutableData *synAck = [NSMutableData dataWithLength:40];
    uint8_t *bytes = synAck.mutableBytes;
    bytes[0] = 0x45;
    bytes[3] = 40;
    bytes[9] = IPPROTO_TCP;
    bytes[32] = 0x50;
    bytes[33] = 0x12;
    SRPTestWWCallbacks.packet(SRPTestWWCallbacks.context, synAck.bytes, synAck.length);
    XCTAssertEqual([[client valueForKey:@"lastOutputAt"] doubleValue], 0);
    NSMutableData *payload = [NSMutableData dataWithLength:41];
    bytes = payload.mutableBytes;
    bytes[0] = 0x45;
    bytes[3] = 41;
    bytes[9] = IPPROTO_TCP;
    bytes[32] = 0x50;
    bytes[33] = 0x18;
    SRPTestWWCallbacks.packet(SRPTestWWCallbacks.context, payload.bytes, payload.length);
    XCTAssertGreaterThan([[client valueForKey:@"lastOutputAt"] doubleValue], 0);
    [client closeAndWait];
}

- (void)testWaterWallProbeBackpressureRetriesWithoutReconnect {
    SRPWaterWallClient *client = [SRPWaterWallClient new];
    client.coreJSON = @"{}";
    client.nodesJSON = @"{}";
    [client startRuntimeLocked];
    [client setValue:@YES forKey:@"up"];
    SRPTestWWSubmitCalls = 0;
    SRPTestWWSubmitResult = -EAGAIN;
    NSMutableData *packet = [NSMutableData dataWithLength:40];
    ((uint8_t *)packet.mutableBytes)[0] = 0x45;
    [client submitProbePacket:packet];
    XCTAssertEqual([[client valueForKey:@"pendingProbePackets"] count], 1U);
    XCTAssertFalse([[client valueForKey:@"closed"] boolValue]);
    SRPTestWWSubmitResult = 0;
    XCTestExpectation *drained = [self expectationWithDescription:@"A queued health probe drains after backpressure"];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        XCTAssertEqual(SRPTestWWSubmitCalls, 2U);
        XCTAssertEqual([[client valueForKey:@"pendingProbePackets"] count], 0U);
        XCTAssertTrue([[client valueForKey:@"up"] boolValue]);
        XCTAssertFalse([[client valueForKey:@"closed"] boolValue]);
        XCTAssertFalse([[client valueForKey:@"reconnectPending"] boolValue]);
        XCTAssertEqualObjects([client valueForKey:@"failedAttempts"], @0);
        [client closeAndWait];
        [drained fulfill];
    });
    [self waitForExpectations:@[drained] timeout:2];
}

// Build a DNS response for the query the client actually sent, including its transaction ID.
static NSData *SRPTestWWDNSReply(NSData *query, NSString *source) {
    if (query.length < 40) return nil;
    NSMutableData *reply = [query mutableCopy];
    const uint8_t answer[] = {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1};
    [reply appendBytes:answer length:sizeof(answer)];
    uint8_t *bytes = reply.mutableBytes;
    memcpy(bytes + 16, bytes + 12, 4);
    inet_pton(AF_INET, source.UTF8String, bytes + 12);
    uint16_t sourcePort = htons(53), destinationPort = htons(12353);
    memcpy(bytes + 20, &sourcePort, 2);
    memcpy(bytes + 22, &destinationPort, 2);
    uint16_t total = htons((uint16_t)reply.length), udpLength = htons((uint16_t)(reply.length - 20));
    memcpy(bytes + 2, &total, 2);
    memcpy(bytes + 24, &udpLength, 2);
    bytes[30] |= 0x80;
    bytes[35] = 1;
    return reply;
}

- (void)testWaterWallUDPOnlyProbesTheRemoteDNSOverAStreamCarrier {
    NSArray *nodes = @[@{@"type": @"VmessClient", @"settings": @{@"proto": @"UDP"}},
                       @{@"type": @"TcpConnector"}];
    SRPWaterWallCandidate *candidate = [SRPWaterWallCandidate new];
    [candidate configureProbesForNodes:nodes options:@{@"ww_dns_probe_ip": @"192.0.2.53"} fakeDNS:YES];
    XCTAssertFalse(candidate.probeTCP);
    XCTAssertTrue(candidate.probeUDP);
    XCTAssertEqualObjects(candidate.dnsServers, (@[@"198.18.0.2"]));
    XCTAssertEqualObjects(candidate.dnsProbeAddress, @"192.0.2.53");

    SRPWaterWallLifecycleTestClient *client = [SRPWaterWallLifecycleTestClient new];
    [client applyCandidate:candidate];
    [client beginDataPlaneProbe];
    NSData *query = client.lastProbePacket;
    XCTAssertEqualObjects([client valueForKey:@"probeStage"], @2);
    const uint32_t destination = inet_addr("192.0.2.53");
    NSData *expected = [NSData dataWithBytes:&destination length:4];
    XCTAssertGreaterThanOrEqual(query.length, 40U);
    if (query.length >= 40) XCTAssertEqualObjects([query subdataWithRange:NSMakeRange(16, 4)], expected);
    [client handleProbePacket:SRPTestWWDNSReply(query, @"198.18.0.2")];
    XCTAssertEqualObjects([client valueForKey:@"probeStage"], @2, @"A local fake DNS answer cannot validate the remote path");
    [client handleProbePacket:SRPTestWWDNSReply(query, @"192.0.2.53")];
    XCTNSPredicateExpectation *connected = [[XCTNSPredicateExpectation alloc]
        initWithPredicate:[NSPredicate predicateWithFormat:@"up == YES"] object:client];
    [self waitForExpectations:@[connected] timeout:2];
    XCTAssertNotNil([client valueForKey:@"healthTimer"]);
    [client stopProbe];
    [client closeAndWait];
}

- (void)testWaterWallUDPProbeSelectionKeepsMixedAndTCPOnlyBehavior {
    SRPWaterWallCandidate *candidate = [SRPWaterWallCandidate new];
    NSDictionary *dynamic = @{@"type": @"VmessClient", @"settings": @{@"protocol": @"dest_context->protocol"}};
    NSDictionary *combined = @{@"type": @"TcpUdpConnector"};
    [candidate configureProbesForNodes:@[dynamic, combined] options:@{} fakeDNS:YES];
    XCTAssertTrue(candidate.probeTCP && candidate.probeUDP);
    XCTAssertEqualObjects(candidate.dnsProbeAddress, @"198.18.0.2");
    [candidate configureProbesForNodes:@[dynamic, @{@"type": @"TcpConnector"}] options:@{} fakeDNS:YES];
    XCTAssertTrue(candidate.probeTCP && !candidate.probeUDP);
    [candidate configureProbesForNodes:@[@{@"type": @"HttpProxyClient"}, combined] options:@{} fakeDNS:YES];
    XCTAssertTrue(candidate.probeTCP && !candidate.probeUDP);
}

- (void)testWaterWallUDPOnlyFailsWhenThePeerDoesNotRespond {
    SRPWaterWallCandidate *candidate = [SRPWaterWallCandidate new];
    [candidate configureProbesForNodes:@[@{@"type": @"VlessClient", @"settings": @{@"protocol": @"udp-associate"}},
                                         @{@"type": @"TcpConnector"}]
                                options:@{} fakeDNS:YES];
    SRPWaterWallLifecycleTestClient *client = [SRPWaterWallLifecycleTestClient new];
    [client applyCandidate:candidate];
    client.autoReconnect = NO;
    XCTestExpectation *failed = [self expectationWithDescription:@"UDP probe exhausted its attempts without a reply"];
    [client setValue:[^(NSString *reason) {
        XCTAssertEqualObjects(reason, @"WaterWall UDP/DNS probe failed after five attempts");
        [failed fulfill];
    } copy] forKey:@"failureCb"];
    [client beginDataPlaneProbe];
    [self waitForExpectations:@[failed] timeout:8];
    XCTAssertEqual(client.submittedPackets, 5);
    XCTAssertFalse([[client valueForKey:@"up"] boolValue]);
    [client closeAndWait];
}

- (void)testWaterWallStartupRequiresRealHTTPAndDNSResponses {
    SRPWaterWallLifecycleTestClient *client = [SRPWaterWallLifecycleTestClient new];
    [client beginDataPlaneProbe];
    NSMutableData *synAck = [client.lastProbePacket mutableCopy];
    XCTAssertEqual(synAck.length, 40U);
    uint8_t *bytes = synAck.mutableBytes;
    uint8_t addresses[8], ports[4];
    memcpy(addresses, bytes + 12, 8);
    memcpy(bytes + 12, addresses + 4, 4);
    memcpy(bytes + 16, addresses, 4);
    memcpy(ports, bytes + 20, 4);
    memcpy(bytes + 20, ports + 2, 2);
    memcpy(bytes + 22, ports, 2);
    bytes[33] = 0x12;
    [client handleProbePacket:synAck];
    XCTAssertFalse([[client valueForKey:@"up"] boolValue]);
    XCTAssertGreaterThan(client.lastProbePacket.length, 44U);
    XCTAssertEqual(memcmp(client.lastProbePacket.bytes + 40, "GET /", 5), 0);

    NSMutableData *response = [client.lastProbePacket mutableCopy];
    bytes = response.mutableBytes;
    memcpy(addresses, bytes + 12, 8);
    memcpy(bytes + 12, addresses + 4, 4);
    memcpy(bytes + 16, addresses, 4);
    memcpy(ports, bytes + 20, 4);
    memcpy(bytes + 20, ports + 2, 2);
    memcpy(bytes + 22, ports, 2);
    uint32_t sequence = 0;
    for (NSUInteger index = 0; index < 4; ++index) sequence = (sequence << 8) | bytes[28 + index];
    for (NSUInteger index = 0; index < 4; ++index) bytes[24 + index] = sequence >> (24 - index * 8);
    memcpy(bytes + 40, "HTTP/", 5);
    [client handleProbePacket:response];
    XCTAssertFalse([[client valueForKey:@"up"] boolValue]);
    XCTAssertEqualObjects([client valueForKey:@"probeStage"], @2);

    [client handleProbePacket:SRPTestWWDNSReply(client.lastProbePacket, client.dnsProbeAddress)];
    XCTNSPredicateExpectation *applied = [[XCTNSPredicateExpectation alloc]
        initWithPredicate:[NSPredicate predicateWithFormat:@"up == YES"] object:client];
    [self waitForExpectations:@[applied] timeout:2];
    XCTAssertTrue([[client valueForKey:@"up"] boolValue]);
    [client closeAndWait];
}

- (void)testWaterWallConnectedWaitsForNetworkSettings {
    SRPWaterWallClient *client = [SRPWaterWallClient new];
    __block void (^apply)(NSError *error);
    __block NSUInteger connected = 0;
    [client setValue:[^(NEPacketTunnelNetworkSettings *settings, void (^completion)(NSError *error)) {
        (void)settings;
        apply = [completion copy];
    } copy] forKey:@"settingsCb"];
    [client setValue:[^{ connected++; } copy] forKey:@"connectedCb"];
    [client finishProbe];
    XCTAssertFalse([[client valueForKey:@"up"] boolValue]);
    XCTAssertEqual(connected, 0U);
    XCTAssertNotNil(apply);
    XCTestExpectation *ready = [self expectationWithDescription:@"Applied network settings complete the connection"];
    [client setValue:[^{ connected++; [ready fulfill]; } copy] forKey:@"connectedCb"];
    apply(nil);
    [self waitForExpectations:@[ready] timeout:2];
    XCTAssertTrue([[client valueForKey:@"up"] boolValue]);
    XCTAssertEqual(connected, 1U);
    [client closeAndWait];
}

- (void)testWaterWallNetworkSettingsFailureDoesNotConnect {
    SRPWaterWallClient *client = [SRPWaterWallClient new];
    client.autoReconnect = NO;
    __block void (^apply)(NSError *error);
    __block NSUInteger connected = 0;
    [client setValue:[^(NEPacketTunnelNetworkSettings *settings, void (^completion)(NSError *error)) {
        (void)settings;
        apply = [completion copy];
    } copy] forKey:@"settingsCb"];
    [client setValue:[^{ connected++; } copy] forKey:@"connectedCb"];
    XCTestExpectation *failed = [self expectationWithDescription:@"Settings errors surface as a connection failure"];
    [client setValue:[^(NSString *reason) {
        XCTAssertTrue([reason containsString:@"Synthetic settings error"]);
        [failed fulfill];
    } copy] forKey:@"failureCb"];
    [client finishProbe];
    apply([NSError errorWithDomain:@"SRPTests" code:1 userInfo:@{NSLocalizedDescriptionKey: @"Synthetic settings error"}]);
    [self waitForExpectations:@[failed] timeout:2];
    XCTAssertFalse([[client valueForKey:@"up"] boolValue]);
    XCTAssertEqual(connected, 0U);
    [client closeAndWait];
}

- (void)testWaterWallIgnoresSettingsCompletionFromReplacedRuntime {
    SRPWaterWallClient *client = [SRPWaterWallClient new];
    dispatch_queue_t worker = [client valueForKey:@"worker"];
    NSMutableArray *applications = [NSMutableArray new];
    __block NSUInteger connected = 0;
    [client setValue:[^(NEPacketTunnelNetworkSettings *settings, void (^completion)(NSError *error)) {
        (void)settings;
        [applications addObject:[completion copy]];
    } copy] forKey:@"settingsCb"];
    [client setValue:[^{ connected++; } copy] forKey:@"connectedCb"];
    dispatch_sync(worker, ^{
        [client finishProbe];
        [client stopRuntimeLocked];
        [client finishProbe];
    });
    XCTAssertEqual(applications.count, 1U);
    if (applications.count == 1) {
        void (^apply)(NSError *) = applications.firstObject;
        apply(nil);
        dispatch_sync(worker, ^{});
        XCTAssertEqual(applications.count, 2U);
        XCTAssertEqual(connected, 0U);
    }
    if (applications.count == 2) {
        void (^apply)(NSError *) = applications.lastObject;
        apply(nil);
        dispatch_sync(worker, ^{});
        XCTAssertEqual(connected, 1U);
    }
    [client closeAndWait];
}

- (void)testWaterWallWakeSuppressesRetryScheduledBeforeSleep {
    SRPWaterWallLifecycleTestClient *client = [SRPWaterWallLifecycleTestClient new];
    client.onSleep = 1;
    client.failuresBeforeSuccess = 1;
    [self startWaterWallLifecycleClient:client failure:nil];
    dispatch_queue_t worker = [client valueForKey:@"worker"];
    dispatch_sync(worker, ^{});
    XCTAssertTrue([[client valueForKey:@"reconnectPending"] boolValue]);
    [client pauseForSleep];
    [client wakeFromSleep];
    XCTestExpectation *settled = [self expectationWithDescription:@"The old retry leaves the runtime started on wake alone"];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2200 * NSEC_PER_MSEC), worker, ^{
        XCTAssertEqual(client.runtimeStarts, 2);
        [settled fulfill];
    });
    [self waitForExpectations:@[settled] timeout:4];
    [client closeAndWait];
}

- (void)testWaterWallHealthMonitorStarts {
    SRPWaterWallLifecycleTestClient *client = [SRPWaterWallLifecycleTestClient new];
    client.autoReconnect = NO;
    [client setValue:@YES forKey:@"up"];
    [client setValue:@3 forKey:@"probeStage"];
    [client startHealthMonitor];
    XCTestExpectation *probe = [self expectationWithDescription:@"Health monitor submits a probe"];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 17 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        XCTAssertGreaterThan(client.submittedPackets, 0);
        [probe fulfill];
    });
    [self waitForExpectations:@[probe] timeout:19];
    [client closeAndWait];
}

- (SRPWaterWallCandidate *)waterWallCandidateNamed:(NSString *)name udp:(BOOL)udp {
    SRPWaterWallCandidate *candidate = [SRPWaterWallCandidate new];
    candidate.name = name;
    candidate.nodesJSON = [NSString stringWithFormat:@"{\"name\":\"%@\"}", name];
    candidate.udpCarrier = udp;
    return candidate;
}

// The tunnel starts the monitor once the data plane is up, and every restart starts a new observation.
- (void)restartQualityMonitorOfClient:(SRPWaterWallClient *)client {
    dispatch_sync([client valueForKey:@"worker"], ^{
        [client stopProbe];
        [client startQualityMonitor];
    });
}

- (void)waitForRuntimeStarts:(NSInteger)starts ofClient:(SRPWaterWallLifecycleTestClient *)client {
    XCTNSPredicateExpectation *started = [[XCTNSPredicateExpectation alloc]
        initWithPredicate:[NSPredicate predicateWithFormat:@"runtimeStarts == %ld", (long)starts] object:client];
    [self waitForExpectations:@[started] timeout:5];
}

- (void)testWaterWallLinkQualityFlagsHeavyRetransmissionAndDroppedConnections {
    SRPWaterWallLinkQuality *quality = [SRPWaterWallLinkQuality new];
    SRPWaterWallLinkTotals totals = {0};
    [quality addTotals:totals];
    for (int sample = 0; sample < 6; sample++) {
        totals.sentPackets += 200;
        totals.retransmittedPackets += 4;
        [quality addTotals:totals];
    }
    XCTAssertNil(quality.lossReason, @"2%% retransmissions is an ordinary network");
    XCTAssertTrue([[quality summaryOfLastSamples:12] containsString:@"1200 packets sent, 2.0% retransmitted"]);
    for (int sample = 0; sample < 6; sample++) {
        totals.sentPackets += 200;
        totals.retransmittedPackets += 40;
        [quality addTotals:totals];
    }
    XCTAssertTrue([quality.lossReason containsString:@"20% of the packets sent to the server were retransmitted in the last 30 seconds"]);

    [quality clearSamples];
    [quality addTotals:totals];
    for (int sample = 0; sample < 6; sample++) {
        totals.sentPackets += 20;
        totals.retransmittedPackets += 10;
        [quality addTotals:totals];
    }
    XCTAssertNil(quality.lossReason, @"A handful of packets proves nothing");
    totals.timedOutConnections += 2;
    [quality addTotals:totals];
    XCTAssertTrue([quality.lossReason containsString:@"the network dropped 2 connections to the server"]);
    [quality clearSamples];
    XCTAssertNil([quality summaryOfLastSamples:12]);
}

- (void)testWaterWallAutoSwitchReconnectsWithTheNextProfile {
    SRPWaterWallLifecycleTestClient *client = [SRPWaterWallLifecycleTestClient new];
    client.profileName = @"TCP";
    client.nodesJSON = @"{\"name\":\"TCP\"}";
    SRPWaterWallCandidate *kcp = [self waterWallCandidateNamed:@"KCP" udp:YES];
    client.fallbacks = @[kcp];
    client.failuresBeforeSuccess = 1;
    [self startWaterWallLifecycleClient:client failure:nil];
    [self waitForRuntimeStarts:2 ofClient:client];
    XCTAssertEqualObjects(client.nodesJSON, kcp.nodesJSON);
    XCTAssertEqualObjects(client.profileName, @"KCP");
    XCTAssertTrue(client.udpCarrier);
    [client closeAndWait];
}

- (void)testWaterWallAutoSwitchLeavesALossyConnectionForTheOtherCarrier {
    SRPWaterWallLifecycleTestClient *client = [SRPWaterWallLifecycleTestClient new];
    client.profileName = @"TCP";
    client.nodesJSON = @"{\"name\":\"TCP\"}";
    SRPWaterWallCandidate *tcp = [self waterWallCandidateNamed:@"TCP 2" udp:NO];
    SRPWaterWallCandidate *kcp = [self waterWallCandidateNamed:@"KCP" udp:YES];
    client.fallbacks = @[tcp, kcp];
    client.qualityInterval = 0.02;
    SRPTestWWQuality = (SRPWaterWallLinkCounters){0};
    SRPTestWWQualityGrowth = (SRPWaterWallLinkCounters){.tx_packets = 200, .retransmitted_packets = 40};
    [self startWaterWallLifecycleClient:client failure:nil];
    [self waitForRuntimeStarts:1 ofClient:client];
    [self restartQualityMonitorOfClient:client];
    [self waitForRuntimeStarts:2 ofClient:client];
    XCTAssertEqualObjects(client.nodesJSON, kcp.nodesJSON, @"Heavy TCP loss moves to the UDP carrier first");
    [self restartQualityMonitorOfClient:client];
    [self waitForRuntimeStarts:3 ofClient:client];
    XCTAssertEqualObjects(client.nodesJSON, tcp.nodesJSON);
    [self restartQualityMonitorOfClient:client];
    XCTestExpectation *settled = [self expectationWithDescription:@"Every profile lost packets, so the connection stays"];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        XCTAssertEqual(client.runtimeStarts, 3);
        XCTAssertEqualObjects(client.nodesJSON, tcp.nodesJSON);
        [settled fulfill];
    });
    [self waitForExpectations:@[settled] timeout:2];
    dispatch_sync([client valueForKey:@"worker"], ^{ [client stopProbe]; });
    SRPTestWWQualityGrowth = (SRPWaterWallLinkCounters){0};
    [client closeAndWait];
}

- (void)testWaterWallSleepModes {
    // {On Sleep, Auto Reconnect}: Stay keeps the runtime, Pause always resumes,
    // Off resumes only with Auto Reconnect and otherwise ends the tunnel.
    for (NSArray<NSNumber *> *item in @[@[@2, @NO], @[@1, @NO], @[@0, @YES], @[@0, @NO]]) {
        NSInteger mode = item[0].integerValue;
        BOOL reconnect = item[1].boolValue;
        BOOL resumes = mode == 1 || (mode == 0 && reconnect);
        SRPWaterWallLifecycleTestClient *client = [SRPWaterWallLifecycleTestClient new];
        client.onSleep = mode;
        client.autoReconnect = reconnect;
        __block NSString *failure;
        [self startWaterWallLifecycleClient:client failure:^(NSString *reason) {
            failure = reason;
        }];
        [client pauseForSleep];
        [client wakeFromSleep];
        XCTestExpectation *transition = [self expectationWithDescription:@"Sleep mode transition"];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 150 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
            XCTAssertEqual(client.runtimeStarts, resumes ? 2 : 1);
            XCTAssertEqual([[client valueForKey:@"up"] boolValue], mode == 2 || resumes);
            XCTAssertFalse([[client valueForKey:@"sleepPaused"] boolValue]);
            BOOL ends = mode == 0 && !reconnect;
            XCTAssertEqual([[client valueForKey:@"closed"] boolValue], ends);
            XCTAssertEqual(failure != nil, ends);
            [client closeAndWait];
            [transition fulfill];
        });
        [self waitForExpectations:@[transition] timeout:2];
    }
}

- (void)testWaterWallSleepResumePreservesPendingPackets {
    SRPWaterWallLifecycleTestClient *client = [SRPWaterWallLifecycleTestClient new];
    client.onSleep = 1;
    [self startWaterWallLifecycleClient:client failure:nil];
    [client pauseForSleep];
    XCTestExpectation *resumed = [self expectationWithDescription:@"Paused injection resumes after the runtime is ready"];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        NSMutableData *packet = [NSMutableData dataWithLength:40];
        ((uint8_t *)packet.mutableBytes)[0] = 0x45;
        [client injectPackets:@[packet] completion:^{
            [resumed fulfill];
        }];
        [client wakeFromSleep];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
            [client drainInjectedPacketsLocked];
            XCTAssertEqual(client.runtimeStarts, 2);
            XCTAssertEqual(client.submittedPackets, 1);
            XCTAssertNil([client valueForKey:@"pendingPackets"]);
            [client closeAndWait];
        });
    });
    [self waitForExpectations:@[resumed] timeout:3];
}

- (void)testWaterWallOverlappingInjectionPreservesBothReadBatches {
    SRPWaterWallLifecycleTestClient *client = [SRPWaterWallLifecycleTestClient new];
    client.onSleep = 1;
    [self startWaterWallLifecycleClient:client failure:nil];
    [client pauseForSleep];
    XCTestExpectation *both = [self expectationWithDescription:@"Both read generations complete after resume"];
    both.expectedFulfillmentCount = 2;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        NSMutableData *packet = [NSMutableData dataWithLength:40];
        ((uint8_t *)packet.mutableBytes)[0] = 0x45;
        [client injectPackets:@[packet] completion:^{ [both fulfill]; }];
        [client injectPackets:@[packet] completion:^{ [both fulfill]; }];
        [client wakeFromSleep];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
            [client drainInjectedPacketsLocked];
        });
    });
    [self waitForExpectations:@[both] timeout:2];
    XCTAssertEqual(client.submittedPackets, 2);
    XCTAssertNil([client valueForKey:@"pendingPackets"]);
    [client closeAndWait];
}

- (void)testAetherIngressBackpressurePreservesPackets {
    int sockets[2];
    XCTAssertEqual(socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets), 0);
    int bufferSize = 32 * 1024;
    XCTAssertEqual(setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &bufferSize, sizeof(bufferSize)), 0);
    XCTAssertEqual(fcntl(sockets[0], F_SETFL, O_NONBLOCK), 0);
    SRPAetherClient *client = [SRPAetherClient new];
    [client setValue:@(sockets[0]) forKey:@"tunFd"];
    NSMutableArray<NSData *> *packets = [NSMutableArray new];
    for (NSUInteger index = 0; index < 128; index++) {
        uint8_t bytes[1400] = {0};
        memset(bytes, (int)(index % 251), sizeof(bytes));
        bytes[0] = 0x45;
        [packets addObject:[NSData dataWithBytes:bytes length:sizeof(bytes)]];
    }
    __block BOOL completed = NO;
    XCTestExpectation *completion = [self expectationWithDescription:@"The socket accepts the complete batch"];
    [client injectPackets:packets completion:^{
        completed = YES;
        [completion fulfill];
    }];
    XCTestExpectation *blocked = [self expectationWithDescription:@"Backpressure pauses packetFlow"];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 200 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        XCTAssertFalse(completed);
        [blocked fulfill];
    });
    [self waitForExpectations:@[blocked] timeout:2];
    NSMutableData *received = [NSMutableData new];
    int readFD = sockets[1];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        uint8_t bytes[65535];
        while (received.length < packets.count * 1404) {
            ssize_t count = read(readFD, bytes, sizeof(bytes));
            if (count > 0) [received appendBytes:bytes length:(NSUInteger)count];
        }
    });
    [self waitForExpectations:@[completion] timeout:5];
    XCTAssertTrue(completed);
    XCTAssertEqual(received.length, packets.count * 1404);
    for (NSUInteger index = 0; index < packets.count; index++) {
        NSData *packet = [received subdataWithRange:NSMakeRange(index * 1404 + 4, 1400)];
        XCTAssertEqualObjects(packet, packets[index], @"Packet %lu", (unsigned long)index);
    }
    [client closeAndWait];
    close(sockets[1]);
}

- (void)testProfileLatencyCardLayout {
    Class viewClass = NSClassFromString(@"HomeProtocolView");
    XCTAssertNotNil(viewClass);
    for (NSNumber *width in @[@320, @390, @1024]) {
        HomeProtocolView *cell = [[viewClass alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
        cell.frame = CGRectMake(0, 0, width.doubleValue, 140);
        [cell configureWithTitle:@"Test profile"
                        subtitle:@"server.example.com:443"
                           badge:@"AmneziaWG VPN"
                         latency:@"Ping: 123 ms"
                        selected:NO];
        [cell setNeedsLayout];
        [cell layoutIfNeeded];
        UILabel *badge = SRPLatencyLabel(cell.contentView, @"AmneziaWG VPN");
        UILabel *latency = SRPLatencyLabel(cell.contentView, @"Ping: 123 ms");
        XCTAssertNotNil(badge);
        XCTAssertNotNil(latency);
        XCTAssertEqualWithAccuracy(badge.intrinsicContentSize.width, badge.bounds.size.width, 0.5);
        XCTAssertLessThanOrEqual(CGRectGetMaxY(badge.frame), CGRectGetMinY(latency.frame));
        XCTAssertLessThanOrEqual(CGRectGetMaxX(latency.frame), CGRectGetWidth(cell.contentView.bounds));
    }
}

- (void)testProfileLatencyColorsAndCardTint {
    XCTAssertEqualObjects([SRPProfileLatencyTester colorForMilliseconds:150], UIColor.systemGreenColor);
    XCTAssertEqualObjects([SRPProfileLatencyTester colorForMilliseconds:200], UIColor.systemOrangeColor);
    XCTAssertEqualObjects([SRPProfileLatencyTester colorForMilliseconds:499], UIColor.systemOrangeColor);
    XCTAssertEqualObjects([SRPProfileLatencyTester colorForMilliseconds:500], UIColor.systemRedColor);
    XCTAssertEqualObjects([SRPProfileLatencyTester colorForMilliseconds:-1], UIColor.systemRedColor);
    HomeProtocolView *cell = [[NSClassFromString(@"HomeProtocolView") alloc] initWithStyle:UITableViewCellStyleDefault
                                                                           reuseIdentifier:nil];
    [cell configureWithTitle:@"Test profile" subtitle:@"server.example.com:443" badge:@"SSTP VPN"
                     latency:@"TCP: 85 ms" latencyColor:UIColor.systemGreenColor selected:NO];
    XCTAssertEqualObjects(SRPLatencyLabel(cell.contentView, @"TCP: 85 ms").textColor, UIColor.systemGreenColor);
    // A reused cell without a result falls back to the neutral color
    [cell configureWithTitle:@"Test profile" subtitle:@"server.example.com:443" badge:@"SSTP VPN" latency:nil selected:NO];
    XCTAssertEqualObjects(SRPLatencyLabel(cell.contentView, @"Ping: —").textColor, UIColor.secondaryLabelColor);
}

static uint16_t SRPTestLoopbackPort(int *descriptor, BOOL listening) {
    int socketDescriptor = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address = {.sin_len = sizeof(address), .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(socketDescriptor, (struct sockaddr *)&address, sizeof(address));
    if (listening) listen(socketDescriptor, 4);
    socklen_t length = sizeof(address);
    getsockname(socketDescriptor, (struct sockaddr *)&address, &length);
    *descriptor = socketDescriptor;
    return ntohs(address.sin_port);
}

- (void)testProfileTCPPingTimesOpenAndClosedPorts {
    int listener = -1;
    int unused = -1;
    uint16_t openPort = SRPTestLoopbackPort(&listener, YES);
    uint16_t closedPort = SRPTestLoopbackPort(&unused, NO);
    close(unused);
    NodeModel *open = [self pingProfileOfType:@"ssh" server:@"127.0.0.1" port:@(openPort).stringValue];
    NodeModel *closed = [self pingProfileOfType:@"ssh" server:@"127.0.0.1" port:@(closedPort).stringValue];
    NSMutableDictionary<NSString *, NSNumber *> *results = [NSMutableDictionary new];
    NSMutableArray<NSString *> *progress = [NSMutableArray new];
    XCTestExpectation *finished = [self expectationWithDescription:@"Both TCP pings finish"];
    SRPProfileTCPPinger *pinger = [SRPProfileTCPPinger new];
    [pinger pingProfiles:@[open, closed] result:^(NSString *nodeID, NSInteger milliseconds, BOOL timedOut) {
        (void)timedOut;
        results[nodeID] = @(milliseconds);
    } progress:^(NSUInteger completed, NSUInteger total) {
        [progress addObject:[NSString stringWithFormat:@"%lu/%lu", (unsigned long)completed, (unsigned long)total]];
    } finished:^{
        [finished fulfill];
    }];
    [self waitForExpectations:@[finished] timeout:5];
    close(listener);
    XCTAssertGreaterThanOrEqual(results[open.nodeId].integerValue, 0);
    XCTAssertEqual(results[closed.nodeId].integerValue, -1);
    XCTAssertEqualObjects(progress, (@[@"1/2", @"2/2"]));
}

- (void)testHomeScreenPingsEveryTCPProfileAndKeepsTheResults {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    id savedBefore = [defaults objectForKey:@"SRPProfileLatency"];
    int listener = -1;
    uint16_t port = SRPTestLoopbackPort(&listener, YES);
    NodeModel *tcp = [self pingProfileOfType:@"ssh" server:@"127.0.0.1" port:@(port).stringValue];
    NodeModel *udp = [self pingProfileOfType:@"wireguard" server:@"127.0.0.1" port:@"51820"];
    UIViewController *home = [NSClassFromString(@"ViewController") new];
    [home loadViewIfNeeded];
    [home setValue:[@[tcp, udp] mutableCopy] forKey:@"nodaArray"];
    @try {
        [home pingAllProfiles];
        NSDictionary<NSString *, NSString *> *results = [home valueForKey:@"latencyResults"];
        XCTAssertEqualObjects(results[tcp.nodeId], @"Testing…");
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:5];
        while ([results[tcp.nodeId] isEqualToString:@"Testing…"] && deadline.timeIntervalSinceNow > 0) {
            [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
        }
        XCTAssertTrue([results[tcp.nodeId] hasPrefix:@"TCP: "], @"%@", results[tcp.nodeId]);
        XCTAssertFalse([results[tcp.nodeId] isEqualToString:@"TCP: Failed"]);
        XCTAssertNil(results[udp.nodeId]);   // a UDP profile is left untested
        NSDictionary *saved = [defaults dictionaryForKey:@"SRPProfileLatency"];
        XCTAssertEqualObjects(saved[tcp.nodeId][@"text"], results[tcp.nodeId]);
        XCTAssertNil(saved[udp.nodeId]);
        UITableView *table = [home valueForKey:@"homeTableview"];
        UISwipeActionsConfiguration *swipe = [(id<UITableViewDelegate>)home tableView:table
                                       leadingSwipeActionsConfigurationForRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:0]];
        XCTAssertEqualObjects(swipe.actions.firstObject.title, @"Ping");
    } @finally {
        close(listener);
        if (savedBefore) [defaults setObject:savedBefore forKey:@"SRPProfileLatency"];
        else [defaults removeObjectForKey:@"SRPProfileLatency"];
    }
}

- (NSDictionary *)vmessNoneProfileConfiguration {
    return @{@"version": @3, @"mode": @"chain", @"input": @"connections", @"application": @"vmess",
             @"mux": @NO, @"outer": @"none", @"http": @"off", @"http-version": @1, @"obfuscator": @NO,
             @"carrier": @"tcp", @"quic-carrier": @"datagram", @"node-options": @{}, @"bgp4": @NO};
}

/// The editor's owner is weak, so the caller keeps this container alive.
- (CreateVC *)profileEditorHostForModel:(NodeModel *)model saved:(NSMutableArray<NodeModel *> *)saved {
    CreateVC *create = [NSClassFromString(@"CreateVC") new];
    create.t_modal = model;
    [create createNodeBackResult:^BOOL(NodeModel *modal) {
        [saved addObject:modal];
        return YES;
    }];
    [create loadViewIfNeeded];
    return create;
}

- (UIViewController *)profileEditorOfHost:(CreateVC *)create {
    UINavigationController *navigation = (UINavigationController *)create.childViewControllers.firstObject;
    UIViewController *editor = navigation.topViewController;
    [editor loadViewIfNeeded];
    return editor;
}

- (void)tapSaveOnProfileEditor:(UIViewController *)editor {
    UIBarButtonItem *save = editor.navigationItem.rightBarButtonItem;
    XCTAssertTrue(save.enabled);
    [UIApplication.sharedApplication sendAction:save.action to:save.target from:save forEvent:nil];
}

- (void)testProfileSaveStaysTappableAndNamesMissingValue {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"waterwall";
    model.waterwallChainJSON = [SRPWaterWallNodeChain JSONWithDocument:[SRPWaterWallNodeChain emptyDocument]];
    NSMutableArray<NodeModel *> *saved = [NSMutableArray new];
    CreateVC *create = [self profileEditorHostForModel:model saved:saved];
    UIViewController *editor = [self profileEditorOfHost:create];
    XCTAssertEqualObjects([editor validationMessage],
                          @"The input hint \"input\" has no next node: import a WaterWall profile or insert a node after it.");
    [self tapSaveOnProfileEditor:editor];
    XCTAssertEqual(saved.count, 0U);
}

- (void)testSSTPProfileNeedsOneAuthenticationMethodAndAcceptsEAPAlone {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"sstp";
    model.server = @"sstp.example";
    model.username = @"user";
    model.password = @"secret";
    model.authMethod = @"password";
    model.MSCHAP2 = NO;
    NSMutableArray<NodeModel *> *saved = [NSMutableArray new];
    CreateVC *create = [self profileEditorHostForModel:model saved:saved];
    UIViewController *editor = [self profileEditorOfHost:create];
    XCTAssertEqualObjects([editor validationMessage], @"Enable at least one authentication method.");
    // A Windows server that only takes PEAP (or another EAP method) needs no MS-CHAPv2 or PAP / CHAP
    NodeModel *edited = [editor valueForKey:@"modal"];
    edited.eapConfig.peapEnabled = YES;
    XCTAssertNil([editor validationMessage]);
    edited.eapConfig.peapEnabled = NO;
    edited.eapConfig.ttlsInnerMethod = SRPTtlsInnerMethodPAP;
    XCTAssertNil([editor validationMessage]);
}

// The editor stores the index of its TLS Fragmentation choice; SSTP must run that mode, and only
// Manual asks for the chunk sizes it runs with.
- (void)testSSTPFragmentationRunsTheModeTheEditorShows {
    NSDictionary<NSString *, NSNumber *> *modes = @{@"Off": @(SSFragModeOff), @"Auto": @(SSFragModeAuto),
                                                    @"Manual": @(SSFragModeManual)};
    NodeModel *model = [NodeModel new];
    [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"sstp" toModel:model];
    model.server = @"vpn.example";
    NSMutableArray<NodeModel *> *saved = [NSMutableArray new];
    CreateVC *create = [self profileEditorHostForModel:model saved:saved];
    UITableViewController *editor = (UITableViewController *)[self profileEditorOfHost:create];
    UISegmentedControl *fragmentation = [self optionControlTitled:@"TLS Fragmentation" inEditor:editor];
    XCTAssertEqual(fragmentation.numberOfSegments, (NSInteger)modes.count);
    for (NSInteger index = 0; index < fragmentation.numberOfSegments; index++) {
        NSString *title = [fragmentation titleForSegmentAtIndex:index];
        fragmentation.selectedSegmentIndex = index;
        [fragmentation sendActionsForControlEvents:UIControlEventValueChanged];
        NodeModel *edited = [editor valueForKey:@"modal"];
        NSNumber *stored = [CheckConnectData checkConnectParmer:edited][@"tls_frag"];
        XCTAssertEqual(SSFragModeFromProfileValue(stored.integerValue), modes[title].integerValue, @"%@", title);
        BOOL sizes = [[self optionTitlesOfEditor:editor] containsObject:@"First Chunk (bytes)"];
        XCTAssertEqual(sizes, [title isEqualToString:@"Manual"], @"%@", title);
    }
}

// Chunks the SSTP connection would refuse are named on save instead of failing the connection
- (void)testSSTPNamesManualFragmentationChunksItCannotSend {
    NodeModel *model = [NodeModel new];
    [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"sstp" toModel:model];
    model.server = @"sstp.example";
    model.username = @"user";
    model.password = @"secret";
    model.authMethod = @"password";
    model.MSCHAP2 = YES;
    model.tlsFragMode = 2;
    model.tlsFragFirst = 4097;
    NSMutableArray<NodeModel *> *saved = [NSMutableArray new];
    CreateVC *create = [self profileEditorHostForModel:model saved:saved];
    UIViewController *editor = [self profileEditorOfHost:create];
    XCTAssertEqualObjects([editor validationMessage], @"First Chunk can be at most 4096 bytes.");
    NodeModel *edited = [editor valueForKey:@"modal"];
    edited.tlsFragFirst = 4096;
    edited.tlsFragFollowing = 16385;
    XCTAssertEqualObjects([editor validationMessage], @"Following Chunks can be at most 16384 bytes.");
    edited.tlsFragFollowing = 16384;
    XCTAssertNil([editor validationMessage]);
    // Auto ignores the manual sizes
    edited.tlsFragMode = 1;
    edited.tlsFragFirst = 9999;
    XCTAssertNil([editor validationMessage]);
}

// The proxy a PAC script picks may ask for a password, so Auto takes the credentials too
- (void)testSSTPAutoProxyTakesTheProxyCredentials {
    NodeModel *model = [NodeModel new];
    [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"sstp" toModel:model];
    model.proxyMode = 2;
    NSMutableArray<NodeModel *> *saved = [NSMutableArray new];
    CreateVC *create = [self profileEditorHostForModel:model saved:saved];
    UITableViewController *editor = (UITableViewController *)[self profileEditorOfHost:create];
    NSInteger rows = [editor tableView:editor.tableView numberOfRowsInSection:3];
    NSMutableArray<NSString *> *titles = [NSMutableArray new];
    for (NSInteger row = 0; row < rows; row++) {
        UITableViewCell *cell = [editor tableView:editor.tableView
                            cellForRowAtIndexPath:[NSIndexPath indexPathForRow:row inSection:3]];
        [titles addObject:cell.textLabel.text ?: @""];
    }
    XCTAssertEqualObjects(titles, (@[@"Mode", @"PAC URL", @"Username", @"Password"]));
}

- (void)testProfileSaveKeepsPasswordWhitespace {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"sstp";
    model.authMethod = @"password";
    model.MSCHAP2 = YES;
    model.server = @"sstp.example\n";
    model.username = @"user";
    model.password = @" secret ";
    NSMutableArray<NodeModel *> *saved = [NSMutableArray new];
    CreateVC *create = [self profileEditorHostForModel:model saved:saved];
    [self tapSaveOnProfileEditor:[self profileEditorOfHost:create]];
    XCTAssertEqual(saved.count, 1U);
    XCTAssertEqualObjects(saved.firstObject.server, @"sstp.example");
    XCTAssertEqualObjects(saved.firstObject.password, @" secret ");
}

- (NSArray<NSString *> *)optionTitlesOfEditor:(UITableViewController *)editor {
    NSInteger rows = [editor tableView:editor.tableView numberOfRowsInSection:4];
    NSMutableArray<NSString *> *titles = [NSMutableArray new];
    for (NSInteger row = 0; row < rows; row++) {
        UITableViewCell *cell = [editor tableView:editor.tableView
                            cellForRowAtIndexPath:[NSIndexPath indexPathForRow:row inSection:4]];
        [titles addObject:cell.textLabel.text ?: @""];
    }
    return titles;
}

- (id)optionControlTitled:(NSString *)title inEditor:(UITableViewController *)editor {
    NSInteger rows = [editor tableView:editor.tableView numberOfRowsInSection:4];
    for (NSInteger row = 0; row < rows; row++) {
        UITableViewCell *cell = [editor tableView:editor.tableView
                            cellForRowAtIndexPath:[NSIndexPath indexPathForRow:row inSection:4]];
        if ([cell.textLabel.text isEqualToString:title]) return cell.accessoryView;
    }
    return nil;
}

- (void)testWaterWallProfileOffersConnectionOptions {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"waterwall";
    model.waterwallChainJSON = SRPWWExampleJSON;
    NSMutableArray<NodeModel *> *saved = [NSMutableArray new];
    CreateVC *create = [self profileEditorHostForModel:model saved:saved];
    UITableViewController *editor = (UITableViewController *)[self profileEditorOfHost:create];
    NSArray<NSString *> *rows = @[@"Auto Reconnect", @"Retry Times", @"Auto Switch", @"Switch to Wi-Fi When Available",
                                  @"On Sleep", @"Log Level", @"Remote DNS (Fake IP)"];
    XCTAssertEqualObjects([self optionTitlesOfEditor:editor], rows);
    NSString *footer = [editor tableView:editor.tableView titleForFooterInSection:4];
    XCTAssertTrue([footer containsString:@"Auto Reconnect restarts WaterWall"]);
    XCTAssertTrue([footer containsString:@"Auto Switch uses the other WaterWall profiles of the same server"]);
    XCTAssertFalse([footer containsString:@"SSTP"]);
    XCTAssertTrue(((UISwitch *)[self optionControlTitled:@"Auto Switch" inEditor:editor]).on);

    UISwitch *reconnect = [self optionControlTitled:@"Auto Reconnect" inEditor:editor];
    reconnect.on = NO;
    [reconnect sendActionsForControlEvents:UIControlEventValueChanged];
    NSMutableArray<NSString *> *withoutRetry = [rows mutableCopy];
    [withoutRetry removeObject:@"Retry Times"];
    XCTAssertEqualObjects([self optionTitlesOfEditor:editor], withoutRetry);
    reconnect = [self optionControlTitled:@"Auto Reconnect" inEditor:editor];
    reconnect.on = YES;
    [reconnect sendActionsForControlEvents:UIControlEventValueChanged];

    UITextField *retry = [self optionControlTitled:@"Retry Times" inEditor:editor];
    retry.text = @"3";
    [retry sendActionsForControlEvents:UIControlEventEditingChanged];
    UISwitch *wifi = [self optionControlTitled:@"Switch to Wi-Fi When Available" inEditor:editor];
    wifi.on = NO;
    [wifi sendActionsForControlEvents:UIControlEventValueChanged];
    UISwitch *autoSwitch = [self optionControlTitled:@"Auto Switch" inEditor:editor];
    autoSwitch.on = NO;
    [autoSwitch sendActionsForControlEvents:UIControlEventValueChanged];
    UISegmentedControl *sleep = [self optionControlTitled:@"On Sleep" inEditor:editor];
    sleep.selectedSegmentIndex = 1;
    [sleep sendActionsForControlEvents:UIControlEventValueChanged];
    [self tapSaveOnProfileEditor:editor];

    XCTAssertEqual(saved.count, 1U);
    NodeModel *result = saved.firstObject;
    XCTAssertTrue(result.autoReconnect);
    XCTAssertEqual(result.retryTimes, 3);
    XCTAssertFalse(result.switchToWifi);
    XCTAssertFalse(result.waterwallAutoSwitch);
    XCTAssertEqual(result.onSleep, 1);
    NSDictionary *options = [CheckConnectData checkConnectParmer:result];
    XCTAssertEqualObjects(options[@"auto_reconnect"], @YES);
    XCTAssertEqualObjects(options[@"retry_times"], @3);
    XCTAssertEqualObjects(options[@"switch_to_wifi"], @NO);
    XCTAssertEqualObjects(options[@"ww_auto_switch"], @NO);
    XCTAssertEqualObjects(options[@"on_sleep"], @"pause");
    XCTAssertFalse([CheckConnectData getModalForDic:options].waterwallAutoSwitch);
    NSMutableDictionary *older = [options mutableCopy];
    [older removeObjectForKey:@"ww_auto_switch"];
    XCTAssertTrue([CheckConnectData getModalForDic:older].waterwallAutoSwitch, @"Profiles saved before Auto Switch get it on");
}

- (NodeModel *)waterWallProfileNamed:(NSString *)name server:(NSString *)server
                       configuration:(NSDictionary *)configuration {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"waterwall";
    model.desc = name;
    model.server = server;
    model.port = @"443";
    model.password = @"00112233-4455-6677-8899-aabbccddeeff";
    model.waterwallConfigJSON = [SRPWaterWallChainConfig JSONWithConfiguration:configuration];
    XCTAssertNotNil(model.waterwallConfigJSON, @"%@ needs a valid chain", name);
    return model;
}

- (void)testWaterWallAutoSwitchOffersTheOtherCarrierOfTheSameServerFirst {
    NSDictionary *tcp = [self vmessNoneProfileConfiguration];
    NSMutableDictionary *kcp = [tcp mutableCopy];
    kcp[@"carrier"] = @"kcp";
    NSMutableDictionary *quicStream = [tcp mutableCopy];
    quicStream[@"outer"] = @"quic";
    quicStream[@"quic-carrier"] = @"stream";
    NodeModel *selected = [self waterWallProfileNamed:@"TCP" server:@"waterwall.example" configuration:tcp];
    NodeModel *sameCarrier = [self waterWallProfileNamed:@"QUIC stream" server:@"WaterWall.Example " configuration:quicStream];
    NodeModel *otherCarrier = [self waterWallProfileNamed:@"KCP" server:@"waterwall.example" configuration:kcp];
    NodeModel *otherServer = [self waterWallProfileNamed:@"Elsewhere" server:@"other.example" configuration:kcp];
    NodeModel *direct = [self waterWallProfileNamed:@"Direct" server:@"waterwall.example"
                                      configuration:[SRPWaterWallChainConfig configurationFromLegacyPreset:@"direct"]];
    NodeModel *copy = [self waterWallProfileNamed:@"Copy" server:@"waterwall.example" configuration:tcp];
    NodeModel *sstp = [NodeModel new];
    sstp.server = @"waterwall.example";
    NSArray<NodeModel *> *profiles = @[selected, sameCarrier, sstp, otherServer, otherCarrier, direct, copy];

    NSArray<NSDictionary *> *fallbacks = [CheckConnectData waterWallFallbacksForProfile:selected amongProfiles:profiles];
    XCTAssertEqualObjects([fallbacks valueForKey:@"desc"], (@[@"KCP", @"QUIC stream"]));
    for (NSDictionary *fallback in fallbacks) {
        XCTAssertNil(fallback[@"password"], @"Fallbacks carry the Keychain reference, not the secret");
        XCTAssertGreaterThan([fallback[@"ww_chain_ref"] length], 0U);
        XCTAssertFalse([[fallback description] containsString:@"00112233-4455"]);
    }
    NSDictionary *parameters = [CheckConnectData connectParametersForProfile:selected amongProfiles:profiles];
    XCTAssertEqual([parameters[@"ww_fallbacks"] count], 2U);
    XCTAssertTrue([SRPWaterWallChainConfig configurationUsesUDPCarrier:kcp]);
    XCTAssertFalse([SRPWaterWallChainConfig configurationUsesUDPCarrier:quicStream]);

    selected.waterwallAutoSwitch = NO;
    XCTAssertEqual([CheckConnectData waterWallFallbacksForProfile:selected amongProfiles:profiles].count, 0U);
    XCTAssertNil([CheckConnectData connectParametersForProfile:selected amongProfiles:profiles][@"ww_fallbacks"]);
}

// Remote DNS turns off only when its warning is accepted
- (void)testWaterWallRemoteDNSTurnsOffOnlyAfterItsWarning {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"waterwall";
    model.waterwallChainJSON = SRPWWExampleJSON;
    CreateVC *create = [self profileEditorHostForModel:model saved:[NSMutableArray new]];
    UITableViewController *editor = (UITableViewController *)[self profileEditorOfHost:create];
    NodeModel *draft = [editor valueForKey:@"modal"];
    UISwitch *remoteDNS = [self optionControlTitled:@"Remote DNS (Fake IP)" inEditor:editor];
    XCTAssertTrue(remoteDNS.isOn);
    remoteDNS.on = NO;
    [remoteDNS sendActionsForControlEvents:UIControlEventValueChanged];
    XCTAssertTrue(draft.waterwallFakeDNS, @"still on while the warning waits for an answer");

    UIAlertController *alert = [editor remoteDNSOffAlertForSwitch:remoteDNS];
    XCTAssertEqualObjects(alert.title, @"Turn Off Remote DNS?");
    XCTAssertTrue([alert.message hasPrefix:@"WaterWall will no longer receive site names"], @"%@", alert.message);
    XCTAssertTrue([alert.message containsString:@"Domain routing and DNS routing in the chain stop working, even when they are enabled."]);
    // A Router that sniffs is the one node that still gets the name with Remote DNS off, and the alert says so
    XCTAssertTrue([alert.message hasSuffix:@"Only a Router with sniffing still reads the name, from the traffic itself."], @"%@", alert.message);
    XCTAssertEqualObjects([alert.actions valueForKey:@"title"], (@[@"Cancel", @"Turn Off"]));
    void (^cancel)(UIAlertAction *) = [alert.actions[0] valueForKey:@"handler"];
    cancel(alert.actions[0]);
    XCTAssertTrue(remoteDNS.isOn);
    XCTAssertTrue(draft.waterwallFakeDNS);
    void (^turnOff)(UIAlertAction *) = [alert.actions[1] valueForKey:@"handler"];
    turnOff(alert.actions[1]);
    XCTAssertFalse(draft.waterwallFakeDNS);
    // Turning it on again asks nothing
    remoteDNS.on = YES;
    [remoteDNS sendActionsForControlEvents:UIControlEventValueChanged];
    XCTAssertTrue(draft.waterwallFakeDNS);
}

// The chain decides two rows: Auto Switch needs a server of its own, Remote DNS a chain that takes connections
- (void)testWaterWallOptionRowsFollowTheChain {
    NSDictionary *packetHint = @{@"name": @"input", @"type": @"HintPacketIN", @"settings": @{}, @"next": @"tls"};
    NSMutableArray *packetNodes = [SRPWWExampleDocument()[@"nodes"] mutableCopy];
    packetNodes[0] = packetHint;
    NSDictionary *direct = SRPWWDocumentWithNodes(@[
        @{@"name": @"input", @"type": @"HintConnectionIN", @"settings": @{}, @"next": @"out"},
        @{@"name": @"out", @"type": @"TcpUdpConnector", @"settings": @{@"address": @"dest_context->address", @"port": @"dest_context->port"}}]);
    NSDictionary<NSString *, NSArray *> *cases = @{
        SRPWWExampleJSON: @[@"Auto Reconnect", @"Auto Switch", @"Switch to Wi-Fi When Available", @"On Sleep", @"Log Level",
                            @"Remote DNS (Fake IP)"],
        [SRPWaterWallNodeChain JSONWithDocument:SRPWWDocumentWithNodes(packetNodes)]:
            @[@"Auto Reconnect", @"Auto Switch", @"Switch to Wi-Fi When Available", @"On Sleep", @"Log Level"],
        [SRPWaterWallNodeChain JSONWithDocument:direct]:
            @[@"Auto Reconnect", @"Switch to Wi-Fi When Available", @"On Sleep", @"Log Level", @"Remote DNS (Fake IP)"],
    };
    for (NSString *json in cases) {
        NodeModel *model = [NodeModel new];
        model.protocolType = @"waterwall";
        model.autoReconnect = NO;
        model.waterwallChainJSON = json;
        CreateVC *create = [self profileEditorHostForModel:model saved:[NSMutableArray new]];
        UITableViewController *editor = (UITableViewController *)[self profileEditorOfHost:create];
        XCTAssertEqualObjects([self optionTitlesOfEditor:editor], cases[json], @"%@", json);
        NSString *footer = [editor tableView:editor.tableView titleForFooterInSection:4];
        XCTAssertEqual([footer containsString:@"Auto Switch"], [cases[json] containsObject:@"Auto Switch"]);
        XCTAssertEqual([footer containsString:@"Remote DNS"], [cases[json] containsObject:@"Remote DNS (Fake IP)"]);
        // The chain is one row; server, port and secrets are node settings now
        XCTAssertEqual([editor tableView:editor.tableView numberOfRowsInSection:1], 1);
        XCTAssertEqualObjects([editor tableView:editor.tableView titleForHeaderInSection:2], nil);
    }
}

- (void)testWaterWallChainScreenShowsTheLinkedOrderAndTheActions {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"waterwall";
    model.waterwallChainJSON = SRPWWExampleJSON;
    UITableViewController *screen = [[NSClassFromString(@"SRPWaterWallConfigViewController") alloc] initWithNodeModel:model];
    [screen loadViewIfNeeded];
    UITableView *table = screen.tableView;
    NSArray<NSString *> *(^titles)(void) = ^NSArray<NSString *> * {
        NSMutableArray *result = [NSMutableArray new];
        for (NSInteger row = 0; row < [screen tableView:table numberOfRowsInSection:0]; row++) {
            UITableViewCell *cell = [screen tableView:table cellForRowAtIndexPath:[NSIndexPath indexPathForRow:row inSection:0]];
            [result addObject:[NSString stringWithFormat:@"%@|%@", cell.textLabel.text, cell.detailTextLabel.text ?: @""]];
        }
        return result;
    };
    XCTAssertEqualObjects([screen tableView:table titleForHeaderInSection:0], @"NODE CHAIN");
    XCTAssertEqualObjects(titles(), (@[@"HintConnectionIN|input", @"TlsClient|tls", @"TcpConnector|uplink"]));
    UITableViewCell *last = [screen tableView:table cellForRowAtIndexPath:[NSIndexPath indexPathForRow:2 inSection:0]];
    XCTAssertTrue([last.accessibilityLabel hasSuffix:@", End"], @"%@", last.accessibilityLabel);
    UITableViewCell *first = [screen tableView:table cellForRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:0]];
    XCTAssertFalse([first.accessibilityLabel hasSuffix:@", End"]);
    XCTAssertEqualObjects([screen tableView:table titleForFooterInSection:0], @"Order follows each node's next field.");

    // Expanding tls shows its next and the three actions
    [screen tableView:table didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:1 inSection:0]];
    XCTAssertEqualObjects(titles(), (@[@"HintConnectionIN|input", @"TlsClient|tls", @"next|uplink", @"Edit node|",
                                       @"Insert node after|", @"Delete node|", @"TcpConnector|uplink"]));
    // The hint can be edited and followed, never deleted
    [screen tableView:table didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:0]];
    XCTAssertEqualObjects(titles(), (@[@"HintConnectionIN|input", @"next|tls", @"Edit node|", @"Insert node after|",
                                       @"TlsClient|tls", @"TcpConnector|uplink"]));
    // The terminal node has no next row
    [screen tableView:table didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:5 inSection:0]];
    XCTAssertEqualObjects(titles(), (@[@"HintConnectionIN|input", @"TlsClient|tls", @"TcpConnector|uplink", @"Edit node|",
                                       @"Insert node after|", @"Delete node|"]));
}

// A profile with nodes off the chain shows them in a section of their own, with the same actions
- (void)testWaterWallChainScreenShowsTheOtherNodes {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"waterwall";
    model.waterwallChainJSON = [SRPWaterWallNodeChain JSONWithDocument:SRPWWBranchedDocument()];
    UITableViewController *screen = [[NSClassFromString(@"SRPWaterWallConfigViewController") alloc] initWithNodeModel:model];
    [screen loadViewIfNeeded];
    UITableView *table = screen.tableView;
    NSArray<NSString *> *(^titles)(NSInteger) = ^NSArray<NSString *> *(NSInteger section) {
        NSMutableArray *result = [NSMutableArray new];
        for (NSInteger row = 0; row < [screen tableView:table numberOfRowsInSection:section]; row++) {
            UITableViewCell *cell = [screen tableView:table cellForRowAtIndexPath:[NSIndexPath indexPathForRow:row inSection:section]];
            [result addObject:[NSString stringWithFormat:@"%@|%@", cell.textLabel.text, cell.detailTextLabel.text ?: @""]];
        }
        return result;
    };
    XCTAssertEqual([screen numberOfSectionsInTableView:table], 3);
    XCTAssertEqualObjects(titles(0), (@[@"HintConnectionIN|input", @"TrojanClient|trojan", @"MuxClient|mux", @"HalfDuplexClient|half-duplex"]));
    XCTAssertEqualObjects([screen tableView:table titleForHeaderInSection:1], @"OTHER NODES");
    XCTAssertTrue([[screen tableView:table titleForFooterInSection:1] containsString:@"HalfDuplexClient's upload and download paths"]);
    XCTAssertEqualObjects(titles(1), (@[@"ConnectionStripeClient|up", @"ObfuscatorClient|obfuscator", @"RtmpClient|rtmp",
                                       @"TcpConnector|rtmp-connector", @"RealityClient|down", @"TcpConnector|reality-connector"]));
    UITableViewCell *branchEnd = [screen tableView:table cellForRowAtIndexPath:[NSIndexPath indexPathForRow:3 inSection:1]];
    XCTAssertEqualObjects(branchEnd.accessibilityLabel, @"Branch, TcpConnector, rtmp-connector, End");
    XCTAssertEqualObjects(titles(2), (@[@"Import JSON…|"]));

    // A node of a branch opens like one of the chain, and deleting the only other node brings the two sections back
    [screen tableView:table didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:2 inSection:1]];
    XCTAssertEqualObjects([titles(1) subarrayWithRange:NSMakeRange(2, 5)],
                          (@[@"RtmpClient|rtmp", @"next|rtmp-connector", @"Edit node|", @"Insert node after|", @"Delete node|"]));
    NSMutableArray *nodes = [SRPWWExampleDocument()[@"nodes"] mutableCopy];
    [nodes addObject:@{@"name": @"spare", @"type": @"BlackHole", @"settings": @{}}];
    model.waterwallChainJSON = [SRPWaterWallNodeChain JSONWithDocument:SRPWWDocumentWithNodes(nodes)];
    [table reloadData];
    XCTAssertEqualObjects(titles(1), (@[@"BlackHole|spare"]));
    [screen tableView:table didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:1]];
    [screen tableView:table didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:3 inSection:1]];
    XCTAssertEqual([screen numberOfSectionsInTableView:table], 2);
    XCTAssertEqualObjects(titles(1), (@[@"Import JSON…|"]));
}

- (void)testWaterWallNodeEditorSavesSettingsAndKeepsTheRest {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"waterwall";
    model.waterwallChainJSON = SRPWWExampleJSON;
    UITableViewController *editor = [[NSClassFromString(@"SRPWaterWallNodeViewController") alloc] initWithModel:model nodeName:@"tls"
                                                                                                insertingAfter:nil];
    [editor loadViewIfNeeded];
    XCTAssertEqualObjects(editor.title, @"Edit Node");
    XCTAssertEqual([editor numberOfSectionsInTableView:editor.tableView], 2);
    XCTAssertEqual([editor tableView:editor.tableView numberOfRowsInSection:0], 3, @"Name, Type and Next");
    UITableViewCell *next = [editor tableView:editor.tableView cellForRowAtIndexPath:[NSIndexPath indexPathForRow:2 inSection:0]];
    XCTAssertEqualObjects(next.textLabel.text, @"Next");
    XCTAssertEqualObjects(next.detailTextLabel.text, @"uplink");
    UITextField *name = [editor valueForKey:@"nameField"], *type = [editor valueForKey:@"typeField"];
    XCTAssertEqualObjects(name.text, @"tls");
    XCTAssertEqualObjects(type.text, @"TlsClient");
    UITextView *settings = [editor valueForKey:@"settingsView"];
    UILabel *status = [editor valueForKey:@"statusLabel"];
    XCTAssertEqualObjects(settings.text, @"{\n  \"sni\" : \"vpn.example.com\",\n  \"verify\" : true\n}");
    XCTAssertEqualObjects(status.text, @"Valid JSON");

    // Columns count characters, not UTF-8 bytes
    NSDictionary<NSString *, NSString *> *errors = @{
        @"{\n  \"sni\": \"a\"\n  \"verify\": true\n}": @"Line 3, column 3: ",
        @"{\"éé\": tru}": @"Line 1, column 8: ",
        @"[1500]": @"The settings must be a JSON object.",
    };
    for (NSString *text in errors) {
        settings.text = text;
        [settings.delegate textViewDidChange:settings];
        XCTAssertTrue([status.text hasPrefix:errors[text]], @"%@ -> %@", text, status.text);
    }
    NSDictionary<NSString *, NSString *> *newlines = @{@"{\n  \"a\": [": @"{\n  \"a\": [\n    ",
                                                       @"{\n  \"a\": 1,": @"{\n  \"a\": 1,\n  "};
    for (NSString *text in newlines) {
        settings.text = text;
        settings.selectedRange = NSMakeRange(text.length, 0);
        XCTAssertFalse([settings.delegate textView:settings shouldChangeTextInRange:settings.selectedRange replacementText:@"\n"]);
        XCTAssertEqualObjects(settings.text, newlines[text]);
    }
    // An invalid text is not saved
    settings.text = @"{\"sni\": ";
    [editor save];
    XCTAssertEqualObjects(model.waterwallChainJSON, SRPWWExampleJSON);
    [editor dismissViewControllerAnimated:NO completion:nil];

    // A new SNI: verify and next stay, the other nodes too
    settings.text = @"{\"sni\": \"edge.example.net\", \"verify\": true}";
    [editor save];
    NSDictionary *document = [SRPWaterWallNodeChain documentWithJSON:model.waterwallChainJSON error:nil];
    NSArray *chain = [SRPWaterWallNodeChain chainOfDocument:document];
    XCTAssertEqualObjects(chain[1][@"settings"], (@{@"sni": @"edge.example.net", @"verify": @YES}));
    XCTAssertEqualObjects(chain[1][@"next"], @"uplink");
    XCTAssertEqualObjects(chain[2], [SRPWaterWallNodeChain chainOfDocument:SRPWWExampleDocument()][2]);
    UITableViewController *reopened = [[NSClassFromString(@"SRPWaterWallNodeViewController") alloc] initWithModel:model nodeName:@"tls"
                                                                                                  insertingAfter:nil];
    [reopened loadViewIfNeeded];
    XCTAssertTrue([((UITextView *)[reopened valueForKey:@"settingsView"]).text containsString:@"edge.example.net"]);

    // A rename follows into the next that pointed at the node
    ((UITextField *)[reopened valueForKey:@"nameField"]).text = @"outer";
    [reopened save];
    chain = [SRPWaterWallNodeChain chainOfDocument:[SRPWaterWallNodeChain documentWithJSON:model.waterwallChainJSON error:nil]];
    XCTAssertEqualObjects([chain valueForKey:@"name"], (@[@"input", @"outer", @"uplink"]));

    // The hint has no settings to edit
    UITableViewController *hint = [[NSClassFromString(@"SRPWaterWallNodeViewController") alloc] initWithModel:model nodeName:@"input"
                                                                                              insertingAfter:nil];
    [hint loadViewIfNeeded];
    XCTAssertEqual([hint numberOfSectionsInTableView:hint.tableView], 1);
    XCTAssertTrue([[hint tableView:hint.tableView titleForFooterInSection:0] hasPrefix:@"An input hint has no settings"]);

    // Insert after outer: the new node takes over outer's successor
    UITableViewController *insert = [[NSClassFromString(@"SRPWaterWallNodeViewController") alloc] initWithModel:model nodeName:nil
                                                                                                insertingAfter:@"outer"];
    [insert loadViewIfNeeded];
    XCTAssertEqualObjects(insert.title, @"Insert Node");
    XCTAssertEqualObjects([insert tableView:insert.tableView titleForFooterInSection:0], @"The new node goes between \"outer\" and \"uplink\".");
    ((UITextField *)[insert valueForKey:@"nameField"]).text = @"split";
    ((UITextField *)[insert valueForKey:@"typeField"]).text = @"StreamFragmenter";
    [insert save];
    chain = [SRPWaterWallNodeChain chainOfDocument:[SRPWaterWallNodeChain documentWithJSON:model.waterwallChainJSON error:nil]];
    XCTAssertEqualObjects([chain valueForKey:@"name"], (@[@"input", @"outer", @"split", @"uplink"]));
}

- (void)testWaterWallImportScreenBlocksABadFileAndKeepsTheProfile {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"waterwall";
    model.waterwallChainJSON = SRPWWExampleJSON;
    UITableViewController *screen = [[NSClassFromString(@"SRPWaterWallImportViewController") alloc] initWithModel:model];
    [screen loadViewIfNeeded];
    UIButton *importButton = [screen valueForKey:@"importButton"];
    XCTAssertFalse(importButton.enabled);
    NSString *folder = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    [NSFileManager.defaultManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil];
    @try {
        NSURL *raw = [NSURL fileURLWithPath:[folder stringByAppendingPathComponent:@"raw.json"]];
        [@"{\"nodes\": [{\"name\": \"input\", \"type\": \"HintPacketIN\", \"settings\": {}, \"next\": \"sock\"},"
          "{\"name\": \"sock\", \"type\": \"RawSocket\", \"settings\": {}}]}" writeToURL:raw atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [screen loadFileAtURL:raw];
        XCTAssertFalse(importButton.enabled);
        XCTAssertEqual([screen numberOfSectionsInTableView:screen.tableView], 3);
        UITableViewCell *banner = [screen tableView:screen.tableView cellForRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:2]];
        XCTAssertEqualObjects(banner.textLabel.text, @"Import blocked");
        XCTAssertEqualObjects(banner.detailTextLabel.text, @"Node \"sock\" is a RawSocket node: raw socket nodes cannot be imported.");
        [screen import];
        XCTAssertEqualObjects(model.waterwallChainJSON, SRPWWExampleJSON, @"A blocked file leaves the profile as it was");

        NSURL *example = [NSURL fileURLWithPath:[folder stringByAppendingPathComponent:@"example.json"]];
        [SRPWWExampleJSON writeToURL:example atomically:YES encoding:NSUTF8StringEncoding error:nil];
        model.waterwallChainJSON = [SRPWaterWallNodeChain JSONWithDocument:[SRPWaterWallNodeChain emptyDocument]];
        [screen loadFileAtURL:example];
        XCTAssertTrue(importButton.enabled);
        XCTAssertEqual([screen numberOfSectionsInTableView:screen.tableView], 2);
        XCTAssertEqualObjects([screen tableView:screen.tableView titleForFooterInSection:0],
                              @"Example TLS chain: 3 nodes on the chain. Import replaces the profile's chain.");
        [screen import];
        XCTAssertEqualObjects(model.waterwallChainJSON, [SRPWaterWallNodeChain JSONWithDocument:SRPWWExampleDocument()]);
        XCTAssertEqualObjects(model.server, @"vpn.example.com");
        XCTAssertEqualObjects(model.port, @"443");
    } @finally {
        [NSFileManager.defaultManager removeItemAtPath:folder error:nil];
    }
}

/// The config of a shared link: what `brotli -q 11` and unpadded Base64URL make of it (scratch sample of 2026-12-11)
static NSString *const SRPWWShareJSON = @"{\"name\":\"پروفایل اشتراکی\",\"nodes\":[{\"name\":\"input\",\"type\":\"HintConnectionIN\",\"settings\":{},\"next\":\"vless\"},{\"name\":\"vless\",\"type\":\"VlessClient\",\"settings\":{\"uuid\":\"00112233-4455-6677-8899-aabbccddeeff\",\"address\":\"dest_context->address\",\"port\":\"dest_context->port\"},\"next\":\"tls\"},{\"name\":\"tls\",\"type\":\"TlsClient\",\"settings\":{\"sni\":\"vpn.example.com\",\"verify\":true},\"next\":\"uplink\"},{\"name\":\"uplink\",\"type\":\"TcpConnector\",\"settings\":{\"address\":\"vpn.example.com\",\"port\":443,\"nodelay\":true}}]}";
static NSString *const SRPWWShareBrotliLink = @"ww://br/oagPAGJRYMfCEBqNH4dByeYIg4c496S751sLrKn6RwWIL_I0NbZ9CBl9uckwJjYRfC3aLDpdfa1thlyFFw5M8qjhsNsMYh08H9I2loK1bHcVj6HEDzbb8BLd6RcMO9Hf_TV_p85Yr_AuYLB5yBHMiXGlvIugJ5DciTDXh9s5o2n5YCALff-4oIzxYL9zmGBhUhTjZUoOkr-539czQgkyU4Jdhe4Z7N7h28lkOp3N5vPFAgjiQszm11strSZSo9C130CSGe_ztoP7bQcfgh3welgzVk-H32UgG0PBYlNSkKGh99N0QUCZzXV6Eu3L8eLBpk8QDHbD0l7btcT5HQ";

- (void)testWaterWallShareLinksGiveTheirJSON {
    NSString *error = @"unset";
    XCTAssertEqualObjects([SRPWaterWallNodeChain JSONFromShareText:SRPWWShareBrotliLink error:&error], SRPWWShareJSON);
    XCTAssertNil(error);
    NSString *upper = [@"WW://BR/" stringByAppendingString:[SRPWWShareBrotliLink substringFromIndex:8]];
    NSString *pasted = [NSString stringWithFormat:@"  %@\n", upper];
    XCTAssertEqualObjects([SRPWaterWallNodeChain JSONFromShareText:pasted error:nil], SRPWWShareJSON,
                          @"The scheme in either case, with the spaces a paste brings");
    XCTAssertEqualObjects([SRPWaterWallNodeChain JSONFromShareText:[@"ww://js/" stringByAppendingString:SRPWWShareJSON] error:nil], SRPWWShareJSON);
    NSString *encoded = [SRPWWShareJSON stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLQueryAllowedCharacterSet];
    XCTAssertEqualObjects([SRPWaterWallNodeChain JSONFromShareText:[@"ww://js/" stringByAppendingString:encoded] error:nil], SRPWWShareJSON);
    XCTAssertEqualObjects([SRPWaterWallNodeChain JSONFromShareText:SRPWWShareJSON error:nil], SRPWWShareJSON, @"A file's own JSON");
    NSDictionary *document = [SRPWaterWallNodeChain documentWithJSON:SRPWWShareJSON error:&error];
    XCTAssertNotNil(document, @"%@", error);
    XCTAssertEqualObjects([[SRPWaterWallNodeChain chainOfDocument:document] valueForKey:@"type"],
                          (@[@"HintConnectionIN", @"VlessClient", @"TlsClient", @"TcpConnector"]));
}

- (void)testWaterWallShareLinksRefuseBrokenText {
    NSString *payload = [SRPWWShareBrotliLink substringFromIndex:8];
    NSDictionary<NSString *, NSString *> *cases = @{
        @"": @"There is no text to import.",
        @"ww://xz/abc": @"This WaterWall link is neither ww://js/ nor ww://br/.",
        @"ww://br/***": @"The ww://br/ link is not valid Base64URL.",
        [@"ww://br/" stringByAppendingString:[payload substringToIndex:payload.length / 2 / 4 * 4]]:
            @"The ww://br/ link does not hold Brotli-compressed UTF-8 text of at most 1 MB.",
    };
    for (NSString *text in cases) {
        NSString *error = nil;
        XCTAssertNil([SRPWaterWallNodeChain JSONFromShareText:text error:&error], @"%@", text);
        XCTAssertEqualObjects(error, cases[text], @"%@", text);
    }
}

- (void)testWaterWallShareLinkReadsFromAQRCodeImage {
    CIFilter *generator = [CIFilter filterWithName:@"CIQRCodeGenerator"];
    [generator setValue:[SRPWWShareBrotliLink dataUsingEncoding:NSUTF8StringEncoding] forKey:@"inputMessage"];
    [generator setValue:@"M" forKey:@"inputCorrectionLevel"];
    CIImage *code = [generator.outputImage imageByApplyingTransform:CGAffineTransformMakeScale(8, 8)];
    CIContext *context = [CIContext contextWithOptions:nil];
    CGImageRef image = [context createCGImage:code fromRect:code.extent];
    XCTAssertTrue(image != NULL);
    NSString *text = [SRPWaterWallNodeChain shareTextInQRImage:image];
    CGImageRelease(image);
    XCTAssertEqualObjects(text, SRPWWShareBrotliLink);
    XCTAssertEqualObjects([SRPWaterWallNodeChain JSONFromShareText:text error:nil], SRPWWShareJSON);
}

- (void)testWaterWallImportScreenTakesAPastedLink {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"waterwall";
    model.waterwallChainJSON = [SRPWaterWallNodeChain JSONWithDocument:[SRPWaterWallNodeChain emptyDocument]];
    UITableViewController *screen = [[NSClassFromString(@"SRPWaterWallImportViewController") alloc] initWithModel:model];
    [screen loadViewIfNeeded];
    UIButton *importButton = [screen valueForKey:@"importButton"];
    XCTAssertEqual([screen tableView:screen.tableView numberOfRowsInSection:0], 3, @"File, paste and QR code");
    [screen loadShareText:@"ww://br/***" source:@"Clipboard"];
    XCTAssertFalse(importButton.enabled);
    UITableViewCell *banner = [screen tableView:screen.tableView cellForRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:2]];
    XCTAssertEqualObjects(banner.detailTextLabel.text, @"The ww://br/ link is not valid Base64URL.");
    [screen loadShareText:SRPWWShareBrotliLink source:@"Clipboard"];
    XCTAssertTrue(importButton.enabled);
    XCTAssertEqualObjects([screen tableView:screen.tableView cellForRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:0]].textLabel.text,
                          @"Clipboard");
    [screen import];
    XCTAssertEqualObjects(model.waterwallChainJSON,
                          [SRPWaterWallNodeChain JSONWithDocument:[SRPWaterWallNodeChain documentWithJSON:SRPWWShareJSON error:nil]]);
    XCTAssertEqualObjects(model.server, @"vpn.example.com");
}

- (void)testSettingsChooseTheWaterWallInputForEveryProfile {
    NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:@"group.tr.com.srp.vpn"];
    id before = [shared objectForKey:@"SRPWaterWallInput"];
    @try {
        [shared removeObjectForKey:@"SRPWaterWallInput"];
        UITableViewController *settings = [NSClassFromString(@"SRPSettingsViewController") new];
        UINavigationController *navigation = [[UINavigationController alloc] initWithRootViewController:settings];
        [settings loadViewIfNeeded];
        UITableViewCell *row = [settings tableView:settings.tableView cellForRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:0]];
        XCTAssertEqualObjects(row.textLabel.text, @"WaterWall Input");
        XCTAssertEqualObjects(row.detailTextLabel.text, @"System VPN (TUN)");
        [settings tableView:settings.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:0]];
        UITableViewController *inputs = (UITableViewController *)navigation.topViewController;
        XCTAssertFalse(inputs == settings);
        [inputs loadViewIfNeeded];
        NSArray *titles = @[@"System VPN (TUN)", @"Local SOCKS5 proxy", @"Local HTTP proxy"];
        for (NSInteger index = 0; index < 3; index++) {
            UITableViewCell *cell = [inputs tableView:inputs.tableView cellForRowAtIndexPath:[NSIndexPath indexPathForRow:index inSection:0]];
            XCTAssertEqualObjects(cell.textLabel.text, titles[index]);
            XCTAssertEqual(cell.accessoryType, index == 0 ? UITableViewCellAccessoryCheckmark : UITableViewCellAccessoryNone);
        }
        [inputs tableView:inputs.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:1 inSection:0]];
        XCTAssertEqualObjects(SRPWaterWallNodeChain.currentInput, SRPWaterWallInputSOCKS5);
        UITableViewCell *socks = [inputs tableView:inputs.tableView cellForRowAtIndexPath:[NSIndexPath indexPathForRow:1 inSection:0]];
        XCTAssertEqual(socks.accessoryType, UITableViewCellAccessoryCheckmark);
        [inputs tableView:inputs.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:2 inSection:0]];
        XCTAssertEqualObjects(SRPWaterWallNodeChain.currentInput, SRPWaterWallInputHTTP);
        row = [settings tableView:settings.tableView cellForRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:0]];
        XCTAssertEqualObjects(row.detailTextLabel.text, @"Local HTTP proxy");
    } @finally {
        if (before) [shared setObject:before forKey:@"SRPWaterWallInput"];
        else [shared removeObjectForKey:@"SRPWaterWallInput"];
    }
}

// Behind a local proxy the probe asks the proxy as an app would; the tunnel then routes nothing and takes no packets
- (void)testWaterWallLocalProxyProbeAndTunnelSettings {
    for (NSString *proxy in @[@"socks5", @"http"]) {
        // A port the system picks: the app's own 1080 or 8080 may be another app's on a test phone
        int listener = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in address = {.sin_len = sizeof(address), .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        socklen_t length = sizeof(address);
        XCTAssertEqual(bind(listener, (struct sockaddr *)&address, sizeof(address)), 0);
        XCTAssertEqual(listen(listener, 4), 0);
        XCTAssertEqual(getsockname(listener, (struct sockaddr *)&address, &length), 0);
        __block NSString *request = nil, *get = nil;
        XCTestExpectation *served = [self expectationWithDescription:proxy];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            int fd = accept(listener, NULL, NULL);
            uint8_t buffer[512] = {0};
            if ([proxy isEqualToString:@"socks5"]) {
                recv(fd, buffer, 3, MSG_WAITALL);
                send(fd, "\x05\x00", 2, 0);
                recv(fd, buffer, 10, MSG_WAITALL);
                request = [NSString stringWithFormat:@"%u %u.%u.%u.%u:%u", buffer[1], buffer[4], buffer[5], buffer[6], buffer[7],
                           (unsigned)(buffer[8] << 8 | buffer[9])];
                send(fd, "\x05\x00\x00\x01\x7f\x00\x00\x01\x04\x38", 10, 0);
            } else {
                size_t length = 0;
                while (length < sizeof(buffer) && (length < 4 || memcmp(buffer + length - 4, "\r\n\r\n", 4) != 0) &&
                       recv(fd, buffer + length, 1, 0) == 1) length++;
                request = [[NSString alloc] initWithBytes:buffer length:length encoding:NSASCIIStringEncoding];
                const char *established = "HTTP/1.1 200 Connection established\r\n\r\n";
                send(fd, established, strlen(established), 0);
            }
            ssize_t got = recv(fd, buffer, sizeof(buffer) - 1, 0);
            get = got > 0 ? [[NSString alloc] initWithBytes:buffer length:(NSUInteger)got encoding:NSASCIIStringEncoding] : nil;
            const char *answer = "HTTP/1.1 301 Moved Permanently\r\nContent-Length: 0\r\n\r\n";
            send(fd, answer, strlen(answer), 0);
            close(fd);
            [served fulfill];
        });
        SRPWaterWallLifecycleTestClient *client = [SRPWaterWallLifecycleTestClient new];
        SRPWaterWallCandidate *candidate = [SRPWaterWallCandidate new];
        candidate.localProxy = proxy;
        candidate.localProxyPort = ntohs(address.sin_port);
        candidate.probeUDP = NO;
        [client applyCandidate:candidate];
        XCTAssertEqualObjects([client currentCandidate].localProxy, proxy);
        XCTAssertEqual([client currentCandidate].localProxyPort, ntohs(address.sin_port));
        __block NEPacketTunnelNetworkSettings *applied = nil;
        [client setValue:[^(NEPacketTunnelNetworkSettings *settings, void (^completion)(NSError *)) {
            applied = settings;
            completion(nil);
        } copy] forKey:@"settingsCb"];
        [client beginDataPlaneProbe];
        [self waitForExpectations:@[served] timeout:10];
        XCTNSPredicateExpectation *up = [[XCTNSPredicateExpectation alloc]
            initWithPredicate:[NSPredicate predicateWithBlock:^BOOL(id object, NSDictionary *bindings) {
                return [[client valueForKey:@"up"] boolValue];
            }] object:nil];
        [self waitForExpectations:@[up] timeout:5];
        close(listener);
        if ([proxy isEqualToString:@"socks5"]) XCTAssertEqualObjects(request, @"1 1.1.1.1:80");
        else XCTAssertEqualObjects(request, @"CONNECT 1.1.1.1:80 HTTP/1.1\r\nHost: 1.1.1.1:80\r\n\r\n");
        XCTAssertTrue([get hasPrefix:@"GET / HTTP/1.1\r\nHost: 1.1.1.1\r\n"], @"%@", get);
        XCTAssertEqual(applied.IPv4Settings.includedRoutes.count, 0U, @"Apps reach the proxy on 127.0.0.1 themselves");
        XCTAssertNil(applied.DNSSettings);
        XCTestExpectation *dropped = [self expectationWithDescription:@"packets are dropped"];
        NSMutableData *packet = [NSMutableData dataWithLength:40];
        ((uint8_t *)packet.mutableBytes)[0] = 0x45;
        NSInteger before = client.submittedPackets;
        [client injectPackets:@[packet] completion:^{ [dropped fulfill]; }];
        [self waitForExpectations:@[dropped] timeout:2];
        XCTAssertEqual(client.submittedPackets, before);
        [client closeAndWait];
    }
}

- (void)testProtocolListStartsWithWaterWall {
    SRPProtocolViewController *picker = [[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:[NodeModel new]];
    NSMutableArray<NSString *> *titles = [NSMutableArray new];
    for (NSInteger row = 0; row < [picker tableView:picker.tableView numberOfRowsInSection:0]; row++) {
        UITableViewCell *cell = [picker tableView:picker.tableView cellForRowAtIndexPath:[NSIndexPath indexPathForRow:row inSection:0]];
        [titles addObject:cell.textLabel.text ?: @""];
    }
    XCTAssertEqualObjects(titles, (@[@"WaterWall VPN", @"SSTP VPN", @"SoftEther VPN", @"SSL VPN", @"SSH VPN", @"OpenVPN",
                                     @"WireGuard VPN", @"AmneziaWG VPN", @"Aether VPN"]));
}

- (void)testNewProfileStartsAsWaterWall {
    CreateVC *create = [NSClassFromString(@"CreateVC") new];
    [create loadViewIfNeeded];
    NodeModel *model = [create valueForKey:@"modal"];
    XCTAssertEqualObjects(model.protocolType, @"waterwall");
    XCTAssertEqualObjects(model.nodeName, @"WaterWall VPN");
    XCTAssertEqualObjects(model.port, @"443");
    XCTAssertNil(model.waterwallConfigJSON);
    XCTAssertEqualObjects(model.waterwallChainJSON, [SRPWaterWallNodeChain JSONWithDocument:[SRPWaterWallNodeChain emptyDocument]]);
    XCTAssertTrue(model.MSCHAP2);

    SRPProtocolViewController *picker = [[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:model];
    UITableViewCell *first = [picker tableView:picker.tableView cellForRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:0]];
    XCTAssertEqualObjects(first.textLabel.text, @"WaterWall VPN");
    XCTAssertEqual(first.accessoryType, UITableViewCellAccessoryCheckmark);
}

- (void)testEditingAProfileKeepsItsProtocol {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"sstp";
    model.port = @"8443";
    NSMutableArray<NodeModel *> *saved = [NSMutableArray new];
    CreateVC *create = [self profileEditorHostForModel:model saved:saved];
    NodeModel *edited = [create valueForKey:@"modal"];
    XCTAssertEqualObjects(edited.protocolType, @"sstp");
    XCTAssertEqualObjects(edited.port, @"8443");
    XCTAssertNil(edited.waterwallConfigJSON);
}

- (NSArray<NSString *> *)profileTypes {
    return [[[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:[NodeModel new]] valueForKey:@"types"];
}

/// Every stored field is set, and the editor accepts the result for every protocol.
- (NodeModel *)editableProfileOfType:(NSString *)type {
    NodeModel *model = [NodeModel new];
    SRPFillEveryField(model);
    model.protocolType = type;
    model.port = @"8443";
    model.ovpnStunnelPort = @"9443";
    model.customSni = @"sni.example";
    model.seConnections = 7;
    model.waterwallConfigJSON = nil;
    model.waterwallPreset = nil;
    model.waterwallChainJSON = SRPWWExampleJSON;
    // Positions of the editor's segmented controls
    model.proxyMode = model.tlsFragMode = model.onSleep = model.logLevel = 1;
    return model;
}

/// Types into, flips and moves every control in the rows of a table screen, as a user can.
- (void)changeEveryControlOfScreen:(UITableViewController *)screen {
    UITableView *table = screen.tableView;
    for (NSInteger section = 0; section < [screen numberOfSectionsInTableView:table]; section++) {
        // A control can add or remove rows, so their number is read again each time
        for (NSInteger row = 0; row < [screen tableView:table numberOfRowsInSection:section]; row++) {
            UIView *control = [screen tableView:table cellForRowAtIndexPath:[NSIndexPath indexPathForRow:row inSection:section]].accessoryView;
            if (![control isKindOfClass:UIControl.class]) control = control.subviews.firstObject;   // a field beside a button
            if ([control isKindOfClass:UITextField.class]) {
                ((UITextField *)control).text = @"12";
                [(UIControl *)control sendActionsForControlEvents:UIControlEventEditingChanged];
            } else if ([control isKindOfClass:UISwitch.class]) {
                ((UISwitch *)control).on = !((UISwitch *)control).on;
                [(UIControl *)control sendActionsForControlEvents:UIControlEventValueChanged];
            } else if ([control isKindOfClass:UISegmentedControl.class]) {
                UISegmentedControl *segments = (UISegmentedControl *)control;
                segments.selectedSegmentIndex = (segments.selectedSegmentIndex + 1) % segments.numberOfSegments;
                [segments sendActionsForControlEvents:UIControlEventValueChanged];
            }
        }
    }
}

- (void)tapCancelOnProfileEditor:(UIViewController *)editor {
    UIBarButtonItem *cancel = editor.navigationItem.leftBarButtonItem;
    [UIApplication.sharedApplication sendAction:cancel.action to:cancel.target from:cancel forEvent:nil];
}

- (void)testProfileEditorCancelLeavesEveryProtocolAsItWas {
    for (NSString *type in [self profileTypes]) {
        NodeModel *model = [self editableProfileOfType:type];
        NSDictionary *before = SRPFieldsOfProfile(model);
        NSMutableArray<NodeModel *> *saved = [NSMutableArray new];
        CreateVC *create = [self profileEditorHostForModel:model saved:saved];
        UITableViewController *editor = (UITableViewController *)[self profileEditorOfHost:create];
        [self changeEveryControlOfScreen:editor];
        XCTAssertNotEqualObjects(SRPFieldsOfProfile([editor valueForKey:@"modal"]), before, @"%@", type);
        [self tapCancelOnProfileEditor:editor];
        XCTAssertEqual(saved.count, 0U, @"%@", type);
        XCTAssertEqualObjects(SRPFieldsOfProfile(model), before, @"%@", type);
    }
}

// Rows that open a screen, in every protocol: a row that imports a file stays on the editor.
- (void)testProfileEditorGivesItsScreensTheCopy {
    for (NSString *type in [self profileTypes]) {
        NodeModel *model = [self editableProfileOfType:type];
        CreateVC *create = [self profileEditorHostForModel:model saved:[NSMutableArray new]];
        UITableViewController *editor = (UITableViewController *)[self profileEditorOfHost:create];
        UINavigationController *navigation = editor.navigationController;
        NodeModel *edited = [editor valueForKey:@"modal"];
        XCTAssertFalse(edited == model, @"%@", type);
        NSUInteger opened = 0;
        for (NSInteger section = 0; section < [editor numberOfSectionsInTableView:editor.tableView]; section++) {
            for (NSInteger row = 0; row < [editor tableView:editor.tableView numberOfRowsInSection:section]; row++) {
                NSIndexPath *path = [NSIndexPath indexPathForRow:row inSection:section];
                UITableViewCell *cell = [editor tableView:editor.tableView cellForRowAtIndexPath:path];
                if (cell.accessoryType != UITableViewCellAccessoryDisclosureIndicator) continue;
                [editor tableView:editor.tableView didSelectRowAtIndexPath:path];
                if (navigation.topViewController == editor) continue;
                XCTAssertTrue([navigation.topViewController valueForKey:@"model"] == edited, @"%@: %@", type, cell.textLabel.text);
                [navigation popToRootViewControllerAnimated:NO];
                opened++;
            }
        }
        XCTAssertGreaterThan(opened, 0U, @"%@", type);   // at least the protocol picker
    }
}

- (void)testProfileEditorCancelDropsWhatItsScreensChanged {
    NodeModel *model = [self editableProfileOfType:@"waterwall"];
    NSDictionary *before = SRPFieldsOfProfile(model);
    CreateVC *create = [self profileEditorHostForModel:model saved:[NSMutableArray new]];
    UITableViewController *editor = (UITableViewController *)[self profileEditorOfHost:create];
    UINavigationController *navigation = editor.navigationController;
    NodeModel *edited = [editor valueForKey:@"modal"];

    [editor tableView:editor.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:1]];
    UITableViewController *chainScreen = (UITableViewController *)navigation.topViewController;
    // Expand tls, then Delete node: input links to uplink
    [chainScreen tableView:chainScreen.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:1 inSection:0]];
    [chainScreen tableView:chainScreen.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:5 inSection:0]];
    NSDictionary *changed = [SRPWaterWallNodeChain documentWithJSON:edited.waterwallChainJSON error:nil];
    XCTAssertEqualObjects([[SRPWaterWallNodeChain chainOfDocument:changed] valueForKey:@"name"], (@[@"input", @"uplink"]));
    [navigation popToRootViewControllerAnimated:NO];

    [editor tableView:editor.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:0]];
    UITableViewController *picker = (UITableViewController *)navigation.topViewController;
    [picker tableView:picker.tableView didSelectRowAtIndexPath:
        [NSIndexPath indexPathForRow:[[self profileTypes] indexOfObject:@"wireguard"] inSection:0]];
    XCTAssertEqualObjects(edited.protocolType, @"wireguard");
    XCTAssertEqualObjects(edited.port, @"51820");
    XCTAssertNil(edited.wgConfig);
    [navigation popToRootViewControllerAnimated:NO];

    [editor tableView:editor.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:1 inSection:1]];
    [self changeEveryControlOfScreen:(UITableViewController *)navigation.topViewController];
    XCTAssertEqualObjects(edited.wgAddress, @"12");
    [navigation popToRootViewControllerAnimated:NO];

    edited.protocolType = @"sstp";
    edited.authMethod = @"password";
    [editor.tableView reloadData];
    [editor tableView:editor.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:3 inSection:2]];
    XCTAssertEqual(navigation.viewControllers.count, 2U);
    [self changeEveryControlOfScreen:(UITableViewController *)navigation.topViewController];
    XCTAssertNotEqualObjects([edited.eapConfig toDictionary], before[@"eapConfig"]);

    [self tapCancelOnProfileEditor:editor];
    XCTAssertEqualObjects(SRPFieldsOfProfile(model), before);
}

- (void)testProfileEditorSaveChangesOnlyWhatWasEditedForEveryProtocol {
    for (NSString *type in [self profileTypes]) {
        NodeModel *model = [self editableProfileOfType:type];
        NSMutableDictionary *expected = [SRPFieldsOfProfile(model) mutableCopy];
        expected[@"desc"] = @"edited";
        NSMutableArray<NodeModel *> *saved = [NSMutableArray new];
        CreateVC *create = [self profileEditorHostForModel:model saved:saved];
        UITableViewController *editor = (UITableViewController *)[self profileEditorOfHost:create];
        UITextField *description = (UITextField *)[editor tableView:editor.tableView
                                              cellForRowAtIndexPath:[NSIndexPath indexPathForRow:1 inSection:0]].accessoryView;
        description.text = @"edited";
        [description sendActionsForControlEvents:UIControlEventEditingChanged];
        XCTAssertNil([editor validationMessage], @"%@", type);
        [self tapSaveOnProfileEditor:editor];
        XCTAssertEqual(saved.count, 1U, @"%@", type);
        XCTAssertEqualObjects(SRPFieldsOfProfile(saved.firstObject), expected, @"%@", type);
    }
}

- (void)waitForCondition:(BOOL (^)(void))condition {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:5];
    while (!condition() && deadline.timeIntervalSinceNow > 0) {
        [NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
    }
}

// Through the home screen, as the user does it: X leaves the list, Connect, the saved profiles and the Keychain alone,
// and Save reaches all of them.
- (void)testHomeScreenKeepsTheProfileOnCancelAndTakesTheEditsOnSave {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    id profilesBefore = [defaults objectForKey:@"nodeArray"];
    [defaults removeObjectForKey:@"nodeArray"];
    // This bundle compiles NodeModel too, with a singleton of its own; the home screen and Connect use the app's.
    NodeModel *shared = [NSClassFromString(@"NodeModel") shareInstance];
    NodeModel *selectedBefore = shared.selectNode;
    NodeModel *model = [self editableProfileOfType:@"waterwall"];
    model.passwordKey = [@"srp-test-" stringByAppendingString:NSUUID.UUID.UUIDString];
    model.waterwallSecretRef = model.passwordKey;
    model.waterwallOuterSecretRef = [@"srp-test-" stringByAppendingString:NSUUID.UUID.UUIDString];
    model.proxyPasswordRef = [@"srp-test-" stringByAppendingString:NSUUID.UUID.UUIDString];
    model.wgSecretRef = [@"srp-test-" stringByAppendingString:NSUUID.UUID.UUIDString];
    NSString *passwordBefore = model.password;
    XCTAssertTrue([SRPKeychain setPassword:passwordBefore forKey:model.passwordKey]);

    UIViewController *home = [NSClassFromString(@"ViewController") new];
    [home loadViewIfNeeded];
    [home setValue:[NSMutableArray arrayWithObject:model] forKey:@"nodaArray"];
    [(id<UITableViewDelegate>)home tableView:[home valueForKey:@"homeTableview"]
                     didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:0]];
    XCTAssertTrue(shared.selectNode == model);
    UIWindowScene *scene = (UIWindowScene *)UIApplication.sharedApplication.connectedScenes.anyObject;
    UIWindow *previous = scene.keyWindow;
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
    window.rootViewController = home;
    [window makeKeyAndVisible];
    UIViewController *(^openEditor)(void) = ^UIViewController *{
        [home editNode];
        CreateVC *create = (CreateVC *)home.presentedViewController;
        [create loadViewIfNeeded];
        [self waitForCondition:^BOOL{ return !create.isBeingPresented; }];
        return [self profileEditorOfHost:create];
    };
    NSArray<NodeModel *> *(^profiles)(void) = ^NSArray<NodeModel *> *{ return [home valueForKey:@"nodaArray"]; };
    void (^edit)(UIViewController *) = ^(UIViewController *editor) {
        NodeModel *edited = [editor valueForKey:@"modal"];
        edited.desc = @"edited";
        edited.password = @"edited secret";
    };
    @try {
        UIViewController *editor = openEditor();
        edit(editor);
        [self tapCancelOnProfileEditor:editor];
        [self waitForCondition:^BOOL{ return home.presentedViewController == nil; }];
        XCTAssertNil(home.presentedViewController);
        XCTAssertEqualObjects(profiles().firstObject.desc, @"value of desc");
        NSDictionary *connect = [CheckConnectData connectParametersForProfile:shared.selectNode amongProfiles:profiles()];
        XCTAssertEqualObjects(connect[@"desc"], @"value of desc");
        XCTAssertEqualObjects(connect[@"password"], passwordBefore);
        [CheckConnectData storedParametersForProfile:profiles().firstObject];
        XCTAssertEqualObjects([SRPKeychain passwordForKey:model.passwordKey], passwordBefore);

        editor = openEditor();
        edit(editor);
        [self tapSaveOnProfileEditor:editor];
        [self waitForCondition:^BOOL{
            return home.presentedViewController == nil && [profiles().firstObject.desc isEqualToString:@"edited"];
        }];
        XCTAssertEqualObjects(profiles().firstObject.desc, @"edited");
        XCTAssertTrue(shared.selectNode == profiles().firstObject, @"Connect uses the saved profile");
        connect = [CheckConnectData connectParametersForProfile:shared.selectNode amongProfiles:profiles()];
        XCTAssertEqualObjects(connect[@"desc"], @"edited");
        XCTAssertEqualObjects(connect[@"password"], @"edited secret");
        NSDictionary *stored = [defaults arrayForKey:@"nodeArray"].firstObject;
        XCTAssertEqualObjects(stored[@"desc"], @"edited");
        XCTAssertEqualObjects(stored[@"node_id"], model.nodeId);
        XCTAssertNotEqualObjects(stored[@"password_key"], model.passwordKey, @"A changed credential gets a fresh reference");
        XCTAssertEqualObjects(stored[@"password_key"], shared.selectNode.passwordKey);
        XCTAssertEqualObjects(stored[@"ww_chain_ref"], model.waterwallChainRef);
        XCTAssertEqualObjects([SRPKeychain passwordForKey:model.waterwallChainRef], SRPWWExampleJSON);
        XCTAssertEqualObjects(stored[@"proxy_pass_ref"], model.proxyPasswordRef);
        XCTAssertEqualObjects(stored[@"wg_secret_ref"], model.wgSecretRef);
        XCTAssertEqualObjects([SRPKeychain passwordForKey:stored[@"password_key"]], @"edited secret");
    } @finally {
        [home dismissViewControllerAnimated:NO completion:nil];
        window.hidden = YES;
        [previous makeKeyWindow];
        if (profilesBefore) [defaults setObject:profilesBefore forKey:@"nodeArray"];
        else [defaults removeObjectForKey:@"nodeArray"];
        if (shared.selectNode != model && shared.selectNode != selectedBefore) [CheckConnectData deleteStoredSecretsOfProfile:shared.selectNode];
        shared.selectNode = selectedBefore;
        [CheckConnectData deleteStoredSecretsOfProfile:model];
    }
}

- (void)testTrustDecisionBelongsToTheProfileThatStartedTheConnection {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    NSArray *before = [defaults arrayForKey:@"nodeArray"];
    NodeModel *shared = [NSClassFromString(@"NodeModel") shareInstance];
    NodeModel *selected = shared.selectNode;
    NodeModel *first = [NodeModel new], *second = [NodeModel new];
    UIViewController *home = [NSClassFromString(@"ViewController") new];
    [home setValue:[@[first, second] mutableCopy] forKey:@"nodaArray"];
    @try {
        [defaults removeObjectForKey:@"nodeArray"];
        shared.selectNode = second;
        [home saveTrustForProfile:first response:^BOOL(BOOL go, BOOL remember) { return NO; }];
        XCTAssertFalse(first.TLS);
        __block BOOL remembered = NO;
        [home saveTrustForProfile:first response:^BOOL(BOOL go, BOOL remember) { remembered = remember; return go; }];
        XCTAssertTrue(remembered, @"Save and Continue installs the exception with the profile");
        XCTAssertTrue(first.TLS);
        XCTAssertFalse(second.TLS);
        NSArray *saved = [defaults arrayForKey:@"nodeArray"];
        XCTAssertEqualObjects(saved[0][@"allowInsecure"], @YES);
        XCTAssertEqualObjects(saved[1][@"allowInsecure"], @NO);
    } @finally {
        shared.selectNode = selected;
        if (before) [defaults setObject:before forKey:@"nodeArray"];
        else [defaults removeObjectForKey:@"nodeArray"];
    }
}

- (void)testPickingTheCurrentProtocolKeepsTheProfile {
    NodeModel *model = [NodeModel new];
    [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"waterwall" toModel:model];
    NSMutableDictionary *configuration = [[SRPWaterWallChainConfig defaultConfiguration] mutableCopy];
    configuration[@"outer"] = @"reality";
    model.waterwallConfigJSON = [SRPWaterWallChainConfig JSONWithConfiguration:configuration];
    model.port = @"18447";
    UITableViewController *picker = [[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:model];
    [picker tableView:picker.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:0]];
    XCTAssertEqualObjects(model.port, @"18447");
    XCTAssertEqualObjects([SRPWaterWallChainConfig configurationWithJSON:model.waterwallConfigJSON][@"outer"], @"reality");
    [picker tableView:picker.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:1 inSection:0]];
    XCTAssertEqualObjects(model.protocolType, @"sstp");
}

- (void)testEachProtocolKeepsItsOwnWireGuardKeys {
    Class picker = NSClassFromString(@"SRPProtocolViewController");
    NodeModel *model = [NodeModel new];
    [picker applyProtocol:@"wireguard" toModel:model];
    model.wgConfig = @"[Interface]\nPrivateKey = aW1wb3J0ZWQ=\n";
    model.wgPrivateKey = @"cHJpdmF0ZQ==";
    model.wgAddress = @"10.88.0.2/24";
    model.wgKeepalive = 25;
    model.wgJc = 4;
    [picker applyProtocol:@"wireguard" toModel:model];
    XCTAssertEqualObjects(model.wgAddress, @"10.88.0.2/24");
    for (NSString *type in @[@"waterwall", @"amnezia", @"aether", @"wireguard"]) {
        model.wgPrivateKey = @"cHJpdmF0ZQ==";
        [picker applyProtocol:type toModel:model];
        XCTAssertNil(model.wgPrivateKey, @"%@", type);
    }
    XCTAssertNil(model.wgConfig);
    XCTAssertNil(model.wgAddress);
    XCTAssertEqual(model.wgKeepalive, 0);
    XCTAssertEqual(model.wgJc, 0);
}

- (void)testWireGuardKeysAreSavedInTheKeychain {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"waterwall";
    model.server = @"wg.example.com";
    model.port = @"51820";
    model.waterwallConfigJSON = [SRPWaterWallChainConfig JSONWithConfiguration:@{@"version": @3, @"mode": @"wireguard", @"node-options": @{}}];
    model.wgPrivateKey = @"cHJpdmF0ZQ==";
    model.wgPeerPublicKey = @"cGVlcg==";
    model.wgPresharedKey = @"cHJlc2hhcmVk";
    model.wgAddress = @"10.88.0.2/24";
    NSDictionary *stored = [CheckConnectData storedParametersForProfile:model];
    @try {
        for (NSString *key in @[@"password", @"wg_conf", @"wg_private_key", @"wg_preshared_key"]) {
            XCTAssertNil(stored[key], @"%@ must not be saved in the profile", key);
        }
        XCTAssertEqualObjects(stored[@"wg_peer_public_key"], @"cGVlcg==");
        XCTAssertEqualObjects(stored[@"wg_secret_ref"], model.wgSecretRef);
        NodeModel *loaded = [CheckConnectData getModalForDic:stored];
        XCTAssertEqualObjects(loaded.wgPrivateKey, @"cHJpdmF0ZQ==");
        XCTAssertEqualObjects(loaded.wgPresharedKey, @"cHJlc2hhcmVk");
        XCTAssertNil(loaded.wgConfig, @"Only an imported config is saved");
        XCTAssertEqualObjects([loaded wgEffectiveConfig], [model wgEffectiveConfig]);

        loaded.wgConfig = @"[Interface]\nPrivateKey = aW1wb3J0ZWQ=\n";
        [CheckConnectData storedParametersForProfile:loaded];
        XCTAssertEqualObjects([CheckConnectData getModalForDic:stored].wgConfig, loaded.wgConfig);

        NSString *ref = loaded.wgSecretRef;
        [loaded clearWireGuardSettings];
        XCTAssertNil([CheckConnectData storedParametersForProfile:loaded][@"wg_secret_ref"]);
        XCTAssertNotNil([SRPKeychain passwordForKey:ref], @"Serializing a draft must preserve the saved profile's keys");
    } @finally {
        if (model.wgSecretRef.length > 0) [SRPKeychain deletePasswordForKey:model.wgSecretRef];
    }
}

- (void)testDeletingAProfileRemovesItsSecrets {
    NodeModel *model = [NodeModel new];
    model.passwordKey = [@"srp-test-" stringByAppendingString:NSUUID.UUID.UUIDString];
    model.waterwallOuterSecretRef = [@"srp-test-" stringByAppendingString:NSUUID.UUID.UUIDString];
    model.wgSecretRef = [@"srp-test-" stringByAppendingString:NSUUID.UUID.UUIDString];
    for (NSString *key in @[model.passwordKey, model.waterwallOuterSecretRef, model.wgSecretRef]) {
        XCTAssertTrue([SRPKeychain setPassword:@"secret" forKey:key]);
    }
    [CheckConnectData deleteStoredSecretsOfProfile:model];
    for (NSString *key in @[model.passwordKey, model.waterwallOuterSecretRef, model.wgSecretRef]) {
        XCTAssertNil([SRPKeychain passwordForKey:key], @"%@", key);
    }
}

/// Plays the editing and keyboard notifications on the editors whose text view follows the keyboard, inside CreateVC as
/// the app shows them. They are posted so the test also runs while a hardware keyboard hides the software one.
- (void)testKeyboardKeepsProfileNavigationBarInPlace {
    NodeModel *model = [NodeModel new];
    model.protocolType = @"waterwall";
    model.waterwallChainJSON = SRPWWExampleJSON;
    CreateVC *create = [self profileEditorHostForModel:model saved:[NSMutableArray new]];
    UINavigationController *navigation = (UINavigationController *)create.childViewControllers.firstObject;
    UIWindowScene *scene = (UIWindowScene *)UIApplication.sharedApplication.connectedScenes.anyObject;
    UIWindow *previous = scene.keyWindow;
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
    window.rootViewController = create;
    [window makeKeyAndVisible];
    UITableViewController *waterWall = [[NSClassFromString(@"SRPWaterWallConfigViewController") alloc] initWithNodeModel:model];
    [navigation pushViewController:waterWall animated:NO];
    [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.2]];
    UINavigationBar *bar = navigation.navigationBar;
    CGFloat barTop = CGRectGetMinY([bar convertRect:bar.bounds toView:nil]);
    CGRect keyboard = CGRectMake(0, CGRectGetHeight(window.bounds) - 336, CGRectGetWidth(window.bounds), 336);
    NSDictionary *keyboardInfo = @{UIKeyboardFrameEndUserInfoKey: [NSValue valueWithCGRect:keyboard],
                                   UIKeyboardAnimationDurationUserInfoKey: @0.25};
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;

    NSArray<void (^)(void)> *openers = @[
        // Expand tls, then Edit node
        ^{ [waterWall tableView:waterWall.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:1 inSection:0]];
           [waterWall tableView:waterWall.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:3 inSection:0]]; },
    ];
    for (void (^open)(void) in openers) {
        open();
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.6]];
        UIViewController *editor = navigation.topViewController;
        UITextView *textView = [editor valueForKey:@"settingsView"];
        XCTAssertNotNil(textView);
        [center postNotificationName:UITextViewTextDidBeginEditingNotification object:textView];
        [center postNotificationName:UIKeyboardWillShowNotification object:nil userInfo:keyboardInfo];
        // Checked at once: IQKeyboardManager sets the moved frame inside its animation block, and a real hide
        // notification from a hardware keyboard would move it back.
        XCTAssertEqualWithAccuracy(CGRectGetMinY([bar convertRect:bar.bounds toView:nil]), barTop, 0.5, @"%@", editor);
        [center postNotificationName:UIKeyboardWillHideNotification object:nil userInfo:keyboardInfo];
        [center postNotificationName:UITextViewTextDidEndEditingNotification object:textView];
        [navigation popToViewController:waterWall animated:NO];
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.5]];
    }
    window.hidden = YES;
    [previous makeKeyWindow];
}

- (NSIndexPath *)visibleRowTitled:(NSString *)title inTable:(UITableView *)table {
    for (UITableViewCell *cell in table.visibleCells) {
        if ([cell.textLabel.text isEqualToString:title]) return [table indexPathForCell:cell];
    }
    return nil;
}

- (void)scrollTableToEnd:(UITableView *)table {
    [table layoutIfNeeded];
    CGFloat end = table.contentSize.height + table.adjustedContentInset.bottom - CGRectGetHeight(table.bounds);
    [table setContentOffset:CGPointMake(0, MAX(-table.adjustedContentInset.top, end)) animated:NO];
}

/// Renders the WaterWall screens with example values for the documentation site, without saving any profile.
/// Run it with TEST_RUNNER_SRP_DOCS_SCREENSHOTS=1, then copy tmp/srp-docs-screenshots out of the app's data container.
- (void)testDocumentationScreenshotsWhenRequested {
    XCTSkipIf(NSProcessInfo.processInfo.environment[@"SRP_DOCS_SCREENSHOTS"].length == 0,
              @"Set SRP_DOCS_SCREENSHOTS=1 to render the documentation screenshots.");
    NSString *folder = [NSTemporaryDirectory() stringByAppendingPathComponent:@"srp-docs-screenshots"];
    [NSFileManager.defaultManager removeItemAtPath:folder error:nil];
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil]);
    NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:@"group.tr.com.srp.vpn"];
    id inputBefore = [shared objectForKey:@"SRPWaterWallInput"];
    [shared removeObjectForKey:@"SRPWaterWallInput"];
    UIWindowScene *scene = (UIWindowScene *)UIApplication.sharedApplication.connectedScenes.anyObject;
    UIWindow *previous = scene.keyWindow;
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
    window.overrideUserInterfaceStyle = UIUserInterfaceStyleLight;
    void (^shoot)(UIViewController *, NSString *) = ^(UIViewController *root, NSString *name) {
        if (root != nil) {
            window.rootViewController = root;
            [window makeKeyAndVisible];
        }
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.8]];
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithBounds:window.bounds];
        NSData *png = [renderer PNGDataWithActions:^(UIGraphicsImageRendererContext *context) {
            [window drawViewHierarchyInRect:window.bounds afterScreenUpdates:YES];
        }];
        XCTAssertTrue([png writeToFile:[folder stringByAppendingPathComponent:[name stringByAppendingString:@".png"]] atomically:YES], @"%@", name);
    };
    NSString *(^json)(NSString *, NSArray *) = ^NSString *(NSString *name, NSArray *nodes) {
        return [SRPWaterWallNodeChain JSONWithDocument:@{@"name": name, @"nodes": nodes}];
    };
    NSString *vlessTLS = json(@"VLESS over TLS", @[
        @{@"name": @"input", @"type": @"HintConnectionIN", @"settings": @{}, @"next": @"vless"},
        @{@"name": @"vless", @"type": @"VlessClient", @"settings": @{@"uuid": @"00000000-0000-4000-8000-000000000000"}, @"next": @"tls"},
        @{@"name": @"tls", @"type": @"TlsClient", @"settings": @{@"sni": @"server.example.com", @"verify": @YES}, @"next": @"uplink"},
        @{@"name": @"uplink", @"type": @"TcpConnector", @"settings": @{@"address": @"server.example.com", @"port": @443}}]);
    NSString *trojan = json(@"Trojan over TLS", @[
        @{@"name": @"input", @"type": @"HintConnectionIN", @"settings": @{}, @"next": @"trojan"},
        @{@"name": @"trojan", @"type": @"TrojanClient", @"settings": @{@"password": @"example-password"}, @"next": @"tls"},
        @{@"name": @"tls", @"type": @"TlsClient", @"settings": @{@"sni": @"server.example.com", @"verify": @YES}, @"next": @"uplink"},
        @{@"name": @"uplink", @"type": @"TcpConnector", @"settings": @{@"address": @"server.example.com", @"port": @8443}}]);
    NodeModel *(^profile)(NSString *, NSString *) = ^NodeModel *(NSString *description, NSString *chain) {
        NodeModel *model = [NodeModel new];
        [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"waterwall" toModel:model];
        model.desc = description;
        model.waterwallChainJSON = chain;
        [model syncWaterWallServer];
        return model;
    };

    UIViewController *home = [NSClassFromString(@"ViewController") new];
    [home loadViewIfNeeded];
    [home setValue:[NSMutableArray arrayWithArray:@[profile(@"Example: TLS chain", SRPWWExampleJSON), profile(@"", vlessTLS),
                                                    profile(@"Example: Trojan", trojan)]]
            forKey:@"nodaArray"];
    [[home valueForKey:@"homeTableview"] reloadData];
    shoot(home, @"home");

    NodeModel *model = profile(@"Example: TLS chain", SRPWWExampleJSON);
    CreateVC *create = [self profileEditorHostForModel:model saved:[NSMutableArray new]];
    UINavigationController *navigation = (UINavigationController *)create.childViewControllers.firstObject;
    UITableView *editorTable = ((UITableViewController *)navigation.topViewController).tableView;
    shoot(create, @"profile-editor");
    [self scrollTableToEnd:editorTable];
    shoot(nil, @"profile-options-end");
    UITableViewController *editor = (UITableViewController *)navigation.topViewController;
    [editor presentViewController:[editor remoteDNSOffAlertForSwitch:[self optionControlTitled:@"Remote DNS (Fake IP)" inEditor:editor]]
                         animated:NO completion:nil];
    shoot(nil, @"remote-dns-warning");
    [editor dismissViewControllerAnimated:NO completion:nil];
    [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.6]];
    [navigation pushViewController:[[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:model] animated:NO];
    shoot(nil, @"protocol");
    [navigation popToRootViewControllerAnimated:NO];

    UITableViewController *waterWall = [[NSClassFromString(@"SRPWaterWallConfigViewController") alloc] initWithNodeModel:model];
    [navigation pushViewController:waterWall animated:NO];
    shoot(nil, @"waterwall");
    [waterWall tableView:waterWall.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:1 inSection:0]];
    shoot(nil, @"waterwall-expanded");
    [waterWall tableView:waterWall.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:3 inSection:0]];
    [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.6]];
    shoot(nil, @"node-editor");
    [navigation popToViewController:waterWall animated:NO];
    [waterWall tableView:waterWall.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:4 inSection:0]];
    [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.6]];
    UIViewController *insert = navigation.topViewController;
    ((UITextField *)[insert valueForKey:@"nameField"]).text = @"split";
    ((UITextField *)[insert valueForKey:@"typeField"]).text = @"StreamFragmenter";
    [insert typeChanged];
    shoot(nil, @"node-insert");
    [navigation popToViewController:waterWall animated:NO];

    UITableViewController *import = [[NSClassFromString(@"SRPWaterWallImportViewController") alloc] initWithModel:model];
    [navigation pushViewController:import animated:NO];
    NSURL *blocked = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:@"raw-socket-chain.json"]];
    [@"{\"nodes\": [{\"name\": \"input\", \"type\": \"HintPacketIN\", \"settings\": {}, \"next\": \"sock\"},"
      "{\"name\": \"sock\", \"type\": \"RawSocket\", \"settings\": {}}]}" writeToURL:blocked atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [import loadFileAtURL:blocked];
    shoot(nil, @"import-blocked");
    NSURL *example = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:@"example-tls-chain.json"]];
    [SRPWWExampleJSON writeToURL:example atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [import loadFileAtURL:example];
    shoot(nil, @"import-ready");
    [navigation popToViewController:waterWall animated:NO];

    NodeModel *branched = profile(@"Example: RTMP and Reality", [SRPWaterWallNodeChain JSONWithDocument:SRPWWBranchedDocument()]);
    [navigation pushViewController:[[NSClassFromString(@"SRPWaterWallConfigViewController") alloc] initWithNodeModel:branched] animated:NO];
    shoot(nil, @"waterwall-branches");
    [navigation popToRootViewControllerAnimated:NO];

    UITableViewController *settings = [NSClassFromString(@"SRPSettingsViewController") new];
    UINavigationController *settingsNavigation = [[UINavigationController alloc] initWithRootViewController:settings];
    shoot(settingsNavigation, @"settings");
    [settings tableView:settings.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:0]];
    shoot(nil, @"waterwall-input");

    window.hidden = YES;
    [previous makeKeyWindow];
    if (inputBefore) [shared setObject:inputBefore forKey:@"SRPWaterWallInput"];
}

// The SSTP guide's iPhone screenshots, with example profiles that name no real server; they go to
// tmp/srp-docs-screenshots-sstp in the app's container.
- (void)testSstpDocumentationScreenshotsWhenRequested {
    XCTSkipIf(NSProcessInfo.processInfo.environment[@"SRP_DOCS_SCREENSHOTS"].length == 0,
              @"Set SRP_DOCS_SCREENSHOTS=1 to render the documentation screenshots.");
    NSString *folder = [NSTemporaryDirectory() stringByAppendingPathComponent:@"srp-docs-screenshots-sstp"];
    [NSFileManager.defaultManager removeItemAtPath:folder error:nil];
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil]);
    UIWindowScene *scene = (UIWindowScene *)UIApplication.sharedApplication.connectedScenes.anyObject;
    UIWindow *previous = scene.keyWindow;
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
    window.overrideUserInterfaceStyle = UIUserInterfaceStyleLight;
    void (^shoot)(UIViewController *, NSString *) = ^(UIViewController *root, NSString *name) {
        if (root != nil) {
            window.rootViewController = root;
            [window makeKeyAndVisible];
        }
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.8]];
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithBounds:window.bounds];
        NSData *png = [renderer PNGDataWithActions:^(UIGraphicsImageRendererContext *context) {
            [window drawViewHierarchyInRect:window.bounds afterScreenUpdates:YES];
        }];
        XCTAssertTrue([png writeToFile:[folder stringByAppendingPathComponent:[name stringByAppendingString:@".png"]] atomically:YES], @"%@", name);
    };
    NodeModel *(^profile)(NSString *) = ^NodeModel *(NSString *description) {
        NodeModel *model = [NodeModel new];
        [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"sstp" toModel:model];
        model.MSCHAP2 = YES;
        model.authMethod = @"password";
        model.desc = description;
        model.server = @"vpn.example.com";
        model.port = @"443";
        model.username = @"vpnuser";
        model.password = @"example-password";
        return model;
    };
    NodeModel *password = profile(@"Example: SSTP (password)");
    NodeModel *peap = profile(@"Example: SSTP with PEAP");
    peap.MSCHAP2 = NO;
    peap.eapConfig.peapEnabled = YES;
    NodeModel *proxied = profile(@"Example: SSTP through a proxy");
    proxied.proxyMode = 1;
    proxied.proxyAddress = @"192.0.2.10";
    proxied.proxyPort = @"3128";

    UIViewController *home = [NSClassFromString(@"ViewController") new];
    [home loadViewIfNeeded];
    [home setValue:[NSMutableArray arrayWithArray:@[password, peap, proxied]] forKey:@"nodaArray"];
    [[home valueForKey:@"homeTableview"] reloadData];
    shoot(home, @"home");

    CreateVC *create = [self profileEditorHostForModel:password saved:[NSMutableArray new]];
    UINavigationController *navigation = (UINavigationController *)create.childViewControllers.firstObject;
    UITableView *editorTable = ((UITableViewController *)navigation.topViewController).tableView;
    shoot(create, @"profile-editor");
    [editorTable scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:2] atScrollPosition:UITableViewScrollPositionTop animated:NO];
    shoot(nil, @"profile-authentication");
    [navigation pushViewController:[[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:password] animated:NO];
    shoot(nil, @"protocol");
    [navigation popToRootViewControllerAnimated:NO];
    [navigation pushViewController:[[NSClassFromString(@"SRPMethodViewController") alloc] initWithNodeModel:password] animated:NO];
    shoot(nil, @"method");
    [navigation popToRootViewControllerAnimated:NO];
    [navigation pushViewController:[[NSClassFromString(@"SRPEapConfigViewController") alloc] initWithNodeModel:password] animated:NO];
    shoot(nil, @"eap-configuration");
    [navigation pushViewController:[[NSClassFromString(@"SRPTtlsMethodViewController") alloc] initWithNodeModel:password] animated:NO];
    shoot(nil, @"eap-ttls-method");
    [navigation popToRootViewControllerAnimated:NO];
    [navigation pushViewController:[[NSClassFromString(@"SRPCertificateViewController") alloc] initWithNodeModel:password] animated:NO];
    shoot(nil, @"certificate");
    [navigation popToRootViewControllerAnimated:NO];

    // The editor works on its own copy of the profile
    NodeModel *edited = [navigation.topViewController valueForKey:@"modal"];
    edited.proxyMode = 1;
    edited.proxyAddress = @"192.0.2.10";
    edited.proxyPort = @"3128";
    edited.proxyUsername = @"proxyuser";
    [editorTable reloadData];
    [editorTable scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:3] atScrollPosition:UITableViewScrollPositionTop animated:NO];
    shoot(nil, @"proxy-manual");
    edited.proxyMode = 2;
    edited.pacURL = @"https://proxy.example.com/proxy.pac";
    [editorTable reloadData];
    [editorTable scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:3] atScrollPosition:UITableViewScrollPositionTop animated:NO];
    shoot(nil, @"proxy-auto");
    edited.proxyMode = 0;
    edited.customSniEnabled = YES;
    edited.customSni = @"vpn.example.com";
    edited.tlsFragMode = 2;
    [editorTable reloadData];
    [self scrollTableToEnd:editorTable];
    shoot(nil, @"options");

    window.hidden = YES;
    [previous makeKeyWindow];
}

// The SoftEther screens of the tutorial (tutorial/softether/app-setup.html), rendered from the real editor.
- (void)testSoftEtherDocumentationScreenshotsWhenRequested {
    XCTSkipIf(NSProcessInfo.processInfo.environment[@"SRP_DOCS_SCREENSHOTS"].length == 0,
              @"Set SRP_DOCS_SCREENSHOTS=1 to render the documentation screenshots.");
    NSString *folder = [NSTemporaryDirectory() stringByAppendingPathComponent:@"srp-docs-screenshots-softether"];
    [NSFileManager.defaultManager removeItemAtPath:folder error:nil];
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil]);
    UIWindowScene *scene = (UIWindowScene *)UIApplication.sharedApplication.connectedScenes.anyObject;
    UIWindow *previous = scene.keyWindow;
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
    window.overrideUserInterfaceStyle = UIUserInterfaceStyleLight;
    void (^shoot)(UIViewController *, NSString *) = ^(UIViewController *root, NSString *name) {
        if (root != nil) {
            window.rootViewController = root;
            [window makeKeyAndVisible];
        }
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.8]];
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithBounds:window.bounds];
        NSData *png = [renderer PNGDataWithActions:^(UIGraphicsImageRendererContext *context) {
            [window drawViewHierarchyInRect:window.bounds afterScreenUpdates:YES];
        }];
        XCTAssertTrue([png writeToFile:[folder stringByAppendingPathComponent:[name stringByAppendingString:@".png"]] atomically:YES], @"%@", name);
    };
    NodeModel *(^profile)(NSString *) = ^NodeModel *(NSString *description) {
        NodeModel *model = [NodeModel new];
        [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"softether" toModel:model];
        model.desc = description;
        model.server = @"vpn.example.com";
        model.port = @"443";
        model.username = @"vpnuser";
        model.password = @"example-password";
        return model;
    };
    NodeModel *password = profile(@"Example: SoftEther (password)");
    NodeModel *radius = profile(@"Example: SoftEther with RADIUS");
    radius.seAuthMethod = @"radiusNT";
    NodeModel *accelerated = profile(@"Example: SoftEther, 4 connections");
    accelerated.seConnections = 4;
    accelerated.seUdpAcceleration = YES;

    UIViewController *home = [NSClassFromString(@"ViewController") new];
    [home loadViewIfNeeded];
    [home setValue:[NSMutableArray arrayWithArray:@[password, radius, accelerated]] forKey:@"nodaArray"];
    [[home valueForKey:@"homeTableview"] reloadData];
    shoot(home, @"home");

    CreateVC *create = [self profileEditorHostForModel:password saved:[NSMutableArray new]];
    UINavigationController *navigation = (UINavigationController *)create.childViewControllers.firstObject;
    UITableView *editorTable = ((UITableViewController *)navigation.topViewController).tableView;
    shoot(create, @"profile-editor");
    [navigation pushViewController:[[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:password] animated:NO];
    shoot(nil, @"protocol");
    [navigation popToRootViewControllerAnimated:NO];
    [navigation pushViewController:[[NSClassFromString(@"SRPSEMethodViewController") alloc] initWithNodeModel:password] animated:NO];
    shoot(nil, @"method");
    [navigation popToRootViewControllerAnimated:NO];

    // The editor works on its own copy of the profile
    NodeModel *edited = [navigation.topViewController valueForKey:@"modal"];
    edited.hostnameOverride = @"vpn.example.com";
    edited.seConnections = 4;
    edited.seUdpAcceleration = YES;
    edited.seNatTraversal = YES;
    [editorTable reloadData];
    [editorTable scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:1] atScrollPosition:UITableViewScrollPositionTop animated:NO];
    shoot(nil, @"server");
    edited.seAuthMethod = @"certificate";
    edited.certName = @"vpnuser";
    [editorTable reloadData];
    [editorTable scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:2] atScrollPosition:UITableViewScrollPositionTop animated:NO];
    shoot(nil, @"authentication-certificate");
    edited.seAuthMethod = @"standardPassword";
    edited.proxyMode = 1;
    edited.proxyAddress = @"192.0.2.10";
    edited.proxyPort = @"1080";
    edited.proxyType = @"socks5";
    edited.proxyUsername = @"proxyuser";
    [editorTable reloadData];
    [editorTable scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:3] atScrollPosition:UITableViewScrollPositionTop animated:NO];
    shoot(nil, @"proxy-manual");
    edited.proxyMode = 2;
    edited.pacURL = @"https://proxy.example.com/proxy.pac";
    [editorTable reloadData];
    [editorTable scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:3] atScrollPosition:UITableViewScrollPositionTop animated:NO];
    shoot(nil, @"proxy-auto");
    edited.proxyMode = 0;
    edited.tlsFragMode = 2;
    [editorTable reloadData];
    [self scrollTableToEnd:editorTable];
    shoot(nil, @"options");

    window.hidden = YES;
    [previous makeKeyWindow];
}

// The SSL VPN screens of the tutorial (tutorial/sslvpn/app-setup.html), rendered from the real editor.
- (void)testSslVpnDocumentationScreenshotsWhenRequested {
    XCTSkipIf(NSProcessInfo.processInfo.environment[@"SRP_DOCS_SCREENSHOTS"].length == 0,
              @"Set SRP_DOCS_SCREENSHOTS=1 to render the documentation screenshots.");
    NSString *folder = [NSTemporaryDirectory() stringByAppendingPathComponent:@"srp-docs-screenshots-sslvpn"];
    [NSFileManager.defaultManager removeItemAtPath:folder error:nil];
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil]);
    UIWindowScene *scene = (UIWindowScene *)UIApplication.sharedApplication.connectedScenes.anyObject;
    UIWindow *previous = scene.keyWindow;
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
    window.overrideUserInterfaceStyle = UIUserInterfaceStyleLight;
    void (^shoot)(UIViewController *, NSString *) = ^(UIViewController *root, NSString *name) {
        if (root != nil) {
            window.rootViewController = root;
            [window makeKeyAndVisible];
        }
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.8]];
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithBounds:window.bounds];
        NSData *png = [renderer PNGDataWithActions:^(UIGraphicsImageRendererContext *context) {
            [window drawViewHierarchyInRect:window.bounds afterScreenUpdates:YES];
        }];
        XCTAssertTrue([png writeToFile:[folder stringByAppendingPathComponent:[name stringByAppendingString:@".png"]] atomically:YES], @"%@", name);
    };
    NodeModel *(^profile)(NSString *) = ^NodeModel *(NSString *description) {
        NodeModel *model = [NodeModel new];
        [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"openconnect" toModel:model];
        model.desc = description;
        model.server = @"vpn.example.com";
        model.port = @"443";
        model.username = @"vpnuser";
        model.password = @"example-password";
        return model;
    };
    NodeModel *password = profile(@"Example: AnyConnect (password)");
    NodeModel *certificate = profile(@"Example: AnyConnect with a certificate");
    certificate.authMethod = @"certificate";
    certificate.certName = @"vpnuser";
    NodeModel *otherPort = profile(@"Example: AnyConnect on port 8443");
    otherPort.port = @"8443";

    UIViewController *home = [NSClassFromString(@"ViewController") new];
    [home loadViewIfNeeded];
    [home setValue:[NSMutableArray arrayWithArray:@[password, certificate, otherPort]] forKey:@"nodaArray"];
    [[home valueForKey:@"homeTableview"] reloadData];
    shoot(home, @"home");

    CreateVC *create = [self profileEditorHostForModel:password saved:[NSMutableArray new]];
    UINavigationController *navigation = (UINavigationController *)create.childViewControllers.firstObject;
    UITableView *editorTable = ((UITableViewController *)navigation.topViewController).tableView;
    shoot(create, @"profile-editor");
    [navigation pushViewController:[[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:password] animated:NO];
    shoot(nil, @"protocol");
    [navigation popToRootViewControllerAnimated:NO];
    [navigation pushViewController:[[NSClassFromString(@"SRPOCServerTypeViewController") alloc] initWithNodeModel:password] animated:NO];
    shoot(nil, @"server-type");
    [navigation popToRootViewControllerAnimated:NO];
    [navigation pushViewController:[[NSClassFromString(@"SRPMethodViewController") alloc] initWithNodeModel:password] animated:NO];
    shoot(nil, @"method");
    [navigation popToRootViewControllerAnimated:NO];

    // The editor works on its own copy of the profile
    NodeModel *edited = [navigation.topViewController valueForKey:@"modal"];
    edited.authMethod = @"certificate";
    edited.certName = @"vpnuser";
    [editorTable reloadData];
    [editorTable scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:2] atScrollPosition:UITableViewScrollPositionTop animated:NO];
    shoot(nil, @"authentication-certificate");
    edited.authMethod = @"password";
    edited.tlsFragMode = 2;
    [editorTable reloadData];
    [self scrollTableToEnd:editorTable];
    shoot(nil, @"options");

    window.hidden = YES;
    [previous makeKeyWindow];
}

// The SSH screens of the tutorial (tutorial/ssh/app-setup.html), rendered from the real editor.
- (void)testSshDocumentationScreenshotsWhenRequested {
    XCTSkipIf(NSProcessInfo.processInfo.environment[@"SRP_DOCS_SCREENSHOTS"].length == 0,
              @"Set SRP_DOCS_SCREENSHOTS=1 to render the documentation screenshots.");
    NSString *folder = [NSTemporaryDirectory() stringByAppendingPathComponent:@"srp-docs-screenshots-ssh"];
    [NSFileManager.defaultManager removeItemAtPath:folder error:nil];
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil]);
    UIWindowScene *scene = (UIWindowScene *)UIApplication.sharedApplication.connectedScenes.anyObject;
    UIWindow *previous = scene.keyWindow;
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
    window.overrideUserInterfaceStyle = UIUserInterfaceStyleLight;
    void (^shoot)(UIViewController *, NSString *) = ^(UIViewController *root, NSString *name) {
        if (root != nil) {
            window.rootViewController = root;
            [window makeKeyAndVisible];
        }
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.8]];
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithBounds:window.bounds];
        NSData *png = [renderer PNGDataWithActions:^(UIGraphicsImageRendererContext *context) {
            [window drawViewHierarchyInRect:window.bounds afterScreenUpdates:YES];
        }];
        XCTAssertTrue([png writeToFile:[folder stringByAppendingPathComponent:[name stringByAppendingString:@".png"]] atomically:YES], @"%@", name);
    };
    NodeModel *(^profile)(NSString *) = ^NodeModel *(NSString *description) {
        NodeModel *model = [NodeModel new];
        [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"ssh" toModel:model];
        model.desc = description;
        model.server = @"ssh.example.com";
        model.username = @"vpnuser";
        model.password = @"example-password";
        return model;
    };
    NodeModel *password = profile(@"Example: SSH (password)");
    NodeModel *pinned = profile(@"Example: SSH with a pinned host key");
    pinned.sshHostKey = @"SHA256:Lp3gKqZ2u7eFv0yQm9aWcXbT1rJ5nH8sD4oE6iU2kYA";
    NodeModel *relay = profile(@"Example: SSH with UDP Relay on port 2222");
    relay.port = @"2222";
    relay.sshUdpRelay = YES;

    UIViewController *home = [NSClassFromString(@"ViewController") new];
    [home loadViewIfNeeded];
    [home setValue:[NSMutableArray arrayWithArray:@[password, pinned, relay]] forKey:@"nodaArray"];
    [[home valueForKey:@"homeTableview"] reloadData];
    shoot(home, @"home");

    CreateVC *create = [self profileEditorHostForModel:pinned saved:[NSMutableArray new]];
    UINavigationController *navigation = (UINavigationController *)create.childViewControllers.firstObject;
    UITableView *editorTable = ((UITableViewController *)navigation.topViewController).tableView;
    NodeModel *edited = [navigation.topViewController valueForKey:@"modal"];
    edited.sshUdpRelay = YES;
    [editorTable reloadData];
    shoot(create, @"profile-editor");
    [navigation pushViewController:[[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:pinned] animated:NO];
    shoot(nil, @"protocol");
    [navigation popToRootViewControllerAnimated:NO];
    // Estimated row heights leave the content size short until the last rows have been laid out once
    NSInteger last = editorTable.numberOfSections - 1;
    [editorTable scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:[editorTable numberOfRowsInSection:last] - 1 inSection:last]
                       atScrollPosition:UITableViewScrollPositionBottom animated:NO];
    [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
    [self scrollTableToEnd:editorTable];
    shoot(nil, @"options");

    window.hidden = YES;
    [previous makeKeyWindow];
}

// The OpenVPN screens of the tutorial (tutorial/openvpn/app-setup.html), rendered from the real editor with example profiles.
- (void)testOpenVpnDocumentationScreenshotsWhenRequested {
    XCTSkipIf(NSProcessInfo.processInfo.environment[@"SRP_DOCS_SCREENSHOTS"].length == 0,
              @"Set SRP_DOCS_SCREENSHOTS=1 to render the documentation screenshots.");
    NSString *folder = [NSTemporaryDirectory() stringByAppendingPathComponent:@"srp-docs-screenshots-openvpn"];
    [NSFileManager.defaultManager removeItemAtPath:folder error:nil];
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil]);
    UIWindowScene *scene = (UIWindowScene *)UIApplication.sharedApplication.connectedScenes.anyObject;
    UIWindow *previous = scene.keyWindow;
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
    window.overrideUserInterfaceStyle = UIUserInterfaceStyleLight;
    void (^shoot)(UIViewController *, NSString *) = ^(UIViewController *root, NSString *name) {
        if (root != nil) {
            window.rootViewController = root;
            [window makeKeyAndVisible];
        }
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.8]];
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithBounds:window.bounds];
        NSData *png = [renderer PNGDataWithActions:^(UIGraphicsImageRendererContext *context) {
            [window drawViewHierarchyInRect:window.bounds afterScreenUpdates:YES];
        }];
        XCTAssertTrue([png writeToFile:[folder stringByAppendingPathComponent:[name stringByAppendingString:@".png"]] atomically:YES], @"%@", name);
    };
    // Example profiles: the texts stand for imported .ovpn files (the editor shows only that one is imported)
    NodeModel *(^profile)(NSString *, NSString *) = ^NodeModel *(NSString *description, NSString *text) {
        NodeModel *model = [NodeModel new];
        [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"openvpn" toModel:model];
        model.desc = description;
        model.server = @"vpn.example.com";
        model.ovpnProfile = text;
        return model;
    };
    NodeModel *udp = profile(@"Example: OpenVPN (UDP, certificate)", @"client\ndev tun\nproto udp\nremote vpn.example.com 1194\n");
    NodeModel *login = profile(@"Example: OpenVPN with a password", @"client\ndev tun\nproto udp\nremote vpn.example.com 1195\nauth-user-pass\n");
    login.port = @"1195";
    login.username = @"vpnuser";
    login.password = @"example-password";
    NodeModel *stunnel = profile(@"Example: OpenVPN inside stunnel", @"client\ndev tun\nproto tcp\nremote vpn.example.com 443\n");
    stunnel.port = @"443";
    stunnel.ovpnStunnelEnabled = YES;
    stunnel.ovpnStunnelSNI = @"vpn.example.com";
    stunnel.tlsFragMode = 1;

    UIViewController *home = [NSClassFromString(@"ViewController") new];
    [home loadViewIfNeeded];
    [home setValue:[NSMutableArray arrayWithArray:@[udp, login, stunnel]] forKey:@"nodaArray"];
    [[home valueForKey:@"homeTableview"] reloadData];
    shoot(home, @"home");

    void (^editor)(NodeModel *, NSString *, NSString *) = ^(NodeModel *model, NSString *top, NSString *bottom) {
        CreateVC *create = [self profileEditorHostForModel:model saved:[NSMutableArray new]];
        UINavigationController *navigation = (UINavigationController *)create.childViewControllers.firstObject;
        UITableView *editorTable = ((UITableViewController *)navigation.topViewController).tableView;
        [editorTable reloadData];
        shoot(create, top);
        if (bottom == nil) return;
        // Estimated row heights leave the content size short until the last rows have been laid out once
        NSInteger last = editorTable.numberOfSections - 1;
        [editorTable scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:[editorTable numberOfRowsInSection:last] - 1 inSection:last]
                           atScrollPosition:UITableViewScrollPositionBottom animated:NO];
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
        [self scrollTableToEnd:editorTable];
        shoot(nil, bottom);
    };
    editor(login, @"profile-editor", nil);
    editor(stunnel, @"stunnel-editor", @"options");

    CreateVC *create = [self profileEditorHostForModel:udp saved:[NSMutableArray new]];
    UINavigationController *navigation = (UINavigationController *)create.childViewControllers.firstObject;
    shoot(create, @"certificate-profile");
    [navigation pushViewController:[[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:udp] animated:NO];
    shoot(nil, @"protocol");

    window.hidden = YES;
    [previous makeKeyWindow];
}

// The WireGuard screens of the tutorial (tutorial/wireguard/app-setup.html), rendered from the real editor with example profiles.
- (void)testWireGuardDocumentationScreenshotsWhenRequested {
    XCTSkipIf(NSProcessInfo.processInfo.environment[@"SRP_DOCS_SCREENSHOTS"].length == 0,
              @"Set SRP_DOCS_SCREENSHOTS=1 to render the documentation screenshots.");
    NSString *folder = [NSTemporaryDirectory() stringByAppendingPathComponent:@"srp-docs-screenshots-wireguard"];
    [NSFileManager.defaultManager removeItemAtPath:folder error:nil];
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil]);
    UIWindowScene *scene = (UIWindowScene *)UIApplication.sharedApplication.connectedScenes.anyObject;
    UIWindow *previous = scene.keyWindow;
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
    window.overrideUserInterfaceStyle = UIUserInterfaceStyleLight;
    void (^shoot)(UIViewController *, NSString *) = ^(UIViewController *root, NSString *name) {
        if (root != nil) {
            window.rootViewController = root;
            [window makeKeyAndVisible];
        }
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.8]];
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithBounds:window.bounds];
        NSData *png = [renderer PNGDataWithActions:^(UIGraphicsImageRendererContext *context) {
            [window drawViewHierarchyInRect:window.bounds afterScreenUpdates:YES];
        }];
        XCTAssertTrue([png writeToFile:[folder stringByAppendingPathComponent:[name stringByAppendingString:@".png"]] atomically:YES], @"%@", name);
    };
    // Example profiles with example keys (32 bytes of 1, 2 and 3): the editor shows only that a file is imported
    NodeModel *(^profile)(NSString *, NSString *) = ^NodeModel *(NSString *description, NSString *port) {
        NodeModel *model = [NodeModel new];
        [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"wireguard" toModel:model];
        model.desc = description;
        model.server = @"vpn.example.com";
        model.port = port;
        return model;
    };
    NodeModel *imported = profile(@"Example: WireGuard (imported file)", @"51820");
    imported.wgConfig = @"[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.66.66.2/32\nDNS = 1.1.1.1\n\n"
                         "[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n";
    NodeModel *manual = profile(@"Example: WireGuard (keys entered)", @"51820");
    manual.wgPrivateKey = @"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
    manual.wgAddress = @"10.66.66.3/32";
    manual.wgDNS = @"1.1.1.1, 8.8.8.8";
    manual.wgPeerPublicKey = @"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
    manual.wgPresharedKey = @"BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=";
    manual.wgKeepalive = 25;
    NodeModel *split = profile(@"Example: WireGuard on another port", @"51821");
    split.wgConfig = [imported.wgConfig stringByReplacingOccurrencesOfString:@":51820" withString:@":51821"];

    UIViewController *home = [NSClassFromString(@"ViewController") new];
    [home loadViewIfNeeded];
    [home setValue:[NSMutableArray arrayWithArray:@[imported, manual, split]] forKey:@"nodaArray"];
    [[home valueForKey:@"homeTableview"] reloadData];
    shoot(home, @"home");

    CreateVC *create = [self profileEditorHostForModel:imported saved:[NSMutableArray new]];
    UINavigationController *navigation = (UINavigationController *)create.childViewControllers.firstObject;
    UITableView *editorTable = ((UITableViewController *)navigation.topViewController).tableView;
    [editorTable reloadData];
    shoot(create, @"profile-editor");
    // Estimated row heights leave the content size short until the last rows have been laid out once
    NSInteger last = editorTable.numberOfSections - 1;
    [editorTable scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:[editorTable numberOfRowsInSection:last] - 1 inSection:last]
                       atScrollPosition:UITableViewScrollPositionBottom animated:NO];
    [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
    [self scrollTableToEnd:editorTable];
    shoot(nil, @"options");

    CreateVC *manualHost = [self profileEditorHostForModel:manual saved:[NSMutableArray new]];
    UINavigationController *manualNavigation = (UINavigationController *)manualHost.childViewControllers.firstObject;
    shoot(manualHost, @"manual-profile");
    [manualNavigation pushViewController:[[NSClassFromString(@"SRPWGConfigViewController") alloc] initWithNodeModel:manual] animated:NO];
    shoot(nil, @"manual-configuration");
    [manualNavigation popViewControllerAnimated:NO];
    [manualNavigation pushViewController:[[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:manual] animated:NO];
    shoot(nil, @"protocol");

    window.hidden = YES;
    [previous makeKeyWindow];
}

// The AmneziaWG screens of the tutorial (tutorial/amneziawg/app-setup.html), rendered from the real editor with example profiles.
- (void)testAmneziaWGDocumentationScreenshotsWhenRequested {
    XCTSkipIf(NSProcessInfo.processInfo.environment[@"SRP_DOCS_SCREENSHOTS"].length == 0,
              @"Set SRP_DOCS_SCREENSHOTS=1 to render the documentation screenshots.");
    NSString *folder = [NSTemporaryDirectory() stringByAppendingPathComponent:@"srp-docs-screenshots-amneziawg"];
    [NSFileManager.defaultManager removeItemAtPath:folder error:nil];
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil]);
    UIWindowScene *scene = (UIWindowScene *)UIApplication.sharedApplication.connectedScenes.anyObject;
    UIWindow *previous = scene.keyWindow;
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
    window.overrideUserInterfaceStyle = UIUserInterfaceStyleLight;
    void (^shoot)(UIViewController *, NSString *) = ^(UIViewController *root, NSString *name) {
        if (root != nil) {
            window.rootViewController = root;
            [window makeKeyAndVisible];
        }
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.8]];
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithBounds:window.bounds];
        NSData *png = [renderer PNGDataWithActions:^(UIGraphicsImageRendererContext *context) {
            [window drawViewHierarchyInRect:window.bounds afterScreenUpdates:YES];
        }];
        XCTAssertTrue([png writeToFile:[folder stringByAppendingPathComponent:[name stringByAppendingString:@".png"]] atomically:YES], @"%@", name);
    };
    // Example profiles with example keys (32 bytes of 1, 2, 3 and 4) and example obfuscation values
    NodeModel *(^profile)(NSString *, NSString *) = ^NodeModel *(NSString *description, NSString *port) {
        NodeModel *model = [NodeModel new];
        [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"amnezia" toModel:model];
        model.desc = description;
        model.server = @"vpn.example.com";
        model.port = port;
        return model;
    };
    NodeModel *imported = profile(@"Example: AmneziaWG (imported file)", @"51820");
    imported.wgConfig = @"[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.67.0.2/32\nDNS = 1.1.1.1\nJc = 4\n"
                         "Jmin = 40\nJmax = 120\nS1 = 64\nS2 = 58\nS3 = 30\nS4 = 24\nH1 = 1100000000-1199999999\nH2 = 1200000000-1299999999\n"
                         "H3 = 1300000000-1399999999\nH4 = 1400000000-1499999999\nMTU = 1396\n\n"
                         "[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n";
    NodeModel *manual = profile(@"Example: AmneziaWG (keys entered)", @"51820");
    manual.wgPrivateKey = @"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
    manual.wgAddress = @"10.67.0.3/32";
    manual.wgDNS = @"1.1.1.1, 8.8.8.8";
    manual.wgPeerPublicKey = @"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
    manual.wgPresharedKey = @"BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=";
    manual.wgKeepalive = 25;
    manual.wgJc = 4;
    manual.wgJmin = 40;
    manual.wgJmax = 120;
    manual.wgS1 = 64;
    manual.wgS2 = 58;
    manual.wgS3 = 30;
    manual.wgS4 = 24;
    manual.wgH1 = @"1100000000-1199999999";
    manual.wgH2 = @"1200000000-1299999999";
    manual.wgH3 = @"1300000000-1399999999";
    manual.wgH4 = @"1400000000-1499999999";
    manual.wgI1 = @"<b 0xc700000001><r 8><t>";
    NodeModel *other = profile(@"Example: AmneziaWG on another port", @"51833");
    other.wgConfig = [imported.wgConfig stringByReplacingOccurrencesOfString:@":51820" withString:@":51833"];

    UIViewController *home = [NSClassFromString(@"ViewController") new];
    [home loadViewIfNeeded];
    [home setValue:[NSMutableArray arrayWithArray:@[imported, manual, other]] forKey:@"nodaArray"];
    [[home valueForKey:@"homeTableview"] reloadData];
    shoot(home, @"home");

    CreateVC *create = [self profileEditorHostForModel:imported saved:[NSMutableArray new]];
    UINavigationController *navigation = (UINavigationController *)create.childViewControllers.firstObject;
    UITableView *editorTable = ((UITableViewController *)navigation.topViewController).tableView;
    [editorTable reloadData];
    shoot(create, @"profile-editor");
    // Estimated row heights leave the content size short until the last rows have been laid out once
    NSInteger last = editorTable.numberOfSections - 1;
    [editorTable scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:[editorTable numberOfRowsInSection:last] - 1 inSection:last]
                       atScrollPosition:UITableViewScrollPositionBottom animated:NO];
    [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
    [self scrollTableToEnd:editorTable];
    shoot(nil, @"options");

    CreateVC *manualHost = [self profileEditorHostForModel:manual saved:[NSMutableArray new]];
    UINavigationController *manualNavigation = (UINavigationController *)manualHost.childViewControllers.firstObject;
    shoot(manualHost, @"manual-profile");
    UITableViewController *fields = [[NSClassFromString(@"SRPWGConfigViewController") alloc] initWithNodeModel:manual];
    [manualNavigation pushViewController:fields animated:NO];
    shoot(nil, @"manual-configuration");
    // The two AmneziaWG sections: what must match the server, and this device's own
    for (NSArray *page in @[@[@2, @"manual-obfuscation"], @[@3, @"manual-device"]]) {
        [fields.tableView scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:[page[0] integerValue]]
                                atScrollPosition:UITableViewScrollPositionTop animated:NO];
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
        [fields.tableView scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:[page[0] integerValue]]
                                atScrollPosition:UITableViewScrollPositionTop animated:NO];
        shoot(nil, page[1]);
    }
    [manualNavigation popViewControllerAnimated:NO];
    [manualNavigation pushViewController:[[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:manual] animated:NO];
    shoot(nil, @"protocol");

    window.hidden = YES;
    [previous makeKeyWindow];
}

/// Renders the Protocol screen with each protocol ticked, as every guide's Setting Up the App shows it. Run it with
/// TEST_RUNNER_SRP_DOCS_SCREENSHOTS=1, then copy tmp/srp-docs-screenshots-protocols out of the app's data container.
- (void)testProtocolScreenshotsWhenRequested {
    XCTSkipIf(NSProcessInfo.processInfo.environment[@"SRP_DOCS_SCREENSHOTS"].length == 0,
              @"Set SRP_DOCS_SCREENSHOTS=1 to render the documentation screenshots.");
    NSString *folder = [NSTemporaryDirectory() stringByAppendingPathComponent:@"srp-docs-screenshots-protocols"];
    [NSFileManager.defaultManager removeItemAtPath:folder error:nil];
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil]);
    UIWindowScene *scene = (UIWindowScene *)UIApplication.sharedApplication.connectedScenes.anyObject;
    UIWindow *previous = scene.keyWindow;
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
    window.overrideUserInterfaceStyle = UIUserInterfaceStyleLight;
    for (NSString *type in @[@"waterwall", @"sstp", @"softether", @"openconnect", @"ssh", @"openvpn", @"wireguard", @"amnezia", @"aether"]) {
        NodeModel *model = [NodeModel new];
        [NSClassFromString(@"SRPProtocolViewController") applyProtocol:type toModel:model];
        CreateVC *host = [self profileEditorHostForModel:model saved:[NSMutableArray new]];
        window.rootViewController = host;
        [window makeKeyAndVisible];
        UINavigationController *navigation = (UINavigationController *)host.childViewControllers.firstObject;
        [navigation pushViewController:[[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:model] animated:NO];
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.8]];
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithBounds:window.bounds];
        NSData *png = [renderer PNGDataWithActions:^(UIGraphicsImageRendererContext *context) {
            [window drawViewHierarchyInRect:window.bounds afterScreenUpdates:YES];
        }];
        NSString *file = [folder stringByAppendingPathComponent:[NSString stringWithFormat:@"protocol-%@.png", type]];
        XCTAssertTrue([png writeToFile:file atomically:YES], @"%@", type);
    }
    window.hidden = YES;
    [previous makeKeyWindow];
}

/// Renders the App Store screenshots from the app's own screens, with example profiles that name no real server, at the sizes
/// App Store Connect asks for: iPhone 6.7" (430x932 points at 3x), iPad 12.9" (1024x1366 at 2x) and iPad 11" (834x1194 at 2x).
/// The iPad sizes get the iPad idiom and a regular width, so the profile editor opens as the form sheet the app shows there.
/// Run it with TEST_RUNNER_SRP_STORE_SCREENSHOTS=1, then copy tmp/srp-store-screenshots out of the app's data container.
- (void)testAppStoreScreenshotsWhenRequested {
    XCTSkipIf(NSProcessInfo.processInfo.environment[@"SRP_STORE_SCREENSHOTS"].length == 0,
              @"Set SRP_STORE_SCREENSHOTS=1 to render the App Store screenshots.");
    if (@available(iOS 17.0, *)) {} else { XCTSkip(@"The iPad traits need iOS 17."); }
    NSString *folder = [NSTemporaryDirectory() stringByAppendingPathComponent:@"srp-store-screenshots"];
    [NSFileManager.defaultManager removeItemAtPath:folder error:nil];
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil]);
    NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:@"group.tr.com.srp.vpn"];
    id inputBefore = [shared objectForKey:@"SRPWaterWallInput"];
    [shared removeObjectForKey:@"SRPWaterWallInput"];

    NodeModel *(^profile)(NSString *, NSString *, NSString *) = ^NodeModel *(NSString *type, NSString *description, NSString *server) {
        NodeModel *model = [NodeModel new];
        [NSClassFromString(@"SRPProtocolViewController") applyProtocol:type toModel:model];
        model.desc = description;
        if ([type isEqualToString:@"waterwall"]) {
            model.waterwallChainJSON = SRPWWExampleJSON;
            [model syncWaterWallServer];
        } else {
            model.server = server;
            model.username = @"vpnuser";
            model.password = @"example-password";
        }
        return model;
    };
    NSArray<NodeModel *> *profiles = @[
        profile(@"openconnect", @"Office", @"vpn.example.com"),
        profile(@"sstp", @"Branch office", @"sstp.example.com"),
        profile(@"wireguard", @"Home", @"home.example.com"),
        profile(@"waterwall", @"Travel: TLS chain", nil)];

    UIWindowScene *scene = (UIWindowScene *)UIApplication.sharedApplication.connectedScenes.anyObject;
    UIWindow *previous = scene.keyWindow;
    NSArray<NSArray *> *sizes = @[@[@"iphone67", @430, @932, @3, @NO], @[@"ipad129", @1024, @1366, @2, @YES], @[@"ipad11", @834, @1194, @2, @YES]];
    for (NSArray *size in sizes) {
        NSString *device = size[0];
        CGFloat width = [size[1] doubleValue], height = [size[2] doubleValue], scale = [size[3] doubleValue];
        BOOL pad = [size[4] boolValue];
        UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
        window.frame = CGRectMake(0, 0, width, height);
        window.overrideUserInterfaceStyle = UIUserInterfaceStyleLight;
        if (@available(iOS 17.0, *)) {
            window.traitOverrides.userInterfaceIdiom = pad ? UIUserInterfaceIdiomPad : UIUserInterfaceIdiomPhone;
            window.traitOverrides.horizontalSizeClass = pad ? UIUserInterfaceSizeClassRegular : UIUserInterfaceSizeClassCompact;
            window.traitOverrides.verticalSizeClass = UIUserInterfaceSizeClassRegular;
            window.traitOverrides.displayScale = scale;
        }
        void (^shoot)(NSString *) = ^(NSString *name) {
            [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:1.2]];
            UIGraphicsImageRendererFormat *format = [UIGraphicsImageRendererFormat new];
            format.scale = scale;
            format.opaque = YES;
            UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:CGSizeMake(width, height) format:format];
            NSData *png = [renderer PNGDataWithActions:^(UIGraphicsImageRendererContext *context) {
                XCTAssertTrue([window drawViewHierarchyInRect:CGRectMake(0, 0, width, height) afterScreenUpdates:YES], @"%@", name);
            }];
            NSString *file = [folder stringByAppendingPathComponent:[NSString stringWithFormat:@"%@-%@.png", device, name]];
            XCTAssertTrue([png writeToFile:file atomically:YES], @"%@", name);
        };

        UIViewController *home = [NSClassFromString(@"ViewController") new];
        window.rootViewController = home;
        [window makeKeyAndVisible];
        [home loadViewIfNeeded];
        [home setValue:[profiles mutableCopy] forKey:@"nodaArray"];
        [home setValue:@0 forKey:@"selectIndex"];
        [[home valueForKey:@"homeTableview"] reloadData];
        shoot(@"01-home");

        CreateVC *create = [self profileEditorHostForModel:profiles[0] saved:[NSMutableArray new]];
        create.modalPresentationStyle = pad ? UIModalPresentationFormSheet : UIModalPresentationFullScreen;
        [home presentViewController:create animated:NO completion:nil];
        shoot(@"02-profile");
        UINavigationController *navigation = (UINavigationController *)create.childViewControllers.firstObject;
        [navigation pushViewController:[[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:profiles[0]] animated:NO];
        shoot(@"03-protocols");
        [navigation popToRootViewControllerAnimated:NO];
        [home dismissViewControllerAnimated:NO completion:nil];
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.8]];

        NodeModel *chain = profile(@"waterwall", @"Travel: TLS chain", nil);
        CreateVC *wwHost = [self profileEditorHostForModel:chain saved:[NSMutableArray new]];
        wwHost.modalPresentationStyle = pad ? UIModalPresentationFormSheet : UIModalPresentationFullScreen;
        [home presentViewController:wwHost animated:NO completion:nil];
        UINavigationController *wwNavigation = (UINavigationController *)wwHost.childViewControllers.firstObject;
        UITableViewController *waterWall = [[NSClassFromString(@"SRPWaterWallConfigViewController") alloc] initWithNodeModel:chain];
        [wwNavigation pushViewController:waterWall animated:NO];
        shoot(@"04-waterwall");
        [waterWall tableView:waterWall.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:1 inSection:0]];
        [waterWall tableView:waterWall.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:3 inSection:0]];
        shoot(@"05-node-editor");
        [home dismissViewControllerAnimated:NO completion:nil];
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.8]];
        window.hidden = YES;
    }
    [previous makeKeyWindow];
    if (inputBefore) [shared setObject:inputBefore forKey:@"SRPWaterWallInput"];
}

/// Renders the Aether screens with example values for the documentation site, without saving any
/// profile. Run it with TEST_RUNNER_SRP_DOCS_SCREENSHOTS=1, then copy tmp/srp-docs-screenshots-aether out of the app's data container.
- (void)testAetherDocumentationScreenshotsWhenRequested {
    XCTSkipIf(NSProcessInfo.processInfo.environment[@"SRP_DOCS_SCREENSHOTS"].length == 0,
              @"Set SRP_DOCS_SCREENSHOTS=1 to render the documentation screenshots.");
    NSString *folder = [NSTemporaryDirectory() stringByAppendingPathComponent:@"srp-docs-screenshots-aether"];
    [NSFileManager.defaultManager removeItemAtPath:folder error:nil];
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil]);
    UIWindowScene *scene = (UIWindowScene *)UIApplication.sharedApplication.connectedScenes.anyObject;
    UIWindow *previous = scene.keyWindow;
    UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
    window.overrideUserInterfaceStyle = UIUserInterfaceStyleLight;
    void (^shoot)(UIViewController *, NSString *) = ^(UIViewController *root, NSString *name) {
        if (root != nil) {
            window.rootViewController = root;
            [window makeKeyAndVisible];
        }
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.8]];
        UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithBounds:window.bounds];
        NSData *png = [renderer PNGDataWithActions:^(UIGraphicsImageRendererContext *context) {
            [window drawViewHierarchyInRect:window.bounds afterScreenUpdates:YES];
        }];
        XCTAssertTrue([png writeToFile:[folder stringByAppendingPathComponent:[name stringByAppendingString:@".png"]] atomically:YES], @"%@", name);
    };
    void (^shootOptions)(CreateVC *, NSString *) = ^(CreateVC *host, NSString *name) {
        window.rootViewController = host;
        [window makeKeyAndVisible];
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.5]];
        UINavigationController *navigation = (UINavigationController *)host.childViewControllers.firstObject;
        UITableView *table = ((UITableViewController *)navigation.topViewController).tableView;
        // Estimated row heights leave the content size short until the last rows have been laid out once
        NSInteger last = table.numberOfSections - 1;
        [table scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:[table numberOfRowsInSection:last] - 1 inSection:last]
                     atScrollPosition:UITableViewScrollPositionBottom animated:NO];
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
        [self scrollTableToEnd:table];
        shoot(nil, name);
    };
    // Example profiles: Aether needs no server
    NodeModel *(^profile)(NSString *) = ^NodeModel *(NSString *description) {
        NodeModel *model = [NodeModel new];
        [NSClassFromString(@"SRPProtocolViewController") applyProtocol:@"aether" toModel:model];
        model.desc = description;
        return model;
    };
    NodeModel *warp = profile(@"Example: Aether (Cloudflare WARP)");
    NodeModel *h2 = profile(@"Example: Aether over HTTP/2");
    h2.aetherTransport = @"masque-h2";
    h2.tlsFragMode = 1;
    h2.customSniEnabled = YES;
    h2.customSni = @"www.example.com";
    NodeModel *torOnly = profile(@"Example: Aether, Tor only");
    torOnly.aetherTor = @"only";

    UIViewController *home = [NSClassFromString(@"ViewController") new];
    [home loadViewIfNeeded];
    [home setValue:[NSMutableArray arrayWithArray:@[warp, h2, torOnly]] forKey:@"nodaArray"];
    [[home valueForKey:@"homeTableview"] reloadData];
    shoot(home, @"home");

    CreateVC *editorHost = [self profileEditorHostForModel:warp saved:[NSMutableArray new]];
    UINavigationController *editorNavigation = (UINavigationController *)editorHost.childViewControllers.firstObject;
    [((UITableViewController *)editorNavigation.topViewController).tableView reloadData];
    shoot(editorHost, @"editor");
    [editorNavigation pushViewController:[[NSClassFromString(@"SRPAetherTransportViewController") alloc] initWithNodeModel:warp] animated:NO];
    shoot(nil, @"transport");
    [editorNavigation popViewControllerAnimated:NO];
    [editorNavigation pushViewController:[[NSClassFromString(@"SRPProtocolViewController") alloc] initWithNodeModel:warp] animated:NO];
    shoot(nil, @"protocol");

    shootOptions([self profileEditorHostForModel:h2 saved:[NSMutableArray new]], @"options");

    window.hidden = YES;
    [previous makeKeyWindow];
}
#endif

- (void)testWaterWallMatrixGenerationForLocalTesting {
    NSDictionary *environment = NSProcessInfo.processInfo.environment;
    NSString *inputPath = environment[@"SRP_MATRIX_INPUT"];
    NSString *outputPath = environment[@"SRP_MATRIX_OUTPUT"];
    XCTSkipIf(inputPath.length == 0 && outputPath.length == 0,
              @"Set SRP_MATRIX_INPUT and SRP_MATRIX_OUTPUT to generate configurations with the app builder.");
    XCTAssertTrue(inputPath.length > 0 && outputPath.length > 0);
    if (inputPath.length == 0 || outputPath.length == 0) return;
    NSError *error = nil;
    NSData *input = [NSData dataWithContentsOfFile:inputPath options:0 error:&error];
    XCTAssertNotNil(input, @"%@", error);
    if (input == nil) return;
    id inputJSON = [NSJSONSerialization JSONObjectWithData:input options:0 error:&error];
    XCTAssertTrue([inputJSON isKindOfClass:NSArray.class], @"%@", error);
    if (![inputJSON isKindOfClass:NSArray.class]) return;
    BOOL validate = [environment[@"SRP_MATRIX_VALIDATE"] isEqualToString:@"1"];
    NSMutableArray *results = [NSMutableArray new];
    for (id entry in (NSArray *)inputJSON) {
        XCTAssertTrue([entry isKindOfClass:NSDictionary.class]);
        if (![entry isKindOfClass:NSDictionary.class]) return;
        NSDictionary *caseInput = entry;
        NSDictionary *configuration = caseInput[@"configuration"];
        if (validate) {
            NSString *validationError = [SRPWaterWallChainConfig validationErrorForConfiguration:configuration];
            if (validationError != nil) {
                [results addObject:@{@"id": caseInput[@"id"] ?: @"", @"supported": @NO,
                                     @"configuration": configuration, @"reason": validationError}];
                continue;
            }
        }
        NSString *nodesJSON;
        if ([SRPWaterWallChainConfig isWireGuardConfiguration:configuration] && caseInput[@"wireguard"] != nil) {
            nodesJSON = [SRPWaterWallChainConfig wireGuardConfigurationWithConfig:caseInput[@"wireguard"]][@"nodesJSON"];
        } else {
            nodesJSON = [SRPWaterWallChainConfig nodesJSONForConfiguration:configuration
                server:caseInput[@"server"]
                port:[caseInput[@"port"] integerValue]
                sni:caseInput[@"sni"]
                verifyTLS:caseInput[@"verifyTLS"] == nil || [caseInput[@"verifyTLS"] boolValue]
                secret:caseInput[@"secret"]
                outerSecret:caseInput[@"outerSecret"]
                options:caseInput[@"options"]];
        }
        XCTAssertNotNil(nodesJSON, @"Builder rejected matrix input %@", configuration);
        if (nodesJSON == nil) return;
        NSDictionary *nodes = [NSJSONSerialization JSONObjectWithData:[nodesJSON dataUsingEncoding:NSUTF8StringEncoding]
                                                               options:0
                                                                 error:&error];
        XCTAssertNotNil(nodes, @"%@", error);
        if (nodes == nil) return;
        if (validate) {
            [results addObject:@{@"id": caseInput[@"id"] ?: @"", @"supported": @YES,
                                 @"configuration": configuration, @"nodes": nodes}];
        } else {
            [results addObject:nodes];
        }
    }
    id result = validate ? @{@"cases": results} : results;
    NSData *output = [NSJSONSerialization dataWithJSONObject:result options:NSJSONWritingPrettyPrinted error:&error];
    XCTAssertNotNil(output, @"%@", error);
    if (output == nil) return;
    XCTAssertTrue([output writeToFile:outputPath options:NSDataWritingAtomic error:&error], @"%@", error);
}

@end
