
#import "PDVPNManager.h"
#import <SRPParser/SRPParser.h>
#import <CommonCrypto/CommonCrypto.h>
#import "SimplePing.h"
#import "TCPPinger.h"
#import <resolv.h>
#import <sys/sysctl.h>
#import <sys/time.h>
#import <sys/utsname.h>
#import <arpa/inet.h>
#import "PDBase64.h"
#import "YDURLRequestSerialization.h"

NSNotificationName const SRPVPNPreparationDidFailNotification = @"SRPVPNPreparationDidFailNotification";

static NSString * kApplicationVPNServerAddress = @"com.md.vpn.x.work";
static NSString * kApplicationVPNLocalizedDescription = @"MDConnect";
static NSString *const kYDApplicationDNSListKey = @"kYDApplicationDNSListKey";
static NSString *__groundID__ = @"Cw21d48KFNss2DY4D.com.jf.net.extension";

typedef void(^YDFetchCompletion)(NETunnelProviderManager *manager);
typedef void(^SRPCredentialReferencesCompletion)(NSSet<NSString *> *references);

@interface PDProgressSummer : NSObject
@property (nonatomic, copy)YDUploadProgress progress;
@property (nonatomic)int64_t begin;
@end

@implementation PDProgressSummer


@end

@interface PDVPNManager ()<SimplePingDelegate, NSURLSessionDelegate>

@end

@interface PDVPNManager ()
@property (nonatomic, strong)NSUserDefaults *userDefaults;
@property (nonatomic)BOOL isExtension;
@property (nonatomic)NSInteger notifier;
@property (nonatomic, strong)NSMutableDictionary *info;
@end


@implementation PDVPNManager
{
    NETunnelProviderManager *_providerManager;
    NSTimer *_durationTimer;
    NSTimer *_pingTimer;
    YDPingResponse _rsp;
    NSMutableArray *_dns;
    dispatch_queue_t _worker;
    NSLock *_lock;
    NSMutableDictionary *_cache;

    NSMutableArray<YDFetchCompletion> *_managerWaiters;
    NSMutableArray<SRPCredentialReferencesCompletion> *_credentialWaiters;
    NSUInteger _preferenceWrites;
    NSUInteger _preferenceRevision;
    BOOL _readingCredentials;
    NSDictionary *_pendingStart;
    BOOL _savingStart;
    BOOL _preparingStart;
    NSString *_requestedNodeID;
    NSURLSession *_certSession;
    NSUInteger _connectionGeneration;
    BOOL _certChecked;
    BOOL _certTrusted;
    NSString *_certVerifyHost;   // the name the probe checks the certificate against, when not the URL host
}
+(instancetype)sharedManager{
    static PDVPNManager *__manager__;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        __manager__ = [[self alloc] init];
        [__manager__ configure];
    });
    return __manager__;
}

-(void)downloadMMDB{
    NSURL *url = [[NSFileManager defaultManager] containerURLForSecurityApplicationGroupIdentifier:__groundID__];
    url = [url URLByAppendingPathComponent:@"Library/mmdb"];
    NSString *dest = [NSString stringWithFormat:@"%@/country.mmdb", url.path];
    if (![[NSFileManager defaultManager] fileExistsAtPath:dest]) {
        [[NSURLSession sharedSession] downloadTaskWithURL:[NSURL URLWithString:@"https://imaodou.oss-cn-hangzhou.aliyuncs.com/GeoLite2-Country.mmdb"] completionHandler:^(NSURL * _Nullable location, NSURLResponse * _Nullable response, NSError * _Nullable error) {
            if (location) {
                NSLog(@"download success");
                [[NSFileManager defaultManager] createDirectoryAtPath:url.path withIntermediateDirectories:YES attributes:nil error:&error];
                [[NSFileManager defaultManager] moveItemAtURL:location toURL:[NSURL fileURLWithPath:dest] error:nil];
            }
            else {
                NSLog(@"download failure: %@", error);
            }
        }];
    }
}

+(NSString *)mmdb {
    NSURL *url = [[NSFileManager defaultManager] containerURLForSecurityApplicationGroupIdentifier:__groundID__];
    url = [url URLByAppendingPathComponent:@"Library/mmdb"];
    NSString *dest = [NSString stringWithFormat:@"%@/country.mmdb", url.path];
    if ([[NSFileManager defaultManager] fileExistsAtPath:dest]) {
        return dest;
    }
    return nil;
}

+ (NSString *)md5:(NSString *)content{
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CC_MD5_CTX md5;
    CC_MD5_Init(&md5);
    NSData *fileData = [content dataUsingEncoding:NSUTF8StringEncoding];
    CC_MD5_Update(&md5, [fileData bytes], (CC_LONG)[fileData length]);
    unsigned char digest[CC_MD5_DIGEST_LENGTH];
    CC_MD5_Final(digest, &md5);
    NSString *result = [NSString stringWithFormat:@"%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
                        digest[0], digest[1],
                        digest[2], digest[3],
                        digest[4], digest[5],
                        digest[6], digest[7],
                        digest[8], digest[9],
                        digest[10], digest[11],
                        digest[12], digest[13],
                        digest[14], digest[15]];
#pragma clang diagnostic pop
    return result;
}

+(void)setVPNServerAddress:(NSString *)address {
    kApplicationVPNServerAddress = address;
}

+(void)setVPNLocalizedDescription:(NSString *)description {
    kApplicationVPNLocalizedDescription = description;
}

+(void)setGroupID:(NSString *)groupId {
    __groundID__ = groupId;
}

-(void)deleteDnsServer:(NSString *)dns {
    [_dns removeObject:dns];
    [_userDefaults setObject:_dns forKey:@"dns"];
    [_userDefaults synchronize];
}


-(void)addDnsServer:(NSString *)dns {
    [_dns addObject:dns];
    [_userDefaults setObject:_dns forKey:@"dns"];
    [_userDefaults synchronize];
}

-(NSArray <NSString *> *)GetDNS {
    return [_dns copy];
}

-(void)configure {
    _dns = [@[@"1.1.1.1", @"1.0.0.1", @"8.8.4.4", @"8.8.8.8"] mutableCopy];
    _userDefaults = [[NSUserDefaults alloc] initWithSuiteName:__groundID__];
    NSArray *dns = [_userDefaults objectForKey:@"dns"];
    if (dns) {
        _dns = [dns mutableCopy];
    }
    [_userDefaults setObject:_dns forKey:@"dns"];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(connectionStatusDidChangeNotification:) name:NEVPNStatusDidChangeNotification object:nil];
    _engine = (int)[_userDefaults integerForKey:@"engine"];
    [_userDefaults addObserver:self forKeyPath:@"notifier" options:(NSKeyValueObservingOptionNew) context:nil];
    _worker = dispatch_queue_create("com.jfdream.pinger.queue", DISPATCH_QUEUE_SERIAL);
    _cache = [NSMutableDictionary new];
    _lock = [[NSLock alloc] init];
}

-(void)setEngine:(int)engine {
    _engine = engine;
    [_userDefaults setInteger:engine forKey:@"engine"];
}

// These fields hold account identifiers. The same dictionaries can also hold inline
// credentials and certificates, which are never added to the result.
static void SRPCollectCredentialReferences(NSDictionary *options, NSMutableSet<NSString *> *references) {
    if (![options isKindOfClass:NSDictionary.class]) return;
    NSArray *keys = @[@"profile_ref", @"ovpn_profile_ref", @"proxy_pass_ref", @"ww_chain_ref",
                      @"ww_secret_ref", @"ww_outer_secret_ref", @"wg_secret_ref", @"ae_license_ref",
                      @"password_key", @"cert_key", @"cert_ref"];
    for (NSString *key in keys) {
        id value = options[key];
        if ([value isKindOfClass:NSString.class] && [value length]) [references addObject:value];
    }
    NSString *uri = options[@"uri"];
    if ([uri isKindOfClass:NSString.class]) {
        // Read the saved query even when an older app serialized an invalid host.
        NSRange separator = [uri rangeOfString:@"?"];
        if (separator.location != NSNotFound) {
            NSString *query = [uri substringFromIndex:NSMaxRange(separator)];
            NSRange fragment = [query rangeOfString:@"#"];
            if (fragment.location != NSNotFound) query = [query substringToIndex:fragment.location];
            for (NSString *field in [query componentsSeparatedByString:@"&"]) {
                NSRange equals = [field rangeOfString:@"="];
                if (equals.location == NSNotFound) continue;
                NSString *key = [[field substringToIndex:equals.location] stringByRemovingPercentEncoding];
                if (!key || ![keys containsObject:key]) continue;
                NSString *value = [[field substringFromIndex:NSMaxRange(equals)] stringByRemovingPercentEncoding];
                if (value.length) [references addObject:value];
            }
        }
    }
    SRPCollectCredentialReferences(options[@"configuration"], references);
    SRPCollectCredentialReferences(options[@"waterwall"], references);
    NSArray *fallbacks = options[@"ww_fallbacks"];
    if ([fallbacks isKindOfClass:NSArray.class]) {
        for (NSDictionary *fallback in fallbacks) SRPCollectCredentialReferences(fallback, references);
    }
}

+ (NSSet<NSString *> *)credentialReferencesInProviderConfiguration:(NSDictionary *)configuration {
    NSMutableSet *references = [NSMutableSet set];
    SRPCollectCredentialReferences(configuration, references);
    return [references copy];
}

+ (void)loadInstalledCredentialReferences:(SRPCredentialReferencesCompletion)completion {
    dispatch_async(dispatch_get_main_queue(), ^{
        PDVPNManager *manager = self.sharedManager;
        if (!manager->_credentialWaiters) manager->_credentialWaiters = [NSMutableArray array];
        [manager->_credentialWaiters addObject:[completion copy]];
        [manager readCredentialReferencesIfIdle];
    });
}

- (void)readCredentialReferencesIfIdle {
    if (!_credentialWaiters.count || _readingCredentials || _preparingStart || _savingStart || _preferenceWrites) return;
    _readingCredentials = YES;
    NSUInteger generation = _connectionGeneration, revision = _preferenceRevision;
    [NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:^(NSArray<NETunnelProviderManager *> *managers, NSError *error) {
        self->_readingCredentials = NO;
        if (generation != self->_connectionGeneration || revision != self->_preferenceRevision ||
            self->_savingStart || self->_preparingStart || self->_preferenceWrites) {
            [self readCredentialReferencesIfIdle];
            return;
        }
        NSMutableSet *references = [NSMutableSet set];
        for (NETunnelProviderManager *manager in managers) {
            NETunnelProviderProtocol *protocol = (NETunnelProviderProtocol *)manager.protocolConfiguration;
            if ([protocol isKindOfClass:NETunnelProviderProtocol.class]) {
                [references unionSet:[PDVPNManager credentialReferencesInProviderConfiguration:protocol.providerConfiguration]];
            }
        }
        NSSet *result = error ? nil : [references copy];
        NSArray *waiters = self->_credentialWaiters;
        self->_credentialWaiters = nil;
        for (SRPCredentialReferencesCompletion waiter in waiters) waiter(result);
    }];
}

- (void)saveManager:(NETunnelProviderManager *)manager completion:(void (^)(NSError *))completion {
    ++_preferenceWrites;
    [manager saveToPreferencesWithCompletionHandler:^(NSError *error) {
        --self->_preferenceWrites;
        if (!error) ++self->_preferenceRevision;
        completion(error);
        if (!error) {
            [[NSNotificationCenter defaultCenter] postNotificationName:@"SRPInstalledVPNConfigurationDidChange" object:nil];
        }
        [self readCredentialReferencesIfIdle];
    }];
}

-(void)setupVPNManager:(YDFetchCompletion)completion {
    if (_managerWaiters != nil) {
        [_managerWaiters addObject:[completion copy]];
        return;
    }
    _managerWaiters = [NSMutableArray arrayWithObject:[completion copy]];
    [self loadVPNManager:^(NETunnelProviderManager *manager) {
        NSArray<YDFetchCompletion> *waiters = self->_managerWaiters;
        self->_managerWaiters = nil;
        for (YDFetchCompletion waiter in waiters) waiter(manager);
    }];
}

- (void)loadVPNManager:(YDFetchCompletion)loaded {
    [NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:^(NSArray<NETunnelProviderManager *> *managers, NSError *error) {
        if (error) {
            NSLog(@"VPN preferences load failed (%ld)", (long)error.code);
            loaded(nil);
        } else {
            [self handlePreferences:managers completion:loaded];
        }
    }];
}

-(void)setupVPNManager {
    if (!NSThread.isMainThread) {
        dispatch_async(dispatch_get_main_queue(), ^{ [self setupVPNManager]; });
        return;
    }
    NSUInteger generation = _connectionGeneration;
    [self setupVPNManager:^(NETunnelProviderManager *manager) {
        if (generation == self->_connectionGeneration && !self->_preparingStart) [self setupConnection:manager];
    }];
}

-(void)updateStatusForConnection:(NEVPNConnection *)connection {
    switch (connection.status) {
        case NEVPNStatusInvalid:
        case NEVPNStatusDisconnected:
            _status = YDVPNStatusDisconnected;
            break;
        case NEVPNStatusConnected:
            _status = YDVPNStatusConnected;
            break;
        case NEVPNStatusReasserting:
        case NEVPNStatusConnecting:
            _status = YDVPNStatusConnecting;
            break;
        case NEVPNStatusDisconnecting:
            _status = YDVPNStatusDisconnecting;
            break;
    }
}

-(void)setupConnection:(NETunnelProviderManager *)manager {
    if (manager == nil) return;
    _providerManager = manager;
    NEVPNConnection *connection = manager.connection;
    [self updateStatusForConnection:connection];
    if (connection.status == NEVPNStatusConnected) {
        NETunnelProviderProtocol *protocolConfiguration = (NETunnelProviderProtocol *)_providerManager.protocolConfiguration;
        NSDictionary *copy = protocolConfiguration.providerConfiguration;
        NSDictionary *configuration = copy[@"configuration"];
        _connectedURL = configuration[@"uri"];
        _connectedNodeID = configuration[@"node_id"];
        _requestedNodeID = _connectedNodeID;
        _connectedDate = [_userDefaults objectForKey:@"connectedDate"];
    }
    [[NSNotificationCenter defaultCenter] postNotificationName:@"kApplicationVPNStatusDidChangeNotification" object:nil];
}

-(void)setupExtenstionApplication {
    _isExtension = YES;
    _info = [NSMutableDictionary new];
    _userDefaults = [[NSUserDefaults alloc] initWithSuiteName:__groundID__];
    [_userDefaults setObject:NSDate.date forKey:@"connectedDate"];
}

-(void)setRouterConfiguration:(nullable NSArray <NSDictionary *> *)router {
    if (!router) {
        [_userDefaults removeObjectForKey:@"kApplicationVPNRouter"];
    }
    else {
        [_userDefaults setObject:router forKey:@"kApplicationVPNRouter"];
    }
}

-(NSArray <NSDictionary *> *)getRouterConfiguration {
    return [_userDefaults objectForKey:@"kApplicationVPNRouter"];
}

-(void)observeValueForKeyPath:(NSString *)keyPath ofObject:(id)object change:(NSDictionary<NSKeyValueChangeKey,id> *)change context:(void *)context {
    
    if ([keyPath isEqualToString:@"countOfBytesSent"]) {
        NSURLSessionTask *task = (NSURLSessionTask *)object;
        PDProgressSummer *summer = [self getSummer:task.taskIdentifier];
        if (summer) {
            int64_t now = NSDate.date.timeIntervalSince1970 * 1000;
            int64_t x = task.countOfBytesSent * 8 * 1000 / (now - summer.begin);
            BOOL isDone = task.countOfBytesExpectedToSend == task.countOfBytesSent || (now - summer.begin) >= 5000;
            if (isDone) {
                [self removeSummer:task.taskIdentifier];
            }
            if (now - summer.begin >= 5000) {
                [task cancel];
            }
            if (x > 0) {
                summer.progress(x, isDone);
            }
        }
        return;
    }
    else if ([keyPath isEqualToString:@"countOfBytesReceived"]) {
        NSURLSessionTask *task = (NSURLSessionTask *)object;
        PDProgressSummer *summer = [self getSummer:task.taskIdentifier];
        if (summer) {
            int64_t now = NSDate.date.timeIntervalSince1970 * 1000;
            int64_t x = task.countOfBytesReceived * 8 * 1000 / (now - summer.begin);
            BOOL isDone = task.countOfBytesExpectedToReceive == task.countOfBytesReceived || (now - summer.begin) >= 5000;
            if (isDone) {
                [self removeSummer:task.taskIdentifier];
            }
            if (now - summer.begin >= 5000) {
                [task cancel];
            }
            if (x > 0) {
                summer.progress(x, isDone);
            }
        }
        return;
    }
    
    NSDictionary <NSString *, NSNumber *>*vinfo = [_userDefaults objectForKey:@"vinfo"];
    if (_rsp) {
        [vinfo enumerateKeysAndObjectsUsingBlock:^(NSString * _Nonnull key, NSNumber * _Nonnull obj, BOOL * _Nonnull stop) {
            _rsp(key, obj.intValue);
        }];
    }

}

-(void)reenableManager:(YDFetchCompletion)complection {
    if (_providerManager) {
        if(_providerManager.enabled == NO) {
            NSLog(@"providerManager is disabled, so reenable");
            _providerManager.enabled = YES;
            [self saveManager:_providerManager completion:^(NSError * _Nullable error) {
                if (error) {
                    NSLog(@"VPN preferences save failed (%ld)", (long)error.code);
                    complection(nil);
                    return;
                }
                complection(_providerManager);
            }];
        } else {
            complection(_providerManager);
        }
    }
    else {
        [self setupVPNManager:^(NETunnelProviderManager *manager) {
            [self setupConnection:manager];
            complection(manager);
        }];
    }
}

static NSString *SRPAuthorityHost(NSString *host) {
    if ([host containsString:@":"] && ![host hasPrefix:@"["]) return [NSString stringWithFormat:@"[%@]", host];
    return host;
}

- (void)postConnectionStatus {
    [[NSNotificationCenter defaultCenter] postNotificationName:@"kApplicationVPNStatusDidChangeNotification" object:nil];
}

// Preferences completions and the certificate delegate run on the main queue. Keep each
// start's immutable options and generation together until its preference transaction ends.
- (NSUInteger)beginConnectionForNode:(NSString *)nodeID {
    NSUInteger generation = ++_connectionGeneration;
    [_certSession invalidateAndCancel];
    _certSession = nil;
    _requestedNodeID = [nodeID copy];
    _pendingStart = nil;
    _preparingStart = YES;
    _status = YDVPNStatusConnecting;
    [_userDefaults removeObjectForKey:@"SRPLastError"];
    [self postConnectionStatus];
    return generation;
}

- (void)finishPreparationWithError:(NSString *)message generation:(NSUInteger)generation {
    if (generation != _connectionGeneration) return;
    if (message) {
        NSDictionary *failure = @{@"message": message, @"date": NSDate.date};
        [_userDefaults setObject:failure forKey:@"SRPLastError"];
        [NSNotificationCenter.defaultCenter postNotificationName:SRPVPNPreparationDidFailNotification object:self userInfo:failure];
    }
    _preparingStart = NO;
    _status = YDVPNStatusDisconnected;
    [self postConnectionStatus];
    [self readCredentialReferencesIfIdle];
}

- (void)startNextConfiguration {
    if (_savingStart || !_pendingStart) return;
    NSDictionary *options = _pendingStart[@"configuration"];
    NSDictionary *launchOptions = _pendingStart[@"launchOptions"];
    NSUInteger generation = _connectionGeneration;
    _pendingStart = nil;
    _savingStart = YES;
    void (^done)(NSString *) = ^(NSString *error) {
        if (error) [self finishPreparationWithError:error generation:generation];
        self->_savingStart = NO;
        [self startNextConfiguration];
        [self readCredentialReferencesIfIdle];
    };
    [self setupVPNManager:^(NETunnelProviderManager *manager) {
        if (generation != self->_connectionGeneration) return done(nil);
        if (!manager) return done(@"The VPN configuration could not be loaded.");
        NETunnelProviderProtocol *protocol = (NETunnelProviderProtocol *)manager.protocolConfiguration;
        NSMutableDictionary *settings = [protocol.providerConfiguration mutableCopy] ?: [NSMutableDictionary dictionary];
        settings[@"configuration"] = options;
        protocol.providerConfiguration = settings;
        manager.enabled = YES;
        [self saveManager:manager completion:^(NSError *error) {
            if (generation != self->_connectionGeneration) return done(nil);
            if (error) return done(error.localizedDescription);
            [manager loadFromPreferencesWithCompletionHandler:^(NSError *reloadError) {
                if (generation != self->_connectionGeneration) return done(nil);
                if (reloadError) return done(reloadError.localizedDescription);
                self->_providerManager = manager;
                self->_connectedURL = options[@"uri"];
                NSError *startError = nil;
                self->_preparingStart = NO;
                if (![(NETunnelProviderSession *)manager.connection startVPNTunnelWithOptions:launchOptions andReturnError:&startError]) {
                    return done(startError.localizedDescription ?: @"The VPN could not start.");
                }
                done(nil);
            }];
        }];
    }];
}

- (BOOL)queueConfiguration:(NSDictionary *)options launchOptions:(NSDictionary *)launchOptions generation:(NSUInteger)generation {
    if (generation != _connectionGeneration || !_preparingStart) return NO;
    if (!options) {
        [self finishPreparationWithError:@"The VPN profile is incomplete." generation:generation];
        return NO;
    }
    _pendingStart = @{@"configuration": options, @"launchOptions": launchOptions ?: options};
    [self startNextConfiguration];
    return YES;
}

- (BOOL)queueConfiguration:(NSDictionary *)options generation:(NSUInteger)generation {
    return [self queueConfiguration:options launchOptions:nil generation:generation];
}

- (BOOL)queueConnectionWithTrustForServer:(NSDictionary *)server remember:(BOOL)remember generation:(NSUInteger)generation {
    NSMutableDictionary *approved = [server mutableCopy];
    approved[@"allowInsecure"] = @YES;
    NSDictionary *trusted = [self configurationForServer:approved];
    // A one-time approval reaches only this launch; a saved one is part of the installed configuration
    return [self queueConfiguration:remember ? trusted : [self configurationForServer:server]
                      launchOptions:trusted
                        generation:generation];
}

-(void)connect:(NSString *)url {
    if (!NSThread.isMainThread) {
        dispatch_sync(dispatch_get_main_queue(), ^{ [self connect:url]; });
        return;
    }
    NSUInteger generation = [self beginConnectionForNode:nil];
    NSDictionary *options = @{@"type": @0, @"uri": url, @"node_id": @"",
                              @"global": @(self.isGlobalMode), @"udp_socks": @(self.udpSocks)};
    [self queueConfiguration:options generation:generation];
}

-(BOOL)connectUsing:(NSDictionary *)server auth:(YDUnsafeAuthRequest)auth {
    if (!NSThread.isMainThread) {
        __block BOOL accepted;
        dispatch_sync(dispatch_get_main_queue(), ^{ accepted = [self connectUsing:server auth:auth]; });
        return accepted;
    }
    server = [server copy];
    NSUInteger generation = [self beginConnectionForNode:server[@"node_id"]];
    if (generation != _connectionGeneration) return NO;
    // TLS pre-check with a user dialog on untrusted certificates applies to
    // all protocols: SSTP, SoftEther and OpenConnect (AnyConnect/F5/...).
    if ([server[@"type"] isEqualToString:@"sstp"] ||
        [server[@"type"] isEqualToString:@"softether"] ||
        [server[@"type"] isEqualToString:@"openconnect"]) {

        NSString *address = server[@"address"];
        NSString *port = [NSString stringWithFormat:@"%@", server[@"port"]];

        // SoftEther "Hostname" override: TLS verification at connect time checks
        // this name, so probe it (if the name does not resolve, the probe errors
        // before TLS and the flow proceeds — the extension re-checks anyway).
        if ([server[@"type"] isEqualToString:@"softether"] && [server[@"hostname_override"] length] > 0) {
            address = server[@"hostname_override"];
        }

        // Allow Untrusted is on — connect without certificate verification
        BOOL allowInsecure = [server[@"allowInsecure"] boolValue];
        if (allowInsecure) {
            return [self queueConfiguration:[self configurationForServer:server] generation:generation];
        }

        _certChecked = NO;
        _certTrusted = NO;
        _lastTLSIssue = nil;
        // SSTP verifies the certificate against the Custom SNI when it is on, so the probe does too
        BOOL customSni = [server[@"type"] isEqualToString:@"sstp"] && [server[@"custom_sni_enabled"] boolValue];
        _certVerifyHost = customSni && [server[@"sni"] length] > 0 ? server[@"sni"] : nil;

        NSURL *probeURL = [NSURL URLWithString:[NSString stringWithFormat:@"https://%@:%@", SRPAuthorityHost(address), port]];
        if (probeURL.host.length == 0) {
            [self finishPreparationWithError:@"The VPN server address is invalid." generation:generation];
            return NO;
        }
        NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:probeURL];
        request.HTTPMethod = @"HEAD"; // headers only, no body download
        request.timeoutInterval = 15;

        NSURLSessionConfiguration *config = [NSURLSessionConfiguration defaultSessionConfiguration];
        NSURLSession *session = [NSURLSession sessionWithConfiguration:config delegate:self delegateQueue:NSOperationQueue.mainQueue];
        _certSession = session;

        NSURLSessionDataTask *task = [session dataTaskWithRequest:request
                                                completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
            [session finishTasksAndInvalidate];
            if (generation != self->_connectionGeneration) return;
            if (self->_certSession == session) self->_certSession = nil;
            if (error && self->_certChecked && !self->_certTrusted && self->_lastTLSIssue) {
                __block BOOL answered = NO;
                BOOL (^decision)(BOOL, BOOL) = ^BOOL(BOOL go, BOOL remember) {
                    if (answered || generation != self->_connectionGeneration) return NO;
                    answered = YES;
                    if (!go) {
                        [self finishPreparationWithError:nil generation:generation];
                        return NO;
                    }
                    return [self queueConnectionWithTrustForServer:server remember:remember generation:generation];
                };
                auth(^BOOL(BOOL go, BOOL remember) {
                    if (NSThread.isMainThread) return decision(go, remember);
                    __block BOOL accepted;
                    dispatch_sync(dispatch_get_main_queue(), ^{ accepted = decision(go, remember); });
                    return accepted;
                });
            } else {
                [self queueConfiguration:[self configurationForServer:server] generation:generation];
            }
        }];
        [task resume];

    }
    else {
        return [self queueConfiguration:[self configurationForServer:server] generation:generation];
    }
    return YES;
}

static NSMutableDictionary *SRPWaterWallProviderOptions(NSDictionary *server, BOOL primary) {
    NSArray *keys = @[@"ww_chain_ref", @"ww_probe_ip", @"ww_dns_probe_ip", @"ww_fake_dns", @"ww_test_id",
                      @"log_level", @"auto_reconnect", @"retry_times", @"switch_to_wifi", @"on_sleep",
                      @"desc", @"ww_auto_switch"];
    if ([server[@"ww_chain_ref"] length] == 0) {
        // The current graph carries its own settings and credentials in the Keychain.
        keys = [keys arrayByAddingObjectsFromArray:@[@"ww_config", @"address", @"port", @"username", @"sni",
                  @"allowInsecure", @"ww_secret_ref", @"ww_outer_secret_ref", @"wg_conf", @"wg_private_key",
                  @"wg_peer_public_key", @"wg_address", @"wg_keepalive", @"tls_frag", @"tls_frag_first",
                  @"tls_frag_following", @"ww_smart_routing", @"ww_geoip_db_path"]];
        if (primary) keys = [keys arrayByAddingObjectsFromArray:@[@"password", @"ww_outer_secret"]];
    }
    NSMutableDictionary *configuration = [NSMutableDictionary new];
    for (NSString *key in keys) {
        if (server[key] != nil) configuration[key] = server[key];
    }
    return configuration;
}

-(NSDictionary *)waterWallConfigurationForServer:(NSDictionary *)server {
    NSMutableDictionary *configuration = SRPWaterWallProviderOptions(server, YES);
    NSMutableArray<NSDictionary *> *fallbacks = [NSMutableArray new];
    for (NSDictionary *fallback in server[@"ww_fallbacks"]) {
        [fallbacks addObject:SRPWaterWallProviderOptions(fallback, NO)];
    }
    if (fallbacks.count > 0) configuration[@"ww_fallbacks"] = fallbacks;
    NSDictionary *providerConfiguration = @{@"type": @(0),
                                            @"node_id": server[@"node_id"] ?: @"",
                                            @"waterwall": configuration,
                                            @"global": @(self.isGlobalMode),
                                            @"udp_socks": @(self.udpSocks)};
    return providerConfiguration;
}

+(NSString *)tunnelURIUserWithUsername:(NSString *)username password:(NSString *)password {
    NSString *up = [PDBase64 encode:[NSString stringWithFormat:@"%@:%@", username, password]];
    // URL-safe alphabet: a "/" (from "?" or a letter outside ASCII in the password) would end the URL's user part
    return [[up stringByReplacingOccurrencesOfString:@"+" withString:@"-"] stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
}

+(nullable NSArray<NSString *> *)credentialsFromTunnelURIUser:(nullable NSString *)user {
    if (user.length == 0) return nil;
    // Plain base64 has neither "-" nor "_", so it decodes as before
    NSString *decoded = [PDBase64 decode:[[user stringByReplacingOccurrencesOfString:@"-" withString:@"+"]
                                          stringByReplacingOccurrencesOfString:@"_" withString:@"/"]];
    NSRange colon = decoded != nil ? [decoded rangeOfString:@":"] : NSMakeRange(NSNotFound, 0);
    if (colon.location == NSNotFound) return nil;
    // A password may hold ":" and spaces at its ends (a user name cannot hold ":"): split at the first one, trim the name only
    return @[[[decoded substringToIndex:colon.location] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet],
             [decoded substringFromIndex:NSMaxRange(colon)]];
}

-(NSDictionary *)configurationForServer:(NSDictionary *)server {
    NSMutableString *uri = NSMutableString.new;
    if (!server[@"type"] || !server[@"username"] || !server[@"password"] || !server[@"address"] || !server[@"port"]) {
        return nil;
    }
    if ([server[@"type"] isEqualToString:@"waterwall"]) {
        return [self waterWallConfigurationForServer:server];
    }
    if ([server[@"type"] isEqualToString:@"sstp"]) {
        [uri appendString:@"sstp://"];
    }
    else if ([server[@"type"] isEqualToString:@"softether"]) {
        [uri appendString:@"softether://"];
    }
    else if ([server[@"type"] isEqualToString:@"openconnect"]) {
        [uri appendString:@"openconnect://"];
    }
    else if ([server[@"type"] isEqualToString:@"ssh"]) {
        [uri appendString:@"ssh://"];
    }
    else if ([server[@"type"] isEqualToString:@"openvpn"]) {
        [uri appendString:@"openvpn://"];
    }
    else if ([server[@"type"] isEqualToString:@"wireguard"]) {
        [uri appendString:@"wireguard://"];
    }
    else if ([server[@"type"] isEqualToString:@"amnezia"]) {
        [uri appendString:@"amnezia://"];
    }
    else if ([server[@"type"] isEqualToString:@"aether"]) {
        [uri appendString:@"aether://"];
    }
    else {
        return nil;
    }
    
    NSString *passwordKey = [server[@"password"] length] > 0 ? server[@"password_key"] : nil;
    [uri appendString:[PDVPNManager tunnelURIUserWithUsername:server[@"username"]
                                                   password:passwordKey.length > 0 ? @"" : server[@"password"]]];
    // Aether has no server address: keep the URI parseable regardless
    NSString *host = [server[@"address"] length] > 0 ? server[@"address"] : @"127.0.0.1";
    [uri appendFormat:@"@%@:%@?t=1", SRPAuthorityHost(host), server[@"port"]];
    if (server[@"allowInsecure"]) {
        [uri appendFormat:@"&allowInsecure=%@", server[@"allowInsecure"]];
    }
    if (server[@"udpgw"]) {
        [uri appendFormat:@"&udpgw=%@", server[@"udpgw"]];
    }
    if (server[@"udpgw_port"]) {
        [uri appendFormat:@"&udpgw_port=%@", server[@"udpgw_port"]];
    }
    if (server[@"pap_enable"]) {
        [uri appendFormat:@"&pap_enable=%@", server[@"pap_enable"]];
    }
    if (server[@"chap_enable"]) {
        [uri appendFormat:@"&chap_enable=%@", server[@"chap_enable"]];
    }
    if (server[@"mschap_enable"]) {
        [uri appendFormat:@"&mschap_enable=%@", server[@"mschap_enable"]];
    }
    if (server[@"mschap2_enable"]) {
        [uri appendFormat:@"&mschap2_enable=%@", server[@"mschap2_enable"]];
    }
    if (server[@"eapmschapv2_enable"]) {
        [uri appendFormat:@"&eapmschapv2_enable=%@", server[@"eapmschapv2_enable"]];
    }
    if (server[@"peap_enable"]) {
        [uri appendFormat:@"&peap_enable=%@", server[@"peap_enable"]];
    }
    if (server[@"peap_require_cb"]) {
        [uri appendFormat:@"&peap_require_cb=%@", server[@"peap_require_cb"]];
    }
    if (server[@"eapttls_enable"]) {
        [uri appendFormat:@"&eapttls_enable=%@", server[@"eapttls_enable"]];
    }
    if ([server[@"eapttls_inner"] length] > 0) {
        [uri appendFormat:@"&eapttls_inner=%@", server[@"eapttls_inner"]];
    }
    if (server[@"eapteap_enable"]) {
        [uri appendFormat:@"&eapteap_enable=%@", server[@"eapteap_enable"]];
    }
    if (server[@"eap_identity_privacy"]) {
        [uri appendFormat:@"&eap_identity_privacy=%@", server[@"eap_identity_privacy"]];
    }
    if ([server[@"eap_anonymous_identity"] length] > 0) {
        NSString *anon = [server[@"eap_anonymous_identity"] stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.alphanumericCharacterSet];
        [uri appendFormat:@"&eap_anonymous_identity=%@", anon];
    }
    if (server[@"eap_tls13"]) {
        [uri appendFormat:@"&eap_tls13=%@", server[@"eap_tls13"]];
    }
    if (server[@"eap_disable_legacy_tls"]) {
        [uri appendFormat:@"&eap_disable_legacy_tls=%@", server[@"eap_disable_legacy_tls"]];
    }
    if (server[@"cert_auth"]) {
        [uri appendFormat:@"&cert_auth=%@", server[@"cert_auth"]];
    }
    if ([server[@"cert_key"] length] > 0) {
        // The .p12 blob itself stays in the shared Keychain; the URI carries
        // only the reference (UUID, alphanumeric+dash — no encoding needed).
        [uri appendFormat:@"&cert_ref=%@", server[@"cert_key"]];
    }
    if ([server[@"proxy_mode"] length] > 0) {
        [uri appendFormat:@"&proxy_mode=%@", server[@"proxy_mode"]];
    }
    // Only the query delimiters are encoded; hostnames keep dots/colons,
    // PAC URLs keep their structure
    NSCharacterSet *querySafe = [[NSCharacterSet characterSetWithCharactersInString:@"&=%#"] invertedSet];
    if ([server[@"proxy_host"] length] > 0) {
        [uri appendFormat:@"&proxy_host=%@", [server[@"proxy_host"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
    }
    if ([server[@"proxy_port"] length] > 0) {
        [uri appendFormat:@"&proxy_port=%@", server[@"proxy_port"]];
    }
    if ([server[@"proxy_user"] length] > 0) {
        [uri appendFormat:@"&proxy_user=%@", [server[@"proxy_user"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
    }
    if ([server[@"proxy_pass_ref"] length] > 0) {
        // The proxy password itself stays in the Keychain; only the
        // reference crosses into the URI
        [uri appendFormat:@"&proxy_pass_ref=%@", server[@"proxy_pass_ref"]];
    }
    if ([server[@"pac_url"] length] > 0) {
        [uri appendFormat:@"&pac_url=%@", [server[@"pac_url"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
    }
    // OPTIONS section
    if (server[@"disable_legacy_outer_tls"]) {
        [uri appendFormat:@"&disable_legacy_outer_tls=%@", server[@"disable_legacy_outer_tls"]];
    }
    if (server[@"auto_reconnect"]) {
        [uri appendFormat:@"&auto_reconnect=%@", server[@"auto_reconnect"]];
    }
    if (server[@"retry_times"]) {
        [uri appendFormat:@"&retry_times=%@", server[@"retry_times"]];
    }
    if (server[@"switch_to_wifi"]) {
        [uri appendFormat:@"&switch_to_wifi=%@", server[@"switch_to_wifi"]];
    }
    if ([server[@"on_sleep"] length] > 0) {
        [uri appendFormat:@"&on_sleep=%@", server[@"on_sleep"]];
    }
    if ([server[@"log_level"] length] > 0) {
        [uri appendFormat:@"&log_level=%@", server[@"log_level"]];
    }
    if (server[@"custom_sni_enabled"]) {
        [uri appendFormat:@"&custom_sni=%@", server[@"custom_sni_enabled"]];
    }
    if (server[@"sni"]) {
        [uri appendFormat:@"&sni=%@", server[@"sni"]];
    }
    // SoftEther-specific parameters
    if ([server[@"type"] isEqualToString:@"softether"]) {
        NSString *seAuth = server[@"se_auth_method"];
        NSString *authParam = [seAuth isEqualToString:@"radiusNT"] ? @"plain"
                            : [seAuth isEqualToString:@"certificate"] ? @"cert"
                            : [seAuth isEqualToString:@"anonymous"] ? @"anonymous"
                            : @"password";
        [uri appendFormat:@"&auth=%@", authParam];
        if ([server[@"hub"] length] > 0) {
            [uri appendFormat:@"&hub=%@", [server[@"hub"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
        }
        if (server[@"se_connections"]) {
            [uri appendFormat:@"&conns=%@", server[@"se_connections"]];
        }
        if (server[@"se_udp_accel"]) {
            [uri appendFormat:@"&udp_accel=%@", server[@"se_udp_accel"]];
        }
        if (server[@"se_natt"]) {
            [uri appendFormat:@"&natt=%@", server[@"se_natt"]];
        }
        if ([server[@"se_natt_hint"] length] > 0) {
            [uri appendFormat:@"&natt_hint=%@", [server[@"se_natt_hint"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
        }
        if ([server[@"hostname_override"] length] > 0) {
            [uri appendFormat:@"&sni=%@", [server[@"hostname_override"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
        }
        if ([server[@"proxy_type"] length] > 0) {
            [uri appendFormat:@"&proxy_type=%@", server[@"proxy_type"]];
        }
    }
    if ([server[@"type"] isEqualToString:@"openconnect"] && [server[@"oc_protocol"] length] > 0) {
        [uri appendFormat:@"&ocproto=%@", server[@"oc_protocol"]];
    }
    if ([server[@"type"] isEqualToString:@"openconnect"] && [server[@"oc_path"] length] > 0) {
        [uri appendFormat:@"&ocpath=%@", [server[@"oc_path"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
    }
    // SSH engine parameters
    if ([server[@"type"] isEqualToString:@"ssh"]) {
        if (server[@"ssh_udp"]) {
            [uri appendFormat:@"&ssh_udp=%@", server[@"ssh_udp"]];
        }
        if ([server[@"hostkey"] length] > 0) {
            [uri appendFormat:@"&hostkey=%@", [server[@"hostkey"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
        }
    }
    // OpenVPN engine parameters
    if ([server[@"type"] isEqualToString:@"openvpn"]) {
        if ([server[@"ovpn_profile_ref"] length] > 0) {
            [uri appendFormat:@"&profile_ref=%@", [server[@"ovpn_profile_ref"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
        } else if ([server[@"ovpn_profile"] length] > 0) {
            [uri appendFormat:@"&profile=%@", [server[@"ovpn_profile"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
        }
        if (server[@"stunnel"]) {
            [uri appendFormat:@"&stunnel=%@", server[@"stunnel"]];
        }
        if ([server[@"stunnel_host"] length] > 0) {
            [uri appendFormat:@"&stunnel_host=%@", [server[@"stunnel_host"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
        }
        if ([server[@"stunnel_port"] length] > 0) {
            [uri appendFormat:@"&stunnel_port=%@", server[@"stunnel_port"]];
        }
        if ([server[@"stunnel_sni"] length] > 0) {
            [uri appendFormat:@"&stunnel_sni=%@", [server[@"stunnel_sni"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
        }
        if ([server[@"stunnel_ca"] length] > 0) {
            [uri appendFormat:@"&stunnel_ca=%@", [server[@"stunnel_ca"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
        }
    }
    // TLS fragmentation (handshake splitting; for Aether only the MASQUE-H2
    // transport consumes it)
    if (([server[@"type"] isEqualToString:@"sstp"] || [server[@"type"] isEqualToString:@"openconnect"] ||
         [server[@"type"] isEqualToString:@"softether"] || [server[@"type"] isEqualToString:@"openvpn"] ||
         [server[@"type"] isEqualToString:@"aether"]) && [server[@"tls_frag"] integerValue] > 0) {
        [uri appendFormat:@"&tls_frag=%@", server[@"tls_frag"]];
        if (server[@"tls_frag_first"]) {
            [uri appendFormat:@"&tls_frag_first=%@", server[@"tls_frag_first"]];
        }
        if (server[@"tls_frag_following"]) {
            [uri appendFormat:@"&tls_frag_following=%@", server[@"tls_frag_following"]];
        }
    }
    // WireGuard engine parameters
    if ([server[@"type"] isEqualToString:@"aether"] && [server[@"ae_transport"] length] > 0) {
        [uri appendFormat:@"&ae_transport=%@", server[@"ae_transport"]];
    }
    if ([server[@"type"] isEqualToString:@"aether"] && [server[@"ae_scan"] length] > 0) {
        [uri appendFormat:@"&ae_scan=%@", server[@"ae_scan"]];
    }
    NSString *licenseKey = [server[@"type"] isEqualToString:@"aether"] ? server[@"ae_license_ref"] : nil;
    if (licenseKey.length == 0 && [server[@"type"] isEqualToString:@"aether"] && [server[@"ae_license"] length] > 0) {
        [uri appendFormat:@"&ae_license=%@", [server[@"ae_license"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
    }
    if ([server[@"type"] isEqualToString:@"aether"] && [server[@"ae_tor"] length] > 0 && ![server[@"ae_tor"] isEqualToString:@"off"]) {
        [uri appendFormat:@"&ae_tor=%@", server[@"ae_tor"]];
    }
    if ([server[@"type"] isEqualToString:@"aether"] && [server[@"proxy_type"] length] > 0) {
        [uri appendFormat:@"&proxy_type=%@", server[@"proxy_type"]];   // the handshake proxy's protocol
    }
    if (([server[@"type"] isEqualToString:@"wireguard"] || [server[@"type"] isEqualToString:@"amnezia"]) && [server[@"wg_conf"] length] > 0) {
        [uri appendFormat:@"&wg_conf=%@", [server[@"wg_conf"] stringByAddingPercentEncodingWithAllowedCharacters:querySafe]];
    }
    NSMutableDictionary *options = [@{@"type": @0, @"uri": [uri copy], @"node_id": server[@"node_id"] ?: @"",
                                     @"global": @(self.isGlobalMode), @"udp_socks": @(self.udpSocks)} mutableCopy];
    if (passwordKey.length > 0) options[@"password_key"] = passwordKey;
    if (licenseKey.length > 0) options[@"ae_license_ref"] = licenseKey;
    return [options copy];
}

-(void)setIsGlobalMode:(BOOL)isGlobalMode {
    if (!NSThread.isMainThread) {
        dispatch_sync(dispatch_get_main_queue(), ^{ [self setIsGlobalMode:isGlobalMode]; });
        return;
    }
    if (_isGlobalMode == isGlobalMode) return;
    _isGlobalMode = isGlobalMode;
    if (self.status != YDVPNStatusConnected) {
        return;
    }
    [self reenableManager:^(NETunnelProviderManager *manager) {
        if (!manager){
            return;
        }
        NETunnelProviderSession *connection = (NETunnelProviderSession *)manager.connection;
        NETunnelProviderProtocol *protocolConfiguration = (NETunnelProviderProtocol *)_providerManager.protocolConfiguration;
        NSMutableDictionary *copy = protocolConfiguration.providerConfiguration.mutableCopy;
        NSMutableDictionary *providerConfiguration = [copy[@"configuration"] mutableCopy];
        if (!providerConfiguration) return;
        providerConfiguration[@"global"] = @(self.isGlobalMode);
        copy[@"configuration"] = providerConfiguration;
        protocolConfiguration.providerConfiguration = copy;
        [self saveManager:_providerManager completion:^(NSError * _Nullable error) {
            if (error) {
                NSLog(@"VPN preferences save failed (%ld)", (long)error.code);
            }
        }];
        NSDictionary *message = @{@"type": @5, @"global": @(self.isGlobalMode)};
        [connection sendProviderMessage:[NSJSONSerialization dataWithJSONObject:message options:0 error:nil] returnError:nil responseHandler:^(NSData *responseData) {}];
    }];
}
-(void)changeURL:(NSString *)uri {
    [self changeURL:uri force:NO];
}
-(void)changeURL:(NSString *)uri force:(BOOL)force{
    if (!NSThread.isMainThread) {
        dispatch_sync(dispatch_get_main_queue(), ^{ [self changeURL:uri force:force]; });
        return;
    }
    if ([uri isEqualToString:_connectedURL] && force == NO) {
        return;
    }
    if (self.status != YDVPNStatusConnected) {
        return;
    }
    [self reenableManager:^(NETunnelProviderManager *manager) {
        if (!manager){
            return;
        }
        _connectedURL = uri;
        NETunnelProviderSession *connection = (NETunnelProviderSession *)_providerManager.connection;
        NSDictionary *providerConfiguration = @{@"type":@(2), @"uri":uri, @"global":@(self.isGlobalMode), @"udp_socks":@(self.udpSocks)};
        NETunnelProviderProtocol *protocolConfiguration = (NETunnelProviderProtocol *)_providerManager.protocolConfiguration;
        NSMutableDictionary *copy = protocolConfiguration.providerConfiguration.mutableCopy;
        copy[@"configuration"] = providerConfiguration;
        protocolConfiguration.providerConfiguration = copy;
        [self saveManager:_providerManager completion:^(NSError * _Nullable error) {
            if (error) {
                NSLog(@"VPN preferences save failed (%ld)", (long)error.code);
            }
        }];
        [connection sendProviderMessage:[NSJSONSerialization dataWithJSONObject:providerConfiguration options:0 error:nil] returnError:nil responseHandler:^(NSData *responseData) {}];
    }];
}

-(void)disconnect {
    if (!NSThread.isMainThread) {
        dispatch_sync(dispatch_get_main_queue(), ^{ [self disconnect]; });
        return;
    }
    ++_connectionGeneration;
    _pendingStart = nil;
    _preparingStart = NO;
    [_certSession invalidateAndCancel];
    _certSession = nil;
    NETunnelProviderSession *session = (NETunnelProviderSession *)_providerManager.connection;
    BOOL stopping = session && session.status != NEVPNStatusInvalid && session.status != NEVPNStatusDisconnected;
    _status = stopping ? YDVPNStatusDisconnecting : YDVPNStatusDisconnected;
    [session stopVPNTunnel];
    [self postConnectionStatus];
    [self readCredentialReferencesIfIdle];
}

-(void)connectionStatusDidChangeNotification:(NSNotification *)notification {
    if (!NSThread.isMainThread) {
        dispatch_sync(dispatch_get_main_queue(), ^{ [self connectionStatusDidChangeNotification:notification]; });
        return;
    }
    NEVPNConnection *connection = [notification.object isKindOfClass:NEVPNConnection.class] ? notification.object : _providerManager.connection;
    if (connection == nil || _preparingStart) return;
    [self updateStatusForConnection:connection];
    if (connection.status == NEVPNStatusConnected) {
        NSDictionary *configuration = ((NETunnelProviderProtocol *)_providerManager.protocolConfiguration).providerConfiguration[@"configuration"];
        NSString *nodeID = configuration[@"node_id"];
        _connectedNodeID = nodeID.length > 0 ? nodeID : _requestedNodeID;
        _connectedDate = NSDate.date;
    }
    [[NSNotificationCenter defaultCenter] postNotificationName:@"kApplicationVPNStatusDidChangeNotification" object:nil];
}

- (NSString *)packetTunnelBundleIdentifier {
    NSURL *extensionURL = [NSBundle.mainBundle.builtInPlugInsURL URLByAppendingPathComponent:@"SRPTunnel.appex"];
    return extensionURL ? [NSBundle bundleWithURL:extensionURL].bundleIdentifier : nil;
}

- (void)handlePreferences:(NSArray<NETunnelProviderManager *> * _Nullable)managers completion:(YDProviderManagerCompletion)completion{
    NSString *bundleID = [self packetTunnelBundleIdentifier];
    NETunnelProviderManager *legacy = nil;
    for (NETunnelProviderManager *item in managers) {
        NETunnelProviderProtocol *protocol = (NETunnelProviderProtocol *)item.protocolConfiguration;
        if (![protocol isKindOfClass:NETunnelProviderProtocol.class]) continue;
        if (bundleID && [protocol.providerBundleIdentifier isEqualToString:bundleID]) {
            completion(item);
            return;
        }
        if ((!bundleID.length || !protocol.providerBundleIdentifier.length) &&
            ([protocol.serverAddress isEqualToString:kApplicationVPNServerAddress] ||
             [item.localizedDescription isEqualToString:kApplicationVPNLocalizedDescription])) legacy = item;
    }
    if (legacy) completion(legacy);
    else [self createVPNConfiguration:completion];
}

- (void)createVPNConfiguration:(YDProviderManagerCompletion)completion {
        
    NETunnelProviderManager *manager = [NETunnelProviderManager new];
    NETunnelProviderProtocol *protocolConfiguration = [NETunnelProviderProtocol new];
    
    protocolConfiguration.serverAddress = kApplicationVPNServerAddress;
    NSString *providerID = [self packetTunnelBundleIdentifier];
    if (providerID) protocolConfiguration.providerBundleIdentifier = providerID;
    
    // providerConfiguration may carry custom data
    protocolConfiguration.providerConfiguration = @{};
    manager.protocolConfiguration = protocolConfiguration;

    manager.localizedDescription = kApplicationVPNLocalizedDescription;
    manager.enabled = YES;
    [self saveManager:manager completion:^(NSError * _Nullable error) {
        if (error) {
            NSLog(@"VPN preferences save failed (%ld)", (long)error.code);
            completion(nil);
            return;
        }
        [manager loadFromPreferencesWithCompletionHandler:^(NSError * _Nullable error) {
            
            if (error) {
                NSLog(@"VPN preferences reload failed (%ld)", (long)error.code);
                completion(nil);
            }
            else {
                completion(manager);
            }
        }];
    }];
}

-(void)pingInHost:(NSArray<NSString *> *)ips response:(YDPingResponse)response {
    NSMutableArray *pings = NSMutableArray.new;
    [ips enumerateObjectsUsingBlock:^(NSString * _Nonnull obj, NSUInteger idx, BOOL * _Nonnull stop) {
        NSDictionary *protocol = [PDParser parseURI:obj];
        NSString *address = protocol[@"address"];
        SimplePing *ping = [[SimplePing alloc] initWithHostName:address];
        ping.delegate = self;
        ping.tag = obj;
        ping.response = response;
        [pings addObject:ping];
    }];
    NSLog(@"schedule host: %ld", pings.count);
    [self schedule:pings];
}

-(void)tcpping:(NSArray <NSString *> *)ips response:(YDPingResponse)response {
    if (self.status == YDVPNStatusConnected) {
        [self pingInTunnel:ips type:1 response:response];
    }
    else {
        dispatch_async(_worker, ^{
            [ips enumerateObjectsUsingBlock:^(NSString * _Nonnull obj, NSUInteger idx, BOOL * _Nonnull stop) {
                NSDictionary *info = [PDParser parseURI:obj];
                if (info) {
                    TCPPinger *pinger = [[TCPPinger alloc] init];
                    int rtt = [pinger ping:info[@"address"] port:(int)[info[@"port"] integerValue] count:1];
                    dispatch_async(dispatch_get_main_queue(), ^{
                        response(obj, rtt);
                    });
                }
                else {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        response(obj, -3);
                    });
                }
            }];
        });
    }
}

-(void)schedule:(NSMutableArray <SimplePing *>*)pings{
    [pings enumerateObjectsUsingBlock:^(SimplePing * _Nonnull obj, NSUInteger idx, BOOL * _Nonnull stop) {
        [obj start];
    }];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [pings enumerateObjectsUsingBlock:^(SimplePing * _Nonnull obj, NSUInteger idx, BOOL * _Nonnull stop) {
            [obj stop];
            if (self.isExtension) {
                if (obj.rtt == 0) {
                    [self.info setObject:@(-1) forKey:obj.tag];
                    [self.userDefaults setObject:self.info forKey:@"vinfo"];
                    [self.userDefaults setObject:@(++self.notifier) forKey:@"notifier"];
                }
                NSLog(@"ping timeout: %@", obj.hostName);
                return;
            }
            if (obj.rtt == 0) {
                obj.response(obj.tag, -1);
                NSLog(@"ping timeout: %@", obj.hostName);
            }
        }];
    });
}

#pragma mark SimplePingDelegate - begin
- (void)simplePing:(SimplePing *)pinger didStartWithAddress:(NSData *)address {
    long long now = (NSDate.date.timeIntervalSince1970 * 1000);
    NSData *echo = [NSData dataWithBytes:&now length:8];
    pinger.begin = now;
    [pinger sendPingWithData:echo];
}

- (void)simplePing:(SimplePing *)pinger didReceivePingResponsePacket:(NSData *)packet sequenceNumber:(uint16_t)sequenceNumber {
    long long now = (NSDate.date.timeIntervalSince1970 * 1000);
    pinger.rtt = now - pinger.begin;
    if (self.isExtension) {
        [self.info setObject:@(pinger.rtt) forKey:pinger.tag];
        [self.userDefaults setObject:self.info forKey:@"vinfo"];
        [self.userDefaults setObject:@(++self.notifier) forKey:@"notifier"];
    }
    else {
        dispatch_async(dispatch_get_main_queue(), ^{
            pinger.response(pinger.tag, pinger.rtt);
        });
    }
}

-(void)simplePing:(SimplePing *)pinger didFailWithError:(nonnull NSError *)error {
    NSLog(@"Ping failed (%ld)", (long)error.code);
}

-(void)simplePing:(SimplePing *)pinger didFailToSendPacket:(NSData *)packet sequenceNumber:(uint16_t)sequenceNumber error:(NSError *)error {
    if (error.code == 65) {
        pinger.rtt = -3;
        if (self.isExtension) {
            [self.info setObject:@(pinger.rtt) forKey:pinger.tag];
            [self.userDefaults setObject:self.info forKey:@"vinfo"];
            [self.userDefaults setObject:@(++self.notifier) forKey:@"notifier"];
        }
        else {
            dispatch_async(dispatch_get_main_queue(), ^{
                pinger.response(pinger.tag, pinger.rtt);
            });
        }
    }
    NSLog(@"Ping send failed (%ld)", (long)error.code);
}

#pragma mark SimplePingDelegate - end

-(void)pingInTunnel:(NSArray <NSString *> *)ips type:(int)type response:(YDPingResponse)response {
    _rsp = response;
    if (!_providerManager) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [self pingInTunnel:ips type:type response:response];
        });
    }
    else {
        NETunnelProviderSession *connection = (NETunnelProviderSession *)_providerManager.connection;
        NSLog(@"schedule pinger: %ld", ips.count);
        NSDictionary *echo = @{@"type":@3, @"urls":ips, @"action":@(type)};
        [connection sendProviderMessage:[NSJSONSerialization dataWithJSONObject:echo options:(NSJSONWritingPrettyPrinted) error:nil] returnError:nil responseHandler:^(NSData *responseData) {}];
    }
}

-(void)ping:(NSArray *)ips type:(int)type{
    if (type == 0) {
        NSMutableArray *pings = NSMutableArray.new;
        [ips enumerateObjectsUsingBlock:^(NSString * _Nonnull obj, NSUInteger idx, BOOL * _Nonnull stop) {
            NSDictionary *protocol = [PDParser parseURI:obj];
            NSString *address = protocol[@"address"];
            SimplePing *ping = [[SimplePing alloc] initWithHostName:address];
            ping.delegate = self;
            ping.tag = obj;
            [pings addObject:ping];
        }];
        [self schedule:pings];
    }
    else {
        dispatch_async(_worker, ^{
            [ips enumerateObjectsUsingBlock:^(NSString * _Nonnull obj, NSUInteger idx, BOOL * _Nonnull stop) {
                NSDictionary *info = [PDParser parseURI:obj];
                int rtt = -1;
                if (info) {
                    TCPPinger *pinger = [[TCPPinger alloc] init];
                    rtt = [pinger ping:info[@"address"] port:(int)[info[@"port"] integerValue] count:1];
                }
                [self.info setObject:@(rtt) forKey:obj];
                [self.userDefaults setObject:self.info forKey:@"vinfo"];
                [self.userDefaults setObject:@(++self.notifier) forKey:@"notifier"];
            }];
        });
    }
}


-(void)ping:(NSArray <NSString *> *)ips response:(YDPingResponse)response {
    if (self.status == YDVPNStatusConnected) {
        [self pingInTunnel:ips type:0 response:response];
    }
    else {
        [self pingInHost:ips response:response];
    }
}

-(void)addProtocol:(NSString *)protocol {
    [self addProtocol:protocol name:@"com.jfdream.vpn.default"];
}

-(void)addProtocol:(NSString *)protocol name:(NSString *)name {
    NSMutableArray *locals = [self.storage getObjectOfClass:NSMutableArray.class forKey:name];
    if (!locals) {
        locals = [NSMutableArray new];
    }
    if ([locals containsObject:protocol]) {
        return;
    }
    [locals addObject:protocol];
    [self.storage setObject:locals forKey:name];
    
    
    NSMutableArray *subscriptions = [self.storage getObjectOfClass:NSMutableArray.class forKey:@"com.jfdream.vpn.subscriptions"];
    if (!subscriptions) {
        subscriptions = [NSMutableArray new];
    }
    if (![subscriptions containsObject:name]) {
        [subscriptions addObject:name];
        [self.storage setObject:subscriptions forKey:@"com.jfdream.vpn.subscriptions"];
    }
}

-(void)deleteProtocol:(NSString *)protoccol name:(NSString *)name {
    NSMutableArray *protocols = [self.storage getObjectOfClass:NSMutableArray.class forKey:name];
    if (!protocols) {
        protocols = [NSMutableArray new];
    }
    [protocols removeObject:protoccol];
    if (protocols.count == 0) {
        [self.storage removeValueForKey:name];
        NSMutableArray *subscriptions = [self.storage getObjectOfClass:NSMutableArray.class forKey:@"com.jfdream.vpn.subscriptions"];
        if (!subscriptions) {
            subscriptions = [NSMutableArray new];
        }
        [subscriptions removeObject:name];
        [self.storage setObject:subscriptions forKey:@"com.jfdream.vpn.subscriptions"];
    }
    else {
        [self.storage setObject:protocols forKey:name];
    }
}

-(void)deleteName:(NSString *)name {
    [self.storage removeValueForKey:name];
    NSMutableArray *subscriptions = [self.storage getObjectOfClass:NSMutableArray.class forKey:@"com.jfdream.vpn.subscriptions"];
    if (!subscriptions) {
        subscriptions = [NSMutableArray new];
    }
    [subscriptions removeObject:name];
    [self.storage setObject:subscriptions forKey:@"com.jfdream.vpn.subscriptions"];
}


-(NSArray<NSString *> *)allProtocols {
    NSMutableArray <NSString *>*subscriptions = [self.storage getObjectOfClass:NSMutableArray.class forKey:@"com.jfdream.vpn.subscriptions"];
    NSMutableArray *pro = NSMutableArray.new;
    [subscriptions enumerateObjectsUsingBlock:^(NSString * _Nonnull obj, NSUInteger idx, BOOL * _Nonnull stop) {
        NSArray *protocols = [self.storage getObjectOfClass:NSArray.class forKey:obj];
        if (protocols) {
            [pro addObjectsFromArray:protocols];
        }
    }];
    return pro;
}

-(NSArray<NSString *> *)allProtocols:(NSString *)name {
    NSArray *protocols = [self.storage getObjectOfClass:NSArray.class forKey:name];
    return protocols;
}

-(NSArray <NSString *> *)allSubscriptions {
    NSMutableArray <NSString *>*subscriptions = [self.storage getObjectOfClass:NSMutableArray.class forKey:@"com.jfdream.vpn.subscriptions"];
    return subscriptions;
}


-(void)echo {
    NETunnelProviderSession *connection = (NETunnelProviderSession *)_providerManager.connection;
    if (!connection) return;
    NSDictionary *echo = @{@"type":@1};
    NSError *error;
    [connection sendProviderMessage:[NSJSONSerialization dataWithJSONObject:echo options:(NSJSONWritingPrettyPrinted) error:nil] returnError:&error responseHandler:^(NSData *responseData) {
        NSLog(@"VPN echo received %lu bytes", (unsigned long)responseData.length);
    }];
    if (error) {
        NSLog(@"VPN echo failed (%ld)", (long)error.code);
    }
}

-(void)getStatistics:(YDGetStatisticsResponse) response {
    NETunnelProviderSession *connection = (NETunnelProviderSession *)_providerManager.connection;
    if (!connection || _status != YDVPNStatusConnected) return response(-1, -1, -1, -1);
    NSDictionary *echo = @{@"type":@4};
    [connection sendProviderMessage:[NSJSONSerialization dataWithJSONObject:echo options:(NSJSONWritingPrettyPrinted) error:nil] returnError:nil responseHandler:^(NSData * _Nullable responseData) {
        if (responseData) {
            NSDictionary *rsp = [NSJSONSerialization JSONObjectWithData:responseData options:NSJSONReadingMutableContainers error:nil];
            int64_t downloadlink = [rsp[@"downloadlink"] longLongValue];
            int64_t uploadlink = [rsp[@"uploadlink"] longLongValue];
            int64_t mdownloadlink = [rsp[@"mdownloadlink"] longLongValue];
            int64_t muploadlink = [rsp[@"muploadlink"] longLongValue];
            return response(downloadlink, uploadlink, mdownloadlink, muploadlink);
        }
        response(-1, -1, -1, -1);
    }];
}


-(void)setSummber:(NSUInteger)identifier summer:(PDProgressSummer *)summer {
    [_lock lock];
    _cache[@(identifier)] = summer;
    [_lock unlock];
}

-(PDProgressSummer *)getSummer:(NSUInteger)identifier {
    [_lock lock];
    PDProgressSummer *summer = _cache[@(identifier)];
    [_lock unlock];
    return summer;
}

-(void)removeSummer:(NSUInteger)identifier {
    [_lock lock];
    [_cache removeObjectForKey:@(identifier)];
    [_lock unlock];
}


-(void)download:(YDDownloadProgress)progress {
    
    NSString *__download_url__ = @"http://lax-ca-us-ping.vultr.com/vultr.com.1000MB.bin";
    PDProgressSummer *summber = [[PDProgressSummer alloc] init];
    summber.progress = progress;
    summber.begin = [NSDate date].timeIntervalSince1970 * 1000;
    NSURLSessionTask *downloadTask = [[NSURLSession sharedSession] dataTaskWithURL:[NSURL URLWithString:__download_url__] completionHandler:^(NSData * _Nullable data, NSURLResponse * _Nullable response, NSError * _Nullable error) {
        if (error) {
            NSLog(@"download error:%@", error);
        }
    }];
    [self setSummber:downloadTask.taskIdentifier summer:summber];
    [downloadTask addObserver:self forKeyPath:@"countOfBytesReceived" options:(NSKeyValueObservingOptionNew) context:nil];
    [downloadTask resume];
}

-(void)upload:(YDUploadProgress)progress {
    NSError *error;
    NSString *r = [NSString stringWithFormat:@"%@/Library/upload.bin", NSHomeDirectory()];
    if (![[NSFileManager defaultManager] fileExistsAtPath:r]){
        [[NSFileManager defaultManager] createFileAtPath:r contents:nil attributes:nil];
        NSFileHandle *handle = [NSFileHandle fileHandleForWritingToURL:[NSURL fileURLWithPath:r] error:&error];
        long long t = 0;
        while (true) {
            t += 1024;
            [handle writeData:[NSMutableData dataWithLength:1024]];
            if (t >= 1024 * 1024 * 20) {
                break;
            }
        }
        [handle closeFile];
        error = nil;
    }
    
    PDProgressSummer *summber = [[PDProgressSummer alloc] init];
    summber.progress = progress;
    summber.begin = [NSDate date].timeIntervalSince1970 * 1000;
    
    CMHTTPRequestSerializer *serializer = [CMHTTPRequestSerializer serializer];
    NSMutableURLRequest *request = [serializer multipartFormRequestWithMethod:@"POST" URLString:@"https://kkcloud.co/upload.php" parameters:nil constructingBodyWithBlock:^(id<CMMultipartFormData>  _Nonnull formData) {
        [formData appendPartWithFileURL:[NSURL fileURLWithPath:r] name:@"file" error:nil];
    } error:&error];
    if (error) {
        NSLog(@"multipartFormRequestWithMethod: %@", error);
        return;
    }
    NSURLSessionDataTask *dataTask = [[NSURLSession sharedSession] dataTaskWithRequest:request completionHandler:^(NSData * _Nullable data, NSURLResponse * _Nullable response, NSError * _Nullable error) {
        if (error) {
            NSLog(@"Upload Upload Request Error: %@", error);
            return;
        }
        error = nil;
        NSString *str = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        NSLog(@"%@", str);
        if (error) {
            NSLog(@"Upload Upload Data Error: %@", error);
            return;
        }
    }];
    [self setSummber:dataTask.taskIdentifier summer:summber];
    [dataTask addObserver:self forKeyPath:@"countOfBytesSent" options:NSKeyValueObservingOptionNew context:nil];
    [dataTask resume];
}


// Handle HTTPS authentication in the NSURLSession delegate
- (void)URLSession:(NSURLSession *)session
              didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
              completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition disposition, NSURLCredential *credential))completionHandler {

    if (session != _certSession) {
        completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
        return;
    }
    // Check for server-trust authentication
    if ([challenge.protectionSpace.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust]) {
        SecTrustRef serverTrust = challenge.protectionSpace.serverTrust;
        _certChecked = YES;
        NSString *verifyHost = _certVerifyHost ?: challenge.protectionSpace.host;
        if (_certVerifyHost.length > 0) {
            SecPolicyRef policy = SecPolicyCreateSSL(true, (__bridge CFStringRef)_certVerifyHost);
            SecTrustSetPolicies(serverTrust, policy);
            CFRelease(policy);
        }

        CFErrorRef cfError = NULL;
        BOOL trusted = SecTrustEvaluateWithError(serverTrust, &cfError);

        if (trusted) {
            // Certificate valid — handshake verified, no need to wait for the HTTP response
            _certTrusted = YES;
            completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
        } else {
            // Certificate invalid — collect error details for display
            _certTrusted = NO;
            _lastTLSIssue = [self describeTrustFailure:serverTrust
                                                 error:(__bridge NSError *)cfError
                                                  host:verifyHost];
            if (cfError) {
                CFRelease(cfError);
            }
            completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
        }
    } else {
        // Default handling for other authentication methods
        completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
    }
}

- (NSString *)describeTrustFailure:(SecTrustRef)trust error:(NSError *)error host:(NSString *)host {
    NSMutableString *detail = [NSMutableString stringWithFormat:
        @"TLS verification on the server certificate (%@) has failed due to the following error. As such, the identity of the server can't be verified at the moment.\n\n", host];

    NSDictionary *result = CFBridgingRelease(SecTrustCopyResult(trust));
    NSArray *chain = CFBridgingRelease(SecTrustCopyCertificateChain(trust));
    NSArray *details = result[@"TrustResultDetails"];

    for (NSUInteger i = 0; i < chain.count; i++) {
        SecCertificateRef cert = (__bridge SecCertificateRef)chain[i];
        NSString *subject = CFBridgingRelease(SecCertificateCopySubjectSummary(cert)) ?: @"Unknown";
        [detail appendFormat:@"Certificate %lu \"%@\"", (unsigned long)i, subject];

        NSDictionary *certErrors = i < details.count ? details[i] : nil;
        if (certErrors.count > 0) {
            NSMutableArray *reasons = [NSMutableArray new];
            for (NSString *code in certErrors) {
                [reasons addObject:[PDVPNManager humanizeTrustError:code]];
            }
            [detail appendFormat:@" has errors: %@;", [reasons componentsJoinedByString:@"; "]];
        }
        [detail appendString:@"\n"];
    }
    if (chain.count == 0 && error) {
        [detail appendFormat:@"%@\n", error.localizedDescription];
    }

    [detail appendString:@"\nThis may indicate a server misconfiguration or an ongoing MITM attack. Do you want to trust the server certificate and continue? Choose Cancel if you are unsure."];
    return detail;
}

+ (NSString *)humanizeTrustError:(NSString *)code {
    static NSDictionary *map = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        map = @{
            @"CSSMERR_TP_NOT_TRUSTED": @"Root is not trusted",
            @"CSSMERR_TP_INVALID_ANCHOR": @"Root is not trusted",
            @"CSSMERR_TP_CERT_EXPIRED": @"Certificate has expired",
            @"CSSMERR_TP_CERT_NOT_VALID_YET": @"Certificate is not valid yet",
            @"CSSMERR_TP_HOSTNAME_MISMATCH": @"Hostname does not match the certificate",
            @"CSSMERR_TP_CERT_REVOKED": @"Certificate has been revoked",
            @"CSSMERR_TP_CERT_POLICY_INVALID": @"Certificate policy is invalid",
            @"CSSMERR_APPLETP_HOSTNAME_MISMATCH": @"Hostname does not match the certificate",
            @"CSSMERR_APPLETP_CERT_EXPIRED": @"Certificate has expired",
        };
    });
    return map[code] ?: code;
}

@end
