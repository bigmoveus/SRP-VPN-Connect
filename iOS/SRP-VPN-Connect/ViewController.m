#import "ViewController.h"
#import <SRPParser/SRPParser.h>
#import "HomeHeaderView.h"
#import "HomeProtocolView.h"
#import "CreateVC.h"
#import "NodeModel.h"
#import "Toast.h"
#import "CheckConnectData.h"
#import "userNodeData.h"
#import "SRPLogViewController.h"
#import "SRPWaterWallConfigViewController.h"
#import <SRPCore/SRPWaterWallChainConfig.h>
#import "SRPProfileLatencyTester.h"

static NSString * const kSRPPrivacyNoticeAcceptedKey = @"SRPPrivacyNoticeAccepted";

/// What the app sends where (App Store guideline 5.4): shown once before first use; I Agree is the only way on
@interface SRPPrivacyNoticeViewController : UIViewController
@property (nonatomic, copy, nullable) void (^onAgree)(void);
+ (NSString *)noticeText;
@end

@implementation SRPPrivacyNoticeViewController

+ (NSString *)noticeText {
    return @"SRP VPN Connect is a VPN client: it connects to the VPN servers that you add or import. We run no VPN service and no server that receives your data.\n\n"
           @"What we collect: nothing. The app has no account, analytics, advertising or tracking, and sends nothing to us.\n\n"
           @"On this device: your profiles, passwords and connection logs stay on this device, the passwords in the Keychain. A log leaves the device only when you share it yourself.\n\n"
           @"Your traffic: while you are connected, it goes to the server of the profile you chose, which handles it under its own privacy policy. To check the connection, the app sends a short request to Google's connectivity check (gstatic.com) through the VPN, and it measures the latency to your profiles' servers. A WaterWall profile with a GeoIP database address downloads that file from the address you entered.\n\n"
           @"Aether: an Aether profile registers a free WARP device with Cloudflare, with a key the app creates on this device and no personal data, and your traffic then goes through Cloudflare under Cloudflare's privacy policy.\n\n"
           @"Camera and photos: the camera is used only to read the QR code of a config you import, and a photo you pick only for the same. No picture is stored or sent.\n\n"
           @"Tap I Agree to use the app.";
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    self.modalInPresentation = YES;

    UILabel *title = [UILabel new];
    title.text = @"Privacy";
    title.font = [UIFont preferredFontForTextStyle:UIFontTextStyleLargeTitle];
    title.adjustsFontForContentSizeCategory = YES;
    title.accessibilityTraits = UIAccessibilityTraitHeader;

    UITextView *text = [UITextView new];
    text.text = [SRPPrivacyNoticeViewController noticeText];
    text.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    text.adjustsFontForContentSizeCategory = YES;
    text.editable = NO;
    text.textContainerInset = UIEdgeInsetsZero;
    text.textContainer.lineFragmentPadding = 0;
    text.backgroundColor = UIColor.clearColor;

    UIButtonConfiguration *style = [UIButtonConfiguration filledButtonConfiguration];
    style.title = @"I Agree";
    style.buttonSize = UIButtonConfigurationSizeLarge;
    UIButton *agree = [UIButton buttonWithConfiguration:style primaryAction:nil];
    [agree addTarget:self action:@selector(agreeTapped) forControlEvents:UIControlEventTouchUpInside];

    for (UIView *view in @[title, text, agree]) {
        view.translatesAutoresizingMaskIntoConstraints = NO;
        [self.view addSubview:view];
    }
    UILayoutGuide *guide = self.view.readableContentGuide;
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [title.topAnchor constraintEqualToAnchor:safe.topAnchor constant:24],
        [title.leadingAnchor constraintEqualToAnchor:guide.leadingAnchor],
        [title.trailingAnchor constraintEqualToAnchor:guide.trailingAnchor],
        [text.topAnchor constraintEqualToAnchor:title.bottomAnchor constant:16],
        [text.leadingAnchor constraintEqualToAnchor:guide.leadingAnchor],
        [text.trailingAnchor constraintEqualToAnchor:guide.trailingAnchor],
        [agree.topAnchor constraintEqualToAnchor:text.bottomAnchor constant:16],
        [agree.leadingAnchor constraintEqualToAnchor:guide.leadingAnchor],
        [agree.trailingAnchor constraintEqualToAnchor:guide.trailingAnchor],
        [agree.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-16],
    ]];
}

- (void)agreeTapped {
    [NSUserDefaults.standardUserDefaults setBool:YES forKey:kSRPPrivacyNoticeAcceptedKey];
    if (self.onAgree) self.onAgree();
    [self dismissViewControllerAnimated:YES completion:nil];
}

@end

@interface ViewController ()<UITableViewDelegate,UITableViewDataSource>

@property (nonatomic,strong) SRPProfileLatencyTester *latencyTester;
@property (nonatomic,strong) SRPProfileTCPPinger *tcpPinger;      // pull-to-refresh run over every profile
@property (nonatomic,strong) SRPProfileTCPPinger *singlePinger;   // swipe action on one profile
@property (nonatomic,strong) NSMutableDictionary<NSString *, NSString *> *latencyResults;
/// Milliseconds behind each finished result (-1 = failed); absent while a test runs.
@property (nonatomic,strong) NSMutableDictionary<NSString *, NSNumber *> *latencyMilliseconds;
@property (nonatomic,strong) UIRefreshControl *pingControl;
@property (nonatomic,strong) UITableView * homeTableview;
@property (nonatomic,strong) NSMutableArray * nodaArray;
@property (nonatomic,strong) HomeHeaderView * header;
@property (nonatomic,strong) NSLayoutConstraint * headerHeightConstraint;
@property (nonatomic,strong) UILabel * versionLabel;
@property (nonatomic,assign) NSInteger selectIndex;
@property (nonatomic,weak) UIAlertController *tunnelErrorAlert;
@property (nonatomic,strong) UILabel * emptyLabel;

@end

@implementation ViewController

- (void)viewDidLoad {
    [super viewDidLoad];

    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(vpnConnectionStatusDidChange) name:@"kApplicationVPNStatusDidChangeNotification" object:nil];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(applicationBecameActive:) name:UIApplicationDidBecomeActiveNotification object:nil];

    self.view.backgroundColor = UIColor.systemGroupedBackgroundColor;

    self.header = [[HomeHeaderView alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    self.header.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.header];
    self.headerHeightConstraint = [self.header.heightAnchor constraintEqualToConstant:280];
    [NSLayoutConstraint activateConstraints:@[
        [self.header.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [self.header.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.header.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        self.headerHeightConstraint,
    ]];
    [self.header.addButton addTarget:self action:@selector(showCreateView) forControlEvents:UIControlEventTouchUpInside];
    [self.header.editButton addTarget:self action:@selector(editNode) forControlEvents:UIControlEventTouchUpInside];
    [self.header.helpButton addTarget:self action:@selector(onHelp) forControlEvents:UIControlEventTouchUpInside];
    [self.header.settingsButton addTarget:self action:@selector(showSettings) forControlEvents:UIControlEventTouchUpInside];
    [self.header.connectButton addTarget:self action:@selector(connectVPN) forControlEvents:UIControlEventTouchUpInside];
    __weak typeof(self) weakSelfHeader = self;
    self.header.onStatusTap = ^{
        SRPLogViewController *log = [SRPLogViewController new];
        UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:log];
        if (weakSelfHeader.traitCollection.userInterfaceIdiom == UIUserInterfaceIdiomPad) {
            nav.modalPresentationStyle = UIModalPresentationFormSheet;
        }
        [weakSelfHeader presentViewController:nav animated:YES completion:nil];
    };

    NSString *version = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    self.versionLabel = [UILabel new];
    self.versionLabel.text = [NSString stringWithFormat:@"version %@", version];
    self.versionLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleCaption1];
    self.versionLabel.textColor = UIColor.tertiaryLabelColor;
    self.versionLabel.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.versionLabel];
    [NSLayoutConstraint activateConstraints:@[
        [self.versionLabel.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [self.versionLabel.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor constant:-8],
    ]];

    self.homeTableview = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStylePlain];
    self.homeTableview.delegate = self;
    self.homeTableview.dataSource = self;
    self.homeTableview.backgroundColor = UIColor.clearColor;
    self.homeTableview.separatorStyle = UITableViewCellSeparatorStyleNone;
    self.homeTableview.rowHeight = UITableViewAutomaticDimension;
    self.homeTableview.estimatedRowHeight = 80;
    self.homeTableview.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.homeTableview];
    [NSLayoutConstraint activateConstraints:@[
        [self.homeTableview.topAnchor constraintEqualToAnchor:self.header.bottomAnchor],
        [self.homeTableview.bottomAnchor constraintEqualToAnchor:self.versionLabel.topAnchor constant:-4],
        [self.homeTableview.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.homeTableview.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
    ]];
    // Pull down to time the TCP handshake to every profile's server
    self.pingControl = [UIRefreshControl new];
    self.pingControl.attributedTitle = [[NSAttributedString alloc] initWithString:@"Pull to ping every profile"];
    [self.pingControl addTarget:self action:@selector(pingAllProfiles) forControlEvents:UIControlEventValueChanged];
    self.homeTableview.refreshControl = self.pingControl;

    self.emptyLabel = [UILabel new];
    self.emptyLabel.text = @"No profiles yet — tap + to add";
    self.emptyLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleCallout];
    self.emptyLabel.textColor = UIColor.secondaryLabelColor;
    self.emptyLabel.textAlignment = NSTextAlignmentCenter;
    self.emptyLabel.numberOfLines = 0;
    self.emptyLabel.hidden = YES;

    self.nodaArray = [userNodeData shareInstance].nodeArray;
    self.latencyTester = [SRPProfileLatencyTester new];
    self.tcpPinger = [SRPProfileTCPPinger new];
    self.singlePinger = [SRPProfileTCPPinger new];
    self.latencyResults = [NSMutableDictionary new];
    self.latencyMilliseconds = [NSMutableDictionary new];
    [self loadSavedLatency];
    self.selectIndex = -1;

    [[PDVPNManager sharedManager] setupVPNManager];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGFloat w = self.view.bounds.size.width;
    if (w > 0) {
        CGSize fit = [self.header systemLayoutSizeFittingSize:UILayoutFittingCompressedSize];
        if (fit.height > 0 && fabs(fit.height - self.headerHeightConstraint.constant) > 0.5) {
            self.headerHeightConstraint.constant = fit.height;
        }
    }
}

-(void)tapClick{
    [[PDVPNManager sharedManager] echo];
}

-(SRPHomeStatus)homeStatusFromVPN:(YDVPNStatus)status {
    switch (status) {
        case YDVPNStatusConnected: return SRPHomeStatusConnected;
        case YDVPNStatusConnecting: return SRPHomeStatusConnecting;
        default: return SRPHomeStatusDisconnected;
    }
}

-(void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    if (![self presentPrivacyNoticeIfNeeded]) [self showLastTunnelError];
}

/// The privacy notice until the user agrees; YES while it stands in the way. Unit tests drive the screens themselves.
-(BOOL)presentPrivacyNoticeIfNeeded {
    if ([NSUserDefaults.standardUserDefaults boolForKey:kSRPPrivacyNoticeAcceptedKey]) return NO;
    if (NSProcessInfo.processInfo.environment[@"XCTestConfigurationFilePath"] != nil) return NO;
    if (self.presentedViewController != nil) return YES;   // the notice, or another screen: the next viewDidAppear or Connect shows it
    SRPPrivacyNoticeViewController *notice = [SRPPrivacyNoticeViewController new];
    notice.modalPresentationStyle = self.traitCollection.userInterfaceIdiom == UIUserInterfaceIdiomPad
        ? UIModalPresentationFormSheet : UIModalPresentationFullScreen;
    __weak typeof(self) weakSelf = self;
    notice.onAgree = ^{ [weakSelf showLastTunnelError]; };
    [self presentViewController:notice animated:YES completion:nil];
    return YES;
}

-(void)applicationBecameActive:(NSNotification *)notification {
    [self showLastTunnelError];
}

-(void)vpnConnectionStatusDidChange{
    YDVPNStatus status = PDVPNManager.sharedManager.status;
    if (status != YDVPNStatusConnected) [self.latencyTester cancel];
    if (status == YDVPNStatusConnected) {
        [self.header showStatus:SRPHomeStatusConnected animated:YES];
        [self measureConnectedProfileLatency];
    } else if (status == YDVPNStatusConnecting) {
        [self.header showStatus:SRPHomeStatusConnecting animated:YES];
    }
    else if (status == YDVPNStatusDisconnected){
        [self.header showStatus:SRPHomeStatusDisconnected animated:YES];
        [self showLastTunnelError];
    }
}

-(void)showLastTunnelError {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindowScene *scene = self.viewIfLoaded.window.windowScene;
        if (!scene || scene.activationState != UISceneActivationStateForegroundActive ||
            PDVPNManager.sharedManager.status != YDVPNStatusDisconnected || self.tunnelErrorAlert) return;
        NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:@"group.tr.com.srp.vpn"];
        NSDictionary *lastError = [shared objectForKey:@"SRPLastError"];
        if (![lastError isKindOfClass:NSDictionary.class]) {
            return;
        }
        NSDate *date = lastError[@"date"];
        NSString *message = lastError[@"message"];
        if (![date isKindOfClass:NSDate.class] || ![message isKindOfClass:NSString.class] || !message.length) {
            return;
        }
        // A failure while the app was away is shown when it returns; one from long ago (overnight) is no longer news
        if (-[date timeIntervalSinceNow] > 10 * 60) {
            [shared removeObjectForKey:@"SRPLastError"];
            return;
        }
        UIViewController *presenter = self;
        while (presenter.presentedViewController) presenter = presenter.presentedViewController;
        if (presenter.isBeingDismissed) {
            [presenter.transitionCoordinator animateAlongsideTransition:nil completion:^(id<UIViewControllerTransitionCoordinatorContext> context) {
                [self showLastTunnelError];
            }];
            return;
        }
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Connection Failed"
                                                                       message:message
                                                                preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
        self.tunnelErrorAlert = alert;
        [presenter presentViewController:alert animated:YES completion:^{
            if ([[shared objectForKey:@"SRPLastError"] isEqual:lastError]) [shared removeObjectForKey:@"SRPLastError"];
        }];
    });
}

-(NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    self.emptyLabel.hidden = self.nodaArray.count > 0;
    self.homeTableview.backgroundView = self.nodaArray.count > 0 ? nil : self.emptyLabel;
    return self.nodaArray.count;
}

-(UITableViewCell*)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString * strID = @"HomeProtocolView";
    HomeProtocolView * node = [tableView dequeueReusableCellWithIdentifier:strID];
    if(!node) {
        node = [[HomeProtocolView alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:strID];
    }
    NodeModel * modal = [self.nodaArray objectAtIndex:indexPath.row];
    // Aether has no server: without a description its row shows the protocol's name
    NSString *title = modal.desc.length > 0 ? modal.desc
                    : (modal.server.length > 0 && ![modal.protocolType isEqualToString:@"aether"] ? modal.server : modal.nodeName);
    NSString *subtitle;
    if ([modal.protocolType isEqualToString:@"aether"]) {
        subtitle = @"Cloudflare WARP";
    } else if ([modal.protocolType isEqualToString:@"waterwall"]) {
        NSData *data = [modal.waterwallChainJSON dataUsingEncoding:NSUTF8StringEncoding];
        id document = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        subtitle = [SRPWaterWallNodeChain summaryOfDocument:[document isKindOfClass:NSDictionary.class] ? document : @{}];
    } else {
        subtitle = [NSString stringWithFormat:@"%@:%@", modal.server, modal.port];
    }
    NodeModel *sel = [NodeModel shareInstance].selectNode;
    BOOL selected = (sel.nodeId.length > 0 && [sel.nodeId isEqualToString:modal.nodeId]);
    NSNumber *milliseconds = self.latencyMilliseconds[modal.nodeId];
    [node configureWithTitle:title
                    subtitle:subtitle
                       badge:modal.nodeName
                     latency:self.latencyResults[modal.nodeId]
                latencyColor:milliseconds ? [SRPProfileLatencyTester colorForMilliseconds:milliseconds.integerValue] : nil
                    selected:selected];
    return node;
}

#pragma mark - latency

static NSString *const kSRPSavedLatencyKey = @"SRPProfileLatency";

- (void)loadSavedLatency {
    NSDictionary *saved = [NSUserDefaults.standardUserDefaults dictionaryForKey:kSRPSavedLatencyKey];
    for (NSString *nodeID in saved) {
        NSDictionary *entry = saved[nodeID];
        if (![entry isKindOfClass:NSDictionary.class] || ![entry[@"text"] isKindOfClass:NSString.class] ||
            ![entry[@"ms"] isKindOfClass:NSNumber.class]) continue;
        self.latencyResults[nodeID] = entry[@"text"];
        self.latencyMilliseconds[nodeID] = entry[@"ms"];
    }
}

/// Keeps the last finished result of each existing profile across launches.
- (void)saveLatency {
    NSMutableDictionary *saved = [NSMutableDictionary new];
    for (NodeModel *profile in self.nodaArray) {
        NSString *text = self.latencyResults[profile.nodeId];
        NSNumber *milliseconds = self.latencyMilliseconds[profile.nodeId];
        if (text.length > 0 && milliseconds != nil) saved[profile.nodeId] = @{@"text": text, @"ms": milliseconds};
    }
    [NSUserDefaults.standardUserDefaults setObject:saved forKey:kSRPSavedLatencyKey];
}

/// milliseconds is NSNotFound while a test runs.
- (void)recordLatency:(NSString *)text milliseconds:(NSInteger)milliseconds forNode:(NSString *)nodeID {
    if (nodeID.length == 0) return;
    self.latencyResults[nodeID] = text;
    if (milliseconds == NSNotFound) {
        [self.latencyMilliseconds removeObjectForKey:nodeID];
    } else {
        self.latencyMilliseconds[nodeID] = @(milliseconds);
    }
    [self.homeTableview reloadData];
}

/// A cancelled test leaves no result rather than a stale "Testing…".
- (void)clearUnfinishedLatencyForNodes:(NSArray<NSString *> *)nodeIDs {
    for (NSString *nodeID in nodeIDs) {
        if (self.latencyMilliseconds[nodeID] == nil && [self.latencyResults[nodeID] isEqualToString:@"Testing…"]) {
            [self.latencyResults removeObjectForKey:nodeID];
        }
    }
    [self.homeTableview reloadData];
}

- (void)pingAllProfiles {
    NodeModel *connected = PDVPNManager.sharedManager.status == YDVPNStatusConnected ? [self connectedProfileForLatency] : nil;
    NSMutableArray<NodeModel *> *profiles = [NSMutableArray new];
    for (NodeModel *profile in self.nodaArray) {
        // The connected profile is measured through its tunnel instead
        if (connected != nil && [profile.nodeId isEqualToString:connected.nodeId]) continue;
        if ([SRPProfileTCPPinger endpointHostForProfile:profile port:NULL] == nil) continue;
        [profiles addObject:profile];
        [self recordLatency:@"Testing…" milliseconds:NSNotFound forNode:profile.nodeId];
    }
    if (connected != nil) [self measureConnectedProfileLatency];
    if (profiles.count == 0) {
        [self.pingControl endRefreshing];
        if (connected == nil) {
            [self.view makeToast:@"None of these profiles has a TCP server to ping; connect to one to measure its delay"
                        duration:2.5 position:CSToastPositionCenter];
        }
        return;
    }
    NSArray<NSString *> *nodeIDs = [profiles valueForKey:@"nodeId"];
    __weak typeof(self) weakSelf = self;
    [self.tcpPinger pingProfiles:profiles result:^(NSString *nodeID, NSInteger milliseconds, BOOL timedOut) {
        [weakSelf recordLatency:[SRPProfileTCPPinger textForMilliseconds:milliseconds timedOut:timedOut]
                   milliseconds:milliseconds forNode:nodeID];
    } progress:^(NSUInteger completed, NSUInteger total) {
        weakSelf.pingControl.attributedTitle = [[NSAttributedString alloc] initWithString:
            [NSString stringWithFormat:@"Pinged %lu of %lu", (unsigned long)completed, (unsigned long)total]];
    } finished:^{
        ViewController *strongSelf = weakSelf;
        [strongSelf clearUnfinishedLatencyForNodes:nodeIDs];
        [strongSelf saveLatency];
        [strongSelf.pingControl endRefreshing];
        strongSelf.pingControl.attributedTitle = [[NSAttributedString alloc] initWithString:@"Pull to ping every profile"];
    }];
}

- (void)pingProfile:(NodeModel *)profile {
    NodeModel *connected = PDVPNManager.sharedManager.status == YDVPNStatusConnected ? [self connectedProfileForLatency] : nil;
    if (connected != nil && [connected.nodeId isEqualToString:profile.nodeId]) {
        [self measureConnectedProfileLatency];
        return;
    }
    if ([SRPProfileTCPPinger endpointHostForProfile:profile port:NULL] == nil) {
        [self.view makeToast:@"This profile has no TCP server to ping; connect to it to measure its delay"
                    duration:2.5 position:CSToastPositionCenter];
        return;
    }
    NSString *nodeID = profile.nodeId;
    [self recordLatency:@"Testing…" milliseconds:NSNotFound forNode:nodeID];
    __weak typeof(self) weakSelf = self;
    [self.singlePinger pingProfiles:@[profile] result:^(NSString *resultID, NSInteger milliseconds, BOOL timedOut) {
        [weakSelf recordLatency:[SRPProfileTCPPinger textForMilliseconds:milliseconds timedOut:timedOut]
                   milliseconds:milliseconds forNode:resultID];
    } progress:nil finished:^{
        ViewController *strongSelf = weakSelf;
        [strongSelf clearUnfinishedLatencyForNodes:@[nodeID]];
        [strongSelf saveLatency];
    }];
}

- (NodeModel *)connectedProfileForLatency {
    NSString *nodeID = PDVPNManager.sharedManager.connectedNodeID;
    for (NodeModel *profile in self.nodaArray) {
        if ([profile.nodeId isEqualToString:nodeID]) return profile;
    }
    if (nodeID.length > 0) return nil;
    NodeModel *selected = [NodeModel shareInstance].selectNode;
    for (NodeModel *profile in self.nodaArray) {
        if ([profile.nodeId isEqualToString:selected.nodeId]) return profile;
    }
    return nil;
}

- (void)measureConnectedProfileLatency {
    if (PDVPNManager.sharedManager.status != YDVPNStatusConnected) return;
    NodeModel *profile = [self connectedProfileForLatency];
    if (profile == nil) return;
    __weak typeof(self) weakSelf = self;
    [self.latencyTester measureProfile:profile update:^(NSString *nodeID, NSString *text, NSInteger milliseconds) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf recordLatency:text milliseconds:milliseconds forNode:nodeID];
            if (milliseconds != NSNotFound) [weakSelf saveLatency];
        });
    } finished:^{
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf clearUnfinishedLatencyForNodes:@[profile.nodeId]];
        });
    }];
}

-(void)showSettings {
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:[SRPSettingsViewController new]];
    if (self.traitCollection.userInterfaceIdiom == UIUserInterfaceIdiomPad) nav.modalPresentationStyle = UIModalPresentationFormSheet;
    [self presentViewController:nav animated:YES completion:nil];
}

-(void)onHelp {
    [[UIApplication sharedApplication] openURL:[NSURL URLWithString:@"https://srpconnect.app"] options:@{} completionHandler:nil];
}

-(void)editNode {
    if([PDVPNManager sharedManager].status == YDVPNStatusConnected) {
        [self.view makeToast:@"Disconnect the VPN before editing this profile" duration:2 position:CSToastPositionCenter];
        return;
    }
    if(self.selectIndex == -1) {
        [self.view makeToast:@"Select a profile first (or add one with +)" duration:2 position:CSToastPositionCenter];
        return;
    }

    __weak typeof(self)weakSelf = self;
    CreateVC * create = [CreateVC new];
    create.t_modal = [self.nodaArray objectAtIndex:self.selectIndex];
    create.modalPresentationStyle = self.traitCollection.userInterfaceIdiom == UIUserInterfaceIdiomPad
        ? UIModalPresentationFormSheet : UIModalPresentationFullScreen;
    [create createNodeBackResult:^BOOL(NodeModel *modal) {
        NSMutableArray *profiles = [weakSelf.nodaArray mutableCopy];
        profiles[weakSelf.selectIndex] = modal;
        if (![[userNodeData shareInstance] saveProfiles:profiles]) return NO;
        weakSelf.nodaArray = profiles;
        [NodeModel shareInstance].selectNode = modal;
        [weakSelf.homeTableview reloadData];
        return YES;
    }];
    [self presentViewController:create animated:YES completion:nil];
}

-(void)connectVPN {
    if([PDVPNManager sharedManager].status == YDVPNStatusConnected) {
        [[PDVPNManager sharedManager] disconnect];
        return;
    }else if([PDVPNManager sharedManager].status == YDVPNStatusConnecting) {
        [[PDVPNManager sharedManager] disconnect];
        return;
    }
    if ([self presentPrivacyNoticeIfNeeded]) return;
    NodeModel *selNode = [NodeModel shareInstance].selectNode;
    // Aether has no server, and a WaterWall chain names its own (a direct chain none)
    BOOL needsServerField = ![selNode.protocolType isEqualToString:@"aether"] && ![selNode.protocolType isEqualToString:@"waterwall"];
    if(needsServerField && selNode.server.length==0) {
        [self.view makeToast:@"Add a profile first (tap +)" duration:2 position:CSToastPositionCenter];
        [self.header showStatus:SRPHomeStatusDisconnected animated:NO];
        return;
    }

    __weak typeof(self)weakSelf = self;
    NSDictionary *parameters = [CheckConnectData connectParametersForProfile:selNode amongProfiles:self.nodaArray];
    if (!parameters) {
        [self.view makeToast:@"Couldn’t access this profile’s saved credentials." duration:3 position:CSToastPositionCenter];
        return;
    }
    [[PDVPNManager sharedManager] connectUsing:parameters auth:^(YDUnsafeAuthResponse response) {
        NSString *issue = [PDVPNManager sharedManager].lastTLSIssue ?: @"The identity of the server can't be verified.";
        NSString *profileName = selNode.desc.length ? selNode.desc : selNode.server;
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"DANGEROUS!"
                                                                       message:[NSString stringWithFormat:@"Profile “%@”\n\n%@", profileName, issue]
                                                                preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"Continue"
                                                  style:UIAlertActionStyleDestructive
                                                handler:^(UIAlertAction * _Nonnull action) {
            response(YES, NO);
        }]];
        [alert addAction:[UIAlertAction actionWithTitle:@"Save and Continue"
                                                  style:UIAlertActionStyleDestructive
                                                handler:^(UIAlertAction * _Nonnull action) {
            [weakSelf saveTrustForProfile:selNode response:response];
        }]];
        [alert addAction:[UIAlertAction actionWithTitle:@"Cancel"
                                                  style:UIAlertActionStyleCancel
                                                handler:^(UIAlertAction * _Nonnull action) {
            response(NO, NO);
        }]];
        [weakSelf presentViewController:alert animated:YES completion:nil];
    }];
}

-(void)saveTrustForProfile:(NodeModel *)profile response:(YDUnsafeAuthResponse)response {
    if (![self.nodaArray containsObject:profile]) {
        response(NO, NO);
        return;
    }
    // Saved first, so the installed configuration carries the exception only when the profile does
    profile.TLS = YES;
    BOOL saved = [[userNodeData shareInstance] saveProfiles:self.nodaArray];
    if (!saved) profile.TLS = NO;
    if (!response(YES, saved)) {
        if (saved) {
            profile.TLS = NO;
            [[userNodeData shareInstance] saveProfiles:self.nodaArray];
        }
        return;
    }
    if (!saved) [self.view makeToast:@"Continuing once. The trust setting could not be saved." duration:3 position:CSToastPositionCenter];
}

-(void)showCreateView {
    __weak typeof(self)weakSelf = self;
    CreateVC * create = [CreateVC new];
    create.modalPresentationStyle = self.traitCollection.userInterfaceIdiom == UIUserInterfaceIdiomPad
        ? UIModalPresentationFormSheet : UIModalPresentationFullScreen;
    [create createNodeBackResult:^BOOL(NodeModel *modal) {
        NSMutableArray *profiles = [weakSelf.nodaArray mutableCopy];
        [profiles addObject:modal];
        if (![[userNodeData shareInstance] saveProfiles:profiles]) return NO;
        weakSelf.nodaArray = profiles;
        [weakSelf.homeTableview reloadData];
        return YES;
    }];
    [self presentViewController:create animated:YES completion:nil];
}

-(void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [NodeModel shareInstance].selectNode = self.nodaArray[indexPath.row];
    self.selectIndex = indexPath.row;
    [self.homeTableview reloadData];
}

-(UISwipeActionsConfiguration *)tableView:(UITableView *)tableView leadingSwipeActionsConfigurationForRowAtIndexPath:(NSIndexPath *)indexPath {
    NodeModel *profile = self.nodaArray[indexPath.row];
    __weak typeof(self) weakSelf = self;
    UIContextualAction *ping = [UIContextualAction contextualActionWithStyle:UIContextualActionStyleNormal
                                                                       title:@"Ping"
                                                                     handler:^(UIContextualAction *action, UIView *view, void (^completion)(BOOL)) {
        [weakSelf pingProfile:profile];
        completion(YES);
    }];
    ping.backgroundColor = UIColor.systemBlueColor;
    return [UISwipeActionsConfiguration configurationWithActions:@[ping]];
}

-(UISwipeActionsConfiguration *)tableView:(UITableView *)tableView trailingSwipeActionsConfigurationForRowAtIndexPath:(NSIndexPath *)indexPath {
    __weak typeof(self)weakSelf = self;
    UIContextualAction *delete = [UIContextualAction contextualActionWithStyle:UIContextualActionStyleDestructive
                                                                         title:@"Delete"
                                                                       handler:^(UIContextualAction *action, UIView *view, void (^completion)(BOOL)) {
        __strong typeof(weakSelf) self2 = weakSelf;
        if ([PDVPNManager sharedManager].status == YDVPNStatusConnected ||
            [PDVPNManager sharedManager].status == YDVPNStatusConnecting) {
            [self2.view makeToast:@"Disconnect the VPN before deleting this profile" duration:2 position:CSToastPositionCenter];
            completion(NO);
            return;
        }
        NSMutableArray *profiles = [self2.nodaArray mutableCopy];
        [profiles removeObjectAtIndex:indexPath.row];
        if (![[userNodeData shareInstance] saveProfiles:profiles]) {
            [self2.view makeToast:@"Couldn’t save the profile list." duration:3 position:CSToastPositionCenter];
            completion(NO);
            return;
        }
        self2.nodaArray = profiles;
        [self2 saveLatency];   // drops the deleted profile's result
        if (self2.selectIndex == indexPath.row) {
            self2.selectIndex = -1;
            [NodeModel shareInstance].selectNode = [NodeModel new];
        } else if (self2.selectIndex > indexPath.row) {
            self2.selectIndex--;
        }
        [self2.homeTableview reloadData];
        completion(YES);
    }];
    return [UISwipeActionsConfiguration configurationWithActions:@[delete]];
}

- (IBAction)connect:(id)sender {
    [[PDVPNManager sharedManager] connect:@""];
}

- (IBAction)echo:(id)sender {
    [[PDVPNManager sharedManager] echo];
}

@end
