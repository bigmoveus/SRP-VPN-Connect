
#import "AppDelegate.h"
#import <SRPCore/SRPGeoIPDatabase.h>
#import <IQKeyboardManager.h>
#import <SRPParser/SRPParser.h>
#import "../Core/SRPCore/SSLog.h"
#import "userNodeData.h"

@interface AppDelegate ()

@end

@implementation AppDelegate


- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    // Override point for customization after application launch.

    [PDVPNManager setGroupID:@"group.tr.com.srp.vpn"];
    userNodeData *profiles = [userNodeData shareInstance];
    profiles.loadInstalledReferences = ^(void (^completion)(NSSet<NSString *> *)) {
        [PDVPNManager loadInstalledCredentialReferences:completion];
    };
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(installedVPNConfigurationDidChange:)
                                              name:@"SRPInstalledVPNConfigurationDidChange" object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(vpnPreparationDidFail:)
                                              name:SRPVPNPreparationDidFailNotification object:nil];
    [profiles retryRetiredCredentials];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSError *error = nil;
        if (![SRPGeoIPDatabase.sharedDatabase installBundledDatabaseIfNeeded:&error]) {
            NSLog(@"GeoIP database unavailable: %@", error.localizedDescription);
        }
    });

    // IQKeyboardManager is enabled by default
    [[IQKeyboardManager sharedManager] setEnable:YES];
    [[IQKeyboardManager sharedManager] setEnableAutoToolbar:YES];
    [IQKeyboardManager sharedManager].shouldResignOnTouchOutside = YES;
    [IQKeyboardManager sharedManager].enableAutoToolbar = NO;


    return YES;
}


#pragma mark - UISceneSession lifecycle

- (void)installedVPNConfigurationDidChange:(NSNotification *)notification {
    [[userNodeData shareInstance] retryRetiredCredentials];
}

- (void)vpnPreparationDidFail:(NSNotification *)notification {
    // Appended: the log may still hold the running or the previous session
    if (SRPContinueConnectionLog(SRPConnectionLogURL())) {
        SSLogE(@"VPN preparation failed: %@", notification.userInfo[@"message"]);
        SRPEndConnectionLog();
    }
}


- (UISceneConfiguration *)application:(UIApplication *)application configurationForConnectingSceneSession:(UISceneSession *)connectingSceneSession options:(UISceneConnectionOptions *)options {
    // Called when a new scene session is being created.
    // Use this method to select a configuration to create the new scene with.
    return [[UISceneConfiguration alloc] initWithName:@"Default Configuration" sessionRole:connectingSceneSession.role];
}


- (void)application:(UIApplication *)application didDiscardSceneSessions:(NSSet<UISceneSession *> *)sceneSessions {
    // Called when the user discards a scene session.
    // If any sessions were discarded while the application was not running, this will be called shortly after application:didFinishLaunchingWithOptions.
    // Use this method to release any resources that were specific to the discarded scenes, as they will not return.
}


@end
