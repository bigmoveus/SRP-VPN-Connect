//
//  SSLog.h
//  SRPCore
//
//  Global log level gate. Normal prints only errors and connect/disconnect
//  milestones; Expert adds the phase/auth detail (the historical [Y] NSLog
//  volume); Debug adds packet counters and sstp-core x_debug output.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, SSLogLevel) {
    SSLogLevelNormal = 0,   // errors + milestones only
    SSLogLevelExpert = 1,   // historical [Y] detail level
    SSLogLevelDebug  = 2,   // everything + packet counters + x_debug
};

void SSLogSetLevel(SSLogLevel level);
SSLogLevel SSLogGetLevel(void);
BOOL SSLogEnabled(SSLogLevel level);
/// C entry point for the sstp core (utils.c x_debug)
int ss_log_debug_enabled(void);
/// C entry point for the lwIP ppp logger (raw level as int)
int ss_log_level_value(void);

/// The provider and the app use the same file in the App Group.
FOUNDATION_EXPORT NSURL *SRPConnectionLogURL(void);
FOUNDATION_EXPORT BOOL SRPClearConnectionLog(NSURL *url, NSError * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSString *_Nullable SRPReadConnectionLog(NSURL *url, NSError * _Nullable * _Nullable error);
/// Cap a file written by a protocol that redirects its console output.
FOUNDATION_EXPORT void SRPCapConnectionLog(NSURL *url);
/// A WaterWall session writes directly to the shared log, independently of console redirection.
FOUNDATION_EXPORT BOOL SRPBeginConnectionLog(NSURL *url);
/// Opens the shared log for one more message without starting it over (a failure before any session started).
FOUNDATION_EXPORT BOOL SRPContinueConnectionLog(NSURL *url);
FOUNDATION_EXPORT void SRPEndConnectionLog(void);
/// YES while this process has the shared log open for writing.
FOUNDATION_EXPORT BOOL SRPConnectionLogIsOpen(void);
FOUNDATION_EXPORT void SSLogMessage(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);

/// Error — always printed
#define SSLogE(fmt, ...) SSLogMessage(@"[Y] " fmt, ##__VA_ARGS__)
/// Milestone (connect/disconnect/auth verdict) — always printed
#define SSLogM(fmt, ...) SSLogMessage(@"[Y] " fmt, ##__VA_ARGS__)
/// Info — Expert and above
#define SSLogI(fmt, ...) do { if (SSLogEnabled(SSLogLevelExpert)) SSLogMessage(@"[Y] " fmt, ##__VA_ARGS__); } while (0)
/// Debug — Debug level only
#define SSLogD(fmt, ...) do { if (SSLogEnabled(SSLogLevelDebug)) SSLogMessage(@"[Y] " fmt, ##__VA_ARGS__); } while (0)

NS_ASSUME_NONNULL_END
