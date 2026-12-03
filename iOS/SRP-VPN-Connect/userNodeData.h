
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^SRPLoadInstalledReferences)(void (^completion)(NSSet<NSString *> * _Nullable references));

@interface userNodeData : NSObject

@property (nonatomic,strong) NSMutableArray * nodeArray;

-(BOOL)saveProfiles:(NSArray *)profiles;
/// The application supplies the installed VPN configurations' credential references.
/// A nil result keeps pending Keychain entries for a later retry.
@property (nonatomic,copy,nullable) SRPLoadInstalledReferences loadInstalledReferences;
-(void)retryRetiredCredentials;

+(instancetype)shareInstance;

@end

NS_ASSUME_NONNULL_END
