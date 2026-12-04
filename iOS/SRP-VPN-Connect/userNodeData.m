
#import "userNodeData.h"
#import "NodeModel.h"
#import "CheckConnectData.h"
#import "SRPKeychain.h"

@implementation userNodeData
static userNodeData * user = nil;
+(instancetype)shareInstance{
    @synchronized (self) {
        if(!user) {
            user = [[self alloc] init];
        }
        return user;
    }
}

// A saved profile owns its Keychain references until its replacement has been persisted.
static NSMutableSet<NSString *> *SRPProfileSecretReferences(NSArray *profiles) {
    NSMutableSet *keys = [NSMutableSet set];
    for (NSDictionary *profile in profiles) {
        if (![profile isKindOfClass:NSDictionary.class]) continue;
        for (NSString *field in @[@"password_key", @"proxy_pass_ref", @"ww_secret_ref", @"ww_outer_secret_ref",
                                  @"ww_chain_ref", @"wg_secret_ref", @"ae_license_ref", @"ovpn_profile_ref"]) {
            NSString *key = profile[field];
            if ([key isKindOfClass:NSString.class] && key.length) [keys addObject:key];
        }
    }
    return keys;
}

static NSString *const SRPRetiredCredentialKeys = @"SRPRetiredCredentialKeys";

static BOOL SRPWriteProfileList(NSArray *oldProfiles, NSArray *newProfiles, NSString *geoIPUpdateURL) {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    NSString *oldURL = [defaults stringForKey:@"SRPGeoIPUpdateURL"];
    BOOL migrateURL = geoIPUpdateURL.length && !oldURL.length;
    NSMutableSet *obsolete = SRPProfileSecretReferences(oldProfiles);
    [obsolete minusSet:SRPProfileSecretReferences(newProfiles)];
    NSArray *previouslyRetired = [defaults arrayForKey:SRPRetiredCredentialKeys];
    if (obsolete.count) {
        [obsolete addObjectsFromArray:previouslyRetired ?: @[]];
        [defaults setObject:obsolete.allObjects forKey:SRPRetiredCredentialKeys];
    }
    [defaults setObject:newProfiles forKey:@"nodeArray"];
    if (migrateURL) [defaults setObject:geoIPUpdateURL forKey:@"SRPGeoIPUpdateURL"];
    if (![defaults synchronize]) {
        if (migrateURL) {
            if (oldURL) [defaults setObject:oldURL forKey:@"SRPGeoIPUpdateURL"];
            else [defaults removeObjectForKey:@"SRPGeoIPUpdateURL"];
        }
        if (oldProfiles) [defaults setObject:oldProfiles forKey:@"nodeArray"];
        else [defaults removeObjectForKey:@"nodeArray"];
        if (previouslyRetired) [defaults setObject:previouslyRetired forKey:SRPRetiredCredentialKeys];
        else [defaults removeObjectForKey:SRPRetiredCredentialKeys];
        return NO;
    }
    if (obsolete.count) [[userNodeData shareInstance] retryRetiredCredentials];
    return YES;
}

static BOOL SRPProfileWasRetired(NSDictionary *row) {
    if (![row isKindOfClass:NSDictionary.class]) return NO;
    return [row[@"type"] isEqual:@"psiphon"] || ([row[@"type"] isEqual:@"aether"] && [row[@"ae_mode"] isEqual:@"private"]);
}

static void SRPDiscardStagedSecrets(NSSet<NSString *> *keys) {
    for (NSString *key in keys) [SRPKeychain deletePasswordForKey:key];
}

-(BOOL)saveProfiles:(NSArray *)profiles {
    @synchronized (self) {
        NSArray *original = [NSUserDefaults.standardUserDefaults arrayForKey:@"nodeArray"];
        NSMutableArray *saved = [NSMutableArray arrayWithCapacity:profiles.count];
        NSMutableArray<NodeModel *> *drafts = [NSMutableArray arrayWithCapacity:profiles.count];
        NSMutableSet *staged = [NSMutableSet set];
        NSString *geoIPUpdateURL = nil;
        for (NodeModel *profile in profiles) {
            NodeModel *draft = [profile copy];
            NSDictionary *row = [CheckConnectData storedParametersForProfile:draft stagingSecrets:staged geoIPUpdateURL:&geoIPUpdateURL];
            if (!row) {
                SRPDiscardStagedSecrets(staged);
                return NO;
            }
            [saved addObject:row];
            [drafts addObject:draft];
        }
        // Profiles from another version may be invisible to this editor. Keep their rows and references intact.
        for (NSUInteger i = 0; i < original.count; i++) {
            NSDictionary *row = original[i];
            if (![row isKindOfClass:NSDictionary.class] ||
                (![CheckConnectData supportsProfileType:row[@"type"]] && !SRPProfileWasRetired(row))) {
                [saved insertObject:row atIndex:MIN(i, saved.count)];
            }
        }
        if (!SRPWriteProfileList(original, saved, geoIPUpdateURL)) {
            SRPDiscardStagedSecrets(staged);
            return NO;
        }
        for (NSUInteger i = 0; i < profiles.count; i++) [profiles[i] replaceContentsWithProfile:drafts[i]];
        return YES;
    }
}

-(void)setNodeArray:(NSMutableArray *)nodeArray {
    [self saveProfiles:nodeArray];
}

-(NSMutableArray*)nodeArray {
    @synchronized (self) {
        NSArray *original = [NSUserDefaults.standardUserDefaults arrayForKey:@"nodeArray"];
        NSMutableArray *originalModels = [NSMutableArray new];
        NSMutableArray *models = [NSMutableArray new];
        NSMutableArray *rows = [NSMutableArray new];
        NSMutableSet *staged = [NSMutableSet set];
        NSString *geoIPUpdateURL = nil;
        BOOL failed = NO;
        for (NSDictionary *row in original) {
            if (SRPProfileWasRetired(row)) continue;
            NodeModel *profile = [row isKindOfClass:NSDictionary.class] ? [CheckConnectData getModalForDic:row] : nil;
            if (!profile) {
                [rows addObject:row];
                continue;
            }
            [originalModels addObject:profile];
            if (failed) continue;
            NodeModel *draft = [profile copy];
            NSDictionary *saved = row;
            if ([CheckConnectData convertLegacyWaterWallProfile:draft geoIPUpdateURL:&geoIPUpdateURL] || row[@"password"] || row[@"ww_outer_secret"] ||
                row[@"wg_conf"] || row[@"wg_private_key"] || row[@"wg_preshared_key"] || row[@"ae_license"] || row[@"ovpn_profile"] ||
                row[@"ae_mode"]) {   // Aether's former mode field, dropped with Private mode
                saved = [CheckConnectData storedParametersForProfile:draft stagingSecrets:staged geoIPUpdateURL:&geoIPUpdateURL];
                if (!saved) failed = YES;
            }
            [models addObject:draft];
            [rows addObject:saved ?: row];
        }
        if (failed || (original && ![original isEqual:rows] && !SRPWriteProfileList(original, rows, geoIPUpdateURL))) {
            SRPDiscardStagedSecrets(staged);
            return originalModels;
        }
        return models;
    }
}

-(void)retryRetiredCredentials {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    NSArray *candidates = [defaults arrayForKey:SRPRetiredCredentialKeys];
    if (!candidates.count || !self.loadInstalledReferences) return;
    self.loadInstalledReferences(^(NSSet<NSString *> *installed) {
        if (!installed) return;
        @synchronized (self) {
            NSSet *inProfiles = SRPProfileSecretReferences([defaults arrayForKey:@"nodeArray"]);
            NSMutableSet *pending = [NSMutableSet setWithArray:[defaults arrayForKey:SRPRetiredCredentialKeys] ?: @[]];
            for (NSString *key in candidates) {
                if (![pending containsObject:key] || [installed containsObject:key]) continue;
                if ([inProfiles containsObject:key] || [SRPKeychain deletePasswordForKey:key]) [pending removeObject:key];
            }
            if (pending.count) [defaults setObject:pending.allObjects forKey:SRPRetiredCredentialKeys];
            else [defaults removeObjectForKey:SRPRetiredCredentialKeys];
        }
    });
}

@end
