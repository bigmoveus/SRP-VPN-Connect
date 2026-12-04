//
//  SSLog.m
//  SRPCore
//

#import "SSLog.h"
#import <errno.h>
#import <fcntl.h>
#import <pthread.h>
#import <stdatomic.h>
#import <string.h>
#import <sys/file.h>
#import <sys/stat.h>
#import <unistd.h>

static _Atomic(SSLogLevel) g_level = SSLogLevelNormal;   // profile default is Normal

void SSLogSetLevel(SSLogLevel level) {
    g_level = level;
}

SSLogLevel SSLogGetLevel(void) {
    return g_level;
}

BOOL SSLogEnabled(SSLogLevel level) {
    return g_level >= level;
}

int ss_log_debug_enabled(void) {
    return g_level >= SSLogLevelDebug;
}

int ss_log_level_value(void) {
    return (int)g_level;
}

static const size_t SRPLogLimit = 2 * 1024 * 1024;
static const size_t SRPLogTail = 512 * 1024;
static pthread_mutex_t writerLock = PTHREAD_MUTEX_INITIALIZER;
static int writerFD = -1;

NSURL *SRPConnectionLogURL(void) {
    NSFileManager *files = NSFileManager.defaultManager;
    NSURL *container = [files containerURLForSecurityApplicationGroupIdentifier:@"group.tr.com.srp.vpn"];
    NSURL *directory = [(container ?: [NSURL fileURLWithPath:NSHomeDirectory()])
                        URLByAppendingPathComponent:@"Library" isDirectory:YES];
    [files createDirectoryAtURL:directory withIntermediateDirectories:YES attributes:nil error:NULL];
    return [directory URLByAppendingPathComponent:@"srptunnel.log"];
}

static int SRPOpenLocked(NSURL *url, int flags, int lock, NSError **error) {
    int fd = open(url.path.fileSystemRepresentation, flags | O_CLOEXEC, 0600);
    if (fd >= 0 && flock(fd, lock) == 0) return fd;
    int code = errno;
    if (fd >= 0) close(fd);
    if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:code userInfo:nil];
    return -1;
}

BOOL SRPClearConnectionLog(NSURL *url, NSError **error) {
    int fd = SRPOpenLocked(url, O_WRONLY | O_CREAT, LOCK_EX, error);
    if (fd < 0) return NO;
    BOOL cleared = ftruncate(fd, 0) == 0;
    if (!cleared && error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
    close(fd);
    return cleared;
}

/// Read once from the locked inode. Skip any partial first line when taking a tail.
static NSData *SRPReadTail(int fd) {
    struct stat status;
    if (fstat(fd, &status) != 0) return nil;
    off_t start = MAX((off_t)0, status.st_size - (off_t)SRPLogTail);
    NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)(status.st_size - start)];
    uint8_t *bytes = data.mutableBytes;
    size_t readBytes = 0;
    while (readBytes < data.length) {
        ssize_t n = pread(fd, bytes + readBytes, data.length - readBytes, start + readBytes);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return nil;
        if (n == 0) break;
        readBytes += (size_t)n;
    }
    data.length = readBytes;
    if (start > 0 && readBytes > 0) {
        bytes = data.mutableBytes;
        uint8_t previousByte;
        if (pread(fd, &previousByte, 1, start - 1) == 1 && previousByte == '\n') return data;
        uint8_t *newline = memchr(bytes, '\n', readBytes);
        size_t skip = 0;
        if (newline && newline + 1 < bytes + readBytes) skip = (size_t)(newline + 1 - bytes);
        else while (skip < readBytes && (bytes[skip] & 0xC0) == 0x80) ++skip;
        if (skip > 0) [data replaceBytesInRange:NSMakeRange(0, skip) withBytes:NULL length:0];
    }
    return data;
}

NSString *SRPReadConnectionLog(NSURL *url, NSError **error) {
    int fd = SRPOpenLocked(url, O_RDONLY, LOCK_SH, error);
    if (fd < 0) return nil;
    NSData *data = SRPReadTail(fd);
    if (!data && error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
    close(fd);
    if (!data) return nil;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?:
           [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding];
}

static BOOL SRPOpenConnectionLog(NSURL *url, BOOL startOver) {
    pthread_mutex_lock(&writerLock);
    if (writerFD >= 0) close(writerFD);
    writerFD = SRPOpenLocked(url, O_RDWR | O_APPEND | O_CREAT, LOCK_EX, NULL);
    if (writerFD >= 0) {
        if (startOver && ftruncate(writerFD, 0) != 0) {
            close(writerFD);
            writerFD = -1;
        } else {
            flock(writerFD, LOCK_UN);
        }
    }
    BOOL opened = writerFD >= 0;
    pthread_mutex_unlock(&writerLock);
    return opened;
}

BOOL SRPBeginConnectionLog(NSURL *url) {
    return SRPOpenConnectionLog(url, YES);
}

BOOL SRPContinueConnectionLog(NSURL *url) {
    return SRPOpenConnectionLog(url, NO);
}

BOOL SRPConnectionLogIsOpen(void) {
    pthread_mutex_lock(&writerLock);
    BOOL open = writerFD >= 0;
    pthread_mutex_unlock(&writerLock);
    return open;
}

void SRPEndConnectionLog(void) {
    pthread_mutex_lock(&writerLock);
    if (writerFD >= 0) close(writerFD);
    writerFD = -1;
    pthread_mutex_unlock(&writerLock);
}

static void SRPWriteBytes(int fd, const uint8_t *bytes, size_t length) {
    while (length > 0) {
        ssize_t n = write(fd, bytes, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        bytes += n;
        length -= (size_t)n;
    }
}

static void SRPTrimLogIfNeeded(int fd, size_t additionalBytes) {
    struct stat status;
    if (fstat(fd, &status) != 0 || status.st_size + (off_t)additionalBytes <= (off_t)SRPLogLimit) return;
    NSData *tail = SRPReadTail(fd);
    if (tail && ftruncate(fd, 0) == 0) SRPWriteBytes(fd, tail.bytes, tail.length);
}

void SRPCapConnectionLog(NSURL *url) {
    int fd = SRPOpenLocked(url, O_RDWR | O_APPEND, LOCK_EX, NULL);
    if (fd < 0) return;
    SRPTrimLogIfNeeded(fd, 0);
    close(fd);
}

void SSLogMessage(NSString *format, ...) {
    @autoreleasepool {
        va_list args;
        va_start(args, format);
        NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
        va_end(args);
        pthread_mutex_lock(&writerLock);
        if (writerFD < 0) {
            pthread_mutex_unlock(&writerLock);
            NSLog(@"%@", message);
            return;
        }
        NSData *entry = [[NSString stringWithFormat:@"%@ %@\n", NSDate.date, message] dataUsingEncoding:NSUTF8StringEncoding];
        if (entry.length <= SRPLogTail && flock(writerFD, LOCK_EX) == 0) {
            SRPTrimLogIfNeeded(writerFD, entry.length);
            SRPWriteBytes(writerFD, entry.bytes, entry.length);
            flock(writerFD, LOCK_UN);
        }
        pthread_mutex_unlock(&writerLock);
    }
}
