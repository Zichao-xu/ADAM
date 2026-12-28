# 2026-12-27 进展更新：正式安装的开发签名 App 为什么 spawn 后立刻被杀（Sandbox `hook..execve` 门禁，而非 AMFI）

- **语言：** [English](EXECVE_HOOK_FINDINGS_2026-12-27.md) · 简体中文
- **上一篇报告：** [PROGRESS_A19_IOS27.zh-CN.md](PROGRESS_A19_IOS27.zh-CN.md)
- **设备：** iPhone Air（`iPhone18,4`，A19 Pro `T8150`，arm64e），iOS 27.0（`24A437`），Darwin 27.0.0（`xnu-13432.2.10~2/RELEASE_ARM64_T8150`）
- **状态：** 阶段性研究更新。**不是**完整越狱，**尚未**实现可用的 rootless bootstrap 与 Sileo。

---

## 1. 核心结论（TL;DR）

2026-12-27，我们定位了**通过 `installd` 正式安装（`devicectl install`）的 Apple Development 签名 App 主二进制**，在借权 root 守护进程上下文里启动失败的真实原因：

1. 从 `dtdeviceinfod`（`uid = 0`）用最纯净参数调用 `posix_spawn`（`attrp = NULL`、`file_actions = NULL`），**返回值本身是 `rc = 0`**。
2. **子进程带着 `uid = 0` 进入 `execve`，随后立刻被内核 Sandbox 用 `SIGKILL (9)` 杀死**，根本没跑到它自己的 `main()` 任务逻辑。`waitpid` 拿到的状态字是 `0x0009`（终止信号 9），**不是** spawn 阶段同步返回 `EPERM (1)` 或 `EACCES (13)`。
3. 内核日志一行给出了精确规则：
   ```
   kernel(Sandbox)[0] <Error>: Sandbox: hook..execve() killing <unsigned>[pid=644, uid=0]: only launchd is allowed to spawn untrusted binaries
   ```
4. **这一关不是 AMFI 拦截。** 同一时间窗的 AMFI 日志显示描述文件验证通过（`AMFI: profile validated the code signature`），没有任何针对 `DevProbe` 的 AMFI 拒绝日志。测试前用户已在“设置”里手动信任了开发者描述文件，通过 SpringBoard 正常点击图标启动该 App 没有问题。
5. 同一批次的对照组：完全相同的 `dtdeviceinfod` 上下文、同样 `attrp/file_actions = NULL` spawn `/sbin/mount`，返回 `rc = 0`，子进程 PID 643，正常退出状态 `0x0000`（`exit = 0`），并完整输出了挂载表。Sandbox 的 execve hook 只在**父进程不是 `launchd`** 时杀死**不受信（`<unsigned>`）二进制**。

**结论修正：** 之前报告里“自定义第三方二进制被 AMFI 以 `EPERM` 拦截”的说法过于简化。实际上存在**两道独立的门禁**：
- **AMFI 签名/描述文件验证**（签名无效时可在 `posix_spawn` 同步返回 `EPERM`）；
- **Sandbox `hook..execve()` 启动策略**：对于 `<unsigned>`（未持有静态/动态 trustcache 或平台信任）的二进制，如果发起 spawn 的父进程不是 `launchd`，内核会在 `posix_spawn` 已经返回 0 **之后**直接把子进程 **SIGKILL**。

这条内核日志的字面规则直接指向下一项实验：**从 `launchd`（PID 1）上下文执行 `posix_spawn`**。截至本文撰写时，该实验**尚未运行**。

---

## 2. 测试配置与可复现批次

目标 App：`DevProbe`，bundle id `com.example.devprobe`，Apple Development Team `XXXXXXXXXX`，`get-task-allow = true`，通过 `devicectl device install app` 正常安装，且开发者描述文件已在设备上手动信任。

- 本次使用的精确二进制路径：
  `/private/var/containers/Bundle/Application/00000000-0000-0000-0000-000000000001/DevProbe.app/DevProbe`
- `argv = [ "<DevProbe 完整路径>", "--job", "/private/var/mobile/Containers/Data/Application/00000000-0000-0000-0000-000000000002/tmp/devprobe_jobs.json", NULL ]`
- `envp = { "PATH=/usr/sbin:/usr/bin:/sbin:/bin", NULL }`
- 调用形式：`posix_spawn(&pid, path, NULL /*file_actions*/, NULL /*attrp*/, argv, envp)`

实测结果（证据文件：[`devprobe_spawn_excerpt.log`](evidence/2026-12-27/devprobe_spawn_excerpt.log)、[`amfi_and_sandbox_execve_excerpt.log`](evidence/2026-12-27/amfi_and_sandbox_execve_excerpt.log)）：

| 项目 | 对照组 `/sbin/mount` | `DevProbe --job ...` |
| --- | --- | --- |
| `posix_spawn` 返回 `rc` | `0` | `0` |
| 子进程 PID（`waitpid` 回收返回值） | `643` | `644`（`uid=0`） |
| `waitpid` 状态字 | `0x0000`（`exit=0`） | `0x0009`（**`term_signal = 9`，SIGKILL**） |
| 输出文件 | mount 正常输出挂载表 | `/tmp/devprobe_result.json` 未生成 |

批次结束时 RemoteCall 目标线程恢复情况：
- `RC DUO RESTORE verified=1 repeat_exception=0`
- `remote getpid passed=1 remotePID=399`（`dtdeviceinfod` PID 399）

注意：收尾仍会出现 `handler=retained`（`target_handler_retained`），因此连续做下一轮注入前应重启手机，或确保目标是全新拉起的进程。

---

## 3. 只读 Zone 子映射与 ANE 写原语本质（为什么改 label/cred 会 panic）

我们通过三次内核 panic 实锤证明：用当前 KRW 去改 MAC label、`ucred`、`proc_ro` 是一条死路：

- 本机内核 Zone Map 把 zone 虚拟地址空间切分为若干子映射，其中 `. RO` 只读子映射范围为 `0xfffffe17e2000000 – 0xfffffe1a7c000000`。
- MAC Labels、`ucred`、`proc_ro`（含 `p_ucred` 指针槽）和 Sandbox 结构体都落在 `. RO` 内。
- ANE 写原语**不是绕过 MMU 的纯 DMA 写**：panic 回溯显示写入由 `aned`（`AppleH16ANEInterface`）以 **CPU store 指令**执行。
- 因此任何对 label 或 `p_ucred` 槽的 KRW 写都会触发页写权限 fault：`esr = 0x9600004f`（写权限错误），例如 `far = 0xfffffe17e419b290` 位于 `Zone: MAC Labels`，立刻导致内核 panic 并自动重启。

**不要运行** `jb_probe.m` 中的 `--jb-self-root-exec`、`--rc-clear-sbx`、`--rc-swap-ucred` 实验参数；它们会写上述 RO 区域并触发 panic。源码中保留它们仅作反例记录。

---

## 4. RemoteCall 工程经验（早期失败的真实原因）

1. **iOS arm64 可变参数 ABI 中，`...` 参数走栈 `[sp]` 而不是 `x3..x7` 寄存器。** 用 `clang -arch arm64 -S` 交叉编译已证实这一点。通过 RemoteCall 参数寄存器调用变参 `snprintf`/`dprintf` 会让目标从栈上读到垃圾指针并跳到野地址（`0x80111100e6464230`）。**RemoteCall 只使用非变参 libc 函数。**
2. **跨进程用 `RCRead` 读目标用户态堆不可靠。** 读 `pid` 槽或 `dirent*` 字符串经 `RCDuoWorkerIORead` 会静默失败返回 0。可行替代方案：用基于 `setjmp` 的干净写入 `RCDuoWriteClean80`（利用 `x19..x28` 每次写 80 字节，固定字符串间隔 ≥ `0x200` 字节避免尾部浮点残留）写入字符串和数组；在目标内用非变参 `memcpy` 拼路径；用非变参 `write` 把结果写到 `/private/var/jb/*.txt` / `.bin` 供 App 读取；子进程 PID 直接从 `waitpid` 的返回值（`x0`）拿。
3. **非阻塞回收子进程。** 短暂 `usleep` 后轮询 `waitpid(-1, status, WNOHANG=1)`，避免子进程若卡住导致 RemoteCall 脚本无限阻塞，且返回值直接就是回收到的真实子进程 PID。
4. **目标线程索引和查找方式直接影响稳定性。**
   - `dtdeviceinfod` 的 `--rc-thread-index 1` 多次在 ARM `post_wake_command` 唤醒阶段触发**内核 tag check fault**（`esr = 0x96000011`），随后内核 panic 并自动重启。日志显示该线程栈上真实 `saved-tro` 与脚本准备的 `target_tro` 不一致（证据：[`panic_tag_check_excerpt.txt`](evidence/2026-12-27/panic_tag_check_excerpt.txt)）。
   - 改用 `--rc-thread-index 2` 并显式传 `--rc-target-pid <pid>`（避免 `allproc` 按名遍历时偶发 KRW 读抖动报 `absent from allproc`）后，测试干净跑通并验证了线程恢复。
   - `dtdeviceinfod` 是按需守护进程，空闲会退出；若进程列表里找不到，任意 DDI 查询（如 `devicectl device info processes`）都会重新拉起它。

---

## 5. 复现本测试的可用命令

在编译签名安装 Demo、安装 DevProbe 并信任描述文件后：

```
devicectl device process launch --device <CoreDevice-UUID> --terminate-existing --console \
  YYYYYYYYYY.app.coconut3627.rainbow5883 \
  --jb-probe --jb-remote-probe \
  --rc-target-name dtdeviceinfod --rc-target-pid <DTDEVICEINFOD_PID> \
  --rc-thread-index 2 --rc-root-ops --rc-dp2
```

- 在日志出现 `RC DUO INJECT ast=` 后，每秒执行一次 `devicectl device info processes --device <UUID>` 唤醒，直到出现 `remote getpid passed=`。
- 日志只跑轻量过滤脚本（`/tmp/amfi_watch.py`，底层 `idevicesyslog`，匹配 `DevProbe` 和 `amfi`）。**不要再往 `/tmp` 导几百 MB / GB 的全量 syslog。**
- 不要同时传 `--rc-mini-jb`（它会提前 `return NO`，跳过正常线程恢复）。

---

## 6. 进度评估与下一步

- 按“**能独立部署并运行非 trustcache 第三方原生代码**”口径校准，当前完成度约 **50%**。
  - 已打通：KRW、借用无沙盒 root 上下文、带线程恢复验证的 libc RemoteCall、以 `uid=0` spawn Apple 平台二进制、精确定位 Sandbox `hook..execve` 启动父进程门禁。
  - 尚未打通：让任意第三方签名二进制执行时不被 `SIGKILL`；以及随后的 `/private/var/jb` rootless bootstrap 部署、守护进程与 Sileo。
- **下一步建议实验（尚未测试）：** 通过 RemoteCall 在 **`launchd`（PID 1）** 上下文执行同一个纯净 `posix_spawn`（DevProbe）。这直接满足内核日志字面条件 `only launchd is allowed to spawn untrusted binaries`，既不碰 SPTM trustcache，也不写 RO 区 label。若 launchd 作为父进程仍失败，再抓下一行 AMFI / Sandbox / 启动约束（launch-constraint）日志定位剩余门禁。
