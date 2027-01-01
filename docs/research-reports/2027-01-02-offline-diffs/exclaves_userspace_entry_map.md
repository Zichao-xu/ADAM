# iOS 27 (24A437, iPhone Air / T8150) Exclaves / xnuproxy 入口离线逆向报告

- **分析对象**: `/Users/adams/Research/ADAM-SPTM-2026-12-27/binaries/kernelcache.iphone18,4-24A437.macho`（纯离线只读，未运行 devicectl/xcodebuild/ssh，未修改任何项目文件）。
- **地址约定**: 全部为 **unslid 完整 64 位虚拟地址 (VA)**。指针通过 `kc.dec_ptr`（解析 chained fixup 的 `lo32` 文件偏移并映射回 VA）解析；字符串 VA 由 `kc.off_to_va` 或 section `saddr` 计算。脚本中所有地址偏移均用完整 64 位 Python 整数运算，未手算十六进制加法。
- **辅助输入**: `/tmp/cpp24.json`、`ipsw kernel mig`（`/tmp/mig24.txt`）、`ipsw kernel mach`（`/tmp/mach24.txt`）、`ipsw kernel syscall`（`/tmp/sys24.txt`）、capstone 反汇编（脚本 `/tmp/kdis.py`）。
- **KERN / IOReturn 常量**（对照本地 MacOSX27.0.sdk `mach/kern_return.h` 及 IOKit 常量）: `KERN_SUCCESS=0`, `KERN_INVALID_ARGUMENT=4 (0x4)`, `KERN_FAILURE=5 (0x5)`, `KERN_NO_ACCESS=8 (0x8)`, `KERN_INVALID_CAPABILITY=20 (0x14)`, `KERN_NOT_SUPPORTED=46 (0x2e)`, `KERN_DENIED=53 (0x35)`；`kIOReturnError=0xe00002bc`, `kIOReturnNotPrivileged=0xe00002c1`, `kIOReturnBadArgument=0xe00002c2`, `kIOReturnUnsupported=0xe00002c7`。

## 1. IOKit 层入口：`AppleExclaveExampleKext` / `IOExclaveProxy` / `ExclaveKextClient`

### 1.1 类继承关系与 IORegistry 注册 / Personality

- 通过 `cpp24.json` 的 `SuperMeta` 链确认，以下类的父类都是 **`IOService`**（MetaClass 全局地址 `0xfffffe000b80ee18`），**都不是** `IOExclaveProxy` 的子类：
  - `IOExclaveProxy`（bundle `com.apple.kernel`，MetaClass `0xfffffe000b80cee8`，VtableAddr `0xfffffe0007ebb2a8`）
  - `AppleExclaveExampleKext`（bundle `com.apple.ExclaveKextClient`，MetaClass `0xfffffe000b9beec8`，VtableAddr `0xfffffe0008279470`，实例大小 168 字节）
  - `ExclaveSEPManagerProxy`（MetaClass `0xfffffe000b9beff8`）、`ANEExclaveProxy`（MetaClass `0xfffffe000b923948`）、`AppleExclaveCameraProxy`（MetaClass `0xfffffe000b9249c0`）。
- `AppleExclaveExampleKextUserClient`（MetaClass `0xfffffe000b9beef0`）继承 **`IOUserClient2022`**（MetaClass `0xfffffe000b80e988`），VtableAddr `0xfffffe0008279aa0`。
- **`AppleExclaveExampleKext` 的 IOKit Personality**（位于 prelink XML 信息中，文件偏移 `0x45f2eb6`，VA `0xfffffe000b5f6eb6` 附近）：

```xml
<key>IOKitPersonalities</key>
<dict>
  <key>DeviceTreeName</key>
  <dict>
    <key>CFBundleIdentifier</key><string>com.apple.ExclaveKextClient</string>
    <key>IOClass</key><string>AppleExclaveExampleKext</string>
    <key>IOExclaveProxy</key><true/>
    <key>IONameMatch</key><string>exclaves-test</string>
    <key>IOProbeScore</key><integer>10000</integer>
    <key>IOProviderClass</key><string>IOService</string>
    <key>IOUserClientClass</key><string>AppleExclaveExampleKextUserClient</string>
  </dict>
</dict>
```
- **是否注册进 IORegistry**: 该 personality 按 `IOProviderClass=IOService`、`IONameMatch=exclaves-test` 匹配名为 `exclaves-test` 的 DeviceTree 节点。kernelcache 中除该 personality 外没有其它 `exclaves-test` 字符串（另一处是 SEP 测试日志 `-run-sep-exclaves-test`，无关）。因此 `AppleExclaveExampleKext` 只有在设备树实际存在 `exclaves-test` 节点时才会 attach 并注册服务；本机 `binaries/` 目录只有 kernelcache 与 `sptm.t8150.24A437.bin`（无独立 DeviceTree 二进制），离线无法证实该节点在零售 T8150 设备树上存在。
- **`IOExclaveProxy` 的注册**: 内核内建 `KernelConfigTables` 字符串常量 VA `0xfffffe00070c8cad` 包含内建匹配表项，并由内核初始化代码 `0xfffffe000b3844ac`（函数 `0xfffffe000b384490`，引用 `IOCatalogue`）解析装载：

```text
(   {     'IOClass'         = IOPanicPlatform;     'IOProviderClass' = IOPlatformExpertDevice;     'IOProbeScore'    = 0:32;   },   {     'IOClass'         = IOExclaveProxy;     'IOProviderClass' = IOService;     'IOExclaveProxy'  = 1:32;   })
```
- 即 `IOExclaveProxy` 会通过 IOKit 匹配机制实例化在带有 `IOExclaveProxy = 1` 属性的 `IOService` 节点上（很多驱动 personality 里也自带 `<key>IOExclaveProxy</key><true/>`）。
- 同时 `__PRELINK_INFO` 中还存在多个带 `IOExclaveProxy=true` 的 kext personality（摘选）：

| kext / Bundle | IOClass | IONameMatch | IOUserClientClass |
|---|---|---|---|
| `com.apple.ExclaveKextClient` | `AppleExclaveExampleKext` | `exclaves-test` | `AppleExclaveExampleKextUserClient` |
| `com.apple.driver.ExclaveSEPManagerProxy` | `ExclaveSEPManagerProxy` | `iop,exclave-sep-manager` | 无 |
| `com.apple.driver.AppleH16ANEInterface`（相关项） | `ANEExclaveProxy` / `H11ANEIn` | `ane,t8132exclave` 等 | 无 |
| `com.apple.driver.AppleH16CameraInterface` | `AppleExclaveCameraProxy` | `isp,isp-exclave-proxy` | 无 |
| `com.apple.EXBrightKext` | `EXBrightKext`（`IOExclaveProxy=true`） | `exbright` | `EXBrightKextUserClient` |
| `com.apple.driver.IOPAudioIsolatedIOBufferDevice` | `IOPAudioIsolatedIOBufferDevice` | — | `IOPAudioIsolatedIOBufferDeviceUserClient` |
| `com.apple.driver.DMAChannelProxy` 等 | `DMAChannelProxy` / `SharedDARTMapperProxy` / `SecureRTBuddyProxy` | `iop,secure-rtbuddy-proxy` 等 | 无 |

### 1.2 `newUserClient` 槽位核对与通用打开流程

经 `io_service_open_extended`（VA `0xfffffe000b3df86c`，MIG 2862 `_Xio_service_open_extended` 调用的实现）与 ANEDriver 重写槽位交叉验证，确定 `IOService` 的 UserClient 创建槽位：

| 语义 | Vtable 偏移 (槽位号) | `IOService` 默认函数 VA | 说明 |
|---|---|---|---|
| `newUserClient` 5/6 参数主入口（`io_service_open_extended` 实际调用） | `+0x460` (140) | `0xfffffe000b345350` | 先做 MAC 检查、调用 `+0x468`，失败后回退查 `IOUserClientClass` 属性创建 UC |
| 子类重写的 `newUserClient(task, sec_id, type, handler)` | `+0x468` (141) | `0xfffffe000b345340` | 默认直接 `mov w0, #0x2c7; movk w0, #0xe000` -> `kIOReturnUnsupported` |
| `IOService::start(provider)` | `+0x2b0` (86) | `0xfffffe000b3508f8` | `io_service_open_extended`/`newUserClient` 内对新建 UC 调用 |

各类 provider 的这三个槽位实际值：

| 类 (VtableAddr) | `+0x2b0` (`start`) | `+0x460` | `+0x468` (`newUserClient` 重写点) | 是否重写 `newUserClient` |
|---|---|---|---|---|
| `AppleExclaveExampleKext` (`0xfffffe0008279470`) | `0xfffffe0009bc3c5c` | `0xfffffe000b345350` | `0xfffffe000b345340` | **否** |
| `IOExclaveProxy` (`0xfffffe0007ebb2a8`) | `0xfffffe000b41f6d8` | `0xfffffe000b345350` | `0xfffffe000b345340` | **否** |
| `ExclaveSEPManagerProxy` (`0xfffffe000827a3e8`) | `0xfffffe0009bc547c` | `0xfffffe000b345350` | `0xfffffe000b345340` | **否** |
| `ANEExclaveProxy` (`0xfffffe000805ccd0`) | `0xfffffe0008cd99f8` | `0xfffffe000b345350` | `0xfffffe000b345340` | **否** |
| `AppleExclaveCameraProxy` (`0xfffffe00080751c0`) | `0xfffffe0008d5d140` | `0xfffffe000b345350` | `0xfffffe000b345340` | **否** |

因此：`AppleExclaveExampleKext` 与 `IOExclaveProxy` **均未自己实现 `newUserClient`**，但 `AppleExclaveExampleKext` 的 personality 设置了 `IOUserClientClass`，会走 `IOService` 默认 `+0x460` 函数 `0xfffffe000b345350` 的属性回退分支创建 `AppleExclaveExampleKextUserClient`；而纯 `IOExclaveProxy`（及其 personality 无 `IOUserClientClass` 的子类如 `ExclaveSEPManagerProxy`）没有可实例化的 UC，`+0x468` 返回 `0xe00002c7`，打开失败。

**`io_service_open_extended` 的两道内核级门控**（即使 `IOServiceOpen` 能找到服务并走到 UC 创建）：
1. 在 `newUserClient` 前调用 MACF 检查（`0xfffffe000b3df958: bl 0xfffffe000b46e2b4`）；创建后另有 MACF/属性检查。此外 `com.apple.security.sandbox` 中存在 IOKit 沙盒规则原子 `iokit-open*`、`iokit-open-service`、`iokit-open-user-client`、`iokit-external-method` 及例外 entitlement `com.apple.security.exception.iokit-user-client-class`（普通第三方沙盒 app 的 IOKit 打开权限本身受限）。
2. 创建 UC 并执行完 UC 的 `start` 后，`io_service_open_extended` 检查 UC 的 **`IOUserClientEntitlements`** 属性（属性键全局变量 `[0xfffffe000b80e428]`，代码段 `0xfffffe000b3dff10..0xfffffe000b3e0138`）：若为字符串则调用 `0xfffffe000b411fd4(task, entitlement_name)`（`IOTaskHasEntitlement` 语义）检查调用进程 entitlement；若缺失则打印 `IOUC %s missing entitlement in process %s` 并返回 **`0xe00002c1` (`kIOReturnNotPrivileged`)**。

反汇编片段（`IOService` 默认 `newUserClient` 回退分支，`initWithTask` 槽 `+0x550`、`attach` 槽 `+0x360`、`start` 槽 `+0x2b0`）：
```asm
0xfffffe000b3453d8:  b00240f9  ldr      x16, [x21]
0xfffffe000b3453dc:  f10315aa  mov      x17, x21
0xfffffe000b3453e0:  31b4f9f2  movk     x17, #0xcda1, lsl #48
0xfffffe000b3453e4:  301ac1da  autda    x16, x17
0xfffffe000b3453e8:  118d80d2  mov      x17, #0x468
0xfffffe000b3453ec:  1002118b  add      x16, x16, x17
0xfffffe000b3453f0:  080240f9  ldr      x8, [x16]
0xfffffe000b3453f4:  e00315aa  mov      x0, x21
0xfffffe000b3453f8:  e10318aa  mov      x1, x24
0xfffffe000b3453fc:  e20319aa  mov      x2, x25
0xfffffe000b345400:  e30316aa  mov      x3, x22
0xfffffe000b345404:  e40314aa  mov      x4, x20
0xfffffe000b345408:  d011f0f2  movk     x16, #0x808e, lsl #48
0xfffffe000b34540c:  10093fd7  blraa    x8, x16
0xfffffe000b345410:  60060034  cbz      w0, #0xfffffe000b3454dc
0xfffffe000b345414:  fc0315aa  mov      x28, x21
0xfffffe000b345418:  3cb4f9f2  movk     x28, #0xcda1, lsl #48
0xfffffe000b34541c:  f3588052  mov      w19, #0x2c7
0xfffffe000b345420:  1300bc72  movk     w19, #0xe000, lsl #16
0xfffffe000b345424:  482600b0  adrp     x8, #0xfffffe000b80e000
0xfffffe000b345428:  013147f9  ldr      x1, [x8, #0xe60]
0xfffffe000b34542c:  b00240f9  ldr      x16, [x21]
0xfffffe000b345430:  901bc1da  autda    x16, x28
0xfffffe000b345434:  112780d2  mov      x17, #0x138
0xfffffe000b345438:  1002118b  add      x16, x16, x17
0xfffffe000b34543c:  080240f9  ldr      x8, [x16]
0xfffffe000b345440:  e00315aa  mov      x0, x21
0xfffffe000b345444:  d076f6f2  movk     x16, #0xb3b6, lsl #48
0xfffffe000b345448:  10093fd7  blraa    x8, x16
0xfffffe000b34544c:  a01100b4  cbz      x0, #0xfffffe000b345680
...
0xfffffe000b3455d4:  500340f9  ldr      x16, [x26]
0xfffffe000b3455d8:  701bc1da  autda    x16, x27
0xfffffe000b3455dc:  11aa80d2  mov      x17, #0x550
0xfffffe000b3455e0:  1002118b  add      x16, x16, x17
0xfffffe000b3455e4:  080240f9  ldr      x8, [x16]
0xfffffe000b3455e8:  e0031aaa  mov      x0, x26
0xfffffe000b3455ec:  e10318aa  mov      x1, x24
0xfffffe000b3455f0:  e20319aa  mov      x2, x25
0xfffffe000b3455f4:  e30316aa  mov      x3, x22
0xfffffe000b3455f8:  e40740f9  ldr      x4, [sp, #8]
0xfffffe000b3455fc:  b0bcf7f2  movk     x16, #0xbde5, lsl #48
0xfffffe000b345600:  10093fd7  blraa    x8, x16
0xfffffe000b345604:  500340f9  ldr      x16, [x26]
0xfffffe000b345608:  f1031baa  mov      x17, x27
0xfffffe000b34560c:  301ac1da  autda    x16, x17
0xfffffe000b345610:  e0020036  tbz      w0, #0, #0xfffffe000b34566c
0xfffffe000b345614:  08820d91  add      x8, x16, #0x360
0xfffffe000b345618:  09b241f9  ldr      x9, [x16, #0x360]
0xfffffe000b34561c:  e0031aaa  mov      x0, x26
0xfffffe000b345620:  e10315aa  mov      x1, x21
0xfffffe000b345624:  f10308aa  mov      x17, x8
0xfffffe000b345628:  317df3f2  movk     x17, #0x9be9, lsl #48
0xfffffe000b34562c:  31093fd7  blraa    x9, x17
0xfffffe000b345630:  500340f9  ldr      x16, [x26]
0xfffffe000b345634:  f1031baa  mov      x17, x27
0xfffffe000b345638:  301ac1da  autda    x16, x17
0xfffffe000b34563c:  40030036  tbz      w0, #0, #0xfffffe000b3456a4
0xfffffe000b345640:  08c20a91  add      x8, x16, #0x2b0
0xfffffe000b345644:  095a41f9  ldr      x9, [x16, #0x2b0]
0xfffffe000b345648:  e0031aaa  mov      x0, x26
0xfffffe000b34564c:  e10315aa  mov      x1, x21
0xfffffe000b345650:  f10308aa  mov      x17, x8
0xfffffe000b345654:  118de7f2  movk     x17, #0x3c68, lsl #48
0xfffffe000b345658:  31093fd7  blraa    x9, x17
0xfffffe000b34565c:  80020036  tbz      w0, #0, #0xfffffe000b3456ac
0xfffffe000b345660:  13008052  mov      w19, #0
0xfffffe000b345664:  9a0200f9  str      x26, [x20]
0xfffffe000b345668:  06000014  b        #0xfffffe000b345680
0xfffffe000b34566c:  088e42f8  ldr      x8, [x16, #0x28]!
```

反汇编片段（`io_service_open_extended` 检查 `IOUserClientEntitlements` 字符串并返回 `0xe00002c1`）：
```asm
0xfffffe000b3dffe0:  e10300aa  mov      x1, x0
0xfffffe000b3dffe4:  e00314aa  mov      x0, x20
0xfffffe000b3dffe8:  fbc70094  bl       #0xfffffe000b411fd4
0xfffffe000b3dffec:  40030034  cbz      w0, #0xfffffe000b3e0054
0xfffffe000b3dfff0:  15008052  mov      w21, #0
0xfffffe000b3dfff4:  46000014  b        #0xfffffe000b3e010c
0xfffffe000b3dfff8:  300040f9  ldr      x16, [x1]
0xfffffe000b3dfffc:  f10301aa  mov      x17, x1
0xfffffe000b3e0000:  31b4f9f2  movk     x17, #0xcda1, lsl #48
0xfffffe000b3e0004:  301ac1da  autda    x16, x17
0xfffffe000b3e0008:  088e43f8  ldr      x8, [x16, #0x38]!
0xfffffe000b3e000c:  e00301aa  mov      x0, x1
0xfffffe000b3e0010:  90fffff2  movk     x16, #0xfffc, lsl #48
0xfffffe000b3e0014:  10093fd7  blraa    x8, x16
0xfffffe000b3e0018:  000c40f9  ldr      x0, [x0, #0x18]
0xfffffe000b3e001c:  000100b4  cbz      x0, #0xfffffe000b3e003c
0xfffffe000b3e0020:  100040f9  ldr      x16, [x0]
0xfffffe000b3e0024:  f10300aa  mov      x17, x0
0xfffffe000b3e0028:  31b4f9f2  movk     x17, #0xcda1, lsl #48
0xfffffe000b3e002c:  301ac1da  autda    x16, x17
0xfffffe000b3e0030:  088e4af8  ldr      x8, [x16, #0xa8]!
0xfffffe000b3e0034:  f030e5f2  movk     x16, #0x2987, lsl #48
0xfffffe000b3e0038:  10093fd7  blraa    x8, x16
0xfffffe000b3e003c:  e00300f9  str      x0, [sp]
0xfffffe000b3e0040:  20e7fdb0  adrp     x0, #0xfffffe00070c5000
0xfffffe000b3e0044:  00d03e91  add      x0, x0, #0xfb4 ; "IOUC %s missing IOUserClientEntitlements property
" (0xfffffe00070c5fb4)
0xfffffe000b3e0048:  9851fd97  bl       #0xfffffe000b3346a8
0xfffffe000b3e004c:  39170011  add      w25, w25, #5
0xfffffe000b3e0050:  6c000014  b        #0xfffffe000b3e0200
0xfffffe000b3e0054:  e01f40f9  ldr      x0, [sp, #0x38]
0xfffffe000b3e012c:  75000036  tbz      w21, #0, #0xfffffe000b3e0138
0xfffffe000b3e0130:  39170011  add      w25, w25, #5
0xfffffe000b3e0134:  33000014  b        #0xfffffe000b3e0200
0xfffffe000b3e0138:  e11f40f9  ldr      x1, [sp, #0x38]
0xfffffe000b3e013c:  e00317aa  mov      x0, x23
```

### 1.3 `AppleExclaveExampleKextUserClient` 方法详查

实际重写的 vtable 槽位（相对父类 `IOUserClient2022` 比对结果，纠正初步猜测：`+0x548` 未被重写，`+0x560` 才是重写项）：

| 偏移 (槽位号) | ExUC vtable 槽地址 | ExUC 函数 VA | `IOUserClient2022` 原函数 VA | 含义 |
|---|---|---|---|---|
| `+38` (7) | `0xfffffe0008279ad8` | `0xfffffe0009bc3f88` | `0xfffffe000b3d7608` | 析构/free |
| `+2b0` (86) | `0xfffffe0008279d50` | `0xfffffe0009bc4118` | `0xfffffe000b3508f8` | `IOService::start` 重写（`start(provider)`） |
| `+548` (169) | `0xfffffe0008279fe8` | `0xfffffe000b3d4728` | `0xfffffe000b3d4728` | 未重写（继承 `0xfffffe000b3d4728`） |
| `+560` (172) | `0xfffffe000827a000` | `0xfffffe0009bc4214` | `0xfffffe000b3d457c` | `clientClose` 重写（由 `io_service_close` 实现 `0xfffffe000b3e0368` 在 `0xfffffe000b3e0434` 调用 `+0x560` 证实） |
| `+590` (178) | `0xfffffe000827a030` | `0xfffffe000b3d44d8` | `0xfffffe000b3d44d8` | `clientMemoryForType`（未重写；由 `io_connect_map_memory` 实现 `0xfffffe000b3e0b9c` 在 `0xfffffe000b3e0c58` 调用 `+0x590` 证实） |
| `+5b8` (183) | `0xfffffe000827a058` | `0xfffffe000b3d43b4` | `0xfffffe000b3d43b4` | `getTargetAndMethodForIndex` 相关包装槽（未重写；由 legacy `externalMethod` `0xfffffe000b3d475c` 在 `0xfffffe000b3d48ec` 调用证实） |
| `+540` (168) | `0xfffffe0008279fe0` | `0xfffffe000b49b56c` | `0xfffffe000b49b56c` | legacy `externalMethod`（未重写；继承 IOUC2022 的 panic stub "wrong externalMethod for IOUserClient2022"） |
| `+5d0` (186) | `0xfffffe000827a070` | `0xfffffe0009bc4258` | `0xfffffe000b49aad8` | `IOUserClient2022::externalMethod` 新版分发槽（**已重写**；基类原函数为 `__cxa_pure_virtual`） |

#### (A) `start(provider)` — `0xfffffe0009bc4118`
- 先调用父类 `IOUserClient2022` 的 `+0x2b0`（`[0xfffffe0007ef6f28 + 0x2c0]` = `0xfffffe000b3508f8`，`IOService::start`），成功后用 `setProperty`（vtable `+0xd0`）设置 `IOUserClientDefaultLocking`、`IOUserClientDefaultLockingSetProperties`、`IOUserClientDefaultLockingSingleThreadExternalMethod`，并设置：
  - 键：`IOUserClientEntitlements`（VA `0xfffffe00078df4d9`）
  - 值：`"com.apple.private.apple-exclave-example-kext-user-client"`（VA `0xfffffe00078df4f2`）
- 由于该属性在 UC `start` 中被写入，随后的 `io_service_open_extended` 会强制检查调用进程是否拥有 **`com.apple.private.apple-exclave-example-kext-user-client`**。普通沙盒 app（uid=501，标准 dev 证书）没有此 Apple private entitlement，即使服务和 `exclaves-test` 节点存在，也会返回 `kIOReturnNotPrivileged`。
```asm
0xfffffe0009bc41e0:  080e4df8  ldr      x8, [x16, #0xd0]!
0xfffffe0009bc41e4:  c1e8fef0  adrp     x1, #0xfffffe00078df000
0xfffffe0009bc41e8:  21641391  add      x1, x1, #0x4d9 ; "IOUserClientEntitlements" (0xfffffe00078df4d9)
0xfffffe0009bc41ec:  c2e8fef0  adrp     x2, #0xfffffe00078df000
0xfffffe0009bc41f0:  42c81391  add      x2, x2, #0x4f2 ; "com.apple.private.apple-exclave-example-kext-user-client" (0xfffffe00078df4f2)
0xfffffe0009bc41f4:  e00313aa  mov      x0, x19
0xfffffe0009bc41f8:  9002e3f2  movk     x16, #0x1814, lsl #48
0xfffffe0009bc41fc:  10093fd7  blraa    x8, x16
```

#### (B) `clientClose` (`+0x560`) — `0xfffffe0009bc4214`
- 调用 `this->terminate(0)`（vtable `+0x2f0`，`IOService::terminate` 目标 `0xfffffe000b34f33c`，函数体内打印 `terminatePhase1`），随后忽略其返回值并固定返回 `kIOReturnSuccess`（`w0 = 0`）。
```asm
0xfffffe0009bc4214:  5f2403d5  bti      c
0xfffffe0009bc4218:  7f2303d5  pacibsp  
0xfffffe0009bc421c:  fd7bbfa9  stp      x29, x30, [sp, #-0x10]!
0xfffffe0009bc4220:  fd030091  mov      x29, sp
0xfffffe0009bc4224:  100040f9  ldr      x16, [x0]
0xfffffe0009bc4228:  f10300aa  mov      x17, x0
0xfffffe0009bc422c:  31b4f9f2  movk     x17, #0xcda1, lsl #48
0xfffffe0009bc4230:  301ac1da  autda    x16, x17
0xfffffe0009bc4234:  115e80d2  mov      x17, #0x2f0
0xfffffe0009bc4238:  1002118b  add      x16, x16, x17
0xfffffe0009bc423c:  080240f9  ldr      x8, [x16]
0xfffffe0009bc4240:  01008052  mov      w1, #0
0xfffffe0009bc4244:  b0d8ebf2  movk     x16, #0x5ec5, lsl #48
0xfffffe0009bc4248:  10093fd7  blraa    x8, x16
0xfffffe0009bc424c:  00008052  mov      w0, #0
0xfffffe0009bc4250:  fd7bc1a8  ldp      x29, x30, [sp], #0x10
0xfffffe0009bc4254:  ff0f5fd6  retab    
```

#### (C) `clientMemoryForType` (`+0x590`) 与 `getTargetAndMethodForIndex` (`+0x5b8`)
- `clientMemoryForType`：未重写，指向继承自 `IOUserClient` 的 `0xfffffe000b3d44d8`，直接返回 `0xe00002c7` (`kIOReturnUnsupported`)，因此 `IOConnectMapMemory` 对该 UC 不支持（且 UC 本身也无法被普通 app 打开）。
- `getTargetAndMethodForIndex`（`+0x5b8`）：未重写，继承 `0xfffffe000b3d43b4`，其内部调用 `+0x5a8`（默认返回 NULL/0）。该 legacy 路径在 `IOUserClient2022` 下不会被走到（legacy `externalMethod` `+0x540` 是 panic stub）。

#### (D) `externalMethod` (`+0x5d0`) — `0xfffffe0009bc4258` 与支持的选择子
- 函数体只是填充默认 `IOExternalMethodDispatch2022` 表参数后尾调用辅助函数 `0xfffffe000b3e3ae8`（经 auth stub `0xfffffe0009bc4c58` -> `__auth_got[7]` `0xfffffe000827a258`）：
```asm
0xfffffe0009bc4258:  5f2403d5  bti      c
0xfffffe0009bc425c:  a335ffd0  adrp     x3, #0xfffffe000827a000
0xfffffe0009bc4260:  63200491  add      x3, x3, #0x108 ; "t" (0xfffffe000827a108)
0xfffffe0009bc4264:  24008052  mov      w4, #1
0xfffffe0009bc4268:  e50300aa  mov      x5, x0
0xfffffe0009bc426c:  060080d2  mov      x6, #0
0xfffffe0009bc4270:  7a020014  b        #0xfffffe0009bc4c58
```
- 参数：`x3 = 0xfffffe000827a108`（静态表），`w4 = 1`（表项数 count=1），`x5 = x0`（target = UC 自身），`x6 = 0`（reference）。辅助函数 `0xfffffe000b3e3ae8` 的第一项核心判断就是 `cmp x4, x8`（`count` 与 `selector` 比较，`b.ls` 失败）=> **只允许 selector = 0**，其它 selector 一律返回 `0xe00002c2` (`kIOReturnBadArgument`)；`dispatch==NULL` 返回 `0xe00002bc`（`sub w0, w0, #6`）。
- 表项 `0xfffffe000827a108`（结构步长 `0x28`=40 字节，由辅助函数中 `add x8, x8, x8, lsl #2; lsl x8, x8, #3` 证实）逐字段解析：
  - `+0x00` 函数指针: `0xfffffe0009bc4074`
  - `+0x08` scalarInputCount (u32): `0`
  - `+0x0c` structureInputSize (u32): `0`
  - `+0x10` scalarOutputCount (u32): `0`
  - `+0x14` structureOutputSize (u32): `0`
  - `+0x18` allowAsync / 标志字节 (u8): `0`
  - `+0x20` 方法级 entitlement 字符串指针: `NULL (0x0)`（本方法不单独检查 entitlement，统一依赖打开 UC 时的 `IOUserClientEntitlements`）
- 辅助函数 `0xfffffe000b3e3ae8` 还检查：`arguments`（x2）的 `scalarInputCount`（`[x2,#0x28]`）、结构输入长度（`[x2,#0x38]` 或结构对象长度）、`scalarOutputCount`（`[x2,#0x50]`）、结构输出长度（`[x2,#0x60]`/`[x2,#0x68]`）必须与上表完全一致；若表项 `+0x20` entitlement 非空则额外校验 entitlement。全部通过后通过 `braa`（PAC key/discriminator `0xbcad`）间接调用 `fn(target=x5, reference=x6, args)`。
```asm
0xfffffe000b3e3b0c:  e803012a  mov      w8, w1
0xfffffe000b3e3b10:  9f0008eb  cmp      x4, x8
0xfffffe000b3e3b14:  09050054  b.ls     #0xfffffe000b3e3bb4
0xfffffe000b3e3b18:  0809088b  add      x8, x8, x8, lsl #2
0xfffffe000b3e3b1c:  08f17dd3  lsl      x8, x8, #3
0xfffffe000b3e3b20:  1fc128eb  cmp      x8, w8, sxtw
0xfffffe000b3e3b24:  74c0288b  add      x20, x3, w8, sxtw
0xfffffe000b3e3b28:  7000088b  add      x16, x3, x8
0xfffffe000b3e3b2c:  b075e5f2  movk     x16, #0x2bad, lsl #48
0xfffffe000b3e3b30:  9402909a  csel     x20, x20, x16, eq
0xfffffe000b3e3b34:  880a40b9  ldr      w8, [x20, #8]
0xfffffe000b3e3b38:  1f050031  cmn      w8, #1
0xfffffe000b3e3b3c:  80000054  b.eq     #0xfffffe000b3e3b4c
0xfffffe000b3e3b40:  492840b9  ldr      w9, [x2, #0x28]
0xfffffe000b3e3b44:  1f01096b  cmp      w8, w9
0xfffffe000b3e3b48:  61030054  b.ne     #0xfffffe000b3e3bb4
...
0xfffffe000b3e3cdc:  900240f9  ldr      x16, [x20]
0xfffffe000b3e3ce0:  500100b4  cbz      x16, #0xfffffe000b3e3d08
0xfffffe000b3e3ce4:  e00305aa  mov      x0, x5
0xfffffe000b3e3ce8:  e10306aa  mov      x1, x6
0xfffffe000b3e3cec:  fd7b43a9  ldp      x29, x30, [sp, #0x30]
0xfffffe000b3e3cf0:  f44f42a9  ldp      x20, x19, [sp, #0x20]
0xfffffe000b3e3cf4:  f65741a9  ldp      x22, x21, [sp, #0x10]
0xfffffe000b3e3cf8:  f85fc4a8  ldp      x24, x23, [sp], #0x40
0xfffffe000b3e3cfc:  ff2303d5  autibsp  
0xfffffe000b3e3d00:  b19597d2  mov      x17, #0xbcad
0xfffffe000b3e3d04:  110a1fd7  braa     x16, x17
0xfffffe000b3e3d08:  40588052  mov      w0, #0x2c2
0xfffffe000b3e3d0c:  0000bc72  movk     w0, #0xe000, lsl #16
0xfffffe000b3e3d10:  00a00011  add      w0, w0, #0x28
0xfffffe000b3e3d14:  a8ffff17  b        #0xfffffe000b3e3bb4
```
- **Selector 0 的处理函数 `0xfffffe0009bc4074`**: 输入要求为 0 个 scalar、0 字节 struct（无任何用户 buffer/length/phys 参数透传）。
  1. 将 target 用 `OSDynamicCast` 转为 `AppleExclaveExampleKextUserClient`（MetaClass `0xfffffe000b9beef0`，stub `0xfffffe0009bc4c48`）；
  2. 调用其 vtable `+0x370`（`getProvider`）取 provider，再 `OSDynamicCast` 为 `AppleExclaveExampleKext`（MetaClass `0xfffffe000b9beec8`）；
  3. 调用 `0xfffffe0009bc4484(x0 = provider + 0x98, w1 = 0x10000, w2 = 0xf800)`——结合相邻日志字符串 `"appleexclaveexamplekext_appleexclaveexamplekext_doasyncsignalwithkevent -> %x\n"`（VA `0xfffffe00078df52b`）以及 kext 内 Tightbeam 接口定义（`add`, `doAsyncSignal`, `doAsyncSignalWithKevent`, `start`），该 handler 向已连接的 exclave Tightbeam 端点发起 `doAsyncSignalWithKevent` 异步信号调用；
  4. 若两次 cast 任一失败返回 `0xe00002bc` (`kIOReturnError`)，否则返回 `0`（`kIOReturnSuccess`）。
```asm
0xfffffe0009bc4074:  5f2403d5  bti      c
0xfffffe0009bc4078:  7f2303d5  pacibsp  
0xfffffe0009bc407c:  ffc300d1  sub      sp, sp, #0x30
0xfffffe0009bc4080:  f44f01a9  stp      x20, x19, [sp, #0x10]
0xfffffe0009bc4084:  fd7b02a9  stp      x29, x30, [sp, #0x20]
0xfffffe0009bc4088:  fd830091  add      x29, sp, #0x20
0xfffffe0009bc408c:  93578052  mov      w19, #0x2bc
0xfffffe0009bc4090:  1300bc72  movk     w19, #0xe000, lsl #16
0xfffffe0009bc4094:  c1ef00d0  adrp     x1, #0xfffffe000b9be000
0xfffffe0009bc4098:  21c03b91  add      x1, x1, #0xef0 ; &__DATA(0xfffffe000b9beef0)
0xfffffe0009bc409c:  eb020094  bl       #0xfffffe0009bc4c48
0xfffffe0009bc40a0:  200300b4  cbz      x0, #0xfffffe0009bc4104
0xfffffe0009bc40a4:  100040f9  ldr      x16, [x0]
0xfffffe0009bc40a8:  f10300aa  mov      x17, x0
0xfffffe0009bc40ac:  31b4f9f2  movk     x17, #0xcda1, lsl #48
0xfffffe0009bc40b0:  301ac1da  autda    x16, x17
0xfffffe0009bc40b4:  116e80d2  mov      x17, #0x370
0xfffffe0009bc40b8:  1002118b  add      x16, x16, x17
0xfffffe0009bc40bc:  080240f9  ldr      x8, [x16]
0xfffffe0009bc40c0:  f076f2f2  movk     x16, #0x93b7, lsl #48
0xfffffe0009bc40c4:  10093fd7  blraa    x8, x16
0xfffffe0009bc40c8:  a835ffb0  adrp     x8, #0xfffffe0008279000
0xfffffe0009bc40cc:  08411191  add      x8, x8, #0x450 ; &__DATA_CONST(0xfffffe0008279450)
0xfffffe0009bc40d0:  010140f9  ldr      x1, [x8] ; [0xfffffe0008279450] raw=0x100000049baec8 dec=0xfffffe000b9beec8 __DATA
0xfffffe0009bc40d4:  dd020094  bl       #0xfffffe0009bc4c48
0xfffffe0009bc40d8:  600100b4  cbz      x0, #0xfffffe0009bc4104
0xfffffe0009bc40dc:  00600291  add      x0, x0, #0x98
0xfffffe0009bc40e0:  2100a052  mov      w1, #0x10000
0xfffffe0009bc40e4:  02009f52  mov      w2, #0xf800
0xfffffe0009bc40e8:  e7000094  bl       #0xfffffe0009bc4484
0xfffffe0009bc40ec:  a0000034  cbz      w0, #0xfffffe0009bc4100
0xfffffe0009bc40f0:  e00300f9  str      x0, [sp]
0xfffffe0009bc40f4:  c0e8fef0  adrp     x0, #0xfffffe00078df000
0xfffffe0009bc40f8:  00ac1491  add      x0, x0, #0x52b ; "appleexclaveexamplekext_appleexclaveexamplekext_doasyncsignalwithkevent -> %x
" (0xfffffe00078df52b)
0xfffffe0009bc40fc:  07030094  bl       #0xfffffe0009bc4d18
0xfffffe0009bc4100:  13008052  mov      w19, #0
0xfffffe0009bc4104:  e00313aa  mov      x0, x19
0xfffffe0009bc4108:  fd7b42a9  ldp      x29, x30, [sp, #0x20]
```

## 2. MIG 子系统、Mach Service、xnuproxy 与 `bootstrap_look_up` 可达性

### 2.1 MIG 子系统
- `ipsw kernel mig` 导出的内核 MIG 子系统共 18 个，编号区间如下：`mach_vm_subsystem(4800..4830)`、`mach_port_subsystem(3200..3243)`、`mach_host_subsystem(200..236)`、`host_priv_subsystem(400..426)`、`clock_subsystem(1000..1003)`、`processor_subsystem(3000..3006)`、`processor_set_subsystem(4000..4011)`、`is_iokit_subsystem(2800..2892)`、`task_subsystem(3400..3466)`、`thread_act_subsystem(3600..3634)`、`vm32_map_subsystem(3800..3834)`、`mach_voucher_subsystem(5400..5405)`、`memory_entry_subsystem(4900..4905)`、`task_restartable_subsystem(8000..8002)`、`catch_exc_subsystem(2401..2404)`、`catch_mach_exc_subsystem(2405..2411)`、`mach_eventlink_subsystem(716200..716204)`、`SubsystemStart(866900)(866900..866903)`。
- **没有任何 Exclaves / xnuproxy 专用 MIG 子系统**。
- 对表中 14 个 `<unknown>` MIG 例程进一步反汇编其 wrapper 定位实现函数，确认均非 Exclaves：
  - `4826..4829`、`3833`：线程/VM task map 相关（内部含 `ipc_tt.c` 断言字符串）；
  - `235`（`0xfffffe000acb31a4`）：host 相关；`2891`（`0xfffffe000ad6b0e0`）：IOKit；`3632..3633`（`0xfffffe000acc4bc4`/`0xfffffe000acc4b58`）：thread act；`4903..4904`：memory entry；
  - `866900..866902`（实现如 `0xfffffe000ac989d8`、`0xfffffe000ac98498`）：引用字符串 `virtual_env: exceeds object limit %lld` 与 entitlement `com.apple.private.virtualenv.manager`，属于 Virtualization Environment（虚拟环境）子系统，与 Exclaves 无关。

### 2.2 `com.apple.service.*` 名称的真实性质：内核 Tightbeam 服务注册表，而非 Mach bootstrap 全局服务
内核 Exclaves 代码中出现的 `com.apple.service.*` 字符串（均位于 `com.apple.kernel`）：

| 字符串 VA | 名称 | 引用位置（代码 VA） | 方向 |
|---|---|---|---|
| `0xfffffe0007049258` | `com.apple.service.LogServer_xnuproxy` | `0xfffffe000abf81e4 (另 0xfffffe000abf8224, 0xfffffe000abf8474)` | 内核作为客户端查找日志服务（`exclaves_log.c`，未找到时报 `exclaves: requirement failed: log server not found`） |
| `0xfffffe0007047665` | `com.apple.service.AlwaysOnExclavesProxy` | `0xfffffe000abf25b0` | 内核查找 AOE 代理服务 |
| `0xfffffe0007049d77` | `com.apple.service.ExclaveIndicatorController` | `0xfffffe000abfe8f4` | 内核查找传感器指示控制器服务 |
| `0xfffffe0007049e03` | `com.apple.service.ExclaveIndicatorController.SensorCopyRequest` | `在 0xfffffe000abfe6c4 / 0xfffffe000abfe764 等函数内引用` | 内核/代理发起 SensorCopyRequest |
| `0xfffffe0007048e3e` | `com.apple.service.FrameBankXnuContent` | `0xfffffe000abf6698（函数 0xfffffe000abf6680，由 exclaves boot 流程 0xfffffe000abf3f5c 调用）` | 内核查找 FrameBank 内容服务 |

关键证据：这些字符串的引用处都调用同一个内核辅助函数 **`0xfffffe000abfaf3c`**，例如：
```asm
0xfffffe000abf81dc:  2026feb0  adrp     x0, #0xfffffe00070bd000
0xfffffe000abf81e0:  00dc0691  add      x0, x0, #0x1b7 ; "com.apple.kernel" (0xfffffe00070bd1b7)
0xfffffe000abf81e4:  8122feb0  adrp     x1, #0xfffffe0007049000
0xfffffe000abf81e8:  21600991  add      x1, x1, #0x258 ; "com.apple.service.LogServer_xnuproxy" (0xfffffe0007049258)
0xfffffe000abf81ec:  62008052  mov      w2, #3
0xfffffe000abf81f0:  530b0094  bl       #0xfffffe000abfaf3c
0xfffffe000abf81f4:  801100b4  cbz      x0, #0xfffffe000abf8424
0xfffffe000abf668c:  fd430091  add      x29, sp, #0x10
0xfffffe000abf6690:  2026fef0  adrp     x0, #0xfffffe00070bd000
0xfffffe000abf6694:  00dc0691  add      x0, x0, #0x1b7 ; "com.apple.kernel" (0xfffffe00070bd1b7)
0xfffffe000abf6698:  8122fed0  adrp     x1, #0xfffffe0007048000
0xfffffe000abf669c:  21f83891  add      x1, x1, #0xe3e ; "com.apple.service.FrameBankXnuContent" (0xfffffe0007048e3e)
0xfffffe000abf66a0:  62008052  mov      w2, #3
0xfffffe000abf66a4:  26120094  bl       #0xfffffe000abfaf3c
```
- 反汇编 `0xfffffe000abfaf3c` 可见它**不走 `bootstrap_look_up` / Mach IPC 消息查询**：参数为 `(x0=bundle名如"com.apple.kernel", x1=service名字符串, w2=flags)`，先对 bundle 名做字符串哈希（`add w9, w9, w9, lsl #10; eor w9, w9, w9, lsr #6`）并在内核全局哈希表 **`0xfffffe000b7700c0`** 中遍历比对字符串（`bl 0xfffffe000ad72b10` 字符串比较），找到 bundle 条目后再在 `[bundle+0x80]` 指向的子哈希表中按 service 名哈希查找服务对象（返回 `x19` 指向的内核服务对象结构，检查 `+0x80` 状态、`+0xb1` 标志、`+0x88` 计数等字段）。
- 也就是说，`com.apple.service.LogServer_xnuproxy` 等是 **Exclaves / Tightbeam 服务命名空间里的服务名**（由受信任的 Exclaves 系统守护进程通过 Tightbeam 注册机制挂入内核这张表），**不是可通过 `bootstrap_look_up` 按名字直接向 `launchd` 查询到的普通全局 Mach 服务名**。它们由内核通过 `exclaves_ctl` 的 op 21/22（`0x15`/`0x16`）等接口注册维护（op 21/22 的 case 中也调用了 `0xfffffe000abfaf3c` 并带有 `mov w2, #0xc` 参数，且入口被限制为特定守护进程）。
- xnuproxy 本身的内核侧通信（`exclaves_xnuproxy.c`）也不走 MIG/bootstrap：字符串中有 `xnuproxy_bootinfo_s`、`xnuproxy_ipccontext__opt_s` / `xnuproxy_ipccontext_s=QQ`、`Exclaves_L4_IpcBuffer_t` 页对齐断言 `trunc_page_64(ipcb_paddr) == trunc_page_64(ipcb_paddr + sizeof(Exclaves_L4_IpcBuffer_t) - 1)` 及 `exclaves_memory_pa_page_is_sk_shared_rw(...)`。XNU 与 ExclaveKit 之间通过 ringgate（`sk_enter`）+ 共享 L4 IPC 页 + Tightbeam 消息传递；`com.apple.service.LogServer_xnuproxy` 只是 Exclaves 日志经 xnuproxy 通道转发到的目标 Tightbeam 服务名。
- Mach port 类型相关字符串：`IKOT_EXCLAVES_RESOURCE`（VA `0xfffffe0007049784`）出现在内核字符串中，用于 Exclaves resource 相关的 port/ipc 对象类型标识；这类端口引用只能通过 `exclaves_ctl`（返回 4 字节端口名到 `buffer` 的操作）或特权接口传递给已有上下文的 task，而非全局名字注册。

### 2.3 沙盒 `mach-lookup` 规则（离线可见部分）与普通 app 结论
- `com.apple.security.sandbox` 中包含 `mach-lookup`（VA `0xfffffe0007d55be4`）规则原子以及例外 entitlement `com.apple.security.exception.mach-lookup.global-name`（VA `0xfffffe0007d5ae9d`）/ `.local-name`。内核 sandbox kext 内嵌的是部分系统守护进程的**二进制编译后 SBPL profile**（例如 atom 字符串 `com.apple.alwaysonexclaves` 位于 VA `0xfffffe0007d0c133`，紧邻 `alwaysonexclavesd` 相关数据），那是给 `alwaysonexclavesd` 这个特定系统守护进程用的沙盒配置，不是普通 uid=501 mobile app 的 profile。
- 第三方 app 的 container profile 不在 kernelcache 中（由用户态沙盒初始化生成），离线 kernelcache 无法逐条列出它的 `mach-lookup` allowlist；但普通 iOS 应用沙盒默认拒绝 lookup 未放行的全局服务名。即便假设某 Mach 全局端口可以 lookup，Exclaves/xnuproxy 的核心通道也依赖 `task->exclaves_ctx`（`task+0x688`）、Tightbeam 内部服务对象表与私有 entitlement，单纯 `bootstrap_look_up` 无法获得 xnuproxy 的上下文。

## 3. Syscall / Mach Trap 中的 Exclaves 入口与参数检查

### 3.1 BSD syscall 表 (`sys24.txt`, `sysent` VA `0xfffffe0007eb2e90`)
- 没有独立的 BSD Exclaves syscall（表中无 `exclaves_*` 命名项）。
- 但 **进程创建/执行 syscall** 内嵌了 conclave / `exclaves_ctx` 创建钩子：
  - **`posix_spawn`：syscall #244，入口 VA `0xfffffe000b13c18c`**。在处理 spawn 属性时（`0xfffffe000b13e210` 判断存在 conclave 属性 `x22` 且 `w25==0`）于 **`0xfffffe000b13e228`** 调用 **`0xfffffe000ac7a2ac`**。
  - **`execve`：syscall #59，入口 VA `0xfffffe000b140ecc`**（`__mac_execve` #380 在 `0xfffffe000b140f00`）。执行路径 `0xfffffe000b13f834`（被 `0xfffffe000b13e1f8` 与 `0xfffffe000b14116c` 调用）在 **`0xfffffe000b13fb8c`** 调用 **`0xfffffe000ac7a438`**。
  - `0xfffffe000ac7a2ac`（conclave spawn 检查）逻辑：取当前 task，若 `[task+0x318]`（PAC 指针，discriminator `0xb91f`）非空且 `[x16+0x18] == 1` 可豁免；否则当 entitlement 标志字节 bit1 开启时要求调用者具有 **`com.apple.private.exclaves.conclave-spawn`**。随后对目标调用 **`0xfffffe000abf2314`**（校验 `conclave-host`、`conclave-spawn`、`kernel-domain` 属性值）及目标 entitlement 对象检查；任一失败返回 **`0x35` (`KERN_DENIED`)**。通过后才尾调用 **`0xfffffe000abfc324`** 创建上下文，在 **`0xfffffe000abfc3d0`** 将 PAC 签名后的 `exclaves_ctx` 指针写入 **`[task + 0x688]`**（`str x17, [x21, #0x688]`，PAC discriminator `0x762d`）。
  - 普通沙盒 app 正常 `posix_spawn` 不带 conclave 属性不会进入 `0xfffffe000ac7a2ac`；若伪造该属性，会因缺少 `com.apple.private.exclaves.conclave-spawn` 在 `0xfffffe000ac7a3a0` 直接返回 `0x35`（`KERN_DENIED`），无法创建 `task->exclaves_ctx`。

### 3.2 Mach trap：`exclaves_ctl`（trap table 索引 88 / 用户态 trap 号 `-88`）
- `mach_trap_table` 表基址 VA `0xfffffe0007e80018`，索引 **88** 对应函数 VA **`0xfffffe000abeeb38`**，munge 函数 VA **`0xfffffe000ade3654`**，`nargs=8`。
- 用户态 ABI 原型（`ipsw kernel mach` 给出）：

```c
exclaves_ctl(mach_port_name_t name, uint32_t operation_and_flags, uint64_t identifier,
             mach_vm_address_t buffer, mach_vm_size_t size, mach_vm_size_t size2,
             mach_vm_size_t offset, mach_vm_address_t status);
```
- ARM64 上 Mach trap 使用负数 syscall 编号（例如 `task_self` 在表中索引 28 对应 `x16 = -28`），因此 `exclaves_ctl` 对应用户态 `x16 = 0xffffffffffffffa8`（即 `-88`），经 `svc` 陷入。
- munge 函数作用是把用户传入的 32 位 `mach_port_name_t`/标量参数槽位向上移动 8 字节对齐成 64 位槽位：
```asm
0xfffffe000ade3654:  5f2403d5  bti      c
0xfffffe000ade3658:  081840f9  ldr      x8, [x0, #0x30]
0xfffffe000ade365c:  081c00f9  str      x8, [x0, #0x38]
0xfffffe000ade3660:  081440f9  ldr      x8, [x0, #0x28]
0xfffffe000ade3664:  081800f9  str      x8, [x0, #0x30]
0xfffffe000ade3668:  081040f9  ldr      x8, [x0, #0x20]
0xfffffe000ade366c:  081400f9  str      x8, [x0, #0x28]
0xfffffe000ade3670:  080c40f9  ldr      x8, [x0, #0x18]
0xfffffe000ade3674:  081000f9  str      x8, [x0, #0x20]
0xfffffe000ade3678:  080840f9  ldr      x8, [x0, #0x10]
0xfffffe000ade367c:  080c00f9  str      x8, [x0, #0x18]
0xfffffe000ade3680:  080440f9  ldr      x8, [x0, #8]
0xfffffe000ade3684:  080800f9  str      x8, [x0, #0x10]
0xfffffe000ade3688:  080440b9  ldr      w8, [x0, #4]
0xfffffe000ade368c:  080400f9  str      x8, [x0, #8]
0xfffffe000ade3690:  080040b9  ldr      w8, [x0]
0xfffffe000ade3694:  080000f9  str      x8, [x0]
0xfffffe000ade3698:  c0035fd6  ret      
```

#### 3.2.1 入口参数在内核栈/寄存器中的位置（已按指令逐一核对）

| 原参数 / 含义 | 入口寄存器与栈槽位 | 说明 |
|---|---|---|
| `name` (u32) | `w26 = [x0]`（munge 后） | 各 op 大量检查 `w26 == 0`（`cbnz w26` -> 返回 `0x14` = `KERN_INVALID_CAPABILITY`） |
| `operation_and_flags` (u32) | `w19 = [x0,#8]` | 低 24 位必须为 0（`tst w19, #0xffffff` 非零返回 `4`）；`w22 = w19 >> 24` 为 `op` 字节 |
| `identifier` (u64) | 入口 `x23 = [x0,#0x10]`，随后存入 **`[sp,#0x18]`** | 在 op 2/8/10/19/27 等中**被当作指向用户态结构的指针 `user_addr` 使用**；在 op 1 中作为 ID（要求 `<=0x2ff`） |
| `buffer` (u64) | 入口 `x22 = [x0,#0x18]`，随后存入 **`[sp,#0x20]`** | 用户态输出/输入缓冲区地址，传给 `copyin`/`copyout` |
| `size` (u64) (arg4) | 入口 `x24`，存入 **`[sp,#0x10]`** | 长度参数（如 `0x200`、`0x98`、`0x104`、`0x20`、`4`、页长度或任意倍数长度） |
| `size2` (u64) (arg5) | 入口 `x20`，存入 **`[sp,#8]`** | 类型/子模式/第二长度参数 |
| `offset` (u64) (arg6) | `x28 = [x0,#0x30]` | 通用 case 块中很少直接使用 |
| `status` (u64) (arg7) | `x27 = [x0,#0x38]` | 通用 case 块中很少直接使用 |
| `current_task` | `x20`（由 `tpidr_el1`（`x25`）调 `0xfffffe000acab9ac` 得到） | `task+0x688` 为 PAC 保护的 `exclaves_ctx*`（diversity `0x762d`）；`task+0x310` 为 task IPC space |

#### 3.2.2 跳转表之前的强制特权门（普通沙盒 app 全部被挡在这里）
- 内核全局 `exclaves_entitlement_flags` 字节 VA **`0xfffffe0007ddcaa4`**：静态初值 **`0xff`**（bit0..bit7 置位）。其中被检查的位含义：
  - bit0 (`0x01`)：conclave-host 相关强制开关（`0xfffffe000abf2314`）；
  - bit1 (`0x02`)：`com.apple.private.exclaves.conclave-spawn` 检查使能位；
  - bit2 (`0x04`)：`com.apple.private.exclaves.kernel-domain` 检查使能位（privilege level 4）；
  - bit3 (`0x08`)：`com.apple.private.exclaves.boot` 检查使能位（level 8 / op 5）；
  - bit4 (`0x10`)：`com.apple.private.exclaves.indicator_min_on_time` 检查使能位（level 0x10 / op 18、32）；
  - bit5 (`0x20`)：`com.apple.private.exclaves.stats-server` 检查使能位（level 0x20 / op 29-31）。
  默认全部为开启状态（除非启动参数/relax 配置在运行时改写，该字节静态值 `0xff` 对应严格检查）。
- 特权辅助函数 **`0xfffffe000abf0078(task, w1=priv_level)`**：priv_level 支持 `2`（`conclave-spawn`）、`4`（`kernel-domain`）、`8`（`boot`）、`0x10`（`indicator_min_on_time`）、`0x20`（`stats-server`）。priv_level=4 分支先比较 `task == kernel_task`（全局 `0xfffffe0007ef9c58`），再检查 task 只读权限缓存标志 bit25 (`0x2000000`)，最后检查 entitlement `com.apple.private.exclaves.kernel-domain`；通过后调 `0xfffffe000ac6d82c(task, 0x2000000)` 缓存该标志位（下次 `tbnz w0, #0x19` 直接放行）。
- 入口按 `op` 分组的前置门（在 `0xfffffe000abeeb94` 到 `0xfffffe000abeed58` 之间）：

| `op` 范围 | 跳转目标 / 分支 | 前置检查（不满足则直接返回错误，不进跳转表） | 普通 app 结果 |
|---|---|---|---|
| `op` 低 24 位非零 | `0xfffffe000abeeb98` | 要求 `(operation_and_flags & 0xffffff) == 0` | `4` (`KERN_INVALID_ARGUMENT`) |
| `op` = 21, 22 (`0x15`,`0x16`) | `0xfffffe000abeec5c` | 调用 `0xfffffe000acaaf4c` 取当前 `proc`，与全局守护进程指针 **`[0xfffffe000b80be28]`**（在 exec 路径 `0xfffffe000b13fb58` 写入）比较 | `8` (`KERN_NO_ACCESS`) |
| `op` = 5 (`0x05`) | `0xfffffe000abeedc4` | `name==0`（否则 `0x14`）；`[task+0x318]->+0x18 == 1` 或 entitlement **`com.apple.private.exclaves.boot`** | `0x35` (`KERN_DENIED`) |
| `op` = 18, 32 (`0x12`,`0x20`) | `0xfffffe000abeec94` | task 标志 bit27 或 **`com.apple.private.exclaves.indicator_min_on_time`**（随后设置缓存 bit27） | `0x35` (`KERN_DENIED`) |
| `op` = 29, 30, 31 (`0x1d..0x1f`) | `0xfffffe000abeec10` | task 标志 bit29 或 **`com.apple.private.exclaves.stats-server`**（随后设置缓存 bit29） | `0x35` (`KERN_DENIED`) |
| 其余 `op`（含 1-4,6-17,19-28 及 >32） | `0xfffffe000abebbd8` | **`[task+0x688]`（`exclaves_ctx`）非空** 或 `PRIV_CHECK(task, 4)` 通过（即 `kernel-domain` entitlement） | `0x35` (`KERN_DENIED`) |
- 通过上述前置门后到达公共点 `0xfffffe000abeece4`：调用 `0xfffffe000abf42a8(0)` 获取全局 Exclaves 状态锁并校验启动状态（全局状态字 VA `0xfffffe000b810d28`；若状态值 `< 3` 返回 **`0x2e` (`KERN_NOT_SUPPORTED`)**，即 Exclaves 未启动时拒绝执行；若状态为 5 且 w0==0 也返回 `0x2e`）；若 `exclaves_ctx != NULL` 还会以 `w0=0x64` 再次校验（要求状态更高）。随后检查 `op` 在 `1..32` 内（`sub w16, w22, #1; cmp w16, #0x1f; b.hi` 否则返回默认 `w21=4`），通过跳转表间接跳转（带 BTI `bti j` 保护，目标表内每项以 `bti j` 开头）。

```asm
0xfffffe000abeeb90:  b30a40b9  ldr      w19, [x21, #8]
0xfffffe000abeeb94:  7f5e0072  tst      w19, #0xffffff
0xfffffe000abeeb98:  60000054  b.eq     #0xfffffe000abeeba4
0xfffffe000abeeb9c:  95008052  mov      w21, #4
0xfffffe000abeeba0:  ad000014  b        #0xfffffe000abeee54
0xfffffe000abeeba4:  f4e300a9  stp      x20, x24, [sp, #8]
0xfffffe000abeeba8:  f7db01a9  stp      x23, x22, [sp, #0x18]
0xfffffe000abeebac:  767e1853  lsr      w22, w19, #0x18
0xfffffe000abeebb0:  df720071  cmp      w22, #0x1c
0xfffffe000abeebb4:  f40300aa  mov      x20, x0
0xfffffe000abeebb8:  6c020054  b.gt     #0xfffffe000abeec04
0xfffffe000abeebbc:  c8560051  sub      w8, w22, #0x15
0xfffffe000abeebc0:  1f090071  cmp      w8, #2
0xfffffe000abeebc4:  c3040054  b.lo     #0xfffffe000abeec5c
0xfffffe000abeebc8:  df160071  cmp      w22, #5
0xfffffe000abeebcc:  c00f0054  b.eq     #0xfffffe000abeedc4
0xfffffe000abeebd0:  df4a0071  cmp      w22, #0x12
0xfffffe000abeebd4:  00060054  b.eq     #0xfffffe000abeec94
0xfffffe000abeebd8:  104443f9  ldr      x16, [x0, #0x688]
0xfffffe000abeebdc:  b00000b4  cbz      x16, #0xfffffe000abeebf0
0xfffffe000abeebe0:  91221a91  add      x17, x20, #0x688
0xfffffe000abeebe4:  b1c5eef2  movk     x17, #0x762d, lsl #48
0xfffffe000abeebe8:  301ac1da  autda    x16, x17
0xfffffe000abeebec:  d00700b5  cbnz     x16, #0xfffffe000abeece4
0xfffffe000abeebf0:  e00314aa  mov      x0, x20
0xfffffe000abeebf4:  81008052  mov      w1, #4
0xfffffe000abeebf8:  20050094  bl       #0xfffffe000abf0078
0xfffffe000abeebfc:  a0120036  tbz      w0, #0, #0xfffffe000abeee50
0xfffffe000abeec00:  39000014  b        #0xfffffe000abeece4
0xfffffe000abeebd8:  104443f9  ldr      x16, [x0, #0x688]
0xfffffe000abeebdc:  b00000b4  cbz      x16, #0xfffffe000abeebf0
0xfffffe000abeebe0:  91221a91  add      x17, x20, #0x688
0xfffffe000abeebe4:  b1c5eef2  movk     x17, #0x762d, lsl #48
0xfffffe000abeebe8:  301ac1da  autda    x16, x17
0xfffffe000abeebec:  d00700b5  cbnz     x16, #0xfffffe000abeece4
0xfffffe000abeebf0:  e00314aa  mov      x0, x20
0xfffffe000abeebf4:  81008052  mov      w1, #4
0xfffffe000abeebf8:  20050094  bl       #0xfffffe000abf0078
0xfffffe000abeebfc:  a0120036  tbz      w0, #0, #0xfffffe000abeee50
0xfffffe000abeec00:  39000014  b        #0xfffffe000abeece4
0xfffffe000abeec94:  e00000b4  cbz      x0, #0xfffffe000abeecb0
0xfffffe000abeec98:  108c41f9  ldr      x16, [x0, #0x318]
0xfffffe000abeec9c:  900000b4  cbz      x16, #0xfffffe000abeecac
0xfffffe000abeeca0:  11600c91  add      x17, x0, #0x318
0xfffffe000abeeca4:  f123f7f2  movk     x17, #0xb91f, lsl #48
0xfffffe000abeeca8:  301ac1da  autda    x16, x17
0xfffffe000abeecac:  1f1a40b9  ldr      wzr, [x16, #0x18]
0xfffffe000abeecb0:  2ffb0194  bl       #0xfffffe000ac6d96c
0xfffffe000abeecb4:  8001d837  tbnz     w0, #0x1b, #0xfffffe000abeece4
0xfffffe000abeecb8:  688ffed0  adrp     x8, #0xfffffe0007ddc000
0xfffffe000abeecbc:  08916a39  ldrb     w8, [x8, #0xaa4]
0xfffffe000abeecc0:  c8002036  tbz      w8, #4, #0xfffffe000abeecd8
0xfffffe000abeecc4:  c122feb0  adrp     x1, #0xfffffe0007047000
0xfffffe000abeecc8:  21e80091  add      x1, x1, #0x3a ; "com.apple.private.exclaves.indicator_min_on_time" (0xfffffe000704703a)
0xfffffe000abeeccc:  e00314aa  mov      x0, x20
0xfffffe000abeecd0:  c18c2094  bl       #0xfffffe000b411fd4
0xfffffe000abeecd4:  e00b0034  cbz      w0, #0xfffffe000abeee50
0xfffffe000abeecd8:  0100a152  mov      w1, #0x8000000
0xfffffe000abeecdc:  e00314aa  mov      x0, x20
0xfffffe000abeece0:  d3fa0194  bl       #0xfffffe000ac6d82c
0xfffffe000abeece4:  00008052  mov      w0, #0
0xfffffe000abeece8:  70150094  bl       #0xfffffe000abf42a8
0xfffffe000abeecec:  60000034  cbz      w0, #0xfffffe000abeecf8
0xfffffe000abeecf0:  f50300aa  mov      x21, x0
0xfffffe000abeecf4:  58000014  b        #0xfffffe000abeee54
0xfffffe000abeecf8:  e90314aa  mov      x9, x20
0xfffffe000abeecfc:  97221a91  add      x23, x20, #0x688
0xfffffe000abeed00:  904643f9  ldr      x16, [x20, #0x688]
0xfffffe000abeed04:  300100b4  cbz      x16, #0xfffffe000abeed28
0xfffffe000abeed08:  f10317aa  mov      x17, x23
0xfffffe000abeed0c:  b1c5eef2  movk     x17, #0x762d, lsl #48
0xfffffe000abeed10:  301ac1da  autda    x16, x17
0xfffffe000abeed14:  b00000b4  cbz      x16, #0xfffffe000abeed28
0xfffffe000abeed18:  800c8052  mov      w0, #0x64
0xfffffe000abeed1c:  63150094  bl       #0xfffffe000abf42a8
0xfffffe000abeed20:  e90314aa  mov      x9, x20
0xfffffe000abeed24:  60feff35  cbnz     w0, #0xfffffe000abeecf0
0xfffffe000abeed28:  95008052  mov      w21, #4
0xfffffe000abeed2c:  d0060051  sub      w16, w22, #1
0xfffffe000abeed30:  1f7e0071  cmp      w16, #0x1f
0xfffffe000abeed34:  08090054  b.hi     #0xfffffe000abeee54
0xfffffe000abeed38:  e8430191  add      x8, sp, #0x50
0xfffffe000abeed3c:  1f7e00f1  cmp      x16, #0x1f
0xfffffe000abeed40:  10969fda  csneg    x16, x16, xzr, ls
0xfffffe000abeed44:  110000b0  adrp     x17, #0xfffffe000abef000
0xfffffe000abeed48:  31e23f91  add      x17, x17, #0xff8 ; &__TEXT_EXEC(0xfffffe000abefff8)
0xfffffe000abeed4c:  307ab0b8  ldrsw    x16, [x17, x16, lsl #2]
0xfffffe000abeed50:  11000010  adr      x17, #0xfffffe000abeed50
0xfffffe000abeed54:  3002108b  add      x16, x17, x16
0xfffffe000abeed58:  00021fd6  br       x16
```

#### 3.2.3 跳转表与全部 32 个 op 的入口地址和参数检查
- 跳转表地址 **`0xfffffe000abefff8`**（每项 4 字节有符号相对偏移，相对基址 **`0xfffffe000abeed50`** 计算，索引为 `op - 1`）：
- 反汇编中的表分发代码（`csneg` 做越界保护，`ldrsw` 取偏移）：
```asm
0xfffffe000abeed28:  95008052  mov      w21, #4
0xfffffe000abeed2c:  d0060051  sub      w16, w22, #1
0xfffffe000abeed30:  1f7e0071  cmp      w16, #0x1f
0xfffffe000abeed34:  08090054  b.hi     #0xfffffe000abeee54
0xfffffe000abeed38:  e8430191  add      x8, sp, #0x50
0xfffffe000abeed3c:  1f7e00f1  cmp      x16, #0x1f
0xfffffe000abeed40:  10969fda  csneg    x16, x16, xzr, ls
0xfffffe000abeed44:  110000b0  adrp     x17, #0xfffffe000abef000
0xfffffe000abeed48:  31e23f91  add      x17, x17, #0xff8 ; &__TEXT_EXEC(0xfffffe000abefff8)
0xfffffe000abeed4c:  307ab0b8  ldrsw    x16, [x17, x16, lsl #2]
0xfffffe000abeed50:  11000010  adr      x17, #0xfffffe000abeed50
0xfffffe000abeed54:  3002108b  add      x16, x17, x16
0xfffffe000abeed58:  00021fd6  br       x16
```

| op | 跳转表项地址 | 计算出的目标入口 VA | 参数检查与主要行为 |
|---|---|---|---|
| 1 (`0x1`) | `0xfffffe000abefff8` | `0xfffffe000abef450` | **检查**: name==0; buffer!=[sp,#0x20]!=0; size(arg4)==0x200; identifier(arg2)<=0x2ff<br>**处理**: copyin 0x200 (0xfffffe000adab5dc) -> 0xfffffe000abfd368 / 0xfffffe000ac03fa0 (exclaves_xnuproxy.c) -> copyout 0x200 |
| 2 (`0x2`) | `0xfffffe000abefffc` | `0xfffffe000abef48c` | **检查**: name==0; identifier(arg2)非空(作为用户指针!); 从identifier copyin 最多0x80字节到栈上, 首字节!=0; size2(arg5) in 1..3 (非0且<=3)<br>**处理**: 按名称查 Tightbeam service (0xfffffe000abfaf3c); 0xfffffe000abfde58(size=arg4 字节数按0x4000页向上取整并核对service容量, size2作类型) -> 0xfffffe000abf8fc0 映射16KB物理页帧数组 -> 向buffer copyout 4字节端口名 |
| 3 (`0x3`) | `0xfffffe000abf0000` | `0xfffffe000abef32c` | **检查**: context [task+0x688] != NULL; 参数经 0xfffffe000abfc190 校验; x4=size2(arg5)<br>**处理**: 0xfffffe000abfdc90 (exclaves_resource/Tightbeam) |
| 4 (`0x4`) | `0xfffffe000abf0004` | `0xfffffe000abef660` | **检查**: context != NULL; 0xfffffe000abfc190 校验; x4=size2(arg5)<br>**处理**: 0xfffffe000abfdd78 |
| 5 (`0x5`) | `0xfffffe000abf0008` | `0xfffffe000abeee54` | **检查**: 跳转表项本身指向默认返回4, 但op=5在进跳转表前已被0xabeebc8截获: name==0 且 ([task+0x318]->+0x18==1 或 有 com.apple.private.exclaves.boot)<br>**处理**: 尾调用 exclaves_boot 0xfffffe000abf3e28(identifier) -> 完成后 b 0xfffffe000abf3e28 返回 |
| 6 (`0x6`) | `0xfffffe000abf000c` | `0xfffffe000abef684` | **检查**: name==0; 检查 ctx / 调用 0xfffffe000abf0228<br>**处理**: 0xfffffe000ac7a3b8 (要求当前task已有exclaves_ctx, 设置task+0x41c标志) + 0xfffffe000ac7a644 |
| 7 (`0x7`) | `0xfffffe000abf0010` | `0xfffffe000abef374` | **检查**: name==0; buffer!=0; size(arg4)==0x98; 结构内字符串 strnlen<=0x80 (0xfffffe000abaa260)<br>**处理**: 以结构内字符串查 Tightbeam service (0xfffffe000abfaf3c, flags=3; bundle 依次尝试结构内/com.apple.darwin/com.apple.kernel), PRIV_CHECK(4)=kernel-domain; copyout 0x98 |
| 8 (`0x8`) | `0xfffffe000abf0014` | `0xfffffe000abeed5c` | **检查**: name==0; identifier 作为用户指针非空; 从identifier copyin 0x80字节; buffer!=0<br>**处理**: 与OP2/19共享尾部: 0xfffffe000abfd008 -> 0xfffffe000abfde58 -> 0xfffffe000abfc26c -> copyout 4字节端口名到buffer |
| 9 (`0x9`) | `0xfffffe000abf0018` | `0xfffffe000abeee94` | **检查**: context!=NULL; 0xfffffe000abfc190; 状态字段 w8<=0xa 检查; x4=size2<br>**处理**: 0xfffffe000abfe2b4 (exclaves.tightbeam.c) |
| 10 (`0xa`) | `0xfffffe000abf001c` | `0xfffffe000abeeffc` | **检查**: identifier 作为用户指针非空, copyin 0x80字节; context!=NULL<br>**处理**: 0xfffffe000abfd008 -> 0xfffffe000abfd3e8 (exclaves_sensor.c) -> 成功则 copyout 4字节到buffer |
| 11 (`0xb`) | `0xfffffe000abf0020` | `0xfffffe000abef350` | **检查**: context!=NULL; 0xfffffe000abfc190; x19=buffer; x1=identifier<br>**处理**: 0xfffffe000abfd4b4 (exclaves_sensor.c); copyout 到buffer |
| 12 (`0xc`) | `0xfffffe000abf0024` | `0xfffffe000abef1b0` | **检查**: context!=NULL; 0xfffffe000abfc190; x19=buffer; x1=identifier<br>**处理**: 0xfffffe000abfd604; copyout 到buffer |
| 13 (`0xd`) | `0xfffffe000abf0028` | `0xfffffe000abeef5c` | **检查**: context!=NULL; 0xfffffe000abfc190; x19=buffer; x1=identifier<br>**处理**: 0xfffffe000abfd570 (exclaves_sensor.c); copyout 到buffer |
| 14 (`0xe`) | `0xfffffe000abf002c` | `0xfffffe000abef4fc` | **检查**: buffer!=0; size(arg4)==0x98; 栈内 strnlen(0x80) 检查<br>**处理**: kalloc(0x98) + copyin 0x98 -> 0xfffffe000abfd97c (通知/knote相关) -> copyout 0x98 到buffer |
| 15 (`0xf`) | `0xfffffe000abf0030` | `0xfffffe000abef5a0` | **检查**: context!=NULL; 调 0xfffffe000abf262c (AlwaysOnExclaves.termination相关)<br>**处理**: copyout 结果到 buffer ([sp,#0x20]) |
| 16 (`0x10`) | `0xfffffe000abf0034` | `0xfffffe000abef6e8` | **检查**: name==0; context!=NULL<br>**处理**: 0xfffffe000abfcac8 (exclaves_resource.c, 需要 exclavekit 已启动) |
| 17 (`0x11`) | `0xfffffe000abf0038` | `0xfffffe000abef6b8` | **检查**: name==0; buffer(arg3)==0 (要求buffer为NULL); context!=NULL<br>**处理**: 0xfffffe000abf4fe0 (exclaves_c2cc.c matchmaker) |
| 18 (`0x12`) | `0xfffffe000abf003c` | `0xfffffe000abeeeb8` | **检查**: name==0; buffer!=0; size(arg4)==0x20; 前置特权门: indicator_min_on_time entitlement 或 task标志bit27<br>**处理**: copyin 0x20 -> 0xfffffe000abff83c (exclaves_sensor.c) -> copyout 0x20 |
| 19 (`0x13`) | `0xfffffe000abf0040` | `0xfffffe000abeed5c` | **检查**: 与 OP8 同一入口 (entry 0xfffffe000abeed5c)<br>**处理**: 同 OP8 |
| 20 (`0x14`) | `0xfffffe000abf0044` | `0xfffffe000abeee94` | **检查**: 与 OP9 同一入口 (entry 0xfffffe000abeee94)<br>**处理**: 同 OP9 |
| 21 (`0x15`) | `0xfffffe000abf0048` | `0xfffffe000abef1d4` | **检查**: 特殊daemon门 (当前proc==全局[0xb80be28]否则返回8); size==0x104; buffer!=0; 两个字符串字段 strnlen<=0x7f<br>**处理**: copyin 0x104; 服务注册/发布相关 (含 0xfffffe000abfaf3c flags=0xc/0x13) |
| 22 (`0x16`) | `0xfffffe000abf004c` | `0xfffffe000abef714` | **检查**: 特殊daemon门 (同OP21, 失败返回8); size==0x104; buffer!=0; 字符串 strnlen<=0x7f<br>**处理**: copyin 0x104; 服务注销/清理相关 (0xfffffe000abfaf3c flags=0xc) |
| 23 (`0x17`) | `0xfffffe000abf0050` | `0xfffffe000abeef1c` | **检查**: name==0; context!=NULL; 0xfffffe000abf2d08<br>**处理**: copyout 到 buffer |
| 24 (`0x18`) | `0xfffffe000abf0054` | `0xfffffe000abef104` | **检查**: name==0; buffer!=0; size!=0 且 size%24==0 (umulh魔数0xaaaaaaaaaaaaaaab校验) 且 (size>>11)<=2 -> size <= 6120(0x17e8)<br>**处理**: kalloc(size) -> 0xfffffe000abf3174(buf, size/24 计数) -> copyout size 到buffer |
| 25 (`0x19`) | `0xfffffe000abf0058` | `0xfffffe000abeefd0` | **检查**: name==0; context!=NULL<br>**处理**: 以 size2(arg5) 为参数调 0xfffffe000abf3b00 |
| 26 (`0x1a`) | `0xfffffe000abf005c` | `0xfffffe000abef424` | **检查**: name==0; context!=NULL<br>**处理**: 以 size2(arg5) 为参数调 0xfffffe000abf3448 (sched_prim assert_wait 附近) |
| 27 (`0x1b`) | `0xfffffe000abf0060` | `0xfffffe000abeef80` | **检查**: identifier 作为用户指针非空, copyin 0x80字节; context!=NULL<br>**处理**: 0xfffffe000abfd008 -> 0xfffffe000abfd6c0 -> copyout 4字节到buffer |
| 28 (`0x1c`) | `0xfffffe000abf0064` | `0xfffffe000abef7cc` | **检查**: context!=NULL; 0xfffffe000abfc190; w8==0xb 状态检查; x1=identifier, x2=size2<br>**处理**: 0xfffffe000abfd7a8 |
| 29 (`0x1d`) | `0xfffffe000abf0068` | `0xfffffe000abef790` | **检查**: 特殊门: stats-server entitlement 或 task标志bit29; name==0; buffer!=0; identifier!=0 (作为指针)<br>**处理**: copyin 0x20 (来自identifier) -> 服务查找 -> 0xfffffe000abfe6c4 (ExclaveIndicatorController) |
| 30 (`0x1e`) | `0xfffffe000abf006c` | `0xfffffe000abef04c` | **检查**: 特殊门: stats-server; name==0; buffer!=0; size2!=0; identifier!=0<br>**处理**: copyin 0x20; 服务查找; kalloc(size) -> 0xfffffe000abfe764(size, ...) -> copyout size 到buffer |
| 31 (`0x1f`) | `0xfffffe000abf0070` | `0xfffffe000abef260` | **检查**: 特殊门: stats-server; name==0; buffer!=0; size2!=0; identifier!=0<br>**处理**: copyin 0x20; 服务查找; kalloc(size) -> 0xfffffe000abfe81c(size, ...) -> copyout size 到buffer |
| 32 (`0x20`) | `0xfffffe000abf0074` | `0xfffffe000abef614` | **检查**: 特殊门: indicator_min_on_time (同op18); name==0; buffer!=0; size==4<br>**处理**: 0xfffffe000abff928 (exclaves_sensor.c) -> copyout 4字节到buffer |

表中上述内部函数的精确 64 位 VA 对照（避免简写歧义）：

| 函数 | 完整 64 位 VA | 作用（经反汇编/字符串确认） |
|---|---|---|
| 辅助函数 | `0xfffffe000adab5dc` | 用户态 copyin（3 参数：`x0=user_addr, x1=kbuf, w2=len`） |
| 辅助函数 | `0xfffffe000adacc74` | 用户态 copyout（3 参数：`x0=kbuf, x1=user_addr, w2=len`） |
| 辅助函数 | `0xfffffe000adac9b4` | 用户态 4 参数拷贝辅助函数（`x0=user_addr, x1=kbuf, x2=max_len, x3=&copied_len`，用于从 `identifier` 指向的用户缓冲拷最多 0x80 字节字符串结构） |
| 辅助函数 | `0xfffffe000abaa260` | `strnlen` 实现（`x0=kernel_buf, x1=maxlen`） |
| 辅助函数 | `0xfffffe000abfd008` | 从 `exclaves_ctx` 取资源域对象并检查状态（`exclaves_resource.c`，含 `kernel-domain`/`stats-server` 特权引用） |
| 辅助函数 | `0xfffffe000abfd368` | op 1 内对 `exclaves_resource.c` 对象/ID 的校验函数（第二参数为 `identifier`，调用前要求 `identifier <= 0x2ff`） |
| 辅助函数 | `0xfffffe000abfde58` | 按名称查找 Tightbeam 服务、按用户长度 `size` 页对齐并核对容量、分配页帧数组并映射内存的封装函数 |
| 辅助函数 | `0xfffffe000abf8fc0` | Exclaves 物理页映射底层函数：将 `x1` 指向的 32 位页帧索引数组逐项左移 `0xe`（16KB 页）得到物理地址并构造映射，调用 `0xfffffe000b47abf8` 检查页内存类型（要求类型 `0x40/0x41` 或 `0x16` 等匹配），错误分支打印 `trying to map exclaves memory (prot: %u) but memory is of the wrong type (%u)`（字符串 VA `0xfffffe000704940d`） |
| 辅助函数 | `0xfffffe000ac03fa0` | `exclaves_xnuproxy.c` 中的 xnuproxy 操作函数（op 1 调用） |
| 辅助函数 | `0xfffffe000abf42a8` | Exclaves 全局状态/锁校验（`w0=0` 普通模式，`w0=0x64` 特定模式） |
| 辅助函数 | `0xfffffe000abf3e28` | Exclaves boot 处理（op 5 尾调用入口） |
| 辅助函数 | `0xfffffe000ac7a3b8` | 当前 task `exclaves_ctx` 上执行的操作（设置 `task+0x41c` 位） |
| 辅助函数 | `0xfffffe000ac7a644` | task conclave crash info / shared memory 相关清理或通知函数 |
| 辅助函数 | `0xfffffe000abfc190` | 上下文句柄/类型校验（op 3/4/9/11/12/13/28 等公共前置调用） |

### 3.3 `exclaves_ctl` 关键 op 反汇编片段（参数校验与拷贝）
**OP 1（`0x1`，入口 VA `0xfffffe000abef450`）** — 固定 0x200 字节用户结构输入/输出 + `identifier` 作为上下文/服务 ID（上限 `0x2ff`）传给资源域与 xnuproxy 函数：
```asm
0xfffffe000abef450:  9f2403d5  bti      j
0xfffffe000abef454:  bacbff35  cbnz     w26, #0xfffffe000abeedc8
0xfffffe000abef458:  95008052  mov      w21, #4
0xfffffe000abef45c:  f31340f9  ldr      x19, [sp, #0x20]
0xfffffe000abef460:  b3cfffb4  cbz      x19, #0xfffffe000abeee54
0xfffffe000abef464:  e80b40f9  ldr      x8, [sp, #0x10]
0xfffffe000abef468:  1f0108f1  cmp      x8, #0x200
0xfffffe000abef46c:  41cfff54  b.ne     #0xfffffe000abeee54
0xfffffe000abef470:  1f2003d5  nop      
0xfffffe000abef474:  28cb42f9  ldr      x8, [x25, #0x590]
0xfffffe000abef478:  483100b4  cbz      x8, #0xfffffe000abefaa0
0xfffffe000abef47c:  140540f9  ldr      x20, [x8, #8]
0xfffffe000abef480:  f42b00f9  str      x20, [sp, #0x50]
0xfffffe000abef484:  943100b5  cbnz     x20, #0xfffffe000abefab4
0xfffffe000abef488:  87010014  b        #0xfffffe000abefaa4
0xfffffe000abef48c:  9f2403d5  bti      j
...
0xfffffe000abefab4:  e00313aa  mov      x0, x19
0xfffffe000abefab8:  e10314aa  mov      x1, x20
0xfffffe000abefabc:  02408052  mov      w2, #0x200
0xfffffe000abefac0:  c7ee0694  bl       #0xfffffe000adab5dc
0xfffffe000abefac4:  6091ff35  cbnz     w0, #0xfffffe000abeecf0
0xfffffe000abefac8:  e80f40f9  ldr      x8, [sp, #0x18]
0xfffffe000abefacc:  1ffd0bf1  cmp      x8, #0x2ff
0xfffffe000abefad0:  6886ff54  b.hi     #0xfffffe000abeeb9c
0xfffffe000abefad4:  f00240f9  ldr      x16, [x23]
0xfffffe000abefad8:  501700b4  cbz      x16, #0xfffffe000abefdc0
0xfffffe000abefadc:  f10317aa  mov      x17, x23
0xfffffe000abefae0:  b1c5eef2  movk     x17, #0x762d, lsl #48
0xfffffe000abefae4:  301ac1da  autda    x16, x17
0xfffffe000abefae8:  e00310aa  mov      x0, x16
0xfffffe000abefaec:  b6000014  b        #0xfffffe000abefdc4
0xfffffe000abefaf0:  6026fed0  adrp     x0, #0xfffffe00070bd000
0xfffffe000abefaf4:  00dc0691  add      x0, x0, #0x1b7 ; "com.apple.kernel" (0xfffffe00070bd1b7)
0xfffffe000abefaf8:  c122fef0  adrp     x1, #0xfffffe000704a000
0xfffffe000abefafc:  21101591  add      x1, x1, #0x544 ; "com.apple.service.StatsServer" (0xfffffe000704a544)
0xfffffe000abefb00:  62008052  mov      w2, #3
0xfffffe000abefb04:  0e2d0094  bl       #0xfffffe000abfaf3c
0xfffffe000abefb08:  601c00b4  cbz      x0, #0xfffffe000abefe94
0xfffffe000abefb0c:  ff4300b9  str      wzr, [sp, #0x40]
0xfffffe000abefb10:  e1430191  add      x1, sp, #0x50
0xfffffe000abefb14:  e2030191  add      x2, sp, #0x40
0xfffffe000abefb18:  eb3a0094  bl       #0xfffffe000abfe6c4
0xfffffe000abefb1c:  a08eff35  cbnz     w0, #0xfffffe000abeecf0
0xfffffe000abefb20:  e0030191  add      x0, sp, #0x40
0xfffffe000abefb24:  c9feff17  b        #0xfffffe000abef648
0xfffffe000abefb28:  000080d2  mov      x0, #0
0xfffffe000abefb2c:  f30b40f9  ldr      x19, [sp, #0x10]
0xfffffe000abefb30:  36350094  bl       #0xfffffe000abfd008
0xfffffe000abefb34:  e10300aa  mov      x1, x0
0xfffffe000abefb38:  ff1f00f9  str      xzr, [sp, #0x38]
0xfffffe000abefb3c:  e2430191  add      x2, sp, #0x50
0xfffffe000abefb40:  e5e30091  add      x5, sp, #0x38
0xfffffe000abefb44:  e00315aa  mov      x0, x21
0xfffffe000abefb48:  e30313aa  mov      x3, x19
0xfffffe000abefb4c:  24008052  mov      w4, #1
0xfffffe000abefb50:  c2380094  bl       #0xfffffe000abfde58
0xfffffe000abefb54:  e08cff35  cbnz     w0, #0xfffffe000abeecf0
0xfffffe000abefb58:  26000014  b        #0xfffffe000abefbf0
0xfffffe000abefb5c:  908a41f9  ldr      x16, [x20, #0x310]
0xfffffe000abefb60:  d00900b4  cbz      x16, #0xfffffe000abefc98
0xfffffe000abefb64:  91420c91  add      x17, x20, #0x310
0xfffffe000abefb68:  1150f0f2  movk     x17, #0x8280, lsl #48
0xfffffe000abefb6c:  301ac1da  autda    x16, x17
0xfffffe000abefb70:  e00310aa  mov      x0, x16
0xfffffe000abefb74:  4a000014  b        #0xfffffe000abefc9c
0xfffffe000abefb78:  000080d2  mov      x0, #0
0xfffffe000abefb7c:  23350094  bl       #0xfffffe000abfd008
0xfffffe000abefb80:  e2430191  add      x2, sp, #0x50
0xfffffe000abefb84:  e10316aa  mov      x1, x22
0xfffffe000abefb88:  7d370094  bl       #0xfffffe000abfd97c
0xfffffe000abefb8c:  80000034  cbz      w0, #0xfffffe000abefb9c
0xfffffe000abefb90:  f50300aa  mov      x21, x0
0xfffffe000abefb94:  f74340b9  ldr      w23, [sp, #0x40]
0xfffffe000abefb98:  74feff17  b        #0xfffffe000abef568
0xfffffe000abefb9c:  f82b40f9  ldr      x24, [sp, #0x50]
0xfffffe000abefba0:  908a41f9  ldr      x16, [x20, #0x310]
0xfffffe000abefba4:  700e00b4  cbz      x16, #0xfffffe000abefd70
0xfffffe000abefba8:  91420c91  add      x17, x20, #0x310
0xfffffe000abefbac:  1150f0f2  movk     x17, #0x8280, lsl #48
0xfffffe000abefbb0:  301ac1da  autda    x16, x17
0xfffffe000abefbb4:  e10310aa  mov      x1, x16
0xfffffe000abefbb8:  6f000014  b        #0xfffffe000abefd74
0xfffffe000abefbbc:  75008052  mov      w21, #3
0xfffffe000abefbc0:  a5fcff17  b        #0xfffffe000abeee54
0xfffffe000abefbc4:  000080d2  mov      x0, #0
0xfffffe000abefbc8:  10350094  bl       #0xfffffe000abfd008
0xfffffe000abefbcc:  e10300aa  mov      x1, x0
0xfffffe000abefbd0:  ff1f00f9  str      xzr, [sp, #0x38]
0xfffffe000abefbd4:  e2430191  add      x2, sp, #0x50
0xfffffe000abefbd8:  e5e30091  add      x5, sp, #0x38
0xfffffe000abefbdc:  e0008052  mov      w0, #7
0xfffffe000abefbe0:  e30b40f9  ldr      x3, [sp, #0x10]
0xfffffe000abefbe4:  e40313aa  mov      x4, x19
0xfffffe000abefbe8:  9c380094  bl       #0xfffffe000abfde58
0xfffffe000abefbec:  2088ff35  cbnz     w0, #0xfffffe000abeecf0
0xfffffe000abefbf0:  e01f40f9  ldr      x0, [sp, #0x38]
0xfffffe000abefbf4:  908a41f9  ldr      x16, [x20, #0x310]
0xfffffe000abefbf8:  d00000b4  cbz      x16, #0xfffffe000abefc10
0xfffffe000abefbfc:  91420c91  add      x17, x20, #0x310
0xfffffe000abefc00:  1150f0f2  movk     x17, #0x8280, lsl #48
0xfffffe000abefc04:  301ac1da  autda    x16, x17
0xfffffe000abefc08:  f40310aa  mov      x20, x16
0xfffffe000abefc0c:  02000014  b        #0xfffffe000abefc14
0xfffffe000abefc10:  140080d2  mov      x20, #0
0xfffffe000abefc14:  e2330191  add      x2, sp, #0x4c
0xfffffe000abefc18:  e10314aa  mov      x1, x20
0xfffffe000abefc1c:  94310094  bl       #0xfffffe000abfc26c
0xfffffe000abefc20:  8086ff35  cbnz     w0, #0xfffffe000abeecf0
0xfffffe000abefc24:  e0330191  add      x0, sp, #0x4c
0xfffffe000abefc28:  e11340f9  ldr      x1, [sp, #0x20]
0xfffffe000abefc2c:  82008052  mov      w2, #4
0xfffffe000abefc30:  11f40694  bl       #0xfffffe000adacc74
0xfffffe000abefc34:  f50300aa  mov      x21, x0
0xfffffe000abefc38:  e090ff34  cbz      w0, #0xfffffe000abeee54
0xfffffe000abefc3c:  e14f40b9  ldr      w1, [sp, #0x4c]
0xfffffe000abefc40:  e00314aa  mov      x0, x20
0xfffffe000abefc44:  1ab7ff97  bl       #0xfffffe000abdd8ac
0xfffffe000abefc48:  83fcff17  b        #0xfffffe000abeee54
0xfffffe000abefc4c:  000080d2  mov      x0, #0
0xfffffe000abefc50:  c10241b9  ldr      w1, [x22, #0x100]
0xfffffe000abefc54:  e6a30091  add      x6, sp, #0x28
0xfffffe000abefc58:  62028052  mov      w2, #0x13
0xfffffe000abefc5c:  23008052  mov      w3, #1
0xfffffe000abefc60:  04008052  mov      w4, #0
0xfffffe000abefc64:  050080d2  mov      x5, #0
0xfffffe000abefc68:  6b63ff97  bl       #0xfffffe000abc8a14
0xfffffe000abefc6c:  a0000035  cbnz     w0, #0xfffffe000abefc80
0xfffffe000abefc70:  f51740f9  ldr      x21, [sp, #0x28]
0xfffffe000abefc74:  a8060091  add      x8, x21, #1
0xfffffe000abefc78:  1f0900f1  cmp      x8, #2
0xfffffe000abefc7c:  42110054  b.hs     #0xfffffe000abefea4
0xfffffe000abefc80:  95008052  mov      w21, #4
0xfffffe000abefc84:  6098fed0  adrp     x0, #0xfffffe0007efd000
0xfffffe000abefc88:  00602b91  add      x0, x0, #0xad8 ; &__DATA_CONST(0xfffffe0007efdad8)
0xfffffe000abefc8c:  e10316aa  mov      x1, x22
0xfffffe000abefc90:  28de0294  bl       #0xfffffe000aca7530
0xfffffe000abefc94:  70fcff17  b        #0xfffffe000abeee54
0xfffffe000abefc98:  000080d2  mov      x0, #0
0xfffffe000abefc9c:  c10241b9  ldr      w1, [x22, #0x100]
0xfffffe000abefca0:  ff2b00f9  str      xzr, [sp, #0x50]
0xfffffe000abefca4:  e3430191  add      x3, sp, #0x50
0xfffffe000abefca8:  02008052  mov      w2, #0
0xfffffe000abefcac:  7c62ff97  bl       #0xfffffe000abc869c
0xfffffe000abefcb0:  f50300aa  mov      x21, x0
0xfffffe000abefcb4:  e82b40f9  ldr      x8, [sp, #0x50]
0xfffffe000abefcb8:  1f000071  cmp      w0, #0
0xfffffe000abefcbc:  17019f9a  csel     x23, x8, xzr, eq
0xfffffe000abefcc0:  20d6ff35  cbnz     w0, #0xfffffe000abef784
0xfffffe000abefcc4:  09094039  ldrb     w9, [x8, #2]
0xfffffe000abefcc8:  09170037  tbnz     w9, #0, #0xfffffe000abeffa8
0xfffffe000abefccc:  00510091  add      x0, x8, #0x14
0xfffffe000abefcd0:  72230194  bl       #0xfffffe000ac38a98
0xfffffe000abefcd4:  c1020291  add      x1, x22, #0x80
0xfffffe000abefcd8:  e00316aa  mov      x0, x22
0xfffffe000abefcdc:  82018052  mov      w2, #0xc
0xfffffe000abefce0:  972c0094  bl       #0xfffffe000abfaf3c
0xfffffe000abefce4:  c00d00b4  cbz      x0, #0xfffffe000abefe9c
0xfffffe000abefce8:  f30300aa  mov      x19, x0
0xfffffe000abefcec:  080080d2  mov      x8, #0
0xfffffe000abefcf0:  29fb44b9  ldr      w9, [x25, #0x4f8]
0xfffffe000abefcf4:  0aa00291  add      x10, x0, #0xa8
0xfffffe000abefcf8:  497de8c8  casa     x8, x9, [x10]
0xfffffe000abefcfc:  1f0100f1  cmp      x8, #0
0xfffffe000abefd00:  a1150054  b.ne     #0xfffffe000abeffb4
0xfffffe000abefd04:  68e20291  add      x8, x19, #0xb8
0xfffffe000abefd08:  f40308aa  mov      x20, x8
0xfffffe000abefd0c:  940240f9  ldr      x20, [x20]
0xfffffe000abefd10:  9f0208eb  cmp      x20, x8
0xfffffe000abefd14:  a0110054  b.eq     #0xfffffe000abeff48
0xfffffe000abefd18:  890a40f9  ldr      x9, [x20, #0x10]
0xfffffe000abefd1c:  3f0117eb  cmp      x9, x23
0xfffffe000abefd20:  61ffff54  b.ne     #0xfffffe000abefd0c
0xfffffe000abefd24:  880640f9  ldr      x8, [x20, #8]
0xfffffe000abefd28:  090140f9  ldr      x9, [x8]
0xfffffe000abefd2c:  3f0114eb  cmp      x9, x20
0xfffffe000abefd30:  61150054  b.ne     #0xfffffe000abeffdc
0xfffffe000abefd34:  890240f9  ldr      x9, [x20]
0xfffffe000abefd38:  2a0540f9  ldr      x10, [x9, #8]
0xfffffe000abefd3c:  5f0114eb  cmp      x10, x20
0xfffffe000abefd40:  e1140054  b.ne     #0xfffffe000abeffdc
0xfffffe000abefd44:  280500f9  str      x8, [x9, #8]
0xfffffe000abefd48:  090100f9  str      x9, [x8]
0xfffffe000abefd4c:  9f7e00a9  stp      xzr, xzr, [x20]
0xfffffe000abefd50:  800a40f9  ldr      x0, [x20, #0x10]
0xfffffe000abefd54:  e77eff97  bl       #0xfffffe000abcf8f0
0xfffffe000abefd58:  6098fed0  adrp     x0, #0xfffffe0007efd000
0xfffffe000abefd5c:  00602d91  add      x0, x0, #0xb58 ; &__DATA_CONST(0xfffffe0007efdb58)
0xfffffe000abefd60:  e10314aa  mov      x1, x20
0xfffffe000abefd64:  f3dd0294  bl       #0xfffffe000aca7530
0xfffffe000abefd68:  15008052  mov      w21, #0
0xfffffe000abefd6c:  78000014  b        #0xfffffe000abeff4c
0xfffffe000abefd70:  010080d2  mov      x1, #0
0xfffffe000abefd74:  e2030191  add      x2, sp, #0x40
0xfffffe000abefd78:  e00318aa  mov      x0, x24
0xfffffe000abefd7c:  3c310094  bl       #0xfffffe000abfc26c
0xfffffe000abefd80:  f74340b9  ldr      w23, [sp, #0x40]
0xfffffe000abefd84:  60000034  cbz      w0, #0xfffffe000abefd90
0xfffffe000abefd88:  f50300aa  mov      x21, x0
0xfffffe000abefd8c:  f7fdff17  b        #0xfffffe000abef568
0xfffffe000abefd90:  088340b9  ldr      w8, [x24, #0x80]
0xfffffe000abefd94:  c84200f9  str      x8, [x22, #0x80]
0xfffffe000abefd98:  084740f9  ldr      x8, [x24, #0x88]
0xfffffe000abefd9c:  c84600f9  str      x8, [x22, #0x88]
0xfffffe000abefda0:  d79200b9  str      w23, [x22, #0x90]
0xfffffe000abefda4:  e00316aa  mov      x0, x22
0xfffffe000abefda8:  e11340f9  ldr      x1, [sp, #0x20]
0xfffffe000abefdac:  02138052  mov      w2, #0x98
0xfffffe000abefdb0:  b1f30694  bl       #0xfffffe000adacc74
0xfffffe000abefdb4:  1f000071  cmp      w0, #0
0xfffffe000abefdb8:  f5079f1a  cset     w21, ne
0xfffffe000abefdbc:  ebfdff17  b        #0xfffffe000abef568
0xfffffe000abefdc0:  000080d2  mov      x0, #0
0xfffffe000abefdc4:  e10f40f9  ldr      x1, [sp, #0x18]
0xfffffe000abefdc8:  68350094  bl       #0xfffffe000abfd368
0xfffffe000abefdcc:  806e0736  tbz      w0, #0, #0xfffffe000abeeb9c
0xfffffe000abefdd0:  e00f40f9  ldr      x0, [sp, #0x18]
0xfffffe000abefdd4:  73500094  bl       #0xfffffe000ac03fa0
0xfffffe000abefdd8:  e00314aa  mov      x0, x20
0xfffffe000abefddc:  e11340f9  ldr      x1, [sp, #0x20]
0xfffffe000abefde0:  02408052  mov      w2, #0x200
0xfffffe000abefde4:  a4f30694  bl       #0xfffffe000adacc74
```

**OP 2（`0x2`，入口 VA `0xfffffe000abef48c`）** — `identifier` 被当作**用户态指针**读取（`x0 = [sp,#0x18]`），拷入栈上最多 `0x80` 字节作为 Tightbeam 服务名/参数结构；`size`（arg4）作为请求的映射字节长度在 `0xfffffe000abfde58` 中按 `0x4000`（16KB）页向上对齐并检查不超过服务容量 `[service+0xb8]`；`size2`（arg5）作为类型参数；成功后向 `buffer` 写回 4 字节端口名：
```asm
0xfffffe000abef48c:  9f2403d5  bti      j
0xfffffe000abef490:  dac9ff35  cbnz     w26, #0xfffffe000abeedc8
0xfffffe000abef494:  e00f40f9  ldr      x0, [sp, #0x18]
0xfffffe000abef498:  20b8ffb4  cbz      x0, #0xfffffe000abeeb9c
0xfffffe000abef49c:  00e4006f  movi     v0.2d, #0000000000000000
0xfffffe000abef4a0:  000103ad  stp      q0, q0, [x8, #0x60]
0xfffffe000abef4a4:  e08304ad  stp      q0, q0, [sp, #0x90]
0xfffffe000abef4a8:  e08303ad  stp      q0, q0, [sp, #0x70]
0xfffffe000abef4ac:  e08302ad  stp      q0, q0, [sp, #0x50]
0xfffffe000abef4b0:  e1430191  add      x1, sp, #0x50
0xfffffe000abef4b4:  e3030191  add      x3, sp, #0x40
0xfffffe000abef4b8:  02108052  mov      w2, #0x80
0xfffffe000abef4bc:  3ef50694  bl       #0xfffffe000adac9b4
0xfffffe000abef4c0:  f30740f9  ldr      x19, [sp, #8]
0xfffffe000abef4c4:  c0b6ff35  cbnz     w0, #0xfffffe000abeeb9c
0xfffffe000abef4c8:  e8434139  ldrb     w8, [sp, #0x50]
0xfffffe000abef4cc:  88b6ff34  cbz      w8, #0xfffffe000abeeb9c
0xfffffe000abef4d0:  7f0e0071  cmp      w19, #3
0xfffffe000abef4d4:  48b6ff54  b.hi     #0xfffffe000abeeb9c
0xfffffe000abef4d8:  68060012  and      w8, w19, #3
0xfffffe000abef4dc:  08b6ff34  cbz      w8, #0xfffffe000abeeb9c
0xfffffe000abef4e0:  f00240f9  ldr      x16, [x23]
0xfffffe000abefbc8:  10350094  bl       #0xfffffe000abfd008
0xfffffe000abefbcc:  e10300aa  mov      x1, x0
0xfffffe000abefbd0:  ff1f00f9  str      xzr, [sp, #0x38]
0xfffffe000abefbd4:  e2430191  add      x2, sp, #0x50
0xfffffe000abefbd8:  e5e30091  add      x5, sp, #0x38
0xfffffe000abefbdc:  e0008052  mov      w0, #7
0xfffffe000abefbe0:  e30b40f9  ldr      x3, [sp, #0x10]
0xfffffe000abefbe4:  e40313aa  mov      x4, x19
0xfffffe000abefbe8:  9c380094  bl       #0xfffffe000abfde58
0xfffffe000abefbec:  2088ff35  cbnz     w0, #0xfffffe000abeecf0
0xfffffe000abefbf0:  e01f40f9  ldr      x0, [sp, #0x38]
0xfffffe000abefbf4:  908a41f9  ldr      x16, [x20, #0x310]
0xfffffe000abefbf8:  d00000b4  cbz      x16, #0xfffffe000abefc10
0xfffffe000abefbfc:  91420c91  add      x17, x20, #0x310
0xfffffe000abefc00:  1150f0f2  movk     x17, #0x8280, lsl #48
0xfffffe000abefc04:  301ac1da  autda    x16, x17
0xfffffe000abefc08:  f40310aa  mov      x20, x16
0xfffffe000abefc0c:  02000014  b        #0xfffffe000abefc14
0xfffffe000abefc10:  140080d2  mov      x20, #0
0xfffffe000abefc14:  e2330191  add      x2, sp, #0x4c
0xfffffe000abefc18:  e10314aa  mov      x1, x20
0xfffffe000abefc1c:  94310094  bl       #0xfffffe000abfc26c
0xfffffe000abefc20:  8086ff35  cbnz     w0, #0xfffffe000abeecf0
0xfffffe000abefc24:  e0330191  add      x0, sp, #0x4c
0xfffffe000abefc28:  e11340f9  ldr      x1, [sp, #0x20]
0xfffffe000abefc2c:  82008052  mov      w2, #4
0xfffffe000abefc30:  11f40694  bl       #0xfffffe000adacc74
0xfffffe000abefc34:  f50300aa  mov      x21, x0
...
0xfffffe000abfde94:  e00301aa  mov      x0, x1
0xfffffe000abfde98:  e10302aa  mov      x1, x2
0xfffffe000abfde9c:  e20318aa  mov      x2, x24
0xfffffe000abfdea0:  27f4ff97  bl       #0xfffffe000abfaf3c
0xfffffe000abfdea4:  1f2b0071  cmp      w24, #0xa
0xfffffe000abfdea8:  c1000054  b.ne     #0xfffffe000abfdec0
0xfffffe000abfdeac:  a00000b5  cbnz     x0, #0xfffffe000abfdec0
0xfffffe000abfdeb0:  e00317aa  mov      x0, x23
0xfffffe000abfdeb4:  e10316aa  mov      x1, x22
0xfffffe000abfdeb8:  02018052  mov      w2, #8
0xfffffe000abfdebc:  20f4ff97  bl       #0xfffffe000abfaf3c
0xfffffe000abfdec0:  e00000b4  cbz      x0, #0xfffffe000abfdedc
0xfffffe000abfdec4:  940000b4  cbz      x20, #0xfffffe000abfded4
0xfffffe000abfdec8:  e8ff8752  mov      w8, #0x3fff
0xfffffe000abfdecc:  970208ab  adds     x23, x20, x8
0xfffffe000abfded0:  a3000054  b.lo     #0xfffffe000abfdee4
0xfffffe000abfded4:  88008052  mov      w8, #4
0xfffffe000abfded8:  bc000014  b        #0xfffffe000abfe1c8
0xfffffe000abfdedc:  08078052  mov      w8, #0x38
0xfffffe000abfdee0:  ba000014  b        #0xfffffe000abfe1c8
0xfffffe000abfdee4:  080080d2  mov      x8, #0
0xfffffe000abfdee8:  94d038d5  mrs      x20, tpidr_el1
0xfffffe000abfdeec:  89fa44b9  ldr      w9, [x20, #0x4f8]
0xfffffe000abfdef0:  0aa00291  add      x10, x0, #0xa8
0xfffffe000abfdef4:  497de8c8  casa     x8, x9, [x10]
0xfffffe000abfdef8:  1f0100f1  cmp      x8, #0
0xfffffe000abfdefc:  a1180054  b.ne     #0xfffffe000abfe210
0xfffffe000abfdf00:  f8c67292  and      x24, x23, #0xffffffffffffc000
0xfffffe000abfdf04:  08c04239  ldrb     w8, [x0, #0xb0]
0xfffffe000abfdf08:  c8020036  tbz      w8, #0, #0xfffffe000abfdf60
0xfffffe000abfdf0c:  085c40f9  ldr      x8, [x0, #0xb8]
0xfffffe000abfdf10:  1f0118eb  cmp      x8, x24
```

**OP 24（`0x18`，入口 VA `0xfffffe000abef104`）** — 可变长度输出缓冲（`size` 必须为 24 的整数倍且不超过上限）：
```asm
0xfffffe000abef108:  1ae6ff35  cbnz     w26, #0xfffffe000abeedc8
0xfffffe000abef10c:  95008052  mov      w21, #4
0xfffffe000abef110:  e81340f9  ldr      x8, [sp, #0x20]
0xfffffe000abef114:  08eaffb4  cbz      x8, #0xfffffe000abeee54
0xfffffe000abef118:  ea0b40f9  ldr      x10, [sp, #0x10]
0xfffffe000abef11c:  cae9ffb4  cbz      x10, #0xfffffe000abeee54
0xfffffe000abef120:  e8f301b2  mov      x8, #-0x5555555555555556
0xfffffe000abef124:  685595f2  movk     x8, #0xaaab
0xfffffe000abef128:  487dc89b  umulh    x8, x10, x8
0xfffffe000abef12c:  08fd44d3  lsr      x8, x8, #4
0xfffffe000abef130:  09038052  mov      w9, #0x18
0xfffffe000abef134:  08a9099b  msub     x8, x8, x9, x10
0xfffffe000abef138:  e8e8ffb5  cbnz     x8, #0xfffffe000abeee54
0xfffffe000abef13c:  f00240f9  ldr      x16, [x23]
0xfffffe000abef140:  702600b4  cbz      x16, #0xfffffe000abef60c
0xfffffe000abef144:  f10317aa  mov      x17, x23
0xfffffe000abef148:  b1c5eef2  movk     x17, #0x762d, lsl #48
0xfffffe000abef14c:  301ac1da  autda    x16, x17
0xfffffe000abef150:  f02500b4  cbz      x16, #0xfffffe000abef60c
0xfffffe000abef154:  e10b40f9  ldr      x1, [sp, #0x10]
0xfffffe000abef158:  28fc4bd3  lsr      x8, x1, #0xb
0xfffffe000abef15c:  1f0900f1  cmp      x8, #2
0xfffffe000abef160:  e8d1ff54  b.hi     #0xfffffe000abeeb9c
0xfffffe000abef164:  68559552  mov      w8, #0xaaab
0xfffffe000abef168:  287c081b  mul      w8, w1, w8
0xfffffe000abef16c:  157d1453  lsr      w21, w8, #0x14
0xfffffe000abef170:  6098feb0  adrp     x0, #0xfffffe0007efc000
0xfffffe000abef174:  00403091  add      x0, x0, #0xc10 ; &__DATA_CONST(0xfffffe0007efcc10)
0xfffffe000abef178:  82009052  mov      w2, #0x8004
0xfffffe000abef17c:  030080d2  mov      x3, #0
0xfffffe000abef180:  4efb0094  bl       #0xfffffe000ac2deb8
0xfffffe000abef184:  f40300aa  mov      x20, x0
0xfffffe000abef188:  e10315aa  mov      x1, x21
0xfffffe000abef18c:  fa0f0094  bl       #0xfffffe000abf3174
0xfffffe000abef190:  f50300aa  mov      x21, x0
0xfffffe000abef194:  00e6ff35  cbnz     w0, #0xfffffe000abeee54
0xfffffe000abef198:  e00314aa  mov      x0, x20
0xfffffe000abef19c:  e11340f9  ldr      x1, [sp, #0x20]
0xfffffe000abef1a0:  e20b40f9  ldr      x2, [sp, #0x10]
0xfffffe000abef1a4:  b4f60694  bl       #0xfffffe000adacc74
```

## 4. 总结：普通沙盒 app 可达性与最可能受用户输入影响的路径

### 4.1 普通沙盒 app（uid=501 mobile，无特殊 entitlement，标准 dev 证书）能否直接触达 Exclaves 代码路径？

**结论：不能直接触达 Exclaves 的核心执行/内存管理代码路径。** 所有内核侧主入口都在触碰 Exclaves 上下文、buffer、物理页映射或 Tightbeam 服务端之前设置了明确的 entitlement / 上下文门控：

1. **IOKit UserClient 路径（`AppleExclaveExampleKext` / `IOExclaveProxy` / `ExclaveKextClient`）**：
   - `AppleExclaveExampleKext` 只有匹配到设备树节点 `exclaves-test` 才会注册进 IORegistry（测试型节点，零售 DT 中是否存在离线无法确认）。
   - 即使存在并执行 `IOServiceOpen`：Provider 未重写 `newUserClient`（`+0x468` 默认 `kIOReturnUnsupported`），仅靠 `IOUserClientClass` 属性回退可以实例化 `AppleExclaveExampleKextUserClient`，但 `io_service_open_extended` 随后强制检查 UC 在 `start` 里设置的 `IOUserClientEntitlements` = **`com.apple.private.apple-exclave-example-kext-user-client`**。无此 private entitlement 返回 `kIOReturnNotPrivileged`（`0xe00002c1`）并销毁/拒绝连接。此外普通沙盒 app 还受 MACF `iokit-open-user-client` / `iokit-open-service` 规则约束。
   - `IOExclaveProxy` 本身及 `ExclaveSEPManagerProxy` 等其它 Exclave 代理类都没有可打开的 UserClient（`newUserClient` 返回 `kIOReturnUnsupported`）。`IOExclaveProxy` 的工作方式是通过 `exclave-endpoint` / `exclave-service` / `exclave-edk-*` 属性在 XNU kext 侧连接 Exclave 内的 Tightbeam 服务，而不是向 app 暴露 IOUserClient。
   - 假如忽略前两道门，ExUC 也只暴露 selector 0（无参数），仅向 exclave 发送一个固定的 `doAsyncSignalWithKevent` 异步通知（`0x10000`/`0xf800`），攻击面极小。
2. **Mach MIG / `bootstrap_look_up` 路径**：没有 Exclaves MIG 子系统；`com.apple.service.LogServer_xnuproxy`、`com.apple.service.AlwaysOnExclavesProxy`、`com.apple.service.ExclaveIndicatorController`、`com.apple.service.FrameBankXnuContent` 都是内核**内部 Tightbeam 服务注册表**的名字（经 `0xfffffe000abfaf3c` 查哈希表），不是 `launchd` bootstrap 全局 Mach 服务名。普通 app 既不能靠这些名字 `bootstrap_look_up` 到 xnuproxy，也拿不到传递 xnuproxy 连接的 Mach 端口权利或 `exclaves_ctx`。
3. **Mach trap `exclaves_ctl`（trap index 88，`0xfffffe000abeeb38`）**：普通 app 可以直接发起该 trap（无 MIG 端口权限要求），但在 `0xfffffe000abeeb94..0xfffffe000abeed28` 的前置特权检查中，普通 app 的 `task->exclaves_ctx` 为 NULL 且没有任何 `com.apple.private.exclaves.*` entitlement，所有 `op` 在进入跳转表前就被拒绝（返回 `KERN_DENIED=0x35` 或 op21/22 的 `KERN_NO_ACCESS=8`），不会执行 `copyin`、服务查找、页映射或 xnuproxy 调用。
4. **`posix_spawn` (#244) / `execve` (#59) conclave 上下文创建钩子**：普通 app 不带 conclave spawn 属性时不触发；伪造 conclave 属性触发 `0xfffffe000ac7a2ac` 时，在分配和写入 `task->exclaves_ctx`（`0xfffffe000abfc3d0`）**之前**就检查 `com.apple.private.exclaves.conclave-spawn` 和 `com.apple.private.exclaves.conclave-host`，缺失即返回 `KERN_DENIED`（`0x35`）。

### 4.2 哪条入口最可能受用户输入影响（尤其涉及 `scid`/context id、buffer、length、phys addr）？

区分“**普通沙盒 app 直接可达**”与“**具备相应 Exclaves 上下文/private entitlement 的调用者（如被攻陷的 Exclaves 宿主守护进程或拥有上下文的宿主 app）可达**”两个层次：

- **对普通沙盒 app 直接可达且最值得审计的入口代码（在权限检查之前解析输入的部分）**：
  1. **`exclaves_ctl` 入口解析段（`0xfffffe000abeeb38..0xfffffe000abeed28`）**：普通 app 唯一能进入并执行真实算术/内存读取的逻辑（`operation_and_flags` 位运算、`task` 指针与 PAC 指针读取）。但它不读用户 `buffer`（在跳转表内才 `copyin`），所以普通 app 在这里可控的只有标量 `name` 和 `operation_and_flags`，影响面极窄。
  2. **IOServiceOpen 的 `newUserClient` 回退与 UC `start`**（前提是 `exclaves-test` 节点在 DT 中存在且沙盒允许 `IOServiceOpen`）：在 entitlement 检查**之前**会执行 `IOService::newUserClient`（`0xfffffe000b345350`）分配并实例化 `AppleExclaveExampleKextUserClient`、调用其 `start`（`0xfffffe0009bc4118`）。这段代码虽然会被随后的 `io_service_open_extended` 拒绝连接并回收 UC，但 `newUserClient` 内部已经调用了 `initWithTask`（槽 `+0x550`）与 `start`。审计价值在于 UC 生命周期/锁与 `IOUserClientDefaultLocking*` 标志交互，而不是 Exclaves buffer/scid 处理（selector 0 无参数，且连接打不开）。
  3. **`posix_spawn` 属性解析到 `0xfffffe000ac7a2ac` 的路径**：如果普通 app 能构造含 conclave 属性的 `_posix_spawn_args_desc`，在 entitlement 检查（`0xfffffe000ac7a314`）前会解析 spawn attr 字段（`x1`/`x2` 来自 spawn attr 解析），值得作为“检查前解析”的小面关注，但同样会在 entitlement 处停下。

- **真正涉及 `scid`/context id、buffer、length、页帧/物理地址映射、且攻击面最丰富的入口：`exclaves_ctl` 跳转表内的处理函数**（对已有 `exclaves_ctx` 或持有 `kernel-domain` 等 private entitlement 的进程开放）：
  - **OP 2 (`0x2`，入口 `0xfffffe000abef48c`) 及其调用的 `0xfffffe000abfde58` -> `0xfffffe000abf8fc0`**：**内存映射/物理页相关面最值得优先看**。
    - `identifier` 被直接当作**用户指针**读取（长度上限 `0x80` 字节，要求首字节非零）；`size2` 限定为 `1..3`（与服务的 `[service+0xc0]` 类型字段比对）；`size` 是用户给定的字节长度，按 `0x4000`（16KB）向上取整（`adds x23, x20, #0x3fff` 溢出检查 `b.lo`），要求不超过服务声明的容量 `[service+0xb8]`，并计算页数 `x23 = aligned_size >> 0xe`。
    - 物理页帧数组由 `0xfffffe000abffe24` / `0xfffffe000ac00128` 从 Exclaves 资源域按页数填充后传给 `0xfffffe000abf8fc0`；在 `0xfffffe000abf8fc0` 内每个 32 位元素 `<< 0xe` 得到物理页地址并交给 `0xfffffe000b47abf8` 做页类型验证（只允许 `0x40/0x41` 或 `0x16` 等 Exclaves 内存类型，否则报 `wrong type` 并失败回滚），随后建立 VM 映射、转换为 task IPC space（`task+0x310`）中的端口名并 `copyout` 4 字节到 `buffer`。审计重点：页数计算溢出、`[service+0xb8]` 容量比较与取整后长度的一致性、`size2` 类型/权限组合（`w21 & 2` 影响 prot 标志）及失败回滚路径的端口引用释放（`0xfffffe000abdd8ac`）。
  - **OP 1 (`0x1`，入口 `0xfffffe000abef450`)**：`identifier` 作为上下文/服务 ID（检查 `<= 0x2ff`）传入 `0xfffffe000abfd368` 与 xnuproxy 函数 `0xfffffe000ac03fa0`；同时对 `buffer` 做固定 `0x200` 字节的 copyin 和 copyout 往返（用户 `buffer` 中的 512 字节结构体会被内层解析/回写）。如果关注 **`scid` / context id** 语义，`identifier` 在这一类接口中正是传递给 Exclaves 上下文/资源对象或 xnuproxy 端点操作的核心标量标识（其它 op 如 11/12/13/28 也把 `identifier` 直接作为 `x1` 参数传给 `0xfffffe000abfd4b4`/`0xfffffe000abfd604`/`0xfffffe000abfd570`/`0xfffffe000abfd7a8` 等资源/sensor 处理函数）。
  - **OP 7 (`0x7`，入口 `0xfffffe000abef374`) 与 OP 14 (`0xe`，入口 `0xfffffe000abef4fc`)**：用户 `buffer` 拷入固定 `0x98` 字节结构，含字符串字段（经 `strnlen` 上限 `0x80` 检查）用于在内核 Tightbeam 服务注册表（`0xfffffe000abfaf3c`，bundle 参数可为调用者结构内字符串、`com.apple.darwin` 或 `com.apple.kernel`）中按名字查找服务并做 `PRIV_CHECK(4)`（`kernel-domain`）权限复查。这是用户字符串/结构体直接驱动内核服务对象查找与后续连接/通知操作的路径。
  - **OP 21 / 22 (`0x15`/`0x16`，入口 `0xfffffe000abef1d4` / `0xfffffe000abef714`)**：处理 `0x104` 字节的服务名/描述结构（含两个 `strnlen <= 0x7f` 字符串字段）并执行服务注册/注销，但仅限特定守护进程 `proc`（`[0xfffffe000b80be28]`）。
  - **OP 24 (`0x18`，入口 `0xfffffe000abef104`)**：用户控制 `size`（24 的倍数，上限 `6120` / `0x17e8` 字节）驱动 `kalloc(size)`、`0xfffffe000abf3174` 数据填充与 `copyout(size)` 到 `buffer`。
  - 补充说明：内核侧 `exclaves_memory.c` 还存在按 `paddr` 物理地址对齐与页类型检查（字符串 `(paddr & PAGE_MASK) == 0` VA `0xfffffe000704937e`、`exclaves_memory_pa_page_is_sk_shared_ro` VA `0xfffffe0007049734` 等）的底层映射逻辑，以及 `scid` 调度日志（`Unexpected thread spawn: scid 0x%lx spawned scid 0x%llx`，VA `0xfffffe0007047327`，引用代码 `0xfffffe000abf1f38`）。这些底层物理地址/scid 操作在内核代码中不直接暴露为任何无 entitlement 的普通用户输入参数；其用户态入口最终都收敛到 `exclaves_ctl`（受 `exclaves_ctx` 和私有 entitlement 双重保护）和 Exclaves 内部的 xnuproxy/Tightbeam 消息通道。

### 4.3 关键 entitlement 字符串清单（内核中出现，供检索进程签名/权限配置核对）

| 字符串 VA | Entitlement 字符串 |
|---|---|
| `0xfffffe0007046f9f` | `com.apple.private.exclaves.conclave-spawn` |
| `0xfffffe0007046fc9` | `com.apple.private.exclaves.kernel-domain` |
| `0xfffffe0007046ff2` | `com.apple.private.exclaves.stats-server` |
| `0xfffffe000704701a` | `com.apple.private.exclaves.boot` |
| `0xfffffe000704703a` | `com.apple.private.exclaves.indicator_min_on_time` |
| `0xfffffe000704708e` | `com.apple.private.exclaves.conclave-host` |
| `0xfffffe000706faef` | `com.apple.private.vfs.exclave-fs-register` |
| `0xfffffe000706fb19` | `com.apple.private.vfs.exclave-fs-list` |
| `0xfffffe00078df4f2` | `com.apple.private.apple-exclave-example-kext-user-client` |

