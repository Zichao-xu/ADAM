# mem_pressure — 程序化系统内存压力发生器（烤机工具）

T8150 / iPhone Air / iOS 27.0 (24A437)。把系统内存压力（`kern.memorystatus_level`）
稳定压到目标水位，供 SPTM retype/PT-landing 竞态实验复用。**不依赖手工开 app。**

## 核心结论（真机验证）

- **配方**：200×16MB `MTLResourceStorageModePrivate` buffer + blit fill 全量写
  → `lvl` 从 ~60 压到 24（约 3.2GB 驻留），**4–5 秒达标**。
- **`free_count` 不可信**：jetsam 后系统 free 虚高（缓存可回收），`host_statistics64`
  free_count 会冻结/滞后。**`kern.memorystatus_level`（lvl）才是真压力指标。**
- **稳定烤机**：app 被 jetsam 杀后由 Mac 侧 `pressure_loop.sh` 自动 relaunch，
  周期性维持低压。5/5 轮稳定达标 lvl=24。
- 单 app footprint 上限 ~5GB（increased-memory-limit entitlement）；超过即 jetsam。
  烤机靠"被杀→重启"循环维持，而非单进程长存。

## 文件

| 文件 | 用途 |
|---|---|
| `main.mm` | 当前交付版（v8 纯压力）|
| `main_v1..v10.mm` | 迭代历史（v1 三路证伪 / v4 首次达标 / v7 lvl 感知 / v8 稳定 / v9-v10 竞态耦合实验）|
| `sign_probe.sh` | pinned 签名（改造自 xtrim-iphone）|
| `pressure_loop.sh` | **稳定烤机循环**（前台 launch + runid 新鲜度校验）|
| `Info.plist` | bundle id 固定 `<PINNED_BUNDLE_ID>`（pinned profile 授权）|

## 用法

```sh
cd /Users/adams/Research/ADAM-SPTM-2026-12-27

# 构建 + pinned 签名 + 安装
./tools/build_probe.sh tools/mem_pressure 146
./tools/mem_pressure/sign_probe.sh tools/mem_pressure/SegProbe.app
xcrun devicectl device install app --device <DEV> tools/mem_pressure/SegProbe.app

# 稳定烤机 N 轮（每轮 ~5s 达标 lvl<25，被杀后自动重启）
./tools/mem_pressure/pressure_loop.sh 5
```

证据日志在 `evidence/pressure_loop_<stamp>/`（summary.log + 每轮 p_N.log）。

## 签名要点（pinned 方案）

- profile 固定 app id `<PINNED_BUNDLE_ID>`，team `<TEAM_ID>`。
- **Info.plist 的 CFBundleIdentifier 必须与 profile 一致**（改模板，不是只改 .app）。
- `get-task-allow` 必须随 profile = false，否则 0xe8008015 拒装。
- entitlement 取 profile 子集：app-id + team + `increased-memory-limit` +
  `extended-virtual-addressing`（抬高 jetsam 上限）。
- 安装后必须回读 `bundleVersion` + `name` 验证（installd 有缓存，同 CDHash 可能不覆盖）。

## 与竞态研究的关系

v9/v10 实验证明：单纯 `detachBacking` 后 GMMU 翻译**同步失效读 0，无 stale 窗口**。
stale 观测需走 **retype 竞态**（S25 重开路线）——压力把 victim 物理页 retype 成页表页时
GMMU 旧翻译可能残留。烤机工具负责提供稳定低压基线，retype 触发另起探针。