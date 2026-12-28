<p align="center">
  <img src="app/src/main/ic_launcher-playstore.png" alt="DuckDetector 标志" width="128">
</p>

<h1 align="center">DuckDetector</h1>

<p align="center"><strong>基于 Kotlin 与原生探针的 Android 设备侧环境完整性诊断工具。</strong></p>

<p align="center">
  <strong>
    <a href="https://github.com/eltavine/Duck-Detector-Refactoring/releases">下载 Nightly</a> ·
    <a href="#快速上手">文档</a> ·
    <a href="docs/guides/sdk-integration.md">SDK 集成</a>
  </strong>
</p>

<p align="center">
  <a href="https://github.com/eltavine/Duck-Detector-Refactoring/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/eltavine/Duck-Detector-Refactoring/build.yml?branch=main&amp;style=flat-square&amp;label=build&amp;logo=githubactions&amp;logoColor=white" alt="主分支构建工作流状态"></a>
  <a href="#兼容性"><img src="https://img.shields.io/badge/Android-10%2B-3DDC84?style=flat-square&amp;logo=android&amp;logoColor=white" alt="支持 Android 10 及以上版本"></a>
  <a href="https://github.com/eltavine/Duck-Detector-Refactoring/blob/main/LICENSE"><img src="https://img.shields.io/github/license/eltavine/Duck-Detector-Refactoring?style=flat-square" alt="开源协议"></a>
  <a href="https://t.me/duck_detector"><img src="https://img.shields.io/badge/Telegram-Channel-2CA5E0?logo=telegram&logoColor=white&style=flat-square" alt="Telegram 频道"></a>
</p>

<p align="center">
  <a href="https://trendshift.io/repositories/44818?utm_source=repository-badge&amp;utm_medium=badge&amp;utm_campaign=badge-repository-44818" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/repositories/44818" alt="eltavine/Duck-Detector-Refactoring | Trendshift" width="250" height="55"></a>
  <a href="https://trendshift.io/repositories/44818?utm_source=trendshift-badge&amp;utm_medium=badge&amp;utm_campaign=badge-trendshift-44818" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/trendshift/repositories/44818/daily?language=Kotlin" alt="eltavine/Duck-Detector-Refactoring | Trendshift Kotlin 每日排名" width="250" height="55"></a>
</p>

<p align="center">
  <a href="README.md">English</a> &nbsp; <a href="README_ZH.md">简体中文</a>
</p>

> [!IMPORTANT]
> **为什么需要 Duck Detector？**
>
> Duck Detector 是一款类似 Momo 的 Android 设备环境检测工具。
>
> 虽然过度关注设备环境是否「正常」可能有些魔怔，但不可否认，部分应用与服务确实会依据设备完整性、系统环境及其他风险信号区别对待用户。
>
> 这些差异可能表现为额外的身份验证、功能限制、服务拒绝，甚至不透明的风险控制。您未必会收到明确通知，也不一定知道自己的设备为何受到区别对待。
>
> **Duck Detector 希望让这些原本不透明的设备环境信号变得可见。** 我们提供检测结果与相关证据，而非替第三方应用判断您的设备是否值得信任。

# 项目概述

DuckDetector 在 Android 设备上采集并关联与安全相关的证据，用于发现启动状态变化、Root 与 SU 痕迹、运行时注入或 Hook、挂载命名空间异常、系统属性篡改、可疑应用、KeyStore 与证明链异常，以及虚拟化迹象。

应用由 Jetpack Compose 界面、按功能拆分的 Gradle 模块和 C++/汇编原生库组成；同一套检测器也以不含 UI 的 SDK AAR 形式发布，可以嵌入其他应用。检测结果是用于诊断的信号，不代表对设备“安全”或“已受损”的权威认证。

# 快速上手

1. **下载：** 从 [Nightly 版本](https://github.com/eltavine/Duck-Detector-Refactoring/releases)下载 APK。每个从 `main` 发布的 Nightly 都有独立的 `nightly-yyyy-MM-dd-gitshortHash` 归档标签；固定 `update` 发布仅存放指向最新归档的 `update.json`。使用已删除的 `nightly` 入口的旧版应用需要手动升级一次。构建也会推送到 [Telegram 频道](https://t.me/duck_detector)；目前尚无正式版本。
2. **安装：** 安装到 Android 10 及以上版本的设备，无需 Root 权限。
3. **扫描：** 首次启动时需要同意用户协议，并完成几项启动选项：通知、Live Update、TEE 检查所用的在线吊销数据刷新，以及包可见性。之后扫描会自动开始，每个检测器完成后，对应卡片随即显示结果。
4. **解读结果：** 参照下文说明。报告结果或寻求帮助时，请[提交 Issue](https://github.com/eltavine/Duck-Detector-Refactoring/issues)，并附上用仪表盘顶部 **Export Report** 保存的报告文件；只有摘要截图是不够的。

## 如何解读结果

每张卡片显示以下状态之一：

| 状态 | 含义 |
| :--- | :--- |
| **Danger**、**Warning** | 检测器观察到了证据，卡片会列出具体发现。 |
| **All Clear** | 探针已运行，未发现其检查的任何证据；这并不能证明设备未被修改。 |
| **Info**（Support） | 探针在此设备上不受支持或不可用，此时没有发现不代表不存在。 |
| **Info**（Error） | 检查执行失败，卡片会说明原因。 |

想了解某个检测器检查什么、为什么构成证据，可从[检测范围](#检测范围)打开它的证据记录。

# 检测范围

System Properties 会自行映射可读取的属性区域，将稳定读值与 libc 比较，包含 attestation manufacturer 相关属性。发现差异时展示两边的值；没有完成任何比对时显示覆盖不足。兼容性和可见性限制见[属性映射比对证据](./feature/systemproperties/EVIDENCE.md#mapped-property-values-versus-libc)。

System Properties 还会逐项比较有属性来源的 Build / Build.VERSION 字段、native libc 和独立映射值，覆盖设备身份、构建与版本、安全补丁、ABI、构建标志及全部五个 attestation 身份字段，并按各字段的框架规则转换后比较。不支持的字段会跳过，来源不可用时保留为覆盖不足。详见[Build 三方一致性证据](./feature/systemproperties/EVIDENCE.md#build-libc-and-mapped-property-consistency)。TEE 的 RKP 检查保留证书相关比对。

当前覆盖以下功能域，每项都链接到对应的证据记录（英文），说明检测器检查什么、为什么构成证据，以及哪些情况它观察不到：

[`ADB Runtime`](./feature/adbruntime/EVIDENCE.md) · [`ART Runtime`](./feature/artruntime/EVIDENCE.md) · [`Bootloader`](./feature/bootloader/EVIDENCE.md) · [`Custom ROM`](./feature/customrom/EVIDENCE.md) · [`Dangerous Apps`](./feature/dangerousapps/EVIDENCE.md) · [`Kernel Check`](./feature/kernelcheck/EVIDENCE.md) · [`LSPosed`](./feature/lsposed/EVIDENCE.md) · [`Memory`](./feature/memory/EVIDENCE.md) · [`Mount`](./feature/mount/EVIDENCE.md) · [`Native Root`](./feature/nativeroot/EVIDENCE.md) · [`Play Integrity Fix`](./feature/playintegrityfix/EVIDENCE.md) · [`Root Managers`](./feature/rootmanagers/EVIDENCE.md) · [`SELinux`](./feature/selinux/EVIDENCE.md) · [`SU`](./feature/su/EVIDENCE.md) · [`Sui`](./feature/sui/EVIDENCE.md) · [`System Properties`](./feature/systemproperties/EVIDENCE.md) · [`TEE`](./feature/tee/EVIDENCE.md) · [`Virtualization`](./feature/virtualization/EVIDENCE.md) · [`Zygisk`](./feature/zygisk/EVIDENCE.md)

Dangerous Apps 还根据 frknkrc44 提供的报告，检查广播与包查询的对照行为、内核 UID 任务可见性，以及 seccomp 用户通知过滤器对 getpriority 查询的拦截。异常与回调语义差异只作为辅助警告。重复回调超时须通过穿插的自身包名对照，仅作为低置信度时间异常；可见性受限与扫描不完整分别保留覆盖状态。版本限制与来源说明见 [HMA 行为检测证据](./feature/dangerousapps/EVIDENCE.md#hma-behavior-checks)。

Android 15–17 还会比较非即时应用 UID 权限与包关联；前后对照通过且重复查询仍有差异时显示警告，无需目标进程正在运行，也不据此识别隐藏模块；UID 包关联复核绕过 Java 客户端缓存。

在提供相关记录的欧加系统上，Dangerous Apps 会将 `Settings.Secure.debug_package` 与包管理器对照。受监测包名命中和可见性差异仅作复核线索，不能据此认定应用已安装或被隐藏。详见[适用范围与验证记录](./feature/dangerousapps/EVIDENCE.md#oplus-debug-package-records)。

其中，`Play Integrity Fix` 检测的是与完整性伪装修改相关的本地迹象，并不会返回 Google Play Integrity API 的官方判定。TEE 模块检查 Android KeyStore 与设备证明证据，包括证书链、安全级别、吊销数据，以及设备支持时的部分 KeyMint、StrongBox 和 Soter 行为。RKP 构建元数据仅作为证书诊断信息展示，其中的 approval 值不能用于判定 CTS 状态，RKP V3 也同样如此。

在 Android 12 及以上系统中，[TEE 操作路径检查](./feature/tee/EVIDENCE.md#operation-error-path)将签名操作接受附加认证数据（AAD）记录为实现差异，不计入篡改评分。如果 AES-GCM 操作在写入正文后仍接受 AAD，或返回 `INVALID_TAG` 后仍允许成功中止，检查会标记异常。

如果通过验证的 RKP 证书在 ProvisioningInfo 的键 8 中记录了[验证启动状态](./feature/tee/EVIDENCE.md#rkp-verified-boot)，且值不是 `green`，TEE 会给出警告。该值记录的是证书签发时的状态，可能与当前启动状态不同。

SELinux 检测还保留了 app-zygote 阶段的 SID 表查询与注册对照实验。重复差异只作为辅助警告；同步注册的策略隐藏可能不留下差异。特权上下文写入在一次性子进程中执行，并加入畸形与合法载荷控制；上下文识别和普通 app 计时只作为辅助警告，app-zygote AVC 查找计数画像仅作信息展示，阴性观察不能排除隐藏策略。访问失败和不完整实验分别显示覆盖状态。源码依据与真机验证缺口见 [SELinux 证据记录](./feature/selinux/EVIDENCE.md)。

项目还包含仪表盘、设备信息、设置、更新检查、通知、开源许可和通用 UI 等辅助模块。

# 工作方式

- **按功能拆分模块：** 每个检测器在自己的 Gradle 模块中维护采集、判定规则、报告投影与界面，多个检测器共用的采集代码放在 capability 模块中。
- **启动早期采集：** 透明的 `NativeActivity` 在 `MainActivity` 之前运行，记录早期挂载与虚拟化证据。
- **原生探针：** 共享原生库负责直接系统调用、`/proc` 检查、计时测量、链接器与运行时可见性检查，以及特定架构的汇编路径。
- **进程隔离：** 部分 Zygisk、Mount、Native Root、虚拟化、SELinux、LSPosed 和 TEE 检查运行在独立进程或隔离服务中，用于对照不同进程边界下的证据。
- **退出处理器证据：** Zygisk 检查在普通应用进程内读取 libc 回调映射及连续清空条目，明确保留覆盖限制；发现的模式属于启发式证据，不直接标识注入框架。
- **证据关联：** 仪表盘分别展示检测项与覆盖状态，不将单个启发式信号视为确定结论。

Zygisk 现有的 Methods 区域新增 [init 和 zygote 的 ptrace I/O 检测](feature/zygisk/SYSTEM_PTRACE_IO.md)。读数通过校准且唯一匹配被追踪线程时，对应行和卡片报红；无法采集、读数不稳定或存在多解时保留为未知。检测在 Android 10+ 的普通隔离服务中运行，不读取 logcat；zygote 指当前应用的父进程，不同时覆盖两个 ABI 的 zygote。

Zygisk 新增 ARM64 Android 13–15 的早期栈 SIMD 签名残留检查。命中仅表示启发式警告，不能证明 Root；缺少定位标记时保持不确定。详见[信号及限制](feature/zygisk/EVIDENCE.md#initial-stack-simd-signature-residue)。
LSPosed 现有的 **Zygote permissions** 项同时检查普通隔离 helper 的 readproc 组（GID 3009）。确认缺失时报黄色警告；组信息检查失败仍显示为不可用，不算缺失。Zygisk 的 I/O 服务保留自身的 readproc 前置检查，不再重复显示组异常警告。

Zygisk [改变隔离进程名长度并对比两侧启动写入](feature/zygisk/EVIDENCE.md#provider-startup-io)。运行时行为匹配后，才结合桥接属性和策略提示 Magisk 内置、Zygisk Next、ReZygisk 或 NeoZygisk。LSPosed 用[同一批三对冷启动数据](feature/lsposed/EVIDENCE.md#cold-start-io-comparison)估计普通进程写入范围。两项仅在一款 Android 15 模拟器镜像上校准，命中只提示复核。

Native Root 另有默认关闭的 [fsnotify SRCU 时序实验](feature/nativeroot/SRCU_TIMING.md)。用户明确启用后，它在支持的 Android 12–14 环境中临时修改私有动态权限，比较 inotify 实例关闭的延迟。重复延迟只作为竞争的辅助证据，不判定 KernelSU；阈值仍待真机校准，独立进程超时也无法恢复阻塞的内核。

在 arm64 进程中，Native Root 还会通过私有目录中元数据一致的两个独立文件和独立线程采集实验性的 [init.rc 钩子时序差分](feature/nativeroot/INIT_RC_TIMING.md)。结果保留原始样本与失败原因，只作为辅助证据，不能据此确认或排除 KernelSU；真机校准尚未完成。

Native Root 还会在适用的 arm64 进程中采集辅助性的 [KernelSU prctl 时序证据](feature/nativeroot/KERNELSU_TIMING.md)。各 CPU 独立预检，并保留 syscall 结果、重试次数、直方图支撑与 CPU 可用性。完整未观察到模式要求覆盖所有 present CPU；排除的 CPU 或可用性变化会保留为部分覆盖。时序结果不能确认或排除 KernelSU 或 root。

# 兼容性

| 项目 | 说明 |
| :--- | :--- |
| **Android** | 支持 Android 10 及以上版本（`minSdk 29`），使用 Android API 37 编译并作为目标版本。 |
| **ABI** | 为 `arm64-v8a`、`armeabi-v7a`、`x86` 和 `x86_64` 提供原生系统调用路径；部分计时与虚拟化陷阱探针仅适用于 `arm64-v8a`。 |
| **权限** | 应用无需 Root 权限，但 Android 权限、包可见性和平台沙盒仍会限制可观测范围。 |
| **设备差异** | OEM 修改、内核配置、Android 版本和沙盒策略可能导致探针显示不支持、不可用或低置信度。 |
| **网络使用** | 核心设备扫描在本地运行。TEE 吊销检查始终包含内置快照；下载 Google 最新吊销数据需要用户授权。应用还会在冷启动后以及用户从设置页操作时访问 GitHub 检查 Nightly 更新。开启 GitHub 加速后（中文用户会收到开启询问，也可在设置中切换），这些检查和 Nightly 下载改由第三方服务 [gh-proxy.com](https://gh-proxy.com/docs) 中转。 |

# 项目结构

```text
Duck-Detector-Refactoring/
├─ app/                   # UI 组合根：Activity、仪表盘卡片、通知
├─ sdk/runtime/           # Headless 组合根：检测器目录、扫描 API、进程钩子、原生库注册表
├─ sdk/aar/               # 可分发的 SDK：把所有 headless 模块融合成一个 AAR
├─ core/                  # 契约与共享基础设施：证据、原生载荷、平台访问、报告、扫描生命周期、检测器、UI
├─ capability/            # 多个检测器共享的证据采集
├─ feature/               # 每个目录一个检测器或辅助功能，按层拆分
├─ samples/sdk-consumer/  # 只依赖已发布 AAR 构建的独立示例应用
├─ build-logic/           # 约定插件、模块边界与依赖校验、生成资源任务
├─ uihelper/              # 锁定提交的 Git 子模块：MIUIX / Material UI，独立 Gradle 构建
├─ docs/                  # 架构概览、指南与后续事项
├─ .github/policies/      # 模块、原生、检测器接触点、反射与文本协议策略
├─ .github/scripts/       # 仓库守卫脚本及其自测
├─ gradle/                # 版本目录与 Gradle Wrapper 文件
├─ scripts/               # 检测器脚手架与仓库维护脚本
├─ build.gradle.kts
└─ settings.gradle.kts
```

每个检测器是 `feature/<name>/` 下的一组 Gradle 模块：

- `domain`：结果模型、报告模型、状态定义与判定规则（纯 JVM）
- `data`：探针、解析器、Repository、JNI 桥接和 Android 服务访问
- `presentation`：卡片模型、从领域报告到卡片的映射与报告投影（纯 JVM）
- `detector`：唯一的 headless `<Name>Detector` 对象，把其余各层绑定给 SDK 与应用
- `ui`：Compose 卡片、检测器 consent 的提示，以及检测器接入仪表盘的入口

依赖方向为 `:app` 指向 SDK，二者指向 feature，feature 指向 capability，capability 指向 core；feature 之间互不依赖，每个模块只声明自己实际使用的依赖。构建与 CI 会校验这些规则，详见[架构概览](./docs/architecture/README.md)。

原生源码按单元组织：每个单元位于其所属模块的 `src/main/cpp/<unit>/`，编译为独立的 object library 并链接进 `libduckdetector.so`；Kotlin 代码通过同一模块中的 JNI 桥接读取原生结果。

新增检测器只改动它自己的目录，以及 `DetectorCatalog` 中的一行；带 native unit 时再加一行注册和一条策略。应用会根据各 ui 模块自动生成仪表盘卡片列表。一条命令即可生成全部代码；生成结果可以直接构建，在探针写好之前显示“Not evaluated”：

```bash
python3 scripts/new_detector.py <name> --description "检测什么，以及为什么它构成证据"
```

后续步骤见 [Adding a detector](./docs/guides/adding-a-detector.md)。要在其他应用中运行这些检测器，见 [Using the SDK](./docs/guides/sdk-integration.md)。

# 构建

## 环境要求

- Android Studio，并安装 Android SDK Platform 37 与 Build Tools 37.0.0
- JDK 17
- Android NDK 30.0.16138531
- CMake 4.1.2

依赖与工具版本以 [`gradle.properties`](./gradle.properties) 和 [`gradle/libs.versions.toml`](./gradle/libs.versions.toml) 为准。

克隆后需要初始化 UI 子模块（也可在克隆时使用 `--recurse-submodules`）。它作为独立 Gradle 构建接入，不进入无 UI 的检测 SDK：

```bash
git submodule update --init --recursive
```

## 常用命令

```bash
# macOS / Linux
./gradlew :app:assembleDebug

# Windows
gradlew.bat :app:assembleDebug
```

本地完整校验可执行：

```bash
./gradlew unitTest :app:assembleDebug :app:lintDebug buildHealth
for s in .github/scripts/check-*.py; do python3 "$s"; done
```

同一次构建还会产出不含任何 UI 的 headless SDK，打包为一个 AAR 并发布到 `sdk/aar/build/repository`（见 [Using the SDK](./docs/guides/sdk-integration.md)）：

```bash
./gradlew :sdk:aar:publish
```

[Nightly Release](https://github.com/eltavine/Duck-Detector-Refactoring/releases) 会同时提供 APK 和 SDK AAR。

参与开发前请阅读 [`CONTRIBUTING_ZH.md`](./CONTRIBUTING_ZH.md) 与 [`CODING_STANDARDS.md`](./CODING_STANDARDS.md)。

## Release 签名

只有同时设置以下四个环境变量时，构建才会使用 `ciRelease` 签名配置：

- `ANDROID_KEYSTORE_PATH`
- `ANDROID_KEYSTORE_PASSWORD`
- `ANDROID_KEY_ALIAS`
- `ANDROID_KEY_PASSWORD`

未完整配置时，本地 `release` 构建会使用 debug 密钥签名，不能将该产物视为官方发布版本。

对于 fork 仓库，推送 `main` 会运行无需 Secrets 的 `CI`（单元测试、原生构建、lint 等），不会默认使用上游的 Telegram 发布流程。要启用自己的自动发布，请先在仓库 **Settings → Secrets and variables → Actions → Variables** 创建 `ENABLE_TELEGRAM_RELEASE=true`，再在 **Settings → Environments → Telegram** 中配置 `ANDROID_KEYSTORE_BASE64`、`ANDROID_KEYSTORE_PASSWORD`、`ANDROID_KEY_ALIAS`、`ANDROID_KEY_PASSWORD`、`TELEGRAM_BOT_TOKEN`、`TELEGRAM_CHAT_ID`。未配置这些凭据时，手动触发或通过版本标签启动的发布流程仍会明确失败，绝不回退为 debug 签名的正式发布包。

# 隐私与限制

- 检测在设备端执行，但项目不声称能够发现所有经过修改的运行环境。
- 具备联网能力的功能包括：经用户授权的 TEE 吊销数据刷新、GitHub 更新元数据与变更记录检查（开启 GitHub 加速后经由 gh-proxy.com），以及用户主动打开的外部链接。
- 启发式结果可能出现误报、漏报、不支持的检查或证据不完整。
- 硬件 KeyStore、StrongBox、Binder 行为、`/proc`、SELinux、挂载命名空间等底层接口会因设备和系统版本而异。

# 项目趋势

<p align="center">
  <a href="https://www.star-history.com/?repos=eltavine%2FDuck-Detector-Refactoring&type=date&legend=top-left">
   <picture>
     <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=eltavine/Duck-Detector-Refactoring&type=date&theme=dark&legend=top-left&sealed_token=z8Kbufd8a78_gJi-_n_U1dbqg3bT3wexECwhrq7Vx1QpfiXBUdPXV5w_rUQSnu86aVeWxIJJENg8tVTng5ul8xki40oK_UhKF3-_gZgvrhWzbtd7OKm9kg" />
     <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=eltavine/Duck-Detector-Refactoring&type=date&legend=top-left&sealed_token=z8Kbufd8a78_gJi-_n_U1dbqg3bT3wexECwhrq7Vx1QpfiXBUdPXV5w_rUQSnu86aVeWxIJJENg8tVTng5ul8xki40oK_UhKF3-_gZgvrhWzbtd7OKm9kg" />
     <img alt="Star 历史趋势图" src="https://api.star-history.com/chart?repos=eltavine/Duck-Detector-Refactoring&type=date&legend=top-left&sealed_token=z8Kbufd8a78_gJi-_n_U1dbqg3bT3wexECwhrq7Vx1QpfiXBUdPXV5w_rUQSnu86aVeWxIJJENg8tVTng5ul8xki40oK_UhKF3-_gZgvrhWzbtd7OKm9kg" />
   </picture>
  </a>
</p>

# 免责声明

本软件按“原样”提供，不附带任何形式的保证，仅用于教育、诊断和安全研究。开发者不对使用本软件造成的损坏、数据丢失或系统不稳定承担责任。解释启发式结果时，应同时考虑设备、系统版本和实际可用的探针覆盖范围。

# 开源协议

DuckDetector 基于 [Apache License 2.0](./LICENSE) 开源。
