# 架构

OastXX 把「装别的 App 进来跑」拆成七层。上层负责像安卓，底层负责不像虚拟环境。

## 七层

1. **壳与调度（Kotlin）**：Activity、Service、Provider 代理，进程池 `:p0` 到 `:p15`，虚拟 App 的 Job、Alarm、Work 由宿主代管。
2. **binder 层（Rust）**：在 `BINDER_WRITE_READ` 入口接住驱动命令流和 Parcel，出站换宿主身份、回包换回虚拟身份；句柄放进独立虚拟段，缓冲和句柄走无锁对象池。规则由 `oast-aidlgen` 生成，默认按 SAFE 集合走，所有内核调用都经门页发出。
3. **系统调用层（Rust）**：SIGSYS 同线程接管，无监听 fd、无 broker。seccomp-BPF 按指令指针豁免一块门页，拦截表里的系统调用从门页重发；路径先无分配归一化，再查槽位视图，合成文件走 memfd，重定向换真路径，拒绝直接回 `-EACCES`，不认识的调用放行并记账。exec 交给装过滤器前 fork 的干净帮手：属性、槽位文件和常见探测照 World State 回答，其他程序由帮手再 fork 工人跑。
4. **虚拟世界层（Rust）**：`oast-vfs` 合成 `/proc`、`/sys` 只读文件面和路径重定向；属性区换头由它统管；`oast-core` 的 World State 是唯一事实源。
5. **隐身层（Rust）**：`oast-elf` 读 ELF、排装载页、匿名 mmap 映射并收段权限与 RELRO；解动态段、GNU/SysV 符号哈希、RELA/RELR、Android APS2 打包重定位、初始化数组和 TLS；重定位按 AArch64 规则写入，ifunc、TLS 和外部符号走装载器回调。`Linker` 按 `DT_NEEDED` 排依赖图，统一映射全部镜像，做跨镜像符号和抢占、两阶段 ifunc 解析、静态 TLS 布局与 TLSDESC 解析 stub，再按依赖顺序调度 `DT_INIT`、`init_array` 和析构。`UnwindTable` 解 `.eh_frame_hdr`、CIE/FDE、CFI 指令和常用 DWARF 表达式，按 pc 算 CFA、寄存器规则和 LSDA，也记 AArch64 PAC 的 RA 状态翻转；`oast-elf` 还解析 GNU 属性里的 BTI/PAC/GCS 位，在装载和统一调用时校验 BTI 落点。`StackWalker` 按 CFI 做实际栈回退，能剥 AArch64 返回地址的 PAC；`eh` 解 LSDA 的调用点、动作链、类型表和异常规格，完成两阶段判定、landing pad 校验，并在 AArch64 上把寄存器切进 landing pad。边界：展开和切换只面向 AArch64；类型表只支持固定宽度编码，`DW_OP_deref_size` 等少数冷门 DWARF 表达式仍会报不支持；LSDA 头里的 datarel 没有数据基址时不猜。生产路径零文本补丁，身份解析唯一出口，堆栈净化，时序压噪，内存卫生。
6. **能力层**：模块引擎（老 Xposed API 与 libxposed 102，LSPlant + ShadowHook）、伪装引擎（设备、定位、网络、传感器、WebView）、槽位隔离墙、快照与加密（`oast-snapshot`：按块加密去重，清单也加密，恢复先写临时目录再改名）。
7. **诊断层**：槽位、内存、延迟、崩溃和探针报告。诊断台在 App 内，探针和基准只留本机。

### 系统调用层现状

- 过滤器：检查 AArch64、门页按 IP 豁免、其余按表 Trap，装到进程全部线程；装失败会恢复原来的 SIGSYS 处理函数。
- 分发：路径归一化不分配；共管 20 个号：ioctl、openat、openat2、newfstatat、statx、faccessat、faccessat2、readlinkat、chdir、mkdirat、unlinkat、symlinkat、linkat、renameat、renameat2、fchmodat、fchownat、utimensat、execve、execveat。未知调用直通并记账。
- 虚拟文件面：合成文件用 memfd 交回；写、创建、截断、追加和目录标志按情形回 `-EACCES` 或 `-ENOTDIR`；wlan0 的地址、掩码、标志和 MAC 走 ioctl 应答。计数分直通、改写、模拟、拒绝、未知、出错六类，未知调用另有固定槽账本。
- exec：socketpair 递参数和 0/1/2 号 fd。getprop、cat、echo、id、whoami、uname，以及 sh -c 里的单条简单命令直接回答；toybox、toolbox 只认这些探测；陌生 sh 命令和系统二进制不代真跑。槽位里的其他程序由帮手 fork 工人执行，环境、标准输入输出和退出码原样带回；同一时刻只放一个 exec 过通道，锁用门页 futex 等。
- 还没补的口子：工人进程在过滤器和槽位视图外，只靠宿主沙箱兜底；相对路径和 dirfd 相对路径不过滤，直接交内核；普通系统调用里没命中的 /proc、/sys 路径仍直通内核；槽位里的绝对符号链接可能绕出重定向，得补 openat2 约束；合成文件是 memfd，/proc/self/fd 能看到名字；门页在进程映射里可见，新内核靠 mseal 封住重映射，老内核没这层；exec 数据总上限 8 KiB，最多 64 个参数、64 个环境变量；帮手只答常见探测，不是完整 shell。

### binder 层现状

- 入口：只认 `BINDER_WRITE_READ`，其他 ioctl 直通。读写命令按首部协议表解析，不假设 8 字节对齐；写流或读流遇到不认识的命令就停下，不碰后面的字节。
- Parcel：String16 逐个核对长度、UTF-16 合法性、结尾 0 和对齐填充，改过的串把填充清零。身份按 exact、组件、authority、进程名和三种 URI（`content://`、`android.resource://`、`package:`）匹配，只改整串或固定边界前缀；已经是目标身份的串跳过，接口描述符永不参与改写。
- 容器：长度加 `0x4c444e42` 魔数的嵌套 Bundle、内容以 `0x40000000` 开头的常见 AIDL Parcel 字节数组当不透明容器，不扫里面的字符串；外层 offsets 指向容器里的 binder 对象仍照常翻句柄。
- 句柄和缓冲：128 槽缓冲池记入站换出的临时映射，收到 `BC_FREE_BUFFER` 时换回原 binder 缓冲并解除映射；256 槽句柄池双向映射，虚拟句柄从 `0x6000_0000` 起，0 号不映射。目标句柄、对象句柄、`INCREFS`/`ACQUIRE`/`RELEASE`/`DECREFS` 和死亡通知都翻译，FD 和 FDA 原样保留。
- 性能：4 KiB 以内 Parcel 和 2 KiB 以内写命令流在栈上处理；只有真要换输出缓冲时才 mmap 临时页，全部经门页调内核。
- 规则：`RuleTable::default()` 是 SAFE，不碰裸 `包名.xxx`，可按接口或事务号覆盖成 NONE、PACKAGE、ALL 等；`add_generated` 接 `oast-aidlgen` 的常量表。
- 边界：不透明容器只保句柄，不改里面的字符串；其他没有特征头的 byte[] 里恰好成帧的包名仍可能被通用扫描命中，需要精确 schema 才能完全关死；SG/PTR 外部缓冲内容不改写，只平移 offsets；缓冲池满时放弃这条回包的改写，句柄池只增不回收；32 位 binder ABI 还没接。

## 分层不变量

- 内核看到的 uid 永远是宿主真实 uid。只改写包名、进程名、路径和内容。
- 所有层读同一个 World State，不各自维护「真相」。差分 Oracle 定期两两对表。
- 生产路径不改系统库文本。`oast-binder` 的终态是靠 seccomp 接住 `ioctl` 后原地改 Parcel，不在代码里挖洞。
- 遇到不认识的系统调用号，不放行也不杀，原样交回内核并记账。新系统版本上线先看账本，再补规则。

## 数据目录

```
/data/user/0/<宿主>/oast/
  state.db
  apks/<sha256>.apk
  modules/<pkg>.apk
  run/pool-N.json
  slots/<id>/data/
  slots/<id>/snapshots/index/<id>.idx
  slots/<id>/snapshots/objects/<xx>/<id>.obj
```

外部存储落在宿主的外部目录下。分区存储之后，没有别的合法位置。

## 依赖

LSPlant、ShadowHook、jni、libc、serde、serde_json、rusqlite、sha2、chacha20poly1305、zeroize、thiserror。

## 语言规则

Rust edition 2024，最低 1.88。`unsafe extern "C" {}`、`#[unsafe(no_mangle)]`、`UnsafeCell` 这几条按 2024 的规矩写。库代码不用 `unwrap`，`unsafe` 块旁边写清凭什么安全。

Kotlin 只碰框架层，不碰内存布局。所有跨进程数据都过 Rust。
### 壳、JNI 和进程池现状

- 占位组件：构建期由 app 的 `generateOastStubs` 按 `oast-stubgen` 的口径生成 2048 个 Activity、512 个 Service、128 个 Provider 和 `:p0` 到 `:p15` 十六条进程声明，源码和清单只落 `build/generated`。Activity、Service、Provider 分别继承 `ProxyActivity`、`ProxyService`、`ProxyProvider`。
- JNI：`oast-jni` 编成 `liboastxx.so`。桥只递字符串、字节数组、整数和布尔；状态库句柄在 Rust 侧登记，槽位增删改查、World State 生成和工人进程运行时安装都在 Rust 里做。错误转成 `IllegalStateException`，Rust panic 在 FFI 边界拦住。
- 进程池：主进程按「槽位 + 虚拟进程」稳定哈希选池，池租约放 `oast/run/pool-N.json`，写入走临时文件加原子改名，外面套文件锁。pid 写回后用 `ActivityManager` 和自己的 pid 表判活；同槽同虚拟进程复用已活着的池，池满返回明确错误。工人进程在 `OastApplication` 启动时读租约，装过滤器前把导入 APK 硬链或复制到 `slots/<id>/data/base.apk`、写回 pid，再调 JNI 安装 SIGSYS 运行时；装完后不再碰宿主私有目录。
- 身份和状态：槽位档案改存 `state.db`，不再读写旧的 `slots.json`；32 字节身份种子用 Android Keystore 的 AES-GCM 密钥裹住后存私有偏好，解密失败直接报错，不重新生成。宿主设备档案照真实 Build、屏幕、ABI、语言、时区抄一份交给 Rust，再由种子按槽位派生 android_id、序列号和 WiFi 三样。
- 壳：点分身卡片后主进程备好 APK 路径和租约，启动对应池的占位 Activity；`ProxyActivity` 校验 token、槽位号和池号后，从槽位 APK 读资源和类加载器、起虚拟 Application，把目标 Activity attach、create 后搬进自己的内容区。工人进程里的虚拟环境只开一份（`VirtualProcess`），Application、类加载器、资源由界面和 Service 共用；`ProxyProvider` 还是空实现，虚拟 Provider 只在工人进程里响应虚拟应用自己的调用，跨应用分享 URI 给外部应用不在支持范围。工人进程里的 `ActivityTaskRouter` 代理 ActivityTaskManager：虚拟应用自己发起的 startActivity 落在自己包里就换成本池的占位界面（原意图和目标类名随 extras 过去），指到外面的只换宿主包名照常放。`ActivityManagerRouter` 接着代理 ActivityManager：虚拟 Service 的 startService、stopService、bindService、stopSelf、startForeground 都落到同池同槽的占位 Service（按虚拟类名哈希挑占位类，占位 Service 按类名分账），前台服务只记类型不弹通知；虚拟应用自己发的广播不再递给系统，由进程内广播中心 `VirtualBroadcastCenter` 按 IntentFilter 匹配后直接派给动态接收器，有序广播排队等 finishReceiver，粘性广播留一份给注册时取，系统广播照常从系统进来；`VirtualContext` 给动态接收器套一层中转，把虚拟 Context 还给应用自己的 `BroadcastReceiver`。ContentProvider 虚拟调度也接上了：`ActivityManagerRouter` 截住 `getContentProvider`，自己包里的 authority 交给 `VirtualProviders` 按清单里声明的 provider 现建实例、调 `attachInfo` 跑 `onCreate`，再把它的 `IContentProvider` 塞进 `noReleaseNeeded` 的 `ContentProviderHolder` 交回；`refContentProvider`、`removeContentProvider` 和 `appNotRespondingViaProvider` 对本地假 connection 直接吞掉；清单解析器补了 `<provider>`（含 enabled、initOrder）和它肚子里的 `<meta-data>`，`<application>` 下的 `<meta-data>` 也一并塞进 `ApplicationInfo.metaData`（资源 id、整数和字符串都带上）；Provider 像真系统一样在 `Application.onCreate` 之前按 initOrder 从大到小全建好，`VirtualPackageManager` 的 `resolveContentProvider`、`getProviderInfo`、`queryContentProviders` 照这份表回答，FileProvider、androidx.startup 这类查 meta-data 才能工作的能走通。虚拟环境在跑 `Application.onCreate` 之前就挂出来，应用一起手就查自己的 Provider 不会重入开第二份环境。PendingIntent、AlarmManager 和 JobScheduler 的虚拟调度也补上了：`ActivityManagerRouter` 截住 `getIntentSender`、`getIntentSenderWithFeature`、`cancelIntentSender`、`sendIntentSender`、`getInfoForIntentSender` 和取消监听注册，`VirtualPendingIntents` 按宿主包名在系统里留一条真记录（target binder 才能正常进 Parcel），创建参数自己留底；发送时不递系统，广播进 `VirtualBroadcastCenter`，Service 换成同池占位 Service，Activity（含按虚拟包名解析的隐式意图）换成占位 Activity；cancel、FLAG_ONE_SHOT、FLAG_CANCEL_CURRENT、FLAG_UPDATE_CURRENT、取消监听以及 getCreatorPackage、getCreatorUid、isImmutable、isActivity 这类查询都按虚拟世界回答，外部 PendingIntent 原样透传。`VirtualContext.getSystemService` 给 `ALARM_SERVICE` 和 `JOB_SCHEDULER_SERVICE` 各发一个真框架壳（反射建 `AlarmManager` 和 `JobSchedulerImpl`），背后是 `VirtualAlarmManager` 和 `VirtualJobScheduler`：闹钟支持 PendingIntent 与 OnAlarmListener 两种，RTC 跟系统墙钟、ELAPSED 跟开机时长，支持重复、window 起点、remove/removeAll、canScheduleExactAlarms 返回 true，主线程 Handler 计时到点自己派发；Job 按虚拟包名排期，约束看宿主真实充电、电量、Doze、存储和网络状态，到点把虚拟 `JobService` 在占位进程里 attach、create、onBind 起来跑，`IJobCallback` 自己实现，dequeueWork/completeWork、jobFinished、onStopJob 重排、退避、周期、十分钟超时和取消都走通，getPendingJob、getAllPendingJobs、getStartedJobs、getPendingJobReason 照实回答，包名不是虚拟包的直接拒。边界：静态清单 BroadcastReceiver 还没虚拟化，PendingIntent 广播只到动态接收器和进程内广播中心；Job 不落盘，工人进程被杀后不会自己复活；深度休眠里准点唤醒和通知栏点击 PendingIntent 不经过虚拟进程的拦截。
- 边界：进程池固定 16 个并发虚拟进程，满了拒绝；一个池同一时刻只跑一个槽位的一套虚拟进程；原生库目前只打 `arm64-v8a`，32 位 ABI 没接；装好过滤器后工人进程连宿主自己的私有目录也进不去，宿主框架后续如果需要临时文件或 code_cache 得走白名单或门页。
