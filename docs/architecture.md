# 架构

OastXX 把「装别的 App 进来跑」拆成七层。上层负责像安卓，底层负责不像虚拟环境。

## 七层

1. **壳与调度（Kotlin）**：Activity、Service、Provider 代理，进程池 `:p0` 到 `:p15`，虚拟 App 的 Job、Alarm、Work 由宿主代管。
2. **binder 层（Rust）**：Parcel 编解码、事务规则、对象池。规则由 `oast-aidlgen` 生成，终态走 SIGSYS 无痕转发。
3. **系统调用层（Rust）**：SIGSYS 同线程接管，无监听 fd、无 broker。路径、身份、网络几类才拦，其余直通。exec 由预先 fork 的干净帮手代跑，探测命令直接答 World State。
4. **虚拟世界层（Rust）**：`oast-vfs` 合成 `/proc`、`/sys` 只读文件面和路径重定向；属性区换头由它统管；`oast-core` 的 World State 是唯一事实源。
5. **隐身层（Rust）**：`oast-elf` 读 ELF、排装载页、匿名 mmap 映射并收段权限与 RELRO；解动态段、GNU/SysV 符号哈希、RELA/RELR、Android APS2 打包重定位、初始化数组和 TLS；重定位按 AArch64 规则写入，ifunc、TLS 和外部符号走装载器回调。`Linker` 按 `DT_NEEDED` 排依赖图，统一映射全部镜像，做跨镜像符号和抢占、两阶段 ifunc 解析、静态 TLS 布局与 TLSDESC 解析 stub，再按依赖顺序调度 `DT_INIT`、`init_array` 和析构。`UnwindTable` 解 `.eh_frame_hdr`、CIE/FDE、CFI 指令和常用 DWARF 表达式，按 pc 算 CFA、寄存器规则和 LSDA，也记 AArch64 PAC 的 RA 状态翻转。人格函数和 landing pad 执行、实际栈回退、PAC/BTI 校验还得补齐。生产路径零文本补丁，身份解析唯一出口，堆栈净化，时序压噪，内存卫生。
6. **能力层**：模块引擎（老 Xposed API 与 libxposed 102，LSPlant + ShadowHook）、伪装引擎（设备、定位、网络、传感器、WebView）、槽位隔离墙、快照与加密（`oast-snapshot`：按块加密去重，清单也加密，恢复先写临时目录再改名）。
7. **诊断层**：槽位、内存、延迟、崩溃和探针报告。诊断台在 App 内，探针和基准只留本机。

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
  slots/<id>/data/
  slots/<id>/profile.json
  slots/<id>/snapshots/index/<id>.idx
  slots/<id>/snapshots/objects/<xx>/<id>.obj
```

外部存储落在宿主的外部目录下。分区存储之后，没有别的合法位置。

## 依赖

LSPlant、ShadowHook、jni、libc、serde、serde_json、rusqlite、sha2、chacha20poly1305、zeroize、thiserror。

## 语言规则

Rust edition 2024，最低 1.85。`unsafe extern "C" {}`、`#[unsafe(no_mangle)]`、`UnsafeCell` 这几条按 2024 的规矩写。库代码不用 `unwrap`，`unsafe` 块旁边写清凭什么安全。

Kotlin 只碰框架层，不碰内存布局。所有跨进程数据都过 Rust。