<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/icon-white.png">
    <img src="docs/icon-black.png" width="132" alt="OastXX">
  </picture>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: GPL-3.0" src="https://img.shields.io/badge/license-GPL--3.0-F2B866?style=flat-square&labelColor=0B0C0F&logo=gnu&logoColor=F2B866"></a>
  <img alt="Android 15 / 16" src="https://img.shields.io/badge/Android-15%20%7C%2016-3DDC84?style=flat-square&labelColor=0B0C0F&logo=android&logoColor=0B0C0F">
  <img alt="ROOT not required" src="https://img.shields.io/badge/ROOT-not%20required-D9A441?style=flat-square&labelColor=0B0C0F">
  <img alt="Rust 2024" src="https://img.shields.io/badge/Rust-2024-CE412B?style=flat-square&labelColor=0B0C0F&logo=rust&logoColor=FFFFFF">
  <br>
  <img alt="Multi-instance" src="https://img.shields.io/badge/multi--instance-yes-8ED6C0?style=flat-square&labelColor=0B0C0F">
  <img alt="Per-slot isolation" src="https://img.shields.io/badge/isolation-per%20slot-6FA8DC?style=flat-square&labelColor=0B0C0F">
  <img alt="Xposed and libxposed 102" src="https://img.shields.io/badge/modules-Xposed%20%2B%20libxposed%20102-B7A2E8?style=flat-square&labelColor=0B0C0F">
  <img alt="Device, location and WiFi spoofing" src="https://img.shields.io/badge/spoof-device%20%C2%B7%20location%20%C2%B7%20WiFi-E8A08C?style=flat-square&labelColor=0B0C0F">
</p>

# OastXX

不想 root，也不想把手机折腾成一锅粥。

OastXX 干的事很直接：把手机里已经装好的 App 请进来跑，或者直接丢个 APK 给它。同一个 App 能开好几份，各过各的，数据不串门。分身有自己的定位、WiFi 和设备信息，Xposed 模块也能单独挂。

一个 App，几套日子。谁都别打扰谁。

## 怎么用

1. 装上 OastXX.apk，打开
2. 点「添加应用」，从手机里挑 App，或者直接选一个 APK
3. 点开用。长按图标管理分身：复制、改伪装、配模块

机器得是 Android 15 或 16，arm64。