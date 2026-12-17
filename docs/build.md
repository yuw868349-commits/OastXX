# 构建

## 需要

- Rust stable 1.85 或更高
- Android SDK：platform 36、build-tools 36
- Android NDK r27 或更高
- JDK 17
- Gradle 8.13 或更高

## Rust

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi
cargo build --workspace --release --target aarch64-linux-android
cargo clippy --workspace --all-targets -- -D warnings
```

NDK 路径通过 `ANDROID_NDK_HOME` 给出。链接参数在接入 NDK 后由 `.cargo/config.toml` 提供。

## 宿主

```sh
./gradlew :engine:assembleDebug :app:assembleDebug
```

本机没有 Gradle 时先生成 wrapper：

```sh
gradle wrapper --gradle-version 8.13
```

## 生成器

```sh
cargo run -p oast-stubgen -- --out build/stubs.xml
```

## 测试

测试、探针、基准、fuzz 都不在仓库里。本机另建目录，用路径依赖接进来跑。仓库里的源码不写 `#[test]`。

## 发版

打 tag，CI 或本机构出 APK 和 so，挂到 GitHub Releases。二进制不进 Git。