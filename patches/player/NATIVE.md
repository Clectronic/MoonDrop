# MoonDrop 3.0 轨道 P 原生依赖

本轮证据仅覆盖独立构建和 SDK 探针。工作目录为 `F:\moondrop-build-cache`。所有路径均相对该目录。源码和依赖归档保持上游原样。

## 编译输入

| 组件 | 版本或提交 | 位置 |
| --- | --- | --- |
| vcpkg | 41536654189961b6bf8ff603207f7efc2cf98ca3 | `vcpkg` |
| OpenSSL / Expat | 3.5.10 / 2.11.0 | `vcpkg\installed\x64-windows-static-md` |
| moonlight-common-c | b9260364ceec3cdf41cd617aab11a7a0bdbdbc6c | `protocol-src` |
| enet | dc2b340ad5014bdda041b331a118410569475e04 | `protocol-src\enet` |
| nanors | 5c1685d972b1b8c9d1d11891d13b446b38d37415 | `protocol-src\nanors` |
| FFmpeg | n9.1-63-g97bfcd7fe3-20261226 | `deps\ffmpeg` |
| Opus | opus 0.4.0 / opusic-sys 0.7.9 | Cargo 独立锁文件，bundled |
| 编译器 | VS 2022 BuildTools 14.44.35207，x64 /MD | Windows SDK 10.0.26100.0 |
| CMake / Ninja | 3.31.6-msvc6 / 1.12.1 | vcpkg 内部另用 4.5.1 / 1.13.2 |

## 链接证据

[文件哈希与实际链接命令](./native-dependencies.json) 同时保存了 CMake File API 输出、编译参数、FFmpeg 导入表和验证命令退出码。Ninja 的原始链接命令保存在 `build\protocol\x64-Release\player-link.txt`。项目加载 `tmp-player\probe.cmake` 后从 expat::expat 导入 XML_STATIC 并添加独立探针，未修改上游源码。上游 enet 存在 MSVC C5287 枚举类型警告。

另以 `/WHOLEARCHIVE:moonlight-common-c.lib` 强制纳入协议库对象，与 enet.lib、libexpatMD.lib、libssl.lib、libcrypto.lib、ws2_32.lib、winmm.lib、crypt32.lib、advapi32.lib、user32.lib、bcrypt.lib 链接。探针在空目录运行，验证了一次性 RSA-2048 客户端证书 CN、配对首个请求与取消后的 LI_PS_MISSING_RESP、corever=1 和两项静态依赖的运行时版本。没有对真实目标发请求。探针源文件与输出位于 `tmp-player\native-link.c`、`tmp-player\native-probe.txt` 和 `tmp-player\native-link.map`。

## 交付状态

当前仅有独立 Cargo 工程骨架与原生依赖。技能要求的本机 8352 网关不可用，未调用编码模型。Rust 1.100.1 下 Clippy 退出码为 0，Cargo 提示有未使用的依赖。cargo test 运行 0 个测试。指定的 3 个集成目标尚未建立，组合命令退出码为 101。U-K01 至 U-K07、U-P01 至 U-P05、U-A01 至 U-A02、U-D01 至 U-D02 均未验收。命令输出在 `tmp-player\track-p\evidence`。

## FFmpeg 运行时

[固定归档](https://github.com/FFmpeg-Builds/FFmpeg-Builds/releases/download/autobuild-2026-12-26-12-40/ffmpeg-n9.1-63-g97bfcd7fe3-win64-lgpl-shared-9.1.zip) 长度 84,704,248 字节，完整 SHA-256 为 `c87b9288b5b292f679f3da9ee9a2db9a32fada9166c6f491326b463c5e375494`。

从 `avcodec-63.dll` 和 `avutil-61.dll` 的导入表递归展开，另需 `swresample-7.dll`。这三个 DLL 已在空工作目录和仅 Windows 系统 PATH 下通过 SDK 链接探针。版本为 libavcodec 63.24.101、libavutil 61.19.100。未引入 swscale。完整 Windows 系统 DLL 列表在 `tmp-player\ffmpeg-runtime.json`。

归档原始 `.lib` 会触发 LNK4199，导致链接器忽略延迟加载。保留原始文件，使用同一归档的 `.def` 经 x64 MSVC 生成 `deps\ffmpeg\msvc` 下的导入库。复现命令在此目录运行。

```powershell
lib.exe /nologo /machine:x64 /def:..\lib\avcodec-63.def /name:avcodec-63.dll /out:avcodec.lib
lib.exe /nologo /machine:x64 /def:..\lib\avutil-61.def /name:avutil-61.dll /out:avutil.lib
```

最终可执行文件仍需链接 delayimp.lib 并指定 `/DELAYLOAD:avcodec-63.dll /DELAYLOAD:avutil-61.dll`，用 `dumpbin /dependents` 复核 delay load 区。Rust 库自身的链接参数不能替最终可执行文件完成这一步。发布时必须在首次调用前校验映像目录内文件的哈希并使用安全的绝对路径加载。

## 本机验收范围

- `tmp-player\sdk-abi.txt` 记录 MSVC 下 C 结构大小及关键偏移。AVFrame 为 424 字节，DECODE_UNIT 为 64 字节。Rust 仍须通过桥的 ABI 表独立比对。
- `tmp-player\media` 保存 640×360、60 fps 的本地色条码流和校验文件。H.264、HEVC 和 AV1 8 位 4:2:0 各 12 帧、AV1 10 位 4:2:0 三帧均通过 FFmpeg CLI 的 D3D11VA 与 CPU 逐帧 SHA-256 对照。测试探针单独回读。没有验证 DirectSample、GpuCopy、渲染器或显示延迟。
- AV1 4:4:4 的 8 位与 10 位都在本机 D3D11VA 初始化失败。libdav1d 参考路径各产生 3 帧。禁用未经验证的 4:4:4 硬解宣称。
- 上游 `RtspConnection.c` 允许缺失加密能力，`SdpGenerator.c` 有条件启用加密。接入时必须在 DESCRIBE 后、SETUP 前核验协议类型、服务端版本和音视频加密能力，并在连接前拒绝非预期地址或非 rtspenc 的会话 URL。上游 `Connection.c` 在 connectionStarted 前主动移动鼠标两次。未经处理不能宣称首帧前输入已封锁。
- `MODIFIER_EXTENDED` 是 `LiSendKeyboardEvent2` 的 modifiers 位，flags 字段另有意义。扩展位用于区分两个 Enter。
- 只读了用户给出的文档范围。第 625 行结束于 U-D01。U-D02 需依据同范围的拖放限制和 I-D 明确队列满、阻塞、拒绝和取消等边界。
