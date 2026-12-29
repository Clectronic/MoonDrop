# Moonlight 串流窗口文件拖放

本补丁固定在 [moonlight-qt v6.2.0](https://github.com/moonlight-stream/moonlight-qt/tree/v6.2.0)（`de2467e433821664cdd2224aad8c89a625be1ad9`）。上游使用 qmake，`app/app.pro` 已包含 Qt Network。补丁只修改该项目文件和 `app/streaming/session.cpp`，新增 `moondrop_ipc.h` 与 `moondrop_ipc.cpp`，沿用 Qt 和 SDL2。

## 使用

先在客户端运行并登录 MoonDrop，确认目标设备可用。启动打过补丁的 Moonlight，进入串流后，将本机文件拖到串流窗口。建议使用**无边框窗口模式**。独占全屏或鼠标捕获可能影响桌面拖放，遇到这种情况可切回普通窗口。

```text
SDL_DROPBEGIN → SDL_DROPFILE × N → SDL_DROPCOMPLETE
              → MoonDropIpc::dispatchDropAsync → Qt 工作线程
              → POST http://127.0.0.1:<port>/v1/drop → 202 Accepted
```

一次拖放只提交一批路径。没有开始事件的单个文件立即提交。空路径和文本会被忽略，文件和文本事件的 SDL 缓冲区都会立即释放。进入事件循环前，客户端读取当前主机的 `activeAddress.address()`，地址为空时使用 `name`。请求示例如下。

```json
{"paths":["C:\\资料\\报告.pdf","C:\\资料\\照片.jpg"],"active_host_hint":"192.168.1.10"}
```

**`202 Accepted` 表示守护进程已将任务入队。** 传输结果请在 MoonDrop 查看。Moonlight 只发送路径和主机提示，文件内容由守护进程传输。

## 本地 IPC

SDL 线程只收集路径并尝试提交任务。专用 `QThreadPool` 最多同时处理两批。两个线程都忙时，新的批次会被丢弃，无等待队列或自动重试。工作线程每次重新查找 `ipc.json`，使用首个有效的端口（1–65535）和非空十六进制令牌。

- Windows 依次查找 `%LOCALAPPDATA%\MoonDrop\ipc.json` 和 `%PROGRAMDATA%\MoonDrop\ipc.json`。
- macOS 和 Linux 先查找 Qt 的 `AppLocalDataLocation/ipc.json`，再查找 `GenericDataLocation/MoonDrop/ipc.json`（守护进程默认的 XDG 或 Application Support 数据目录），最后回退到 `~/.local/share/MoonDrop/ipc.json`。重复路径只读一次。若守护进程只向自定义目录发布凭据，需确保上述位置之一也能发现有效凭据。

工作线程编码 JSON，用 `Authorization: Bearer <token>` 直接访问 IPv4 回环地址，禁用代理。连接、写入和读取 HTTP 状态行共用 **2 秒**时限。凭据缺失、守护进程离线或请求未获接受时只记录 SDL 日志，不弹窗，不记录令牌或路径。

## 验证补丁

从 MoonDrop 根目录执行以下命令。默认只需 PowerShell、Git 和 GitHub 网络访问。

```powershell
powershell -ExecutionPolicy Bypass -File patches\moonlight-qt\verify_patch.ps1
```

脚本浅克隆固定标签到唯一临时目录，核对提交，执行 `git apply --check`、应用补丁并显示四个文件的差异统计。它还检查主机字段、qmake 注册、SDL 内存释放、线程上限和新增代码中常见的阻塞调用，退出时清理克隆。目录内的 `.gitattributes` 使补丁在 Windows 上也保持 LF。

CI 在 Ubuntu 上额外运行原生检查，编译 IPC 源码和上游 `NvAddress`，并测试实际主机选择表达式的 IPv6 地址及名称回退。需要 C++17 编译器、`pkg-config`、`qt6-base-dev`、`libsdl2-dev` 和 PowerShell 7。

```sh
pwsh -File patches/moonlight-qt/verify_patch.ps1 -NativeCheck
```

Windows 也可加 `-NativeCheck`。请在 MSVC x64 开发者环境中将 Qt 6、QtCore、QtNetwork 和 SDL2 头文件目录加入 `INCLUDE`，库目录加入 `LIB`，运行时 DLL 目录加入 `PATH`。

## 构建 Windows x64 便携版

在 GitHub 的 **Actions → Build Moonlight-MoonDrop → Run workflow** 选择分支并运行。推送或提交 PR 修改 `patches/moonlight-qt/**` 或构建工作流也会触发。完成后在该次运行的 **Artifacts** 下载 `Moonlight-MoonDrop-Windows-x64.zip`，完整解压后运行 `Moonlight.exe`。MoonDrop 守护进程需单独运行，可从 **MoonDrop CI** 的 Windows 产物获取。

工作流沿用 [上游 Windows 构建配置](https://github.com/moonlight-stream/moonlight-qt/blob/v6.2.0/.github/workflows/build-win-mac.yml)，使用 `windows-2025`、Qt 6.12.0 和 MSVC 2022 x64，递归检出子模块，执行 `setup-deps.ps1` 和 `scripts\build-arch.bat Release x64`。构建时清空 `CI_VERSION` 以启用 `portable.dat`。直接上传上游生成的便携 ZIP，跳过需要 ARM64 的双架构安装包步骤。
