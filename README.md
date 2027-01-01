<p align="center">
  <img src="assets/logo.png" alt="Millennium Server" width="220">
</p>

<h1 align="center">Millennium Server</h1>

<p align="center">
  <b>《蔚蓝档案》(Blue Archive) Steam 国际版的原创开源私服 · C++20</b>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue" alt="License: AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/language-C%2B%2B20-00599C" alt="C++20">
  <img src="https://img.shields.io/badge/platform-Windows%20x64-lightgrey" alt="Windows x64">
</p>

---

## 重要声明

> 请在使用、Fork 或分发本项目之前，务必阅读以下声明。

- **与悠星（Yostar / 上海悠星）无关。** 悠星是《蔚蓝档案》日服、繁中服等**移动端**版本的发行运营方。本项目针对的是由 **NEXON Games** 在 **Steam** 平台发行的国际版（Global）客户端，与悠星及其运营的服务器、客户端**没有任何关系**，不使用、不依赖、也不针对任何悠星版本。
- **不是逆向游戏源码的分发。** 本仓库**不包含**任何从游戏客户端或官方服务器反编译、还原出来的源代码，也**不包含**游戏本体、美术/音频资源、`FlatData` 数据表、官方私钥或任何专有二进制。仓库里的每一行代码都是**独立编写**的。
- **只参考公开的协议行为。** 我们在实现过程中参考的是客户端与服务器之间**可观测的通信行为**——协议编号、字段命名、报文结构、加密算法的输入输出等事实层面的信息（这些属于互操作性所需的信息，而非受版权保护的代码表达）。我们据此用自己的方式重新实现，绝不复制任何第三方（包括其他私服项目）的代码。
- **仅供学习与研究。** 本项目用于网络协议学习、私服技术研究与个人自托管体验，**严禁用于任何商业用途**，也请勿用它干扰或损害官方服务。使用本项目产生的任何后果由使用者自行承担。
- **与 NEXON / NEXON Games 无关联。** 本项目不是官方产品，与 NEXON、NEXON Games 没有任何隶属、授权或背书关系。《蔚蓝档案》《Blue Archive》等相关商标与版权归其权利人所有。

## 关于

Millennium Server 是一个面向《蔚蓝档案》(Blue Archive) **Steam 国际版**客户端的**原创开源私服**，使用 **C++20** 从零编写。

项目的目标是让真实的官方 Steam 客户端能够连接并游玩一个由社区自托管的服务器。为此我们实现了从客户端启动、账号登录到进入游戏网关的整条链路：

- **客户端引导**：接管客户端启动时获取的 `server_config`，把连接组（ConnectionGroups）指向本机，让客户端知道该连哪里。
- **SDK / 账号登录**：实现 Nexon SDK 的配置引导、Toy SDK、IAS/IMS 账号链接等接口，完成官方客户端的登录前置流程。
- **游戏网关**：实现 MX 协议的排队握手与会话加密，以及账号、角色、物品、邮件、编队、咖啡厅等游戏协议。
- **客户端适配**：提供客户端元数据公钥补丁与 mitmproxy 重定向插件，把客户端网关流量导到本机。

### 设计原则

- **完全原创实现**：所有代码均为独立编写，仅参考官方客户端与服务器之间**可观测的协议行为**（协议号、字段名、报文结构、加密算法的输入输出等互操作性事实），**不复制、不反编译、不搬运**任何游戏代码、官方服务器代码或其他私服项目的源码。
- **干净仓库**：不包含游戏客户端、美术/音频资源、`FlatData`/`ExcelDB` 数据表、官方密钥或任何专有二进制；仓库内容均可独立编译。
- **与悠星无关**：仅面向 NEXON Games 发行的 Steam 国际版，不涉及悠星运营的移动端版本。
- **可验证**：核心逻辑配有单元测试与 HTTP 端到端测试，`make test` 可一键运行。

> 本项目仅供学习与研究使用，与 NEXON / NEXON Games 无任何关联。请勿用于商业用途。

## 功能状态

| 模块 | 说明 | 状态 |
| --- | --- | --- |
| 客户端引导 | `server_config`、ConnectionGroups 回填本机地址 | ✅ |
| SDK 配置引导 | `na_time_sync`、`na_grclist_query`、GTable、appdetails、country、push-policy 等 | ✅ |
| Toy SDK | `enterToy` / `signInWithTicket` / `terms` / NPSN 加密的 `getPolicyList` 等 | ✅ |
| IAS / IMS | login/link、ticket、game-token、primary-link、verify 等 | ✅ |
| 网关握手 | `Queuing_GetCryptoKeys` / `GetTicket` / `GetAuthTicket` / `ProcessWaitingQueue` | ✅ |
| 账号协议 | `Account_CheckNexon` / `Account_Auth` / `Account_LoginSync` / 教程 / 生日等 | ✅ |
| 游戏协议 | 角色、物品、邮件、编队、咖啡厅、商店、记忆大厅、收藏等 | ✅ |
| 客户端补丁 | 元数据网关公钥补丁（自动/手动，可还原） | ✅ |
| 重定向插件 | mitmproxy 本地捕获模式，接管网关与 SDK 域名 | ✅ |

## 构建

依赖（MSYS2 mingw64）：

```bash
pacman -S mingw-w64-x86_64-gcc mingw-w64-x86_64-openssl mingw-w64-x86_64-zlib mingw-w64-x86_64-sqlite3 make
```

第三方头文件已内置在 `third_party/`（nlohmann/json、cpp-httplib），无需额外下载。

```bash
export PATH="/c/msys64/mingw64/bin:/c/msys64/usr/bin:$PATH"
make            # 生成 build/millennium-server.exe
make test       # 生成并运行测试
make run        # 直接运行
```

## 运行

```bash
./build/millennium-server.exe --host 127.0.0.1 --port 8080 --data-dir data
```

首次运行会在 `data/` 下生成 SQLite 数据库与网关 RSA 私钥。管理 API 位于 `/api/admin`，未配置 `adminKey` 时仅允许本机访问。

配置通过 `config.json`（或 `--config`）提供，常用字段见 `config.example.json`。

### 客户端补丁命令行

```bash
millennium-server --patch-client  <客户端安装目录> --data-dir data   # 写入自研网关公钥
millennium-server --restore-client <客户端安装目录> --data-dir data   # 还原官方公钥
```

## 真机联调

要把 Steam 客户端接到本机，需要两步：

1. **换网关公钥**：在 `config.json` 中设置

   ```json
   { "autoPatchClientMetadata": true,
     "clientInstallDir": "D:/SteamLibrary/steamapps/common/BlueArchive" }
   ```

   服务端启动时会把自研的 4096 位网关公钥写进客户端的 `global-metadata.dat`（三段 272/272/255 字节），停止时自动还原；关闭前会留下 `<dataDir>/client_metadata_patch.json` 状态文件。

2. **重定向流量**：用 mitmproxy 以本地捕获模式运行 `tools/redirect_client.py`：

   ```bash
   mitmproxy --mode local:BlueArchive.exe -s tools/redirect_client.py
   ```

   插件会把官方网关 5100 端口、CloudFront 的 `server_config` 以及 Nexon SDK 域名重写到本机服务端，其余流量（资源 CDN、Steam 等）原样放行。

   然后从 Steam 启动游戏即可。

## 目录结构

- `src/`：网关、协议、存储、加密、SDK/玩具/IAS 登录接口、客户端补丁。
  - `gateway.cpp`：MX 协议编解码、会话加密、握手。
  - `handlers.cpp`：按协议号分发的游戏协议处理器。
  - `ias.cpp` / `toy.cpp` / `sdk.cpp`：SDK 与账号登录链路。
  - `client_patch.cpp`：客户端元数据公钥补丁。
  - `config.cpp` / `storage.cpp`：配置与 SQLite 存储。
- `tests/test_main.cpp`：单元与 HTTP 端到端测试。
- `tools/redirect_client.py`：mitmproxy 重定向插件。
- `third_party/`：nlohmann/json、cpp-httplib（各自许可证见其目录）。

## 测试

```bash
make test
```

覆盖编码/加密、协议表、结算、网关编解码与握手、邮件/货币/账号生命周期、SDK/玩具/IAS 接口、完整登录链路（SDK→玩具→IAS→网关→Auth）、并发与重启持久化。

## 许可证

本项目基于 **[GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE)** 发布。

- 你可以自由地使用、修改、分发本项目。
- 若你分发修改后的版本，或将其作为网络服务提供，必须以相同许可证公开对应的源代码。
- 完整条款见仓库根目录的 [LICENSE](LICENSE) 文件。

## 致谢

- [nlohmann/json](https://github.com/nlohmann/json)：JSON 库。
- [cpp-httplib](https://github.com/yhirose/cpp-httplib)：HTTP 库。
- [mitmproxy](https://mitmproxy.org/)：本地流量重定向。

> 本项目仅供学习与研究使用，与 NEXON / NEXON Games 及悠星（Yostar）均无任何关联；仓库内容均为独立实现，不是逆向游戏源码的分发。《蔚蓝档案》《Blue Archive》等商标与版权均归其权利人所有。
