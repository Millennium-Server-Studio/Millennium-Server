<p align="center">
  <img src="assets/logo.png" alt="Millennium Server" width="220">
</p>

<h1 align="center">Millennium Server</h1>

<p align="center">
  <b>面向 Unity 客户端的网络协议研究与互操作 · 原创服务端模拟器 · C++20</b>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue" alt="License: AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/language-C%2B%2B20-00599C" alt="C++20">
  <img src="https://img.shields.io/badge/scope-research%20%26%20interoperability-lightgrey" alt="research">
</p>

---

## 重要声明

> 在使用、Fork 或分发本项目之前，请务必阅读以下声明。

- **非官方、无隶属。** 本项目是独立的第三方研究与互操作实现，与相关游戏的任何开发、发行、运营方（包括但不限于 NEXON、NEXON Games、悠星 / Yostar 等）**均无任何官方隶属、授权、合作或背书关系**。
- **关于悠星（Yostar）。** 悠星是相关作品部分区域版本（如国服、日服）的代理发行方，其中日服正逐步转为 NEXON 本家直接运营。本声明所称"与悠星无关"，指的是**与悠星官方无任何隶属或授权关系**；而作为一个协议互操作研究项目，我们**未来计划在条件允许时扩展对其他发行版本的支持**（目前尚未开始）。
- **不是逆向 / 破解源码的分发。** 本仓库**不包含**任何从游戏客户端或官方服务端反编译、还原、提取出来的源代码，也**不包含**游戏本体、美术 / 音频资源、数据表、官方密钥或任何专有二进制文件。仓库中的每一行代码都是**独立编写**的，可在不附带任何游戏内容的前提下自行编译。
- **只参考公开的协议行为。** 实现过程中参考的是客户端与服务端之间**可观测的通信行为**——协议编号、字段命名、报文结构、加密算法的输入输出等**事实层面的互操作性信息**（此类信息通常不受版权保护），而非受保护的代码表达。我们据此以自有方式重新实现，**不复制任何第三方代码（包括其他同类开源项目）**。
- **仅供学习与研究。** 本项目用于网络协议学习、服务端技术研究与个人自托管的互操作性实验，**严禁用于任何商业用途**，亦请勿用于干扰、攻击或损害任何在线服务。
- **侵权即删 / Takedown。** 若相关权利人认为本项目的内容侵犯了您的合法权益，请通过仓库的 [Issues](https://github.com/Millennium-Server-Studio/Millennium-Server/issues) 与我们联系。我们在收到有效通知后，将**第一时间移除相关内容或删除整个仓库**。

## 关于

Millennium Server 是一个使用 **C++20** 从零编写的**服务端模拟器 / 网络协议实现**，用于研究与互操作目的。它复现了一类由 Unity 引擎构建、通过在线平台分发的客户端在**建立连接、账号会话与业务请求**时所依赖的公开通信协议，使研究者能够在本地自托管环境中观察、调试并学习这类系统的交互方式。

从工程角度，本项目实现了如下链路：

- **连接引导**：接管客户端启动时获取的服务配置，将连接目标指向本地，用于观察客户端的引导流程。
- **账号 / 会话**：实现客户端 SDK 相关的配置、账号链接与会话建立接口，用于研究登录握手。
- **业务网关**：实现一套自定义二进制协议（会话加密、排队握手及若干业务消息），用于研究此类网关的设计。
- **本地重定向**：提供可逆的本地重定向 / 适配工具，便于在隔离环境中进行协议分析。

### 设计原则

- **完全原创实现**：所有代码均为独立编写，仅参考可观测的协议行为（互操作性事实），**不复制、不反编译、不搬运**任何客户端、官方服务端或其他项目的源码。
- **干净仓库**：不包含游戏本体、美术 / 音频资源、数据表、官方密钥或任何专有二进制；仓库内容均可独立编译。
- **可验证**：核心逻辑配有单元测试与 HTTP 端到端测试，`make test` 可一键运行。

## 功能状态

| 模块 | 说明 | 状态 |
| --- | --- | --- |
| 连接引导 | 服务配置下发、连接组回填本机地址 | ✅ |
| SDK 配置 | 时间同步、名单查询、平台配置、应用信息、地区、推送策略等 | ✅ |
| Toy SDK | 进入、票据登录、条款、NPSN 加密的若干接口 | ✅ |
| IAS / IMS | 登录链接、票据、游戏令牌、主账号链接、校验等 | ✅ |
| 网关握手 | 加密握手、排队票据、认证票据、等待队列 | ✅ |
| 业务消息 | 账号、角色、物品、邮件、编队、咖啡厅、商店、记忆大厅等 | ✅ |
| 本地适配 | 客户端公钥适配（自动 / 手动，可还原） | ✅ |
| 重定向工具 | 本地捕获模式重定向插件 | ✅ |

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

首次运行会在 `data/` 下生成 SQLite 数据库与本地密钥。管理 API 位于 `/api/admin`，未配置 `adminKey` 时仅允许本机访问。

配置通过 `config.json`（或 `--config`）提供，常用字段见 `config.example.json`。

### 本地适配命令行

```bash
millennium-server --patch-client  <客户端安装目录> --data-dir data   # 写入本地公钥
millennium-server --restore-client <客户端安装目录> --data-dir data   # 还原原始内容
```

## 目录结构

- `src/`：网关、协议、存储、加密、账号 / 会话接口、本地适配。
  - `gateway.cpp`：自定义协议编解码、会话加密、握手。
  - `handlers.cpp`：按消息号分发的业务处理器。
  - `ias.cpp` / `toy.cpp` / `sdk.cpp`：账号与会话链路。
  - `client_patch.cpp`：客户端本地适配（可逆）。
  - `config.cpp` / `storage.cpp`：配置与 SQLite 存储。
- `tests/test_main.cpp`：单元与 HTTP 端到端测试。
- `tools/redirect_client.py`：本地重定向插件。
- `third_party/`：nlohmann/json、cpp-httplib（各自许可证见其目录）。

## 测试

```bash
make test
```

覆盖编码 / 加密、协议表、结算、网关编解码与握手、邮件 / 货币 / 账号生命周期、账号与会话接口、完整登录链路、并发与重启持久化。

## 许可证

本项目基于 **[GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE)** 发布。

- 你可以自由地使用、修改、分发本项目。
- 若你分发修改后的版本，或将其作为网络服务提供，必须以相同许可证公开对应的源代码。
- 完整条款见仓库根目录的 [LICENSE](LICENSE) 文件。

## 致谢

- [nlohmann/json](https://github.com/nlohmann/json)：JSON 库。
- [cpp-httplib](https://github.com/yhirose/cpp-httplib)：HTTP 库。
- [mitmproxy](https://mitmproxy.org/)：本地流量分析。

> 本项目仅供学习与研究，非官方、与任何开发 / 发行 / 运营方无隶属或授权关系，且不是逆向 / 破解源码的分发。相关作品名称、商标与版权均归其权利人所有。如涉侵权请联系，我们将在收到有效通知后第一时间处理。
