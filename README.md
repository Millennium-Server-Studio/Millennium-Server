<p align="center">
  <img src="assets/logo.png" alt="Millennium Server" width="220">
</p>

<h1 align="center">Millennium Server</h1>

《蔚蓝档案》(Blue Archive) Steam 版的原创开源私服，使用 C++20 编写。仅参考官方客户端的公开协议行为，从头实现；不包含任何游戏客户端、游戏资源或 FlatData 数据表，也不引用任何其他私服的源码。

> 本项目仅供学习与研究使用，与 NEXON / NEXON Games 无任何关联。

## 状态

- 已实现登录所需的前置链路：`server_config`、SDK 配置引导（`na_time_sync` 等）、GTable、Toy SDK（`enterToy` / `signInWithTicket` / NPSN 加密的 `getPolicyList` 等）、IAS/IMS 账号链接（login/link、ticket、game-token、primary-link）。
- 已实现网关：排队握手（`Queuing_GetCryptoKeys` / `GetTicket` / `GetAuthTicket` / `ProcessWaitingQueue`）、`Account_CheckNexon` / `Account_Auth` / `Account_LoginSync` 及账号、邮件、物品、角色、编队、咖啡厅等基础协议。
- 已实现客户端元数据公钥补丁与重定向插件，可在真机上把网关指向本机。

## 构建

依赖（MSYS2 mingw64）：

```bash
pacman -S mingw-w64-x86_64-gcc mingw-w64-x86_64-openssl mingw-w64-x86_64-zlib mingw-w64-x86_64-sqlite3 make
```

第三方头文件已内置在 `third_party/`（nlohmann/json、cpp-httplib）。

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

## 真机联调（可选）

要把 Steam 客户端接到本机，需要两步：

1. **换网关公钥**：在 `config.json` 中设置

   ```json
   { "autoPatchClientMetadata": true,
     "clientInstallDir": "D:/SteamLibrary/steamapps/common/BlueArchive" }
   ```

   服务端启动时会把自研的 4096 位网关公钥写进客户端的 `global-metadata.dat`（三段 272/272/255 字节），停止时自动还原；关闭前会留下 `<dataDir>/client_metadata_patch.json` 状态文件。

2. **重定向 server_config**：用 mitmproxy 以本地捕获模式运行 `tools/redirect_client.py`，它只接管 cloudfront 的 `server_config` 请求并回填本机地址，其余流量原样放行：

   ```bash
   mitmproxy --mode local:BlueArchive.exe -s tools/redirect_client.py
   ```

   然后从 Steam 启动游戏即可。SDK 登录走官方在线流程，游戏网关落到本机。

## 目录

- `src/`：网关、协议、存储、加密、SDK/玩具/IAS 登录接口、客户端补丁。
- `tests/test_main.cpp`：单元与 HTTP 端到端测试。
- `tools/redirect_client.py`：mitmproxy 重定向插件。
- `third_party/`：nlohmann/json、cpp-httplib（各自许可证见其目录）。

## 测试

```bash
make test
```

覆盖编码/加密、协议表、结算、网关编解码与握手、邮件/货币/账号生命周期、SDK/玩具/IAS 接口、完整登录链路（SDK→玩具→IAS→网关→Auth）、并发与重启持久化。
