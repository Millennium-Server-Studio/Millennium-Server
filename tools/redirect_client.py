"""Millennium-Server 客户端重定向插件（mitmproxy addon，自研）。

配合 `mitmproxy --mode local:BlueArchive.exe -s redirect_client.py` 使用：

- 拦截官方网关 5100 端口的流量，重写到本机 Millennium-Server 的网关（兜底：当客户端
  用了硬编码的官方网关 fallback 而不是 server_config 里给的地址时）。
- 拦截 server_config（CloudFront）与 Nexon SDK 域名（账号 / IAS / Toy / GTable /
  config.na 等）并把它们重写到本机服务端，让整条登录链路在本地闭环。
- 其余流量（资源 CDN 的 bundle 下载、Steam 商店等）原样放行到真实网络。

不依赖任何其他项目；服务端地址通过环境变量覆盖：
  MILLENNIUM_LOCAL_HOST    本机服务端监听地址（默认 127.0.0.1）
  MILLENNIUM_LOCAL_PORT    本机服务端监听端口（默认 8080）
  MILLENNIUM_API_URL       写入 server_config 的 ApiUrl（默认 http://127.0.0.1:8080/api/）
  MILLENNIUM_GATEWAY_URL   写入 server_config 的 GatewayUrl（默认同上）
  MILLENNIUM_GAME_VERSION  server_config 的 desc 版本号（默认 1.96.485453）
  MILLENNIUM_FLOW_LOG      可选：把每个拦截到的请求逐行写进该文件（调试用）。
"""

import json
import os

from mitmproxy import ctx, http

LOCAL_HOST = os.environ.get("MILLENNIUM_LOCAL_HOST", "127.0.0.1")
LOCAL_PORT = int(os.environ.get("MILLENNIUM_LOCAL_PORT", "8080"))
API_URL = os.environ.get("MILLENNIUM_API_URL", "http://127.0.0.1:8080/api/")
GATEWAY_URL = os.environ.get("MILLENNIUM_GATEWAY_URL", "http://127.0.0.1:8080/api/")
GAME_VERSION = os.environ.get("MILLENNIUM_GAME_VERSION", "1.96.485453")
FLOW_LOG = os.environ.get("MILLENNIUM_FLOW_LOG")

# 官方网关端口：客户端在没有拿到 server_config 地址时，会用硬编码 fallback 连这个端口。
OFFICIAL_GATEWAY_PORT = 5100
SERVER_CONFIG_HOST = "d2vaidpni345rp.cloudfront.net"

# 登录链路里要重写到本机的 Nexon 后端域名（服务器按 path 路由，与 host 无关）。
REWRITE_HOSTS = [
    SERVER_CONFIG_HOST,
    # BAGL 后端（移动/各分区）
    "nxm-eu-bagl.nexon.com",
    "nxm-ios-bagl.nexon.com",
    "nxm-kr-bagl.nexon.com",
    "nxm-tw-bagl.nexon.com",
    "nxm-th-bagl.nexon.com",
    "nxm-or-bagl.nexon.com",
    # 账号 / Auth / SDK 后端
    "public.api.nexon.com",
    "sandbox.api.nexon.com",
    "signin.nexon.com",
    "pre-signin.nexon.com",
    "test-signin.nexon.com",
    "dev-signin.nexon.com",
    "psm-log.ngs.nexon.com",
    # Nexon 配置服务（na_time_sync / na_grclist_query），SDK 初始化依赖它
    "config.na.nexon.com",
    # GTable（toy 服务配置，各环境变体）
    "gtable.inface.nexon.com",
    "test-gtable.inface.nexon.com",
    "dev-gtable.inface.nexon.com",
]


def _flog(msg: str) -> None:
    if not FLOW_LOG:
        return
    try:
        with open(FLOW_LOG, "a", encoding="utf-8") as f:
            f.write(msg + "\n")
    except OSError:
        pass


def _host(flow: http.HTTPFlow) -> str:
    # local 模式（WinDivert 透明代理）下，Host header 常常只保留原始 IP，而
    # pretty_host 才是客户端请求的域名（来自 SNI / 目标地址）。所以优先用
    # pretty_host 判断域名，Host header 作为兜底。
    pretty = (flow.request.pretty_host or "").split(":", 1)[0].lower()
    if pretty:
        return pretty
    header = flow.request.headers.get("Host") or ""
    header = header.split(":", 1)[0].lower()
    if header:
        return header
    return (flow.request.host or "").split(":", 1)[0].lower()


def _rewrite_to_local(flow: http.HTTPFlow) -> None:
    ctx.log.info(f"[millennium] rewrite {flow.request.pretty_host}:{flow.request.port}"
                 f"{flow.request.path} -> {LOCAL_HOST}:{LOCAL_PORT}")
    _flog(f"REWRITE {flow.request.pretty_host}:{flow.request.port}{flow.request.path} "
          f"-> {LOCAL_HOST}:{LOCAL_PORT}")
    flow.request.scheme = "http"
    flow.request.host = LOCAL_HOST
    flow.request.port = LOCAL_PORT
    flow.request.headers["Host"] = f"{LOCAL_HOST}:{LOCAL_PORT}"


def _ngs_x_init() -> bytes:
    """读取本地 NGS x-init 响应 stub（若缺失则返回空体）。"""
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "ngs_x_init_response.bin"), "rb") as f:
            return f.read()
    except OSError:
        return b""


def _pcc_json() -> bytes:
    """gamescale 平台配置（/pcc/gid/2079.json）的最小可用内容。"""
    pcc = {
        "toy_service_id": 2079,
        "arena_product_id": 59754,
        "game_client_id": None,
        "portal_game_code": "1000158",
        "krpc_game_code": 74280,
        "jppc_game_code": None,
        "na_service_id": 1050768977,
        "na_region_host": None,
        "krpc_service_code": None,
        "eve_gameinfo_id": None,
        "twitch_game_id": "1571205119",
        "chzzk_game_id": "Blue_Archive",
        "project_id": "d8e6e343",
        "guss_service_code": None,
        "guid": "guid",
        "world_id": None,
        "gcid": None,
        "krpc_member_access_code": "2000088010",
        "jppc_gm": None,
        "google_oauth_billing_client_redirect_uri": None,
        "krpc_product_type": None,
        "jppc_product_type": None,
        "coin_type": None,
        "alltem_code": "bluearchive",
        "nisms_code": None,
        "nxshop_code": None,
        "google_oauth_billing_client_id": None,
        "google_oauth_billing_client_secret": None,
        "arena_service_code": None,
        "str_env_type": "LIVE",
        "game_release_status": "released",
        "nemo_service_id": None,
        "game_name_ko": "Blue Archive",
        "game_name_en": "Blue Archive",
        "gid": "2079",
        "krpc_alltem_code": "bluearchive",
    }
    return json.dumps(pcc).encode("utf-8")


def load(loader):
    # MITM 所有流量，只对本机服务端自身和 NGS 探测端口透传。这样 SDK 域名、网关
    # 5100 和 server_config 都能被 request() 钩子接管并重写；资源 CDN 等则在钩子里
    # 原样放行（不改写 host），由 mitmproxy 转发到真实目标。
    ctx.options.ignore_hosts = [
        f"{LOCAL_HOST}:{LOCAL_PORT}",
        ".*:58880",  # NGS probe，透传
    ]


# 仅这些主机的「出网连接」经 Clash（本机 mitmdump 进程直连不了国际服）。
CLASH_HOSTS = (
    "x-init.ngs.nexon.com",
    "x-phaethon.ngs.nexon.com",
    "x-csauth.ngs.nexon.com",
)
CLASH_PROXY = os.environ.get("MILLENNIUM_CLASH_PROXY", "127.0.0.1:7897")


def server_connect(data):
    # 按连接粒度把 NGS 出网改走 Clash，其余保持直连（避免全局 upstream
    # 把重写到本机 8080 的请求也塞给代理导致疯狂重试）。
    # data: mitmproxy ServerConnectionHookData(.server/.client)，连接建立前触发。
    try:
        host = ""
        try:
            host = (data.client.sni or "").lower()
        except AttributeError:
            pass
        if not host and data.server.address:
            host = (data.server.address[0] or "").lower()
    except (AttributeError, TypeError, IndexError):
        host = ""
    if any(host == h or host.endswith("." + h) for h in CLASH_HOSTS):
        ip, _, port = CLASH_PROXY.partition(":")
        data.server.via = ("http", (ip, int(port or 7897)))
        _flog(f"  -> NGS VIA CLASH (connect) {host} via {CLASH_PROXY}")


def request(flow: http.HTTPFlow) -> None:
    _flog(f"{flow.request.method} {flow.request.scheme}://"
          f"{flow.request.pretty_host}:{flow.request.port}{flow.request.path}")
    host = _host(flow)
    p = flow.request.path

    # 1. 官方网关 5100 端口：无论目标是哪个 IP/域名，一律落到本机网关。
    if flow.request.port == OFFICIAL_GATEWAY_PORT or (
            flow.request.pretty_host and f":{OFFICIAL_GATEWAY_PORT}" in flow.request.pretty_host):
        _rewrite_to_local(flow)
        return

    # 2. gamescale 平台配置：官方对 /pcc/gid/ 返回 301→HTTPS，而客户端不跟随，
    #    拿不到配置会让 gamescale SDK 初始化卡住登录。这里直接 200 回本地 JSON。
    if host == "platform.gamescale.nexon.com" or "/pcc/gid/" in p:
        _flog(f"  -> PCC STUB host={host!r} path={p!r}")
        flow.response = http.Response.make(200, _pcc_json(), {"Content-Type": "application/json"})
        return

    # 2b. NGS 域（x-init / x-phaethon / x-csauth）：透传给官方服务器（经 Clash 出网，
    #     由 server_connect 钩子按连接粒度设置 via）。NGS 初始化载荷与请求 nonce 绑定，
    #     旧抓包重放会导致进游戏时「驗證無效(5001)」。
    NGS_HOSTS = ("x-init.ngs.nexon.com", "x-phaethon.ngs.nexon.com", "x-csauth.ngs.nexon.com")
    if any(host == h or host.endswith("." + h) for h in NGS_HOSTS):
        _flog(f"  -> NGS PASSTHROUGH host={host!r} path={p!r}")
        return

    # 2c. toy 遥测：空 200 吞掉，但记录请求体——SDK 的每一步结果（含错误码）都上报到这里。
    if host == "toy.log.nexon.io":
        try:
            body = flow.request.get_text() or ""
        except Exception:  # noqa: BLE001
            body = "<unreadable>"
        _flog(f"  -> TOYLOG STUB body: {body[:1500]}")
        flow.response = http.Response.make(200, b"", {"Content-Type": "text/plain"})
        return

    # 3. server_config：CloudFront 同一个 host 也承载资源 bundle 下载，所以只重写
    #    server_config 路径，其余放行到真实 CDN。
    if "/server_config/" in p or (p.endswith(".json") and "_Live" in p):
        if host == SERVER_CONFIG_HOST:
            _rewrite_to_local(flow)
        return

    # 4. 其余 Nexon SDK 域名：整段重写（这些 host 不承载大资源下载）。
    if any(host == h or host.endswith("." + h) for h in REWRITE_HOSTS):
        _rewrite_to_local(flow)
        return

    # 4. 其他流量（资源 CDN、Steam 等）原样放行。


def responseheaders(flow: http.HTTPFlow) -> None:
    # 非本机服务的响应（资源 bundle 大文件）流式转发，避免整段缓冲进内存。
    if flow.request.host != LOCAL_HOST and flow.response.raw_content is None:
        flow.response.stream = True


def response(flow: http.HTTPFlow) -> None:
    # 记录每个被重写到本机的请求的响应状态与长度，便于定位客户端在哪一步失败。
    try:
        if flow.request.host == LOCAL_HOST:
            code = flow.response.status_code if flow.response else 0
            n = len(flow.response.content) if flow.response and flow.response.content else 0
            _flog(f"  RESP {flow.request.method} {flow.request.path} -> {code} ({n}b)")
    except Exception:
        pass
