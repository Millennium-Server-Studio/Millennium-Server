"""Millennium-Server 官方流程录制插件（mitmproxy addon，自研）。

用途：客户端**不打补丁**、正常连官方服时，完整录制登录链路的请求/响应原文，
作为私服实现的黄金基准。不重写、不拦截除 Nexon 相关之外的主机。

配合：
  mitmdump --mode local:BlueArchive.exe --mode upstream:http://127.0.0.1:7897 \
           -s capture_official.py --set ...

环境变量：
  MILLENNIUM_CAPTURE_LOG     可读文本日志路径（默认 capture.log）
  MILLENNIUM_CAPTURE_DIR     大响应体落盘目录（可选）
"""

import json
import os
import re
import time

from mitmproxy import ctx, http

LOG_PATH = os.environ.get("MILLENNIUM_CAPTURE_LOG", "capture.log")
BODY_LIMIT = int(os.environ.get("MILLENNIUM_CAPTURE_BODY_LIMIT", "40000"))

# 只对这些主机做 TLS 中间人（其余全部原样隧道，避免碰瓷其它证书固定）。
ALLOW_HOSTS = [
    r"public\.api\.nexon\.com",
    r"sandbox\.api\.nexon\.com",
    r"config\.na\.nexon\.com",
    r"d2vaidpni345rp\.cloudfront\.net",
    r"platform\.gamescale\.nexon\.com",
    r"gtable\.inface\.nexon\.com",
    r"signin\.nexon\.com",
    r"toy\.log\.nexon\.io",
    r"x-init\.ngs\.nexon\.com",
    r"x-phaethon\.ngs\.nexon\.com",
    r"x-csauth\.ngs\.nexon\.com",
    r"psm-log\.ngs\.nexon\.com",
    r"nxm-[a-z]+-bagl\.nexon\.com",
    r"store\.steampowered\.com",
]

# 资源下载类路径：只记元信息不记 body（体积巨大）。
ASSET_RE = re.compile(r"(/resource/|/bundles/|\.bundle$|catalog_|/gta/|Excel\.zip|\.wem$|\.bnk$)", re.I)


def _w(msg: str) -> None:
    try:
        with open(LOG_PATH, "a", encoding="utf-8", errors="replace") as f:
            f.write(msg + "\n")
    except OSError:
        pass


def load(loader):
    # 仅 MITM 白名单主机；其余隧道直通。
    allow = "|".join(ALLOW_HOSTS)
    ctx.options.allow_hosts = [rf"^({allow}):(\d+)?$"]
    _w(f"==== capture session start {time.strftime('%F %T')} ====")


def requestheaders(flow: http.HTTPFlow) -> None:
    # 大资源请求体不缓冲。
    if ASSET_RE.search(flow.request.path or ""):
        flow.request.stream = True


def responseheaders(flow: http.HTTPFlow) -> None:
    # 大资源响应流式直通，避免撑爆内存与日志。
    if ASSET_RE.search(flow.request.path or ""):
        flow.response.stream = True


def response(flow: http.HTTPFlow) -> None:
    req = flow.request
    res = flow.response
    host = req.pretty_host
    path = req.path or ""
    ts = time.strftime("%H:%M:%S")

    if ASSET_RE.search(path):
        _w(f"{ts} ASSET {req.method} https://{host}{path} -> {res.status_code} "
           f"({res.raw_content and len(res.raw_content) or '?'}B, body skipped)")
        return

    hdrs = {k.lower(): v for k, v in req.headers.items()
            if k.lower() in ("content-type", "authorization", "x-ias-ticket", "x-ias-web-token",
                             "x-nexon-api-key", "user-agent", "host", "cookie", "ias-game-token")}
    rbody = _body_text(req.raw_content)
    _w(f"{ts} REQ  {req.method} https://{host}:{req.port}{path}")
    if hdrs:
        _w(f"       req-headers: {json.dumps(hdrs, ensure_ascii=False)[:600]}")
    if rbody:
        _w(f"       req-body({len(req.raw_content or b'')}B): {rbody[:BODY_LIMIT]}")

    rhdrs = {k.lower(): v for k, v in res.headers.items()
             if k.lower() in ("content-type", "errorcode", "ce", "set-cookie")}
    sbody = _body_text(res.raw_content)
    _w(f"{ts} RESP {res.status_code} {req.method} https://{host}{path} ({len(res.raw_content or b'')}B)")
    if rhdrs:
        _w(f"       resp-headers: {json.dumps(rhdrs, ensure_ascii=False)[:400]}")
    if sbody:
        _w(f"       resp-body: {sbody[:BODY_LIMIT]}")
    _w("----")


def _body_text(raw) -> str:
    if not raw:
        return ""
    # 网关 multipart 里是二进制 mx：转 base64 存盘，离线再解。
    try:
        txt = raw.decode("utf-8")
        if all(32 <= ord(c) <= 126 or c in "\r\n\t" for c in txt[:2000]):
            return txt
    except UnicodeDecodeError:
        pass
    import base64
    return "B64:" + base64.b64encode(raw[:200000]).decode()
