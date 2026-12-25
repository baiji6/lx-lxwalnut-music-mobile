# 全民K歌 WNS 独立客户端

使用 Python 建立新的匿名网络会话，获取测速地址、歌曲资源信息、伴奏及原唱地址。无需手机、ADB、Cookie或已有登录文件。已验证的音频文件仍为加密TKM，客户端负责取链和下载验证。

## 环境与安装

Python 3.10+：

```powershell
python -m pip install -r requirements.txt
```

## 使用

在当前目录执行：

```powershell
python client.py bootstrap
python client.py express
python client.py info --songmid 003E3Zoo1NCc99
python client.py urls --songmid 003E3Zoo1NCc99 --output urls.private.json
python client.py verify --songmid 003E3Zoo1NCc99 --output verification.private.json
```

`verify`会建立新会话、获取资源信息和地址，并为测速、伴奏、原唱各发起一次64字节Range请求。`--songmid`需要全民K歌曲目MID；它与音频文件MID、其他音乐平台的歌曲MID不能混用。

终端默认只显示状态与摘要；`--output`保存完整响应及签名地址。`--trace packets.private.json`可额外保存请求/响应原始帧，用于本地调试。会话密钥只保留在内存中，连接关闭时清除引用。

## 配置

- `--guid`：指定设备标识；默认每次新建随机标识。
- `--quality`：0 使用普通文件标识；2 使用服务器提供的高音质文件标识。缺少高音质资源时会报错，服务端拒绝时会保留原始状态码。其他模式需要明确指定对应资源，未开放为自动选择选项。
- `--timeout`：单次网络操作超时，默认12秒。
- `--host`、`--port`：覆盖网络入口；默认使用客户端内置入口。

协议传输和下载验证均直接联网，不需要系统HTTP代理。网络环境需能访问相应TCP入口及下载域名。

## 当前支持范围

支持新匿名握手、未压缩业务帧、三种目标业务请求及对应响应解析。账号登录、支付、高音质授权、QUIC、推送和压缩协商未实现；不声称匿名会话可访问所有曲目或音质。

签名URL可能过期，应重新运行取链。遇到非零状态时保留服务端状态码；遇到压缩帧时客户端会明确报错。下载返回加密TKM是预期行为，获取明文音频需要独立的解密实现。

## 本地检查

```powershell
python -m unittest discover -s . -p "test_*.py"
```
