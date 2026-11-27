# 平台与节点协议 v1

每个安装实例生成不同 instance_id，每个节点或平台生成独立 client_id/key_id/secret。接口为 HTTP、UTF-8 JSON，最大请求/响应 128 KiB，时间窗口 ±90 秒。secret 为 32 随机字节的 hex 字符串；它是平台接口 HMAC 密钥，**不是 SSH 私钥**。需要用户 SSH key 时仍应由用户在本机生成，控制台只登记 .pub。

## 平台请求

`GET /v1/platforms/{platform_id}/status` 只允许该平台读取自身的 stream_id、source_revision、next_source_revision、IP 租约和范围。

`POST /v1/platforms/{platform_id}/whitelist`：

```json
{"stream_id":"从凭据文件取得","request_id":"独立请求ID至少8字符","source_revision":1,"ips":["192.0.2.50"],"ttl_seconds":300}
```

只接受完整字段集合；最多 64 个单一 IPv4/IPv6 地址，禁止重复、zone ID、loopback、link-local、multicast、unspecified；动态来源不接受 CIDR。TTL 必须为正整数且不超过管理端为该平台配置的上限（默认 300 秒，系统最大 86400）。平台对其完整 IP 集合负责，接口请求来源不等同于 SSH 出口 IP。变化立即提交，无变化也应约 60 秒续租；空集合撤回。

首次序号 1，后续必须大于管理端保存值，可有空洞，不强制连续。最大 2^53-1，拒绝 bool/浮点/越界数字。每个平台、stream 的 request_id 具有持久幂等性：相同正文重试返回原结果且不续期，不同正文复用 ID 返回 409。较旧请求的重试只返回其历史确认，绝不重新覆盖当前集合；平台应查询 status 确认最新状态。旧序号新 ID 返回 409，旧 stream 返回 409。

## 请求签名

以下字段以 LF 拼接，末尾无额外 LF，然后以 secret 解码字节为密钥计算 HMAC-SHA256；body_hash 是实际发送字节的 SHA256 小写 hex。签名不要求调用方与服务端使用相同 JSON 空白格式。

```text
GATE-REQUEST-V1
instance_id
client_id
key_id
大写HTTP方法
完整路径（本版无query）
Unix秒时间戳
32位小写hex nonce
body_hash
```

对应头为 X-Instance-Id、X-Client-Id、X-Key-Id、X-Timestamp、X-Nonce、X-Signature。POST Content-Type=application/json，GET body 为空。nonce 每次 HTTP 重试重新随机产生，业务 request_id 保持不变。nonce 防重放跨服务重启持久化。

响应 X-Response-Signature 使用以下 LF 字段，绑定请求 nonce、状态及响应正文，调用方必须验证：

```text
GATE-RESPONSE-V1
instance_id
client_id
key_id
本次请求nonce
十进制HTTP状态码
实际响应body的SHA256
```

凭据失效/签名不可信的请求不返回可信签名，SDK 将拒绝响应；401/403 不代表可在本地绕过校验。所有 key 由管理端导出新文件；平台不具备读取其他平台、节点名单、固定公钥、固定密码来源、策略及管理员的权限。

## 节点

GET /v1/nodes/{id}/snapshot 拉取包含公钥、固定密码来源、平台动态来源和策略的完整快照；POST receipt 回报同步版本及内容哈希；POST execution 独立回报实际执行状态；POST frontend 仅允许已启用前端权限的节点转发允许的 /client/ 子路由。节点只能访问自身 id。

policy 快照中的 *_applied=false 表示快照本身不是执行证明。实际执行回报来自节点；查看时还要比较 execution.revision 与当前 desired revision，并核对 received_at、status、错误，不能仅看一次 applied=true。

独立公钥同步策略 `ssh_key_sync` 为 `off`（默认，兼容旧策略）或 `managed`。managed 只允许 observe 且 ssh_keys_enabled=true，经现有管理员签名策略通道设置。它在认证快照回执成功后更新宿主 root 的既有 AuthorizedKeysFile，不调用准入执行器。节点 execution 增加 `ssh_key_sync`，其中 revision/status/ssh_authorization_applied/system_mutations/added_lines/removed_lines 为该路径实际结果；原 receipt 字段保持协议兼容，不能把 receipt 的 false 理解为公钥文件没有变化。准入执行 applied=false 与独立公钥同步可以同时成立。详情见 KEY_SYNC.md。

前端写权限由用户签名在管理机二次判定，节点 secret 只证明节点身份。节点撤销凭据后停止同步；有监护运行的执行节点连续 60 秒未得到管理端有效签名快照会恢复原配置，网络中断同样触发。恢复后按原配置登录，不能把撤销节点凭据解释为永久封禁该机器。节点进程退出由独立监护/停止钩子恢复本机。旧 mode_action 不能在恢复后重新激活，必须创建新明确操作。

## 固定密码来源导入格式

```json
[
  {
    "rule_id":"ops-password-source",
    "owner":"运维来源",
    "enabled":true,
    "simulation":false,
    "expires_at":null,
    "source_ips":["192.0.2.60/32"],
    "targets":[{"node_id":"worker-a","kind":"host","account":"root","ssh_port":22}]
  }
]
```

source_ips 可为受限 CIDR，不能为 /0 或非规范网络地址；单类最多 64 条规则，每条最多 64 来源，快照超 128 KiB 则事务拒绝，不污染已有可同步版本。公钥列表沿用相同 target/expiry/enabled 结构，使用 public_key/fingerprint，由签名控制台维护，不通过平台接口写入。
