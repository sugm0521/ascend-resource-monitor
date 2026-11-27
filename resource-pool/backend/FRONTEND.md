# 前端接口交接

后端提供 loopback HTTP 公钥网关，可与网页服务同机；分机可由明确授权节点代理，通过 SSH 隧道接入。默认后端内置 source 工作副本：`/client/publish` 持久保存前端已签名变更，后台约 5 秒验签/版本检查后接纳为权威名单。前端不直接修改权威名单，不获得管理/节点/平台密钥。

**用户已将安装及前端同机/跨机绑定回归交给另一会话。** 本包不修改原前端；历史 `frontend export` 只是适配辅助，不能作为已完成一键绑定。部署时显式指定真实网关端口并复用原 client.json，原工具的显示、端口、人员表和入口权限由对接方核对。

| 接口 | 语义 |
| --- | --- |
| GET /healthz | service=ssh-key-console、兼容 role=source，另有 instance_id/backend_role/contact |
| POST /client/challenge | login/add-key/remove-key/confirm-current，另支持 update-key |
| POST /client/login | message/signature 换 session/profile，成功 HTTP 200 |
| POST /client/state | 自身资料；管理员另有 entries/nodes/identities/pull_status/key_revision/sync |
| POST /client/publish | session/document，返回 version 与等待接纳状态，不等于节点生效 |
| POST /client/logout | 撤销会话 |
| POST /client/queue-ticket、queue-redeem、queue-profile、queue-legacy-policy | 保留预约 SSO 契约；需要原业务系统的适配 |
| POST /client/targets | 该公钥明确授权的目标、端点和同步/执行状态 |

POST JSON 的 session 放正文，响应字段在顶层。网关拒绝 Origin 浏览器直连，由客户端桥接调用。签名 message 是字符串；SSHSIG namespace 保持 `ssh-key-admin@a5.local` 这个兼容协议常量，不限定实际组织。challenge 带 instance_id、一次性 nonce、用途、版本/摘要、意图与 120 秒有效期，私钥只在用户本机签名。

添加意图仅 owner/public_key/node_ids/expires_at，删除仅 rule_id/fingerprint。管理员只认显式初始化及后续经批准的公钥身份，不能根据工号姓名授予角色；普通前端用户不能增改管理员或密码来源。contact 默认空，由部署者配置。

## 0.3.0管理员操作接口

原人员公钥接口保持兼容，新增以下可选接口；本包没有修改前端页面或提供按钮。

- `POST /client/admin-prepare`：`{"session":"...","change":{"action":"add","id":"operator2","name":"Operator 2","public_key":"ssh-ed25519 ..."}}`。停用时change只有`action: "disable"`和`id`。仅管理员会话可调用；返回`message`字符串及管理员`fingerprint`。
- 客户端按原SSH签名能力对message原始UTF-8字节签名，namespace沿用原协议。不要重新格式化message后签名；私钥不传后端。
- `POST /client/admin-apply`：`{"session":"...","authorization":{"request":解析message所得对象,"fingerprint":"签名者指纹","signature":"SSHSIG文本"}}`。成功返回`admin_add`或`admin_disable`；需与会话管理员一致。请求5分钟有效，一次使用；失败后重新准备，禁止自动重复管理员操作。
- 管理员`/client/state`的`identities`包含登记身份及名单中人员，带`role`与`enabled`；新增`integrity.status`，正常为`ok`，发现非正常修改时为`change_rejected`。该提示保留最近一次事件，不表示当前名单一定不可用。

新增管理员身份不自动添加目标机器SSH授权；如需登录目标，仍通过原公钥名单接口明确授权。最后一位管理员不可停用，已停用管理员不能继续使用旧会话执行管理操作。

对接还须核对：SSH 隧道入口授权不等于用户目标授权；observe 不替入口 authorized_keys 加钥。预约系统的人员表、工号映射和节点映射不会自动更新，须由对接方处理。SSO ticket 一次性、TTL 60 秒，完整 Windows 客户端/预约网页仍需联调。

未通过验签的内置 source 变化会隔离并修复程序自身副本，不覆盖前端数据库。外置 source 适配须另行联调，本包不声称已与原 source 服务完成双向修复。
