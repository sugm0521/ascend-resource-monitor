# 观察模式公钥同步

`mode=observe` 默认仍不修改系统认证。新增独立策略 `ssh_key_sync=managed`，经管理员签名启用后，节点会同步有效名单到宿主 root 账号实际使用的 `authorized_keys`；这不是全量准入封锁。`ssh_key_sync=off` 是新装与旧数据升级的默认值。

## 行为

- 首次成功同步以已认证快照的当前有效名单建立基线：文件中已有相同公钥指纹，不重复添加、不改原有选项或注释；缺失的才追加。多个有效 AuthorizedKeysFile 一并检查。不复制私钥。
- 首次纳管即登记该指纹，包括原本就在文件中的公钥。以后从名单删除、禁用、到期或移出本节点，且没有其他有效规则继续授权相同指纹时，删除该账号所有匹配公钥行。共享指纹仍有有效授权时保留。
- 从未纳管的公钥和其他行保持原样。关闭开关不抹掉纳管历史；重新开启继续处理已纳管公钥。不要删除或手工改写 `key-sync/state.json`。
- 自己生成且未被他人修改的临时授权行可以按后续有效授权更新 `expiry-time`；其他已有同指纹行的限制不改变，也不会追加无限制副本。
- 只在本轮获取认证快照并成功回报回执后执行。断网、快照校验失败、回滚版本、快照缺失不会被当成空名单。发生错误会保留可诊断状态并等待重试；多文件写入逐文件原子完成，失败不假称全部成功。

密码来源/IP/PAM/防火墙/SSH配置不受此开关影响，也不终止已建立会话。删公钥只撤销该文件中的后续公钥认证；若同一身份另有有效公钥、CA/AuthorizedKeysCommand 或密码认证途径，它们不由本功能撤销。

## 支持范围和期限

Linux root、现有无 Match 条件分支的 sshd 配置、宿主 root 账号；目标 SSH 端口须由该 sshd 监听。一个账号文件可能被同一 sshd 的多个监听端口使用，新增公钥对这些端口都有效，状态列出 `shared_sshd_ports`。不纳管容器和其他账号，也不修改监听端口。

需要调整 sshd 二进制或配置位置时，在节点安装目录 `runtime.json` 添加本机配置 `"key_sync":{"sshd":"/usr/sbin/sshd","sshd_config":"/etc/ssh/sshd_config"}`；默认即上述路径。实际授权文件路径由 `sshd -T` 读取。已初始化后路径变化会停下报错，需审核迁移，不能静默换文件。

临时公钥使用 OpenSSH 9+ 已验证的 UTC `expiry-time` 格式。由程序追加的到期限制可在离线时限制新的公钥认证。原先已有的同指纹行不会被强制加期限，需等下次成功同步才删除；服务离线时不承诺这些既有行及时失效。已建立会话不因公钥到期或删除而关闭。

## 启用和停用

先升级管理端和全部目标节点程序，保持开关 off。核对有效名单中包含所需管理员登录公钥；管理员身份登记本身不等同于 SSH 授权。随后在管理端创建策略文件（例子可用于单节点）：

```sh
printf '%s\n' '{"mode":"observe","ssh_key_sync":"managed"}' > /root/key-sync-policy.json
/opt/ssh-gate-manager/gatectl policy set --node node-a --file /root/key-sync-policy.json --prepare /root/key-sync-request.json
```

将 request 文件交给管理员，在持有管理员私钥的电脑使用包内命令签名；私钥无需上传服务器：

```sh
python3 gatectl.py approval sign --request key-sync-request.json --key /path/to/admin-key --output key-sync-approval.json
```

再将签名结果传回管理端执行：

```sh
/opt/ssh-gate-manager/gatectl approval apply --file /root/key-sync-approval.json
```

请求有效期为 5 分钟，一次性使用。省略 `--node` 修改全局策略；已有节点覆盖优先，逐节点核对实际策略。通用安装不预置节点、人员或密钥。

停用使用相同签名流程把策略改成 `{"ssh_key_sync":"off"}`，等待节点确认。停止程序同样停止后续同步，但不撤回已经写入/删除的公钥。要切到 enforce 或 disabled，必须同次或先将 ssh_key_sync 置 off；后续执行门控仍须走原 arm/recovery 流程。

## 预览、状态和回退

在节点程序目录用 `key_sync.reconcile(config, cache_guard.read(root), dry_run=True)` 可以预览，即使策略仍为 off。config 为该安装的 runtime.json；快照必须来自刚刚成功的同步且不超过 90 秒。预览返回新增/删除行数、指纹、文件和共享端口，不写 SSH 文件或纳管基线。它仅可能创建本安装内的 key-sync 目录及锁文件。

节点 `gatectl status` 的 `ssh-key-sync-status`、`cache/ssh-key-sync-status.json` 以及管理端节点 execution 的 `ssh_key_sync` 为独立真实状态。`applied=false` 仍表示准入门控未执行，不能据此判断公钥文件没有同步；看 `ssh_authorization_applied`、`system_mutations` 和增删计数。失败时 mutation 数可能为 unknown，须查事务记录。原 receipt 是认证快照收到回执，不作为文件变更完成凭证。

`key-sync/state.json` 保存曾纳管指纹；`key-sync/transactions/` 保存变更前字节、前后哈希及已完成文件。文件更新保留 owner/mode/xattr（含 ACL/SELinux 标签），有同目录临时文件、fsync、原子替换及写前并发核对。手动编辑者应先关闭同步或持有 `key-sync/executor.lock`；普通 POSIX 文件替换无法与不遵守锁的外部写入实现完全无竞态的比较交换。

回退先关闭开关并确认节点收到。若需恢复某次实际文件变更，只能在当前文件哈希仍等于该事务 `after_sha256` 时恢复该文件的备份，并保持当前正确权限和标签；发现后续人工改动则停止全文件恢复，人工审核差异。只撤回本次明确改动，不能用旧备份覆盖别人的新授权。回退代码前保留跟踪状态和事务记录，不能靠删状态重新建立空基线。
