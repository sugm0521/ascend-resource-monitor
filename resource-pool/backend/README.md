# SSH Gate Backend 0.3.0（测试交付包）

**首次使用请先阅读 [使用说明.md](使用说明.md)**：包含角色安装、管理员初始化、管理员批准操作、端口、模式联动、自动IP来源、会话清理及平台接入。0.3.0增加名单修改保护；仅支持独立新目录安装，不直接覆盖0.2.x安装或拷贝旧数据库。本轮未实施线上迁移。

独立后端包，安装时选择管理节点或从节点。管理端维护权威白名单、管理员、公钥用户、平台凭据及策略；节点每 5 秒拉取经验证的完整快照，缓存并回报同步和执行状态。运行不需要 AI。

**默认管理员、用户、节点、平台及名单全空；默认 observe、ssh_key_sync=off。默认安装、启动、同步、停止和重启观察服务不修改 SSH/PAM/authorized_keys/防火墙/系统用户密码，不重载 SSH。** 不扫描本机公钥，不自动启动或注册服务。需要观察模式同步名单公钥时，管理员可独立签名启用 `ssh_key_sync=managed`：新增缺失公钥、撤销曾纳管但失去有效授权的公钥，保留从未纳管的其他公钥，详见 [KEY_SYNC.md](KEY_SYNC.md)。

## 运行条件

Python 3.9+ 标准库，无 pip 依赖；签名接口需要支持 `ssh-keygen -Y` 的 OpenSSH。本机器归属版本在 Linux 以 root 安装，要求有效的 `/etc/machine-id`。执行仅支持 Linux root、OpenSSH、已启用 UsePAM 的 SSH、pam_exec 及原有 PAM 认证模块、systemd 托管。只管理宿主 root 的一个 SSH 入口，不管容器、防火墙、业务端口或其他账号，默认观察时不清理既有登录会话；明确切到enforce自动开启idle清理，可回收失效或未知身份的空闲连接，见 [SESSIONS.md](SESSIONS.md)。Windows 上的管理员离线签名及桌面客户端保持原用法。

执行器预检 SSH/PAM Include 和路径权限；已有 SSH Match、递归/相对 Include 或无法可靠分隔的复杂 PAM 栈会拒绝。不要通过覆盖现有配置绕过预检。

## 安装和管理员初始化

以下命令为部署说明，地址、姓名和公钥由部署者填写；本包没有执行线上安装。

```sh
tar -xzf ssh-gate-backend-0.3.0.tar.gz
cd ssh-gate-backend-0.3.0
python3 verify_package.py
python3 install.py --role manager --prefix /opt/ssh-gate-manager \
  --listen-host 127.0.0.1 --port 18463 --gateway-port 18464
```

省略 role/prefix 会询问角色与目录，拒绝覆盖已有目录。跨机时显式选择可达的管理 API 监听地址；用户公钥网关始终只监听 loopback。

机器归属登记固定保存在 `/var/lib/resource-pool/host-ownership.json`，以 `/etc/machine-id` 的摘要识别当前 Linux 机器。同一机器只接受一个集群，backend 角色只接受一个安装根和一个运行实例，manager 与 worker 共用该角色。更换目录、端口、服务名或复制安装目录均不能增加第二套 backend。同集群 frontend 可以与 backend 同机。安装原子预占角色，成功提交；失败只撤销本次未提交的角色。运行时再次核对登记并持有机器级 flock，重启复用原登记。

管理安装默认生成新的 `instance_id`；只有协调前后端同机安装时，安装器可通过 `--cluster-id gate-<部署UUID>` 让两角色共用一个新集群ID。从节点始终使用 join 文件中的 `instance_id`，不接受手工覆盖。此参数不能覆盖已有机器归属。

遇到 `ownership_migration_required` 或 `legacy_installation_requires_explicit_migration` 时停止安装，先核查旧服务并安排单独迁移；本包不自动认领、删除归属或停止旧服务。旧服务探测覆盖默认 backend 安装目录、systemd 单元和运行中的 backend 进程；任意自定义目录中的离线旧版本仍需部署者核查。不要通过删除登记或更改 machine-id 来绕过冲突。

首次启动前由部署者提供 `/root/gate-admins.json`，例如：

```json
{"version":1,"admins":[{"id":"operator","name":"部署者填写","public_key_file":"/root/operator.pub"}]}
```

```sh
/opt/ssh-gate-manager/gatectl admin init --file /root/gate-admins.json
/opt/ssh-gate-manager/gatectl run
```

未初始化管理员时管理服务拒绝启动。也可用 `run --admins-file` 明确初始化。相同配置重复初始化幂等，旧模板不能覆盖后续管理员变更。管理员 ID 支持 1–60 位字母、数字及 `_.-`；employee 为可选预约映射。管理员身份不自动授予任何机器的 root 登录。

后续管理变更须由现有管理员批准。命令增加 `--prepare REQUEST` 生成待批准请求；管理员在自己的电脑运行 `approval sign`，再在管理机 `approval apply`。完整步骤见使用说明第3节，最后一位管理员受保护。后端提供管理员增删接口，前端按钮由对接方实现；普通用户不能添加管理员或密码来源。

## 主从节点

### 管理员网页节点管理

启用节点生命周期前，在管理端`runtime.json`显式配置`node_management`：前端回调`frontend_url`、与前端相同的随机`frontend_token`、新worker实际可达的`manager_url`、可选既有运维`identity_file`、固定`worker_prefix`和本发行前端脚本目录`collector_source_dir`。默认真实systemd；`process-test`只用于显式允许且无systemd的隔离测试环境。`manager_url`不能缺省或使用wildcard地址。同机或分离前端均通过绑定集群、时间窗及持久nonce的HMAC合同交换目录状态，请求和响应均验签，secret不传网络，不跟随重定向。

管理员使用现有本机公钥签名登录后，通过`/client/node-probe`核对目标SSH主机指纹及机器归属，再以`node-prepare`生成并本机签名节点计划，以`node-apply`提交后台任务；`node-state`查询步骤及失败原因。目标账号固定root，个人私钥不上传；首次密码仅本次内存使用。新增真实部署同一集群的worker及采集器，预约目录和监控显示复用原平台。采集依赖缺失如实显示unavailable，不冒充已采集。新增节点按主节点权威白名单自动继承有效公钥、固定密码来源及已启用平台范围；兼容旧客户端字段，但不按客户端勾选人员缩减节点权限。签名计划包含继承范围与初始策略：新节点固定observe、会话清理none，独立公钥同步managed，绝不自动继承enforce；公钥实际写入及回执未确认不能完成纳管。节点复用本机可用的默认SSH客户端私钥；没有默认私钥时在节点本机生成Ed25519私钥，仅把公钥登记为受保护机器项并授权在管节点，私钥不离开节点。已有私钥需要口令或存在身份冲突时明确报错，不覆盖。退管同时撤销该机器在其他节点的互登公钥，保留人员和其余机器授权。

`gatectl node-management state|probe|prepare|apply --session-file FILE [--file REQUEST.json]`与网页使用同一在线签名网关，不能以本机root绕过审批。REQUEST.json只含对应网关的结构化字段；probe/apply需要一次密码时使用`--password-stdin`，不把密码写JSON文件或命令参数。准备得到的message使用现有`gatectl approval sign`签名后将authorization交apply。

退管仅限本集群受管worker，保护管理/前端节点；离线、有受影响未完成预约或低于最低预约节点数时阻断。退管依次排空预约、disabled恢复SSH/PAM、清理纳管公钥、停止专属服务、验证独立恢复连接、撤销凭据及目标、更新目录，最后审计释放机器归属并归档安装。部署公钥如果曾被本池纳管，须换独立恢复凭据。失败保留步骤及归属，通过新签名重试原操作；不得手删机器registry或重复创建第二套服务。

管理节点生成各节点独有凭据，再安全交给对应机器：

```sh
/opt/ssh-gate-manager/gatectl node add --id node-a \
  --manager-url http://192.0.2.30:18463 --export /root/node-a.join.json
python3 install.py --role worker --prefix /opt/ssh-gate-worker --join /root/node-a.join.json
/opt/ssh-gate-worker/gatectl sync-once
```

join 含敏感密钥，节点不能修改权威名单。`node add --frontend` 额外允许节点代理前端请求。管理机器也要纳管自身时，首次安装明确用 `--manage-local-host --node-id node-local`，默认观察；同机不能再安装独立 worker。

服务单元已生成在安装目录，须单独注册。以 worker 为例，确认不存在同名服务后执行：

```sh
test ! -e /etc/systemd/system/ssh-gate-worker.service && \
install -m 600 /opt/ssh-gate-worker/ssh-gate.service /etc/systemd/system/ssh-gate-worker.service
systemctl daemon-reload
systemctl enable --now ssh-gate-worker.service
```

**标准执行部署必须使用生成的 systemd 单元，保留 ExecStopPost。** 前台 `run` 有独立监护父进程；父子一起被杀时依赖 systemd 的停止钩子，不应将单纯前台运行视为完整托管。

## 运行期间启用、停用和恢复

先在 observe 将永久 root 恢复公钥加入目标节点名单，验证真实新连接，再于目标机器本地授权。arm 仅在程序目录保存预检及备份，不改系统策略：

```sh
/opt/ssh-gate-worker/gatectl executor arm --recovery-key /root/recovery.pub \
  --sshd-config /etc/ssh/sshd_config --pam-config /etc/pam.d/sshd \
  --sshd /usr/sbin/sshd --reload-unit ssh --ssh-port 22
```

reload-unit 填目标真实 SSH 服务名，如 ssh 或 sshd。arm 完成后再从管理节点创建新的明确激活操作：

```sh
printf '%s\n' '{"mode":"enforce"}' > /root/node-a-policy.json
/opt/ssh-gate-manager/gatectl policy set --node node-a --file /root/node-a-policy.json
```

公钥只接受该节点生效名单，不限制来源 IP；密码仍由原系统验证，并额外检查固定/平台来源和有效期。更新名单原子切换程序专属文件，不覆盖原 authorized_keys；初次接管及恢复重载 SSH。

| 事件 | 行为 |
| --- | --- |
| 本机 Agent 正常退出、崩溃或 SIGKILL | 独立监护触发本机恢复，不等待 60 秒 |
| 监护父进程也退出 | systemd ExecStopPost 执行幂等恢复 |
| 节点运行但 60 秒无管理端有效签名快照 | 恢复本机原 SSH/PAM 配置；断网也触发 |
| 恢复后重启或收到旧 enforce 快照 | 保持恢复，等待新的明确激活操作 |
| 未接管观察实例/其他安装遗留文件 | 不做系统恢复 |

进程写到一半被杀也有持久事务供恢复。只恢复本安装接管内容；失败保留错误，不报告成功；其他人工配置漂移不会被盲目覆盖。观察停止只写程序自身状态，不进入系统策略路径。

**恢复后按原服务器策略登录，可能重新允许原公钥及密码来源。** 动态租约仅在门控仍启用时由本机启动周期、单调时钟及到期时间检查；恢复后不能宣称仍由名单拒绝过期来源。

显式停用使用策略 `{"mode":"disabled"}`，确认恢复后才切 observe。单机应急 `gatectl executor recover` 恢复并解除 arm。查询 `executor status`、`cache/execution-status.json`、`cache/recovery-status.json`；名单保存、节点同步和实际生效分开判断。

## 平台、固定来源和前端

```sh
/opt/ssh-gate-manager/gatectl platform create --id platform-a --node node-a \
  --manager-url http://192.0.2.30:18463 --lease-ttl 300 --export /root/platform-a.json
python3 platform_client.py --credentials /root/platform-a.json --pending-file /root/platform-a.pending.json \
  set --ip 192.0.2.50
```

平台变化时推送完整 IP 集合，无变化也应约每 60 秒调用续租，默认租约 300 秒。附带客户端提供 set/retry/status；定时调用由平台任务负责，后端不会替平台自动延长租约。程序自动查询并维护序号，失败 retry，不手填或定时归零。创建、轮换、撤销平台凭据由管理 CLI 完成。详见 [PROTOCOL.md](PROTOCOL.md)。

人工固定密码来源由管理 CLI `password-ips import --file` 维护。另外自动扫描成功公钥登录日志，并将有效人员公钥的来源IP派生为该节点密码来源；随公钥删除、禁用或到期撤销，保留其他独立授权。默认发现常见日志文件，也可指定 `--auth-log`；缺日志时不猜测、不改SSH日志设置。详见 [AUTO_SOURCES.md](AUTO_SOURCES.md)，包括来源关联及平台管理入口；会话功能见 [SESSIONS.md](SESSIONS.md)。

前端接口及另一会话的对接范围见 [FRONTEND.md](FRONTEND.md)。不修改原网页、人员表或业务数据库。

## 备份、卸载与验收边界

停止本安装服务并确认原配置已恢复，再备份整个安装目录，包括配置、身份、数据库、source、凭据和 enforcement 恢复材料。备份含敏感数据，仅 root 保管。备份恢复须保持同一绝对路径及实例身份，本版本无跨路径自动恢复。

卸载先 disabled 并确认节点恢复，停止/禁用自己注册的单元，再移除该单元及明确安装目录。仍有门控引用时不能先删程序目录。不会删除原系统授权、用户或其他服务。

已有 Windows 回归和临时 Linux 容器的真实 OpenSSH/PAM 登录、进程退出恢复、动态租约验证；容器使用真实 SIGHUP 的 systemctl 适配器，不运行 systemd，完整 systemd 停止/全部进程清理路径仍须目标环境验收。按用户安排，本轮不重跑安装与前端同机/跨机绑定回归；这些由前端对接会话继续。不能据此宣称生产部署已验收。

包中无测试私钥、真实名单、默认管理员或平台密钥。保护范围为正常程序运行时拒绝直接改写名单及未经授权的管理操作；不提供抵抗程序替换、凭据窃取或整个安装目录回退的保证，也不提供对root的文件内容保密。
