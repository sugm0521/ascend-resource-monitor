# 部署配置与真实入口

以随包 `deploy.example.json` 和 `deploy.py --help` 为字段与参数事实源。以下是当前安装入口的约束；先读取实际随包版本，发现不一致时停止并报告。

| 配置字段 | 部署者提供的值与约束 |
| --- | --- |
| `instance` | 本套安装的显示及服务命名前缀；小写字母起始、总长 1–16，仅小写字母/数字/连字符。不是 cluster ID。 |
| `prefix` | 新的绝对安装根，无空格、无 `..`；不能为系统根目录，也不能覆盖已有目录。 |
| `title`、`contact` | 资源池显示名、真实申请联系人；不得保留模板提示词。 |
| `management_host`、`ssh_user`、`ssh_port` | 客户端可达的服务 IP/域名与实际 SSH 入口。当前桌面添加界面只有 IP、网页端口、密钥路径，默认使用 root/22；其他 SSH 入口需先核实客户端兼容，不能承诺界面支持未实现的字段。 |
| `manager_listen` | 后端管理 API 的真实监听地址；开放范围由部署者明确决定。 |
| `ports` | `web`、`grafana`、`prometheus`；all 模式还需 `manager`、`gateway`。每项为 1024–65535 的整数且互不相同、未占用。 |
| `timezone` | 使用部署者选择的时区，通常与预约界面的时间标注一致；不可猜测。 |
| `cards_per_node` | 8 或 16；不得把预约容量当作已检测的实际 NPU 数量。 |
| `nodes` | 2–32 个不同预约节点，每项 `id`、`name` 各自唯一，1–40 位字母/数字/下划线/连字符。 |
| `local_node_id` | all 模式中本机对应节点的 `id`，必须在 `nodes` 中。 |
| `admins` | all 模式明确提供；每项 `id` 为一位小写字母加八位数字，`name` 为管理员姓名，`public_key_file` 为其公钥文件路径。相对路径以部署配置文件所在目录解析。 |
| `backend_gateway_url` | frontend 模式必填，实际同机后端公钥网关 `http://host:port`，不含凭据或子路径。该地址由安装者核实，不由 skill 预置。 |
| `cluster_instance_id` | frontend 模式必填，目标后端 `/healthz` 须返回 HTTP 200、`role: source`，且 `instance_id` 精确等于此值；all 模式自动生成 ID 并传给后端，不用管理员手填。不要填显示名称。 |

`deploy.py` 已有参数：`--config`、`--role all|frontend`、`--backend-package`、`--backend-source`、`--dependencies`、`--grafana-dir`、`--prometheus-dir`、`--wheelhouse`、`--prepare-only`。以公开交付的后端发行包优先；`--backend-source` 仅在部署者明确选择并核实随包源码时使用，不引用原开发机器目录。

依赖通常使用 `--dependencies`。已有明确同版本独立发行目录时，可改用 `--grafana-dir`、`--prometheus-dir`、`--wheelhouse` 三项，安装器会复制进本轮安装。不能指向旧服务的数据目录或其 venv。

固定归属注册表保存由 `/etc/machine-id` 派生的 `machine_fingerprint`，以及各角色的 `cluster_id`、`installation_id`、`install_root` 和预占/提交状态；它不保存原始 machine-id，记录不因停止服务消失。运行时核验这些身份并持有该角色的文件锁。`--prepare-only` 同样提交归属，后续直接使用生成单元/命令启动，不重新运行安装器。

此检查作用于当前 Linux 环境可见的固定路径、进程和锁，不提供跨独立容器根文件系统的统一宿主注册表。两个独立容器的通过结果证明隔离环境各自可运行，不能证明物理宿主的跨容器唯一性。root 可以修改系统身份、文件或程序，当前保护不以抵抗此类改写为目标；技能仍禁止用这些操作规避服务器部署约定。

旧部署没有有效绑定时会出现 `ownership_migration_required`；可见遗留后端也会以 `legacy_installation_requires_explicit_migration` 拒绝。遗留检测覆盖已知后端根、可见 systemd 后端单元和运行中的 gatectl 进程，不是全盘安装清单，不能保证发现任意目录中未运行的旧服务。仍须按部署者提供的既有服务信息核对。当前技能不提供归属释放、迁移、强制接管或删除注册表指令；这些必须由后续已确认方案与真实工具支持。
