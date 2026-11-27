# 资源池管理员安装

随包读取本文件即可执行，无需安装到 Agent 的全局技能目录。先定位包内前端源码的 `deploy.py`、`deploy.example.json`、`prepare_dependencies.py`、`dependencies.json` 和后端发行包；相对路径以实际解压目录为准。阅读包内使用说明，禁止借用其他部署的配置、数据库、人员、密钥或服务。

## 确认目标与唯一归属

- 收集目标机器及部署授权、安装根、访问地址、端口、时区、资源池名称、申请联系人、预约节点和每台 NPU 卡数、首批管理员身份与公钥文件。只接收公钥；私钥和口令留在持有者本机。字段约束见 [部署配置](deploy-config.md)。
- 部署约定为同一物理或虚拟服务器只归属一个 cluster。同 cluster 的前后端是一套安装，每个角色只能有一个安装根及运行实例。在同一 Linux 系统的固定归属注册表下，改目录、端口、服务名或实例显示名称仍会被拒绝；不得修改 machine-id 或删记录规避。
- 程序核验当前 Linux 环境可见的 machine-id、根文件系统内的注册表和进程锁。各有独立 machine-id、根文件系统与注册表的容器属于隔离测试环境，不能据其测试结果宣称已阻止同物理宿主的所有容器重复安装，也不能用新增容器规避上述服务器部署约定。该保护防止正常安装/运行时的误操作，不提供对可改文件或程序的 root 管理员的对抗保证；具体检测边界见 [部署配置](deploy-config.md)。
- 写入前只读检查 `/etc/machine-id`（及系统 machine-id 的实际来源）、固定注册表 `/var/lib/resource-pool/host-ownership.json`、现存资源池进程、systemd 单元、监听端口和拟安装根。不要仅凭端口空闲或目录不存在认定机器未纳管。
- 检测到已有资源池服务、角色占用、不同 cluster 归属、遗留安装或 `migration_required` 时，先停下并报告已有 cluster、角色、安装根和状态。不得删改归属文件、停止或覆盖已有服务来强行接管。已有部署的迁移与补齐按部署者后续明确决定处理。
- `--role all` 首次安装自动生成 cluster ID，以此创建新后端的 `instance_id`，并将前后端绑定为一套。`--role frontend` 必须使用实际后端 `/healthz` 返回的 `instance_id` 填写 `cluster_instance_id`，也可由对应管理后端的 `gatectl status` 核对；网关响应须健康、`role: source` 且 ID 一致，不能用显示名称或 IP 代替。
- 安装器负责安装前原子预占、持久化归属及运行锁。若随包版本缺失这些检查，停止并报告版本缺口，不执行无归属保护的安装，也不手工制造注册表。

## 准备并安装

1. 正常托管安装要求 Linux amd64/arm64，root，Python 3.11+（含 venv/pip），支持 `ssh-keygen -Y` 的 OpenSSH、systemd 和 `useradd`。检查各端口及服务账户可用；缺依赖时先报告具体缺项，按部署者授权准备，不能自动重配 SSH 或防火墙。
2. 从 `deploy.example.json` 复制本轮配置并填写已确认的值。核对预约节点为 2–32 个、卡数为每台 8 或 16；预约节点登记不等于已完成远端 worker 安装、SSH 授权或监控采集。
3. 在前端源码目录准备固定版本依赖。`DEP_CACHE`、`TARGET_ARCH`、`TARGET_PY` 由本轮目标确定，后两者例如 `arm64` 与 `311`，应与目标 Python 版本一致：

   ```sh
   python3 prepare_dependencies.py --output "$DEP_CACHE" --arch "$TARGET_ARCH" --python-version "$TARGET_PY"
   ```

   可在联网电脑准备后转移整个缓存；安装器校验依赖与 wheel 哈希。禁止从已有应用的数据目录提取依赖。替代发行目录方式及配置字段见 [部署配置](deploy-config.md)。
4. 先确认配置和目标属于本次授权。将 `DEPLOY_JSON`、`BACKEND_ZIP`、`DEP_CACHE` 设置为本轮真实路径，再执行新机器的一体安装：

   ```sh
   python3 deploy.py --config "$DEPLOY_JSON" --role all --backend-package "$BACKEND_ZIP" --dependencies "$DEP_CACHE"
   ```

   前端单独补齐采用 `--role frontend`，只有核实同 cluster、该角色未安装且部署者已明确允许补齐时才执行。`--prepare-only` 仍会写入安装内容并提交机器归属，不是只读检查，也不代表服务已启动验收；完成后按生成的单元启动，不能再次运行安装器来“正式安装”。没有 systemd 的隔离测试容器可明确采用此模式，按生成单元的实际 `WorkingDirectory`、`EnvironmentFile` 与 `ExecStart` 启动测试进程，并报告尚未验收 systemd 托管和停止钩子。
5. 冲突、健康检查或安装失败后保留现场与错误，报告本轮已产生的根目录、角色和单元；只允许安装器回退自己未提交的预占。不得删除其他角色、注册表或旧目录后重试，也不得换名再安装。

## 核对结果与交接

读取安装器实际生成的 `installation.json`、单元名与本机注册表，核对机器身份、cluster ID、前后端角色安装根以及后端健康响应一致。检查生成单元的状态和本轮日志；健康失败不能报告安装成功。重启验证只操作本次新装且已获允许运行的单元，确认身份及数据保持不变，并确认重复运行被拒绝。

使用安装器生成的 `client-export/connection.json` 与 `known_hosts` 交接客户端地址、网页端口和可信 SSH 指纹，不交接后端凭据、管理员私钥或私有数据库。沿用客户端公钥登录验证首位管理员与普通用户边界；默认 `observe`、公钥同步关闭、监控无采集目标，不据此启用 SSH 限制、远端采集或真实机器控制。

报告实际安装位置、cluster ID、服务状态、依赖校验与接入结果、未完成项和回看入口。测试容器安装不构成正式环境上线授权；保持测试服务供部署者验收，正式替换另行处理。

客户端安装或连接需求转到[连接](connections.md)。用户包不含服务端安装载荷；需要服务端部署时使用管理员发行包，不从既有部署复制数据库或配置。
