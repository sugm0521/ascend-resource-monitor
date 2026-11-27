# 通用资源池

本目录提供可独立部署的监控预约前端、公钥准入后端和 Windows 多资源池桌面客户端。管理员、联系人、节点、地址、端口及密钥由部署者配置；不包含已有集群的数据或访问凭据。

| 目录 | 内容 |
| --- | --- |
| [frontend](frontend/README.md) | Linux 安装器、预约网页、监控模板、Windows 客户端与桌面源码 |
| [backend](backend/README.md) | 公钥身份、加入审批、白名单分发、动态 IP、节点纳管与恢复 |
| [统一 skill](../skills/resource-pool/SKILL.md) | 部署、人员/节点管理、连接、申请审批、预约与查询 |

## 从源码构建发行包

Windows 需要 Python 3.11+、PowerShell、系统 .NET Framework 4.x 编译器。桌面构建依赖按固定版本和 SHA256 从 Microsoft NuGet 下载，也支持离线传入同一 `.nupkg`；使用客户端时需安装 WebView2 Runtime。

在仓库根目录执行：

```powershell
python resource-pool/frontend/desktop/prepare_dependencies.py
python resource-pool/frontend/desktop/build.py
python tools/build_resource_pool_release.py --output dist/resource-pool
```

输出管理员 ZIP（前后端、客户端、说明、一份统一 skill）和用户 ZIP（客户端、必要脚本、说明、同一份 skill）。源码仓库不存放已编译 EXE、SDK DLL 或软件依赖缓存。

Linux 服务依赖 Python 3.11+、systemd、OpenSSH、root 和服务账号工具。Grafana、Prometheus 和 Python wheels 由前端依赖工具按版本准备，无需某个既有资源池提供服务。完整操作见[管理员部署说明](../docs/resource-pool/admin-deployment.md)及[用户说明](../docs/resource-pool/user-guide.md)。

## 行为与边界

- 同一 Linux 机器只能归属一个集群，前后端各一个安装和运行实例；已有部署需明确迁移，不覆盖其目录或数据库。
- 用户通过公钥识别身份；未授权用户可在公开申请页提交工号、姓名和公钥，管理员审批后进入白名单。
- 新节点自动继承当前有效公钥、固定密码来源和动态 IP 平台范围，初始为观察模式、公钥同步开启、会话清理关闭。观察同步不会删除未由本系统管理的原有公钥。
- 机器私钥保留在本机，机器公钥由后端维护并在人员界面隐藏；退管撤销本池管理的互登授权。
- 多池连接分别保存登录状态；通知按池和身份隔离，退出该连接后停止通知。
- 网关执行、密码准入及会话清理按后端显式策略启用；安装默认观察模式，不自动启用防火墙或停止用户任务。

## 检查

```sh
python -m pip install -r requirements-dev.txt
python tools/check_resource_pool.py
```

静态检查只依赖标准库；Linux 会执行后端测试。Python 3.11+ 且安装前端 `requirements.txt` 的 Linux 环境还会执行前端测试。Windows 另执行 PowerShell 桥校验，Node.js 可用时执行网页通知回归。部署验收应在自己的隔离环境确认，单元测试不能证明目标机器的网络、NPU 或导出器可用。
