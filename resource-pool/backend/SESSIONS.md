# 会话扫描与空闲清理（0.2.3）

节点服务每30秒只读扫描Linux当前网络命名空间内的SSH连接，关联成功认证日志中的指纹或密码认证信息。扫描结果保存到本节点安装目录的 cache/sessions.json，可用 `gatectl sessions` 查看；不新增端口。常见认证日志自动发现，也可沿用 auth_log 显式配置。

## 授权判断

- 公钥会话：当前目标/端口上该指纹仍有有效公钥授权，保留；删除、禁用或到期后作为失效授权。
- 密码会话：当前来源IP有适用的有效固定、自动派生或平台授权，保留；不将密码会话冒认为某个公钥持有人的会话。
- 无法用日志确认身份，但能准确定位连接：标为unknown，按已确认的60分钟空闲规则处理。
- 无法准确定位连接或判断活动：跳过；只凭IP不会批量断连。

## 默认观察及明确启用

安装默认observe、session_cleanup=none。observe/disabled均不发送断连信号，安装包不会自动修改模式。明确切换到enforce时，管理端自动设置session_cleanup=idle，不需要再单独开启。切到disabled或observe时默认同步设为none；原先enforce必须先disabled恢复再observe的规则保留。执行仍需节点本地arm、实际应用当前版本和管理端联系未超过60秒。例如在管理节点只需提交：

```json
{"mode":"enforce"}
```

```sh
gatectl policy set --node node-a --file /root/node-a-policy.json
```

若有特殊需要，仍可显式 `{"session_cleanup":"none"}` 单独关闭清理；同一次模式变更显式提供session_cleanup时以该值为准。之后再次只提交enforce会重新默认开启idle。全局变更适用于继承节点，明确的节点覆盖仍优先。只实现idle清理，all模式仍拒绝在enforce下启用；本轮不修改前端。

## 连续空闲60分钟的保守实现

只有授权失效或身份未知的连接进入候选。已授权连接始终保留。计时需满足：

1. 唯一可识别的root交互shell（bash/sh/dash），处于前台且等待终端输入；shell文件描述符均指向同一个PTY。
2. 连接进程树内没有其他命令或任务，没有额外网络套接字、监听或可识别转发；多shell、SFTP/SCP、远程命令、tmux/screen等复杂结构跳过。
3. SSH连接进程及shell的CPU/子进程累计计数、读写计数、终端时间信息在连续扫描中保持不变。

任何变化、未知活动或扫描间隔超过90秒都重置空闲计时；后端重启从零计时，不从旧状态直接恢复计时。心跳/保活也可能改变I/O计数，因此会推迟清理；这里采用保守活动证据，不把ClientAlive响应当作用户空闲证据。

单个/proc快照不是对任意工作负载的完整审计，当前实现有明确支持范围。没有足够证据时只显示原因，不宣称已经准确判断所有连接空闲。

## 清理前检查及动作

连接身份包含boot_id、进程号、进程启动时间、TCP端点和socket inode。认证日志必须匹配当前连接的进程成员、来源IP/端口及进程生命周期；没有旧日志的存量连接保持unknown。

达到阈值后先通过pidfd固定目标进程，再重新扫描身份、进程成员及活动计数；在执行器锁内重新确认当前策略、已应用版本和管理联系。随后只向这条连接的sshd进程发送SIGTERM；不向主监听进程发送信号，不按IP杀进程，不回退到数字PID kill，也不升级SIGKILL。

动作记录为termination_requested，表示已请求断开，不冒充已确认断开；下一轮扫描可查看连接是否消失。拒绝/失败后重新开始完整空闲周期，避免反复发信号。最近256条动作保存在 cache/session-cleanup-events.json。

执行需要Linux及Python提供 pidfd_open、pidfd_send_signal；不支持或无权限时跳过并报告。已选进程必须root所有、可执行文件及路径不可被非root写入，且不能持有监听socket。多通道共享同一SSH连接时，终止该连接会同时影响通道；当前复杂活动结构通常被保守跳过。

参考：[Linux进程身份字段](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html)、[进程I/O计数](https://www.man7.org/linux/man-pages/man5/proc_pid_io.5.html)、[Python pidfd信号接口](https://docs.python.org/3/library/signal.html#signal.pidfd_send_signal)。

## 验证边界

本地测试覆盖阈值、活动重置、授权公钥/密码保留、失效与未知会话、PID复用、进程重启、扫描断档、观察/停用/恢复状态不发信号，以及信号前复核。

无网络临时Linux容器验证了真实/proc读取、PTY空闲扫描、运行中子进程跳过、额外转发监听跳过、策略拒绝和pidfd仅终止专门创建的测试连接进程。该测试连接使用模拟sshd进程结构，**不是完整真实SSH协议会话回收验收**。60分钟阈值由受控时钟测试，未实际等待60分钟。真实OpenSSH多种版本/进程结构及systemd环境的完整联调仍待隔离环境验收。

线上连接未扫描/清理，宿主SSH/PAM未修改；运行观察仍不触碰认证配置。现有后端退出/管理端失联恢复机制保留，恢复后停止执行会话清理。
