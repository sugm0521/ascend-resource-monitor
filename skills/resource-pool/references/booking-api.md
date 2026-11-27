# 现有预约接口与边界

以部署随包 `frontend/scripts/queue_http.py`、`queue_unified_ui.py`、`queue_unified.py`、`queue_agent.py` 为事实源。接口基址必须来自当前已登录的资源池，不在技能内保存地址或凭据。下面均为统一队列现有路径，不是新接口；旧模式的容器控制不属于本技能。

## 同源网页接口

网页使用 `/a5-queue/api/{operation}`，同源会话携带有效登录 Cookie。GET 按当前 UI 发送 `X-A5-Queue-UI-Version`；POST 为 JSON，同源 `Origin`，且带 `X-A5-Queue: queue-v1`。服务端校验来源、JSON 对象与长度（最多 16384 字节）。沿用现有页面函数/受支持工具，不伪造来源、Cookie 或权限。

| 方法和 operation | 本次所需参数或返回值 |
| --- | --- |
| GET `state` | 当前用户、`nodes`、`cards_per_node`、`tasks`、服务器时间及实时规则；任务含状态、分配和当前 `offer_id`。 |
| POST `enqueue` | `machine`、合计 `cards`、当前 `cards_per_node`、`night`、`not_before`、`requested_seconds`、`purpose`、真实通知验证后的 `notifications_ready`；普通预约可有 `queue_date`；指定机器另含 `selected_nodes`。 |
| POST `unified-resources` | `job`、`confirmed:true`，仅需更新的资源/时长/事项；资源变化带 `machine`、`cards`、`cards_per_node`，指定机器带 `selected_nodes`。ready 状态须带当前 `offer_id`，queued 使用空值。不能改开始日期/时刻。 |
| POST `unified-action` | `job`、`action`、`confirmed:true`；`claim` 必须带当前 `offer_id`；`cancel` 用于允许取消的未开始预约；`finish` 用于结束登记。 |

资源选择 `machine` 的实际值：一台自动为 `auto`，两台为 `dual`，多台为 `multi:N`；指定机器为 `selected` 并附当前 `nodes` 中的 `selected_nodes`。不要从这些值推断任意卡数组合均有效，使用页面可选组合。`cards` 是合计数；状态任务行的 `cards` 可能为每台数，展示时同时核对 `total_cards`/`node_count` 与分配。

`requested_seconds` 以秒计；普通任务 `not_before:0`，夜间为将来开始时间的 Unix 秒。普通日期按页面实际可选的 `queue_date`，时区及夜间窗口从当前状态和 UI 获取。用户明确选择后才填写 `urgent`、`avoid_slots`、`backfill_min_seconds` 等选项。

`enqueue` 返回 `job` 与消息，随后读取 `state` 定位同一编号。该接口没有客户端幂等 operation 参数，超时后必须先核对已有预约。`unified-resources` 能保留排队顺位，但受任务状态与当前分配编号约束，409 后先刷新，不自动取消重建。

## 已启用的 Agent 接口

只有 `state.agent_reservations_enabled` 为真、当前身份有预约账号、该部署已配置并核实服务端提醒/事件消费者时才考虑使用。`agent-enqueue` 内部采用服务端提醒语义；它不证明浏览器桌面通知已验证。缺提醒链路时返回原网页完成通知验证，不以此绕过通知要求。

| POST operation | 精确请求字段与限制 |
| --- | --- |
| `agent-enqueue` | 只允许 `{operation,request}`。`operation` 为本次稳定的 32 位十六进制编号；`request` 只允许 `machine,cards,selected_nodes,night,not_before,requested_seconds,avoid_slots,backfill_min_seconds,purpose`。当前不支持 `queue_date`，不可用它代替未来日期普通排队。 |
| `agent-result` | 只允许 `{operation}`；同一 operation 超时后查询原结果，不能换编号反复创建。 |
| `agent-action` | `{operation,job,action,offer_id?,minutes?}`；action 只支持 `claim,extend,finish`，不支持 cancel。claim 必须有当前 `offer_id`；extend 的 minutes 仅可 10/20/30；使用前仍须有该动作授权。 |
| `agent-events` | `{after?,job?,wait_seconds?}`；`after` 为事件序号，单次等待 0–25 秒。沿用游标回读并核对最终预约状态。 |
| `agent-bound` | 只允许 `{operation,job}`；实际监听已绑定后才记录，不把调用成功当作提醒已送达。 |

当前 Agent 创建接口不提供修改/取消的独立接口；这些操作继续使用原网页或上述同源统一队列接口。`/a5-queue/internal/mobile-command` 与内部 notification-export 使用独立服务凭据，不能作为用户 Agent 的认证替代。不为了调用接口新设工号姓名登录、创建密钥、索取私钥或复制内部令牌。
