# 供热通信边界审查台

运营组在调整换热站与调度区之间的访问规则前，可以核对必要通信、强制隔离、实际采集和放行依据。工具读取维护人员提供的文档，只在本地保留已批准基准。它不主动访问网络设备，也不应用防火墙配置。使用本机文件权限限制对数据库、原始观察和签发密钥的访问。

## 运行

环境为 Node.js 22.23.4 和 npm 10.9.9，使用内置 SQLite 与 Ed25519。SQLite 文件的目录须事先存在。

```sh
npm test
npm run build
npm run acceptance
npm start -- --help
```

验收会在临时目录生成密钥、文档和数据库，通过命令入口核对未知流量范围、部分采集补齐、旧审查拒绝使用、确认扩大范围、重启读取和独立核验。使用的地址都是合成文档专用地址。验收还在同一套基准与候选上，用合成任务记录依次核对低频通信的未触发、触发但断采、取得签名观察三种情形，并演示独立日常范围照常批准。

## 网络、规则和采集文件

`init --database <库> --network <说明> --baseline <策略>` 登记资产范围与已批准的基准。网络文件含 `version`（1）、`site`、`zones`、`collectors`、`contractors`。分区含 `id` 及互不重叠的规范 IPv4 网段数组 `networks`。采集器含 `id`、代表的源 `zone`、Ed25519 SPKI DER 的标准 base64 `publicKey`。基线每个有采集的源分区只有一台已登记采集器。

网络文件可另含两个可选字段，用于按业务任务办理低频通信取证：

- `taskAuthorities`：核准任务签发方，每条含 `id` 与独立的 Ed25519 `publicKey`。任务签发密钥必须与全部采集器密钥不同，采集器不能代替值班台签发任务事实。
- `tasks`：任务类型定义，每条含 `id`、绑定的 `contract`（必须是 `minimum > 0` 的 required 合约）和授权的 `authority`。一个合约至多绑定一个任务。

业务约束含 `id`、`kind`（`required` 或 `forbidden`）、`path`、`minimum`。路径含打开连接的 `source`、`target` 分区、`protocol`（`tcp` 或 `udp`）和目的端口闭区间 `ports`。强制禁止的 `minimum` 为 0。必要通信可以指定最低实际通过次数。正数最低值要求在对应的一个源采集器上有可信观察。绑定了任务的 required 合约称为门控合约：它不再要求每个审查窗口都出现通信，而改由核准任务事实决定何时取证。路径方向由文档指定，反向不会自动取得正向的权限。

策略含 `version`（1）、`site`、`id` 和有序的 `rules`。每条的 `id` 在策略内唯一，`action` 为 `allow` 或 `deny`，`path` 与上面同形。对每个方向和协议使用第一条匹配规则。未匹配、相同分区或无法归属的查询都不获得跨区允许。规则分析按真实端口区间边缘分割，同一细分区间沿用同一获胜规则。禁止区间只要有一个端口被显式打开就会阻止通过，无需先观测相关通信。

观察文件格式为 1，含 `site`、`collector`、`slot`（每分钟整点的 UTC 毫秒）、`status`（`complete` 或 `partial`）及 `flows`。每条观察有源与目的 IPv4 地址 `source`、`target`、`protocol`、目的 `port`、`result`（`passed` 或 `dropped`）和正整数 `count`。只有署名采集器所负责源分区内的地址可以登记。目的地无法归属或位于本区的行只进汇总计数。

```sh
node cmd/main.js sign --input minute.json --private-key local-ed25519.pem > observation.json
node cmd/main.js submit --database review.sqlite --input observation.json
```

采集范围是 `slot` 到下一分钟整点。只接收已结束分钟。同签入内容可重复提交，之前的部分记录可由包含其原有统计的完整记录补齐。完整分钟不接受替换。空的完整采集证明该采集器声明这分钟覆盖完整，仍须独立验证必要通信出现次数。未知或部分采集都不会据此解释为零流量。

## 低频通信的任务取证

低温预警这类任务平时不发生，不能因为一个近期窗口没看到特殊只读路径就拦住相关变更，也不能拿上个供热周期的成功记录掩盖本次失联。任务记录把"任务是否经核准发生"这一业务事实与采集观察分开管理。

任务记录格式为 1，含 `site`、`task`（已登记任务编号）、`occurred`（`did-occur` 或 `did-not-occur`）、`window`（任务适用的对齐分钟区间，1..120 分钟）、`zones`（必须与绑定合约的分区对完全一致）和 `collectors`（任务采集范围，必须全部代表合约源分区）。记录由对应任务签发方用独立 Ed25519 密钥签名，签名域名与观察签名分离，不能跨类型重放。

```sh
node cmd/main.js sign-task --input task.json --private-key task-authority.pem > task-record.json
node cmd/main.js submit-task --database review.sqlite --input task-record.json
node cmd/main.js tasks --database review.sqlite --from <UTC毫秒> --through <UTC毫秒> [--task <编号>]
```

同一任务重叠窗口的事实不得矛盾：已登记"发生"后不能再登记相反事实，且两个"发生"窗口不得重叠。只接收已关闭的任务窗口，事件时钟仍须单调。

审查对每个门控合约给出三种取证状态：

- `not-triggered`：审查窗口内没有完整包含的"发生"记录（含只有"未发生"记录的情形，记录会据实列出）。此时影响该门控路径的变更以 `task-evidence-outstanding` 挂起；不触及门控路径的独立日常变更不受影响、照常办理。
- `collection-broken`：任务确实发生，但任务窗口内声明的采集器分钟没有全部达到完整覆盖，阻断码为 `task-coverage-incomplete`，并列出缺失分钟。正常期的完整分钟仍证明日常观察覆盖，但不能替代预警真正发生时该得的结果。
- `observation-missing`：任务窗口采集完整，但门控路径上的可信通过次数低于合约 `minimum`，阻断码为 `task-observation-missing`。不同任务、不同分区或不同端口的数据不能冒充该特殊路径。
- `proven`：任务窗口采集完整且门控路径观察达标，门控变更方可承诺。

只有与审查窗口相交的任务记录才参与判断；完整包含在窗口内的记录才会钉入审查摘要、离线包和审计链。上个供热周期等窗口外的旧记录只在 `outsideReviewWindow` 计数，永远不能解锁当前窗口的门控变更。过去成功的通信只有在适用条件（合约、分区对、采集器范围、窗口）逐一核对后才可作为依据。审查报告的 `commitments` 分别列出可承诺的日常范围和仍须补证的门控范围。

## 审查、批准和交接

- `stage --input <策略>` 预置候选，不改批准基准。同一策略编号不能换文档。
- `precheck [--rule <规则>]` 静态列出区间收缩和扩大、强制合约问题，以及各规则哪些端口被先出现的规则盖住。即使还没有采集也可查看。
- `inventory --from <UTC毫秒> --through <UTC毫秒> [--collector <编号>]` 列出范围内缺失和已有采集。 `observation --collector <编号> --slot <UTC毫秒>` 查单个分钟补齐过程。
- `review --from <UTC毫秒> --through <UTC毫秒>` 以最多 120 个已关闭分钟对照候选和批准基准。窗口结束不能超过当前时间 15 分钟。所有设定采集器都须逐分钟覆盖。规则违反必要或禁止区间、已看到的可用流失、实测与基准不符、覆盖不足或普通必要通信次数不足都会阻止批准。门控合约按任务取证状态判定：任务证据未决、触发后断采或签名观察不足同样阻止批准，并在 `commitments.withheld` 列明仍须补证的范围。规则扩大范围会单列提醒，之前被丢弃而新规则将放行的已观察路径也会列出。
- `approval --digest <审查摘要> --expects <原基准编号> --operator <本地记录标识>` 在同一数据库事务重新验证此前审查，再改批准基准。扩大范围还要明确传入 `--allow-expansion`。已审核窗口里的完整度、策略或输入发生变化时要取得新审查。过期窗口不能用于首次批准。已办成的同一批准可原样重取，既有批准事实从审查日志可查。
- `handover --expects <当前基准>` 复核当前批准后，生成带策略、边界、摘要、批准依据和各门控合约任务取证结论的移交单。初次安装的基准须额外使用 `--bootstrap`，其事实和审查后批准有不同标注。移交单不含采集原件与任务记录原件，不能凭这份单据判断生产设备已生效。

以上命令都需要 `--database <库>`。时间参数均为十进制 UTC 毫秒，区间是左闭右开。较密集窗口超过容量时可缩短窗口重新审查。运维应通过所管理的系统时间保证事件排序。

## 查证

`trace --source <IP> --target <IP> --protocol <协议> --port <端口>` 查当前基准和候选的实际获胜规则、匹配次序和业务约束；义务条目以 `taskGated` 标明是否受任务门控及对应任务编号。`slice --digest <审查摘要> --source <分区> --target <分区> --protocol <协议> [--port <端口>]` 查历史审查的影响区间。

`history` 按事件顺序查询，任务登记以 `task-occurred` 与 `task-did-not-occur` 事件体现。`ledger` 检查初始登记、候选、审批与当前指针的一致性。 `audit --digest <审查摘要>` 重取当时采集的签名原件、钉入的任务记录、两套策略和批准依据，历史缺口补齐后仍可以解释最初结论。

`pack --digest <审查摘要>` 生成含原始签名观察、原始签名任务记录、分区和策略的离线复核包（格式版本 2）。该包包含原始地址，仅交给有资格的复核人。独立复核人持有原网络摘要与审查摘要后，用 `verify --input <复核包> --network-digest <可信网络摘要> --review-digest <可信审查摘要>` 验证内容与重新计算的审查符合指定摘要，并核对任务记录的签发方与适用范围。复核包不包含批准行为，审批与当前状态可通过控制台对账。
