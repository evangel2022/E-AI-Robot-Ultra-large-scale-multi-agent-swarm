# P3 Docker RC.2 — 数据库围栏的多 Agent 运行时

**面向「多 Agent 并发执行后，到底发生了什么」的单机 Docker 参考实现：当大量 Agent 同时抢占、崩溃、重试、提交时，用数据库围栏把正确性留在可验证的边界内。**

P3 Docker RC.2 将一套紧凑的可靠性内核——数据库权威租约（lease）、单调递增 fencing token、持久化 checkpoint、受围栏保护的结果/副作用提交、事务化 workflow 收尾，以及独立证据验证器——打包成一键启动的本地 Docker 栈。它面向分布式系统工程师、研究者与评审者：你可以**运行、注入故障、篡改证据并独立复算**，而不是只看一个仪表盘或相信测试脚本的 PASS。

> **作者：Lei Meng（孟磊）**  
> **邮箱：[evangel2022@163.com](mailto:evangel2022@163.com)**
>
> 开源研究/开发版本：**v0.3.1-docker-rc.2**。  
> 验证结论：**`READY_WITH_RESERVATIONS`**（本地 Docker 判定 `PASS`；独立验证 54/54）。  
> **非生产可用版本，非生产安全认证；不是真实多主机；24 小时 soak 未执行；P3 整体状态仍为 `BLOCKED`。**  
> 未执行 Git commit/tag/push、GitHub Release、Docker Hub push 或任何公开发布；当前代码树处于提交前评审状态。

![P3 Docker RC.2 系统架构](docs/images/architecture.svg)

*示意图——RC.2 系统架构，非真实运行截图；范围为单台主机上的 Docker 容器。*

---

## 1. 这个项目解决什么问题？

多 Agent 并发执行时，真正困难的部分通常不是「把任务跑起来」，而是**谁拥有这个任务、拥有者消失后怎么办、哪一个结果才有资格生效**。基于内存的调度器和尽力而为的重试，会反复出现以下问题：

- 两个 Scheduler 或 Worker 同时领到同一个任务，同一份工作被执行两次；
- Worker 执行中途崩溃，任务永久卡住；或者重启后的 Worker 从不一致的状态继续执行；
- 被暂停或网络隔离的「僵尸」Worker 在租约过期后醒来，仍然提交了旧结果；
- 重试与重复投递生成了第二条 result 或第二次副作用；
- 损坏的 checkpoint 被静默加载，Agent 沿着错误状态继续运行；
- 多个 Scheduler 争抢任务，造成冲突、饥饿或重复分配；
- 测试脚本报告「PASS」，但没有人从原始数据重新计算结果。

P3 Docker RC.2 采取明确的**数据库优先**路线：PostgreSQL 是唯一权威；Scheduler 与 Node 都是无状态 Worker；每次租约授予、checkpoint、result、effect 与 workflow 状态迁移都在数据库层受围栏保护；独立验证器从原始导出数据重新计算所有结论，而不是相信 harness 的布尔值。

**适合谁？** 评估 lease/fencing/checkpoint 协议正确性的工程师与研究者、希望复现并篡改证据的评审者，以及需要一个可检查的小型参考实现的团队。**不适合生产关键业务**——限制见 [§9 边界与不作声明](#9-边界与不作声明)。

---

## 2. 发布状态速览

| 项目 | RC.2 结果（run `p3docker-rc2-20261220-223800`） |
|---|---|
| 部署 | 单台 Windows 11 主机 + Docker Desktop Linux engine；**12/12 容器 healthy** |
| 核心容器测试 | **52/52 PASS** |
| 规模（短时突发） | **100/100、300/300、1,000/1,000** Agent 产出结果；**0 失败、0 重复结果** |
| 故障矩阵 | **10 PASS / 0 FAIL / 8 NOT_RUN**（PARTIAL；`PASS_WITH_NOT_RUN`） |
| 短时稳定性 | **12.4 分钟**（循环 660 s，含校验 743.8 s）；50 批 / 600 任务全部成功 / **5 次容器重启** / 51 个采样——**不是 24 小时** |
| 安全审计 | **PASS_WITH_FINDINGS**：20 项 = VERIFIED 16 / STATIC_ONLY 2 / NOT_VERIFIED 1 / FINDING 1 / FAIL 0 |
| 独立验证器 | **54/54 checks PASS**，0 失败；`local_docker_verdict=PASS`；`commit_review_verdict=READY_WITH_RESERVATIONS`；13 项保留 |
| 篡改测试 | **30/30 用例按预期检出**；对照组干净通过；源文件未变 |
| 发布包复核 | **11/11 PASS**（清单、tar、嵌入证据、RC.1 保留） |
| Docker 多阶段源码构建 | 验收环境 **UNVERIFIED**；官方镜像使用 **`Dockerfile.fast`** |
| Trivy 漏洞扫描 | 仅完成离线 secret/misconfig 扫描；**CVE 数据库扫描 NOT_VERIFIED** |
| P3 整体 | **BLOCKED**（真实多主机验收未满足，状态不变） |

**验收环境：** Windows 11、Docker Desktop Linux engine **29.8.2**、Compose **v5.5.1**、20 CPU / 16 GiB、**单台主机**。所有容器共享同一内核与磁盘。**不是**多主机测试，**不是**生产 SLA，**不是** 24 小时长稳结论。

*2026-12-21 08:23 CST 的实时环境抓取——实际 `docker ps`、`health.ps1`、镜像 label 与已记录的验证结果渲染成图（非屏幕录像）：*

![RC.2 实时环境抓取](docs/images/rc2-live-evidence.png)

---

## 3. 快速开始

> 以下命令以**仓库根目录**为当前目录。运行时代码与部署目录是 **`p3-docker-rc2/`**；RC.2 已验收证据已随仓库放在 `p3-docker-rc2/artifacts/`。公开发布树保持相同路径。

### 3.1 环境要求

- **Docker Engine + Compose v2**，Linux 容器引擎。已验证环境：Windows 11 上的 Docker Desktop（Docker 29.8.2、Compose 5.5.1、20 CPU / 16 GiB）。
- **Bash** 与 `openssl`（或 `/dev/urandom`）用于 `scripts/deploy.sh`；Windows 上使用 **PowerShell 7（`pwsh`）** 运行 `scripts/deploy.ps1`、`health.ps1` 与测试脚本。
- **Python 3.8+**（仅标准库）用于公开证据检查器与独立验证器；Windows 上建议在 WSL 中运行 Python 工具。
- 本地基础镜像：`postgres:16`、`alpine:3.20`、`debian:bookworm-slim`。若 Docker Hub 不可达，请先从本地缓存/镜像源准备好。运行时镜像通过 `Dockerfile.fast` 使用 `build/prebuilt` 中的预编译 Linux 二进制构建。
- 默认不向宿主机发布任何端口；请勿在同一主机同时运行两个同名 `p3docker` 项目/容器栈。
- 磁盘：RC.2 验收归档解压后约 417 MiB（压缩约 89 MiB）；镜像和本地卷请另外预留数 GB。

### 3.2 获取项目代码

项目**尚未公开发布**；当前代码树已准备提交评审。维护者批准发布后，预期远程仓库为：

```bash
git clone https://github.com/evangel2022/E-AI-Robot-Ultra-large-scale-multi-agent-swarm.git
```

离线评审可直接使用本仓库目录或准备好的公开归档 `public-release.tar.gz`；不需要执行任何 Git 操作即可运行。

### 3.3 配置环境变量

**首次本地运行不需要手工填写密码。** `scripts/deploy.sh` 与 `scripts/deploy.ps1` 会在首次启动时从 `.env.example` 生成本地 `.env`，为数据库与复制账号随机生成凭据；若 `.env` 中仍是占位值（`change-me-local-...`），部署脚本会拒绝启动。

`.env` **仅限本地**，不进入镜像、源码或发布归档，切勿提交。

```bash
# 可选：启动前查看模板
cat p3-docker-rc2/.env.example
```

关键变量（完整说明见 [docs/01-DEPLOYMENT.md](docs/01-DEPLOYMENT.md)）：

| 变量 | 默认值 | 用途 |
|---|---|---|
| `P3_DB_USER` / `P3_DB_NAME` | `p3` / `p3swarm` | 应用数据库角色与库名（本地 RC） |
| `P3_DB_PASSWORD` / `P3_REPL_PASSWORD` | 随机生成 | 本地数据库 / 复制凭据；**绝不提交** |
| `P3_NODE_AGENTS` | `25` | 每个 Node 容器的逻辑 Agent 数（4 节点：25→100、75→300、250→1000） |
| `P3_SCHED_CLAIM_BATCH` | `64` | 每轮 Scheduler 领取时考虑的任务数（规模测试使用 batch = Agent 数） |
| `P3_LEASE_TTL_MS` / `P3_RENEW_INTERVAL_MS` / `P3_SCHED_TICK_MS` | `3000` / `700` / `60` | 租约与 Scheduler 调参；1,000 Agent 规模测试使用 30 s TTL |
| `P3_RUNTIME_DOCKERFILE` | `Dockerfile.fast` | **RC.2 官方构建路径**；`Dockerfile` 是尚未验证成功的多阶段源码构建路径 |
| `P3_IMAGE_TAG` | `local` | 本地镜像 tag；不会自动推送 |

### 3.4 启动服务

在仓库根目录任选其一：

```bash
# Linux / WSL / macOS shell
bash p3-docker-rc2/scripts/deploy.sh
```

```powershell
# Windows PowerShell 7（构建并等待健康检查）
pwsh -File p3-docker-rc2/scripts/deploy.ps1 -Wait -TimeoutSeconds 180
```

`deploy` 会构建本地镜像（`p3-runtime:local` 使用 `Dockerfile.fast`；另有 `p3-postgres:local`、`p3-nats:local`、`p3-netfault:local`），启动 **12 个常驻容器**；使用 `--profile tools` 时还会运行一次性 `p3-tools` 容器。脚本不会发布宿主端口、不修改宿主机防火墙/网络配置、不推送镜像。

### 3.5 等待并检查健康状态

```powershell
pwsh -File p3-docker-rc2/scripts/health.ps1 -Wait -TimeoutSeconds 180
```

预期输出以 `[health] all expected containers healthy` 结束，并显示数据库摘要，例如：

```json
{"tasks": 0, "results": 0, "effects": 0, "leases": 0, "counter": 0, "outbox_pending": 0}
```

全新部署时数据库为空。保留的 RC.2 验收栈会显示 2,449 个任务（见 §6）。

没有 PowerShell 时，可在 `.env` 已生成后使用 Compose CLI：

```bash
docker compose -p p3docker --env-file p3-docker-rc2/.env -f p3-docker-rc2/compose.yaml ps
```

### 3.6 执行项目提供的验证流程

**公开证据快速检查**（推荐先跑；无需 Docker，仅 Python 标准库，约数秒）：

```bash
python3 p3-docker-rc2/verify/check_public_evidence.py
```

它直接从随包证据复算：任务/result/effect 数量与一致性、fencing token 是否与最终任务一致、checkpoint 版本连续性与内容摘要校验、损坏 checkpoint 是否只隔离在 CHK01 FAILED 任务、规模和 soak 的形态、安全/故障摘要，以及 verifier/tamper/recheck 结果。RC.2 中结果为 **24/24 passed**。这是快速体检；完整独立验证结果为 **54/54**（见 §8）。

**在自己的部署上运行真实容器套件**（全新 `deploy` 之后）：

```powershell
# core：smoke、多 Scheduler 领取竞争、租约续期、fencing 探针——约 40 秒
pwsh -File p3-docker-rc2/tests/container-suite.ps1 -Phase core -RunId rc2-local-core

# scale：100 / 300 / 1000 Agent（会重建 Node/Scheduler 容器）——数分钟
pwsh -File p3-docker-rc2/tests/container-suite.ps1 -Phase scale -RunId rc2-local-scale -SoakSeconds 0

# 短稳（10–30 分钟；不是 24 小时）——可复用同一 run id
pwsh -File p3-docker-rc2/tests/soak-rc2.ps1 -RunId rc2-local-scale -SoakSeconds 660
```

> scale 阶段会主动调参（单 Scheduler、`claim_batch` = Agent 数、30 s TTL）。请先在干净栈上运行 **core**；3 Scheduler 竞争证据来自 core 阶段。详见 [docs/08-REPRODUCE.md](docs/08-REPRODUCE.md)。

**故障注入**（真实容器故障；在 core/scale 之后运行，结束后请确认栈恢复健康）：

```powershell
pwsh -File p3-docker-rc2/scripts/fault-suite.ps1 -Phase core -RunId rc2-local-faults -Prefix local -SkipBuild
pwsh -File p3-docker-rc2/tests/fault-core-extra.ps1 -RunId rc2-local-faults
```

> 一次接近 RC.2 的完整验收约需 25–35 分钟（部署 + core + scale + soak + 故障 + 安全审计 + verify/tamper），新证据写入 `p3-docker-rc2/artifacts/`。请勿覆盖随包验收证据，使用新的 run id。

### 3.7 查看运行状态与日志

```bash
# 容器状态与健康检查
docker compose -p p3docker --env-file p3-docker-rc2/.env -f p3-docker-rc2/compose.yaml ps
# 查看容器日志（应用日志为 JSON 输出到 stdout；json-file 驱动上限 10 MB × 3）
docker logs --tail 100 p3docker-node-1
docker logs --tail 100 p3docker-scheduler-1
# 通过脚本查看健康状态与数据库摘要
pwsh -File p3-docker-rc2/scripts/health.ps1
```

数据库、NATS、Node/Scheduler 管理端端口都**只在容器网络内部**，不向宿主机发布。如需查询数据库，使用 `docker exec`（例如 `docker exec p3docker-db-primary psql -U p3 -d p3swarm`）或项目工具；见 [docs/02-OPERATIONS.md](docs/02-OPERATIONS.md)。

### 3.8 停止与清理

```bash
# Linux / WSL / macOS——停止容器，默认保留命名卷
bash p3-docker-rc2/scripts/stop.sh
```

```powershell
# Windows PowerShell——停止容器，默认保留命名卷
pwsh -File p3-docker-rc2/scripts/stop.ps1
```

彻底重置会删除 **仅属于 `p3docker` 项目**的命名卷，属于显式破坏性操作：

```bash
bash p3-docker-rc2/scripts/stop.sh --volumes
# 或：pwsh -File p3-docker-rc2/scripts/stop.ps1 -Volumes
```

重置前请先导出/归档需要的证据。`stop.sh --volumes` 不会触碰非 `p3docker` 的容器或卷。

### 3.9 数据卷与持久化

RC.2 使用全新的 **`p3rc2-*`** 命名卷（RC.1 的 `p3-*` 卷单独保留，绝不用于 RC.2 数据）：

| 卷 | 内容 |
|---|---|
| `p3rc2-pg-primary-data` | PostgreSQL 主库数据目录 |
| `p3rc2-pg-standby-data` | PostgreSQL 备库基础备份/数据目录 |
| `p3rc2-nats-1-data`、`p3rc2-nats-2-data`、`p3rc2-nats-3-data` | NATS JetStream 存储 |
| `p3rc2-evidence` | 挂载到一次性 `p3-tools` 容器的 `/evidence` |

普通 `stop` 保留卷，`deploy` 会复用已有卷；`--volumes` / `-Volumes` 会销毁本地数据库、复制与 NATS 状态——它不是备份。备份/恢复与完整存储布局见 [docs/02-OPERATIONS.md](docs/02-OPERATIONS.md) 与 [docs/01-DEPLOYMENT.md](docs/01-DEPLOYMENT.md)。

### 3.10 常见启动失败与排查

| 现象 | 可能原因 / 处理 |
|---|---|
| `Cannot connect to the Docker daemon` | 启动 Docker Desktop / Docker Engine，等待 Linux engine 就绪；用 `docker version` 确认。 |
| 镜像拉取/构建失败（`postgres:16`、`alpine:3.20`、`debian:bookworm-slim`） | 镜像源不可达：提前加载基础镜像或配置你自己的镜像源；不要为本项目修改宿主机全局网络设置。 |
| `.env` 占位符报错 / 拒绝 `change-me-local` | 删除仍是占位值的 `.env`，让 `deploy.sh`/`deploy.ps1` 重新生成随机凭据，或手工填入仅本地使用的值。 |
| 容器已启动但 health 长时间 `starting` | 首次启动需初始化 PostgreSQL、基础备份与 NATS，请等待 60–90 秒；查看 `docker logs p3docker-db-primary` / `p3docker-db-standby` / `p3docker-nats-1`。 |
| Windows 构建 / WSL 集成问题 | 在启用 Docker 集成的 WSL 中运行 bash 路径，或改用 PowerShell 脚本；确认 `build/prebuilt/` 与 `deploy/nats/nats-server` 存在。 |
| 测试出现异常 Agent 分配或旧租约 | 验收运行请使用干净部署；scale/fault 测试会改变容器拓扑与 TTL。见 [docs/03-TROUBLESHOOTING.md](docs/03-TROUBLESHOOTING.md)。 |
| `Dockerfile` 源码构建卡住 | 已知限制：验收环境未验证多阶段源码构建（Debian apt 下载停滞）。请使用官方 `Dockerfile.fast` 路径。 |

更多排查见 [docs/03-TROUBLESHOOTING.md](docs/03-TROUBLESHOOTING.md)。

### 3.11 已发布的 Docker Hub 镜像（可选）

Scheduler、Node 与 tools 容器使用的运行时镜像已发布到 Docker Hub：

- `ninjaclan/ultra-large-scale-multi-agent-swarm:v0.3.1` — 正式发布标签，与 Git Tag `v0.3.1` 一致
- `ninjaclan/ultra-large-scale-multi-agent-swarm:latest` — 相同 digest
- Docker Hub：<https://hub.docker.com/r/ninjaclan/ultra-large-scale-multi-agent-swarm>

```bash
docker pull ninjaclan/ultra-large-scale-multi-agent-swarm:v0.3.1
docker tag ninjaclan/ultra-large-scale-multi-agent-swarm:v0.3.1 p3-runtime:local

# 从本仓库构建一次 PostgreSQL / NATS 辅助镜像
# （发布的是 runtime 镜像；PG/NATS 辅助镜像由已审核的仓库文件构建，不单独发布）
docker compose -p p3docker --env-file p3-docker-rc2/.env.example -f p3-docker-rc2/compose.yaml \
  build p3-postgres-primary p3-postgres-standby p3-nats-1 p3-nats-2 p3-nats-3

# 使用已拉取的 runtime 镜像部署，不重新构建 runtime（Windows/Linux/macOS 的 PowerShell 7；首次运行自动生成 .env）
pwsh -File p3-docker-rc2/scripts/deploy.ps1 -NoBuild -Wait
```

该镜像是基于 RC.2 运行时经 `Dockerfile.fast` 构建的正式发布镜像，镜像 label 为 `0.3.0-docker-rc.2`（源码 `VERSION=0.3.0-docker-rc.2`，正式 Git tag 为 `v0.3.1`）。镜像不包含 `.env`、凭据或开发日志。多阶段源码构建 `Dockerfile` 仍为 **UNVERIFIED**；Docker Hub 镜像不代表源码构建已被验证。PostgreSQL 与 NATS 镜像基于上游基础镜像、由已审核仓库文件构建，不单独发布。若希望完全本地构建，请使用 §3.4。
---

## 4. 架构与核心流程

![P3 Docker RC.2 核心流程](docs/images/core-flow.svg)

*示意图——任务生命周期与每一步的防护；证据数字来自 run `p3docker-rc2-20261220-223800`。*

**一句话概括：** 工作负载把 workflow 与 task 写入 PostgreSQL；无状态 Scheduler 通过修改数据库状态领取任务，并创建带新单调 fencing token 的租约；Node/Agent 执行确定性、可 checkpoint 的链，续租、持久化 checkpoint，并且只有在仍持有有效租约/token 时才提交 result + effect；数据库守卫拒绝旧 token、非 RUNNING 状态或重复提交；workflow 收尾与 outbox 记录事务化持久化；独立验证器从原始导出数据复算全部结论。NATS JetStream 作为同日主机三节点集群部署并有隔离实验证据，但**不在 fenced result 路径上**，本版本也**没有 Outbox → NATS 的运行时 relay/consumer**。

> **不宣称通用「Exactly-once」。** RC.2 在受测 schema 与场景下验证的是：每个 SUCCEEDED 任务**至多一条有效 result 与一条 effect**，旧 token 和重复提交由数据库拒绝。它不是面向任意外部副作用的一般 exactly-once 投递/处理保证。

### 4.1 七类反复出现的问题，以及 RC.2 的应对

每项按同样结构：**传统问题 → 本项目机制 → RC.2 实际证据**。这里的 PASS 指单机验收运行中的各项执行级检查通过，不代表所有可能故障或真实多主机部署都已验证。

| # | 多 Agent 系统中的常见问题 | P3 / Docker RC.2 的机制 | RC.2 证据 |
|---|---|---|---|
| 1 | **重复领取与调度竞争。** 两个 Scheduler/Worker 选中同一任务，工作执行两次。 | 领取权威在 PostgreSQL，不在进程内存：一次状态迁移会更新 task、创建 lease 行并分配新的 fencing token；一个任务最多只有一个当前租约。竞争失败者收到 `LeaseHeld`/`claim_conflict` 并稍后重试；Scheduler 在任务宿主要求内选择负载最低的合格 Agent。 | Core 多 Scheduler 探针：`claim_wins=32`、`acquire rejections=64`、**2 个 Scheduler 实际领到任务**、24/24 成功；core 总体 **52/52 PASS**；规模 100/300/1000 **0 重复结果**。规模阶段使用单 Scheduler 调参（见 #6）。 |
| 2 | **拥有者崩溃/重启导致任务卡死或不一致。** 内存中的归属消失；重启的 Worker 从旧状态继续。 | 租约是带数据库时钟过期时间的行；心跳停止后租约过期，下一次 Scheduler tick 使任务重新可领；存活 Node 接手并从最新持久 checkpoint 恢复；workflow 收尾事务化，与任务结果一致。 | **C03**（node-1 设 `restart=no` 后硬停止，持有 24 个活跃租约；24 次接管）：workflow SUCCEEDED，**5,817 ms**；**C04**（node-2 停止，80 任务）：**6,023 ms**；Lead `fault-extra`：**8/8，6,119 ms**，12 次接管，旧 token 有效行 0；Scheduler kill/stop **C01 6,290 ms / C02 12,604 ms**；短稳期间 **5 次容器重启**（node-4、scheduler-2、node-2、scheduler-1、node-3）后均恢复。 |
| 3 | **租约过期后旧执行者继续提交。** 被暂停/失联的「僵尸」Worker 在接管后醒来，仍用旧结果覆盖状态。 | 每次租约授予都从 `p3_fencing_counter` 取得**严格单调递增的 fencing token**；该计数器由触发器保护，禁止回退/重置/删除。result/effect 写入必须匹配当前租约 owner/generation/token 与任务状态；数据库守卫拒绝旧 token 和非 RUNNING 状态；计数器不是可回滚的 advisory 状态。 | **LEASE01** 旧 token 拒绝：**1,243 ms（9/9）**；**LEASE02** 24 路竞争：**640 ms（7/7）**；**LEASE03** 暂停 Scheduler 的接管：**1,240 ms（10/10）**；core 的 `fault-stale`/`fault-takeover` 通过；独立 verifier 复算：**旧 token 有效 result/effect 行 = 0**，全部 2,448 条 result/effect 的 token 与任务最终 token 一致；公开检查器再次确认。 |
| 4 | **重复结果与重复副作用。** 重试或重复投递插入了第二条 result/effect。 | 结果与副作用边界由数据库强制：每个任务最多一条 result，每条 result 最多一条 effect；重复插入被主键/唯一约束与 `p3_fencing_rejected` 触发器拒绝并计数；effect 保存 payload digest 供复算。 | **DUP01 8/8（1,231 ms）**：重复 result/effect INSERT 在数据库边界被拒绝，行数不变（前后均为 10 tasks / 10 results / 10 effects / 11 outbox rows）。最终 DB：2,448 个 SUCCEEDED 任务 ↔ **2,448 results ↔ 2,448 effects**；verifier 的重复检查全部通过。 |
| 5 | **损坏的 checkpoint 被静默恢复。** 加载了坏 checkpoint，Agent 沿错误状态继续运行。 | 持久 checkpoint 按版本递增（v1..vN 连续），带 input/state 摘要与内容 SHA-256；加载时验证版本链与 blob 内容。摘要不匹配即 **fail-closed**：任务变为 `FAILED`（`checkpoint_corrupt`），不提交 result/effect；损坏 blob 被隔离保留为证据。 | **CHK01 19/19（12,845 ms）**：**恰好一个 FAILED 任务**（`rc2df-2249-chk01-task-001`，`last_error=checkpoint_corrupt`，17 个 checkpoint），0 result/effect，拒绝 `checkpoint_load`/`checkpoint_corrupt`，workflow FAILED，损坏 blob 被隔离；后续 workflow SUCCEEDED。公开检查器：损坏 blob 共 1 个，只属于该 FAILED 任务，**SUCCEEDED 任务上为 0**。RC.1 的历史异常证据保存在 `p3-docker-rc2/artifacts/rc1-preservation/`，未删除。 |
| 6 | **多 Scheduler 竞争与任务分配不均。** 多个调度者争抢任务，出现冲突、饥饿或不均衡。 | Scheduler 无状态；所有分配决定都在 PostgreSQL 中带每任务守卫地提交，并记录冲突；batch 大小与合格 Agent 选择都是显式配置；task/lease 行是唯一事实来源。 | **Core（3 Scheduler、3 s TTL）**：52/52 PASS，32 次 claim win、64 次 acquire rejection、2 个 Scheduler 领到任务。**规模（100/300/1000）**使用调优后的单 Scheduler + `claim_batch=n` + 30 s TTL：100/100、300/300、1,000/1,000，**0 失败、0 重复**。我们**不**把 1,000 Agent 数字宣称为多 Scheduler 吞吐。详见 [docs/05-PERFORMANCE.md](docs/05-PERFORMANCE.md)。 |
| 7 | **「PASS」不可信。** 测试脚本与运行时共享假设，二者可能一起出错。 | `verify.py` 独立于 bench/lead/tools/runtime，从原始数据复算：digest 链、checkpoint 链、租约与 fencing 不变量、result/effect、workflow 聚合、outbox、规模/soak、安全/Trivy、RC 清单与 RC.1 保留。`tamper.py` 篡改副本并要求预期检查失败；方法与证据公开。 | **54/54 独立检查 PASS**，0 失败；**30/30 篡改用例按预期检出**，对照组干净（54/54），源不变；发布包复核 **11/11 PASS**；公开证据检查器 **24/24 PASS**。完整结果位于 `p3-docker-rc2/artifacts/verifier/`。 |

### 4.2 验证器具体复算什么

- **摘要链**：canonical SHA-256 的输入、输出、状态；checkpoint 链与 result 的 input/output/state digest；2,448 条有效 result。
- **租约/fencing**：token 单调递增与唯一性、counter = 授予次数/最大 token、最终 owner/task/lease 一致性、续租先于过期、旧 token 有效行 = 0。
- **Checkpoint**：版本连续、blob/state/content 摘要一致、逐步复算、围栏窗口、接管恢复；以及唯一预期损坏的 CHK01 blob 是否隔离在其 FAILED 任务上。
- **Result/effect/workflow/outbox**：SUCCEEDED 任务恰好一条 result、非成功任务无 result/effect、每条 result 至多一条 effect、payload digest、事务化 workflow 状态与聚合摘要、outbox 集合与已提交/已收尾事件一致（pending 属预期——没有运行时 relay）。
- **规模/短稳/安全**：从 DB 时间戳重算 Agent 总数、延迟/吞吐；soak 时长、采样、重启；安全审计与 Trivy 状态。
- **发布完整性**：RC.2 清单/SHA256SUMS/tar、RC.1 清单/tar 保留、基线（P3 512/512、P0–P2 686/686）与最终包复核。

**完整验证器**是验收工具：它需要原始 RC.1/RC.2 归档布局（`--rc-dir`、`--rc1-dir`、tar 文件、workspace）。公开树提供 `verify.py`、`tamper.py`、权威输出，以及可在公开树直接运行的轻量 `check_public_evidence.py`。见 [docs/04-VERIFICATION.md](docs/04-VERIFICATION.md) 与 [docs/09-EVIDENCE.md](docs/09-EVIDENCE.md)。

---

## 5. Docker 部署拓扑（单机）

![P3 Docker RC.2 部署拓扑](docs/images/docker-topology.svg)

*示意图——RC.2 实际单机拓扑：12 个常驻容器、1 个一次性 tools 容器、私有 bridge、命名卷、无宿主端口发布。*

| 角色 | 容器 | 说明 |
|---|---|---|
| 数据库 | `p3docker-db-primary`、`p3docker-db-standby` | PostgreSQL 16；同步流复制；仅私有 bridge |
| 消息代理（辅助） | `p3docker-nats-1..3` | NATS 2.15.4 JetStream 三节点同日主机集群；**不在 fenced result 路径** |
| Scheduler | `p3docker-scheduler-1..3` | 无状态；数据库权威领取；无内存任务归属 |
| Worker Node | `p3docker-node-1..4` | 每容器若干 Agent（`P3_NODE_AGENTS`）；确定性链、续租、checkpoint、受围栏提交 |
| 工具 | `p3docker-tools`（`--profile tools`，一次性） | seed、wait、validate、export、counts、故障探针 |

- **网络：** `p3docker-net`（私有 bridge）。数据库、NATS、Node/Scheduler 管理端口**均不发布到宿主**；任何应用容器都不挂载 `docker.sock`。
- **卷：** `p3rc2-pg-primary-data`、`p3rc2-pg-standby-data`、`p3rc2-nats-1..3-data`、`p3rc2-evidence`（RC.2 干净运行；RC.1 卷以 `p3-*` 单独保留）。
- **镜像：** `p3-runtime:local`（351 MB；label `0.3.0-docker-rc.2`；非 root UID 10001、只读 rootfs、tmpfs、`cap_drop ALL`）、`p3-postgres:local`、`p3-nats:local`（UID 10002）、`p3-netfault:local`（仅测试 sidecar，不属于默认栈）。运行时镜像同时发布在 Docker Hub：`ninjaclan/ultra-large-scale-multi-agent-swarm:v0.3.1` / `:latest`（见 §3.11）；本地构建不会自动推送。
- **构建路径：** 官方镜像由 **`Dockerfile.fast`** 构建——`build/prebuilt/` 中预编译的 Linux 二进制来自同一 vendored Rust workspace（`build/workspace/`，Rust 1.100.1，175 crates）。多阶段源码构建 `Dockerfile` 保留给 apt/Docker 构建可用的网络环境，但在验收环境**未验证成功**（Debian apt 下载在编译前停滞）；**不得将源码构建路径描述为已验证**。
- **相对经典 HA 拓扑的差异：** 无常驻 validator/fault-controller 容器（收尾为事务化并独立复算；故障注入为宿主侧脚本，无 docker.sock）。PG/NATS HA 仅为同主机 LAB；手工提升；无自动 DSN 切换。NATS 不在 fenced 路径，也没有运行时 outbox relay/consumer。

环境、变量与端口完整说明见 [docs/01-DEPLOYMENT.md](docs/01-DEPLOYMENT.md)；日常运维见 [docs/02-OPERATIONS.md](docs/02-OPERATIONS.md)。

---

## 6. RC.2 实际测得了什么

以下数字全部来自**一次单机验收运行**（`p3docker-rc2-20261220-223800`，2026-12-20，Windows 11 / Docker Desktop 29.8.2 / Compose 5.5.1，20 CPU / 16 GiB）。它们是短时测试结果，**不是生产 SLA**。

### 6.1 规模：100 / 300 / 1,000 Agent（短时突发）

| Agent | 有结果的 Agent | 任务成功 / 失败 | 时长 | 吞吐 | e2e p50 / p95 / p99 |
|---:|---:|---:|---:|---:|---|
| 100 | 100/100 | 100 / 0 | 2,079 ms | 48.10 tasks/s | 821.5 / 1,233.5 / 1,293.1 ms |
| 300 | 300/300 | 300 / 0 | 3,661 ms | 81.94 tasks/s | 1,661.1 / 2,720.2 / 2,810.1 ms |
| 1,000 | 1,000/1,000 | 1,000 / 0 | 10,605 ms | 94.30 tasks/s | 5,221.4 / 9,083.8 / 9,342.3 ms |

- **0 失败、0 重复结果**；checkpoint 数 300 / 900 / 3,000。
- 规模调参：**单 Scheduler + `claim_batch=n` + 30 s 租约 TTL**，4 个 Node 容器（每节点 25 / 75 / 250 Agent）。core 与租约故障测试使用 **3 Scheduler + 3 s TTL**，单独验证多 Scheduler 竞争。3 s TTL 下的规模尝试为 964/1000，仅作为调参证据保留，不是验收结果。
- 规模资源为一次性 `docker stats` 抽样，不是峰值时间序列；DB 大小、连接数、outbox 与 counter 快照见 [docs/05-PERFORMANCE.md](docs/05-PERFORMANCE.md)。

### 6.2 短时稳定性——10–30 分钟，**不是 24 小时**

- 请求 **660 s**；soak 循环 **660.6 s**；含校验总时长 **743.8 s（12.4 分钟）**。
- **50 批 / 600 任务——600 成功、0 失败、0 重复**；50/50 workflow 校验通过并 SUCCEEDED。
- **5 次容器重启**，均恢复 healthy：node-4 @12.8 s、scheduler-2 @70.7 s、node-2 @145.5 s、scheduler-1 @278.9 s、node-3 @461.4 s。
- **51 个资源采样**，跨 650.4 s；12 容器合计 CPU 约 12–32%（20 核主机百分比口径），内存约 351–477 MB。标记 `DOCKER_SHORT_SOAK_NOT_24H`、`is_24h=false`。
- **这不是 24 小时长稳认证，不得描述为长期稳定性。** 24 小时 soak 未执行，且不在本次发布范围内。

### 6.3 故障矩阵——PARTIAL，如实计数

**10 PASS / 0 FAIL / 8 NOT_RUN / 0 BLOCKED**（`local_fault_verdict=PASS_WITH_NOT_RUN`）：

| 故障 | 结果 | 恢复时间 |
|---|---|---:|
| C01 Scheduler kill + restart（140 任务） | PASS 9/9 | 6,290 ms |
| C02 Scheduler stop/start（120 任务） | PASS 8/8 | 12,604 ms |
| C03 node-1 硬停止（`restart=no`）→ 接管 → 重启 | PASS 18/18 | 5,817 ms |
| C04 node-2 停止 → 接管 → 重启（80 任务） | PASS 18/18 | 6,023 ms |
| LEASE01 旧 token 拒绝 | PASS 9/9 | 1,243 ms |
| LEASE02 24 路竞争 | PASS 7/7 | 640 ms |
| LEASE03 暂停 Scheduler 的接管 | PASS 10/10 | 1,240 ms |
| CHK01 checkpoint 损坏 → fail-closed | PASS 19/19 | 12,845 ms |
| OUTBOX01 outbox 持久化/一致性（测试侧 relay 模拟） | PASS 10/10 | 325 ms |
| DUP01 重复 result/effect 保护 | PASS 8/8 | 1,231 ms |
| NET01–04、PG01–03、NATS01 | **NOT_RUN** | — |

**18 项矩阵之外的补充证据：** 确定性 node 停止 `fault-extra` **8/8，6,119 ms**（12 次接管、旧 token 行 0）；隔离同日主机 PostgreSQL lab **10/10**（RTO 644 ms、fencing 10→20、同步恢复 199 ms；沿用 RC.1 同镜像/配置，未在 RC.2 重跑）；隔离 NATS lab **25/25**（leader 334 ms、重入 2,920 ms；沿用证据，不在 fenced 路径）；备份/恢复 PASS；netfault 自检 PASS。Docker 端到端 PG/NATS 重启与网络故障仍为 **NOT_RUN**；详见 [docs/06-FAULT-TESTING.md](docs/06-FAULT-TESTING.md)。

### 6.4 安全状况——`PASS_WITH_FINDINGS`

- 20 项检查：**VERIFIED 16 / STATIC_ONLY 2 / NOT_VERIFIED 1 / FINDING 1 / FAIL 0**。
- 已验证：服务进程非 root、无 privileged 容器、runtime/NATS `cap_drop ALL`、`no-new-privileges`、runtime 只读 rootfs、CPU/内存限制、12/12 健康检查、0 个宿主发布端口、无 `docker.sock`、私有网络、镜像历史/日志/仓库无密钥、`pg_hba` 限制复制、P3 输入/输出上限。
- **Findings：** `F-TLS`——私有 bridge 内明文（`sslmode=disable`，NATS 无 TLS/auth/accounts）；`F-ENV`——运行期凭据为环境变量，有 Docker inspect 权限者可读；`F-DBROLE`——应用数据库角色为 owner/superuser，未应用最小权限角色。
- **Trivy 0.77.0：** 离线 runtime 镜像 secret+misconfig = 0/0；NATS 镜像离线 = 0/0；文件系统扫描 = `p3-netlab` 中 1 个合成 `PRIVATE KEY` 测试串（非真实密钥）+ 7 个 Dockerfile lint（2 个 HIGH 静态 root-user：PostgreSQL 官方 entrypoint 启动后降权到 UID 999、仅测试的 netfault sidecar；5 个 LOW 无 Dockerfile HEALTHCHECK，compose 层已有健康检查）。**CVE 数据库扫描 NOT_VERIFIED**（可用网络下漏洞库未下载完成）；**本版本不声称「无漏洞」**，postgres 镜像离线扫描未完成。
- 公开树与验收归档中无 `.env`；RC.2 包密钥扫描 0 命中；`.env.example` 仅占位值。随机本地 `.env` 属于卫生改进，不是 secret manager。
- **不是生产安全认证。** 完整内容见 [docs/07-SECURITY.md](docs/07-SECURITY.md)。

### 6.5 独立验证与篡改测试

- `verify.py`：**54/54 checks PASS**，`local_docker_verdict=PASS`，`rc_verdict=PASS_WITH_RESERVATIONS`，`commit_review_verdict=READY_WITH_RESERVATIONS`，**13 项保留**。
- `tamper.py`：**30/30 用例按预期检出**，对照组干净（54/54），源文件未变。（首次完整运行检出 27/30，原因是 3 个 Python 3.8 下的篡改 harness mutation bug，并非 verifier/产品失败；修复 harness 后仅重跑这 3 例，3/3 检出；原始日志保留，未降低任何断言。）
- 最终发布包复核：**11/11 PASS**（清单 9,055/9,055 覆盖、tar SHA-256/结构、RC.1 保留、工作区卫生、嵌入 verifier/tamper 输出与权威副本一致）。
- 公开证据检查器：**24/24 PASS**。
- **24 小时 soak：未执行；真实多主机：未执行；P3 整体：BLOCKED。**

---

## 7. 安装、运维与排查

详细文档位于 [`docs/`](docs/)：

| 文档 | 内容 |
|---|---|
| [01-DEPLOYMENT.md](docs/01-DEPLOYMENT.md) | 环境前置、文件、环境变量、构建/部署/健康检查、端口、卷、Dockerfile.fast 与未验证的源码构建 |
| [02-OPERATIONS.md](docs/02-OPERATIONS.md) | 状态/日志、规模调参、重启、备份/恢复、故障测试、停止/重置、升级/回滚 |
| [03-TROUBLESHOOTING.md](docs/03-TROUBLESHOOTING.md) | Docker、基础镜像、PostgreSQL 备库、NATS、租约/checkpoint、Windows/WSL 与构建问题 |
| [04-VERIFICATION.md](docs/04-VERIFICATION.md) | 公开检查器、完整 verifier/tamper、54/54 覆盖范围、如何复现检查 |
| [05-PERFORMANCE.md](docs/05-PERFORMANCE.md) | 规模与短稳方法、数字、资源采样、限制 |
| [06-FAULT-TESTING.md](docs/06-FAULT-TESTING.md) | 故障矩阵、修复、恢复时间、外部 lab 证据、NOT_RUN 项 |
| [07-SECURITY.md](docs/07-SECURITY.md) | 安全模型、已验证控制、findings、Trivy/CVE 状态、凭据处理 |
| [08-REPRODUCE.md](docs/08-REPRODUCE.md) | 端到端本地复现与预期结果 |
| [09-EVIDENCE.md](docs/09-EVIDENCE.md) | 证据地图、验收归档完整性、RC.1 保留、审计记录 |

### 7.1 环境变量（摘要）

以 `.env.example` 为准。重要默认值：`P3_RUNTIME_DOCKERFILE=Dockerfile.fast`（RC.2 官方路径）、`P3_NODE_AGENTS=25`、`P3_SCHED_CLAIM_BATCH=64`、`P3_LEASE_TTL_MS=3000`、`P3_RENEW_INTERVAL_MS=700`、`P3_SCHED_TICK_MS=60`。规模与 soak 会覆盖 Agent 数和调参；见 [docs/01-DEPLOYMENT.md](docs/01-DEPLOYMENT.md) 与 [docs/05-PERFORMANCE.md](docs/05-PERFORMANCE.md)。

### 7.2 复现一次接近验收的运行（概要）

```powershell
# 干净部署需要新的 p3rc2-* 卷
bash p3-docker-rc2/scripts/deploy.sh        # 在 WSL/bash 中运行
pwsh -File p3-docker-rc2/scripts/health.ps1 -Wait -TimeoutSeconds 180
pwsh -File p3-docker-rc2/tests/container-suite.ps1 -Phase core -RunId <run-id>
pwsh -File p3-docker-rc2/tests/container-suite.ps1 -Phase scale -RunId <run-id> -SoakSeconds 0
pwsh -File p3-docker-rc2/tests/soak-rc2.ps1 -RunId <run-id> -SoakSeconds 660
pwsh -File p3-docker-rc2/scripts/fault-suite.ps1 -Phase core -RunId <run-id> -Prefix local -SkipBuild
pwsh -File p3-docker-rc2/tests/fault-core-extra.ps1 -RunId <run-id>
pwsh -File p3-docker-rc2/scripts/security-audit.ps1 -RunId <run-id>
# 导出 + 验证（完整 verifier 需要原始 RC.1/RC.2 归档；见 docs/04、docs/08）
python3 p3-docker-rc2/verify/check_public_evidence.py
```

公开树已包含验收证据；新运行会写入 `p3-docker-rc2/artifacts/`，除非覆盖同一 run id，否则不会修改随包验收数据。请勿修改原始 RC.1/RC.2 证据。

---

## 8. 仓库结构与公开证据

```
.
├── README.md / README.zh-CN.md     # 英文 / 简体中文
├── LICENSE, THIRD_PARTY_NOTICES.md # 项目自有 RC 代码 MIT；第三方许可保留
├── VERSION, RELEASE_NOTES.md, KNOWN_LIMITATIONS.md, ROADMAP.md
├── docs/                            # 用户与技术文档 + docs/images/
└── p3-docker-rc2/                   # 运行时代码与已验收证据
    ├── compose.yaml, Dockerfile, Dockerfile.fast, .dockerignore, .env.example
    ├── deploy/                      # postgres / nats / netfault 构建上下文
    ├── scripts/                     # deploy、stop、health、fault、security、备份/恢复
    ├── tests/                       # container-suite、soak、fault-extra、finalize-run
    ├── tools/                       # p3-docker-tools CLI 说明（二进制位于 build/prebuilt 与 runtime 镜像）
    ├── verify/                      # verify.py、tamper.py、REPORT.md、check_public_evidence.py
    ├── build/workspace/             # P3 源码副本 + SQL + .cargo + vendor/（175 crates）
    ├── build/prebuilt/              # Dockerfile.fast 使用的 Linux release 二进制
    └── artifacts/                   # RC.2 已验收证据（原始 DB 导出、故障、安全、验证器、RC.1 保留）
```

**公开树包含：** 项目源码、必需的 Docker 部署文件、部署/停止/健康检查/测试/验证工具、用户文档、README 图片、许可证与第三方声明、RELEASE_NOTES / KNOWN_LIMITATIONS / ROADMAP、独立检查所需的已验收 RC.2 证据，以及只读 RC.1 保留包（`artifacts/rc1-preservation/`）。**不包含：** P0–P2 历史研究目录树、RC.1 完整发布包/归档（在项目归档中单独保留）、内部审计/工程记录、发布工程脚本、临时日志与调参尝试、个人机器路径，以及任何 `.env` 或凭据。公开范围以随交付提供的白名单/排除清单为准；公开树本身不包含内部评审记录。

公开树中的验收证据是经过整理的副本：本地工作区绝对路径、主机名与本地用户目录路径已归一化为占位符，原始 DB 导出与数值结果保持不变（见 `p3-docker-rc2/artifacts/REDACTION_NOTICE.md`）。本次开源准备**不会修改或删除原始 RC.1/RC.2 归档**；已验收的 RC.2 归档仍是不可变参考（清单与 tar SHA-256 记录在 `docs/09-EVIDENCE.md`）。公开树本身的文件清单/大小与逐文件 SHA-256 见仓库根目录 **`PUBLIC_MANIFEST.json`** 与 **`PUBLIC_SHA256SUMS.txt`**（排除项在清单中说明）。证据地图与完整性结果见 [docs/09-EVIDENCE.md](docs/09-EVIDENCE.md)。

---

## 9. 边界与不作声明

本版本是**开源研究/开发版本**，不是生产系统，也**不是生产安全认证**。特别说明：

- **P3 整体仍为 `BLOCKED`。** 真实多主机验收（三台独立主机/故障域）**尚未执行**。RC.2 的所有 Docker 测试都在**单台主机 / 单个 Docker engine** 上运行；容器共享内核与磁盘，不是独立故障域。单机 Docker 成功不得描述为多主机验证。
- **24 小时 soak：未执行。** 12.4 分钟短稳不是 24 小时长稳结论，不得描述为长期稳定性认证。本次发布不增加 24 小时测试要求。
- **Docker 多阶段源码构建（`Dockerfile`）在验收环境 UNVERIFIED。** 官方 RC.2 镜像使用 **`Dockerfile.fast`**（同一 vendored workspace 预编译的 Linux 二进制）。不得声称源码构建路径已经验证。
- **Trivy CVE 数据库扫描 NOT_VERIFIED**（漏洞库下载未完成）。离线 secret/misconfig 扫描已运行；`p3-netlab` 私钥测试串为合成内容；2 个 HIGH 静态 Dockerfile root-user lint 与 5 个 LOW HEALTHCHECK lint 已记录。**我们不声称不存在漏洞。** `postgres:16` 镜像离线扫描未完成。
- **TLS/mTLS、NATS 身份认证/accounts、生产密钥轮换尚未实现。** TLS 仅为静态设计；DB/NATS 在私有 bridge 内明文通信；本地 `.env` 凭据可经 `docker inspect` 看到（环境变量注入）。
- **数据库最小权限尚未实现：** 应用使用 owner/superuser 角色 `p3`；`roles.sql` 未应用到 RC 数据库。
- **故障矩阵 PARTIAL：** 18 项中 10 项执行并 PASS，8 项 NOT_RUN（NET01–04、PG01–03、NATS01）。外部 lab 证据为同主机，不能替代 Docker 端到端网络/HA 故障测试。PostgreSQL/NATS 仅为同主机 LOCAL_LAB；手工提升；无自动故障切换/DSN 切换，无生产 RPO/RTO SLA。
- **Runtime Outbox → NATS 完整发布/消费链路尚未实现。** outbox 是数据库内部持久记录；`pending` 表示 result/workflow 事件等待投递；本版本没有运行时 relay/consumer，不提供投递保证，也不清空 pending 行。NATS 不在 fenced result 路径。
- **性能数据是短时突发结果**，不是生产容量或 SLA。规模运行使用调优后的单 Scheduler 配置；未测多 Scheduler 规模吞吐。`docker stats` 为时点采样，部分 Node RSS 数值明显偏低，不能作为容量规划依据。
- **不宣称通用 exactly-once、不宣称生产级 HA、不宣称企业级安全认证。** 企业级 HA/PITR、真实主机断电、跨主机网络分区与真实 NTP/时钟偏斜不在本次范围，见 [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) 与 [ROADMAP.md](ROADMAP.md)。
- **本次准备状态：** 开源文档与审查材料已准备；**未执行 Git commit/tag/push、GitHub Release 或 Docker Hub push**；发布决定权在作者本人。

---

## 10. 许可证、来源与作者

- **项目自有 RC 代码：** MIT——见 [LICENSE](LICENSE)。依据既有 `p3-node` / `p3-scheduler` Cargo `license = "MIT"` 元数据；P0–P2 历史代码不因本次发布重新许可。
- **第三方资产：** `p3-docker-rc2/build/workspace/vendor/` 下的 175 个 vendored crates（304 个 license 文件）保留各自许可，**不**重新许可；PostgreSQL、NATS、Debian、Alpine 等上游镜像保留各自条款。见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
- **本次准备没有为任何第三方资产新增授权。**

**作者：Lei Meng（孟磊）**  
**邮箱：[evangel2022@163.com](mailto:evangel2022@163.com)**

安全报告或发布相关问题请通过邮件联系作者；公开 issue 中请勿包含密钥或私有环境细节。本仓库当前处于提交前评审状态，是否发布及发布方式由作者决定。
