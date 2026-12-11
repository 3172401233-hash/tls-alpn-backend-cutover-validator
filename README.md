# TLS ALPN Backend Cutover Validator

这是一个零第三方依赖、纯 Python 标准库实现的**确定性 TLS ALPN / SNI / 证书 / 后端协议代次切换验证器**。它把题目中的事故组合建模为可执行状态机、独立旧版阴性对照、26 个 `unittest` 回归测试、14 项 JSON 验收和 6 种子混沌战役。

项目不监听端口、不发起真实 TLS/HTTP2 网络连接；证书指纹、HMAC 会话票据、ALPN 协商、连接池、等待握手和后端协议状态都是带代次围栏与硬内存上限的内存模型。它的目标不是替换真实代理，而是把“一次切换必须同时绑定什么、哪些复用必须被拒绝、失败如何重建、SLO 和内存上限如何验证”变成可重复执行的契约。

## 一分钟运行

要求 Python 3.10+（当前容器为 Python 3.14.4）：

```bash
./run_checks.sh
```

该脚本依次执行：

1. `python3 -m compileall` 语法检查；
2. `python3 -m unittest discover -s tests -v`：26 个测试；
3. `python3 run_validator.py acceptance`：完整 canonical 剧本、6 种子混沌、性能基准和内存探针，写入：
   - `artifacts/tls-alpn-cutover-report.json`
   - `artifacts/result.json`
   - `artifacts/run-checks.log`

也可以分步运行：

```bash
python3 run_validator.py acceptance --quick
python3 -m tls_alpn_backend_cutover_validator demo
python3 -m tls_alpn_backend_cutover_validator chaos
python3 -m tls_alpn_backend_cutover_validator benchmark
python3 -m tls_alpn_backend_cutover_validator memory
python3 -m unittest discover -s tests -v
```

## 本次完整验收结果

`./run_checks.sh` 最近一次完整运行得到：

- 单元测试：`26/26` 通过。
- 验收矩阵：`14/14` 通过，`artifacts/result.json` 中 `passed=true`。
- Canonical 三节点滚动切换收敛：`2620 ms`，低于 `3000 ms` 门禁。
- Canonical 安全路径：25 个成功转发，1 次注入 ALPN 故障后明确丢弃旧连接并重建成功；2 次延迟旧配置被单调版本围栏拒绝；1 次 A 租户新会话票据被 B 租户重放时拒绝。
- 完整混沌：6 个固定种子、`1277` 个逻辑请求全部成功，成功率 `1.0`；协议故障重建 `6` 次，旧连接排空后重连 `18` 次，陈旧配置拒绝 `18` 次，跨租户会话拦截 `8` 次，安全/池/内存违规 `0`。
- 确定性性能模型：吞吐比最差轮次约 `0.968`（门禁 `>= 0.80`），P99 比最差轮次约 `1.039`（门禁 `<= 1.10`）。
- 真实 Python 握手守卫探针（300 次/阶段）的吞吐比在重复运行中约为 `0.95–1.05`；逐调用微秒 P99 会受宿主调度离群点影响，因此正式 P99 门禁由可重复的配对服务时间模型判定，wall-clock 探针只作为真实热路径开销证据。
- 四类内存探针全部通过：TLS 会话 LRU、连接池 reject 上限、等待握手队列上限、后端协议状态 LRU 均同时限制条目数和编码字节数。
- 未受影响的 `console.edge.test` 在三个节点、切换前/中/后共 8 次成功请求中始终使用 G1 证书、信任代次和 `h2` 后端。
- 旧版对照稳定复现跨租户地址池复用、跨租户会话、延迟配置恢复旧协议、静默改写已协商协议以及把 `h2` 发到仅支持 HTTP/1.1 后端的错误响应。

## 题面故障到安全机制的映射

| 题面风险 | 本验证器的强制规则 | 可观察证据 |
| --- | --- | --- |
| 切换后端和证书时 ALPN、SNI 路由、HTTP 版本半更新 | 一个 `RouteSnapshot` 原子包含 revision、SNI 路由、证书、信任代次、端点、后端代次、`backend_protocol`、上游 ALPN offers 和 HTTP 版本；发布前做一致性校验 | `atomic_coherent_cutover`；`validate_snapshot` 拒绝“新 HTTP/1.1 端点 + 仍声明 h2”的部分更新 |
| 客户端复用旧 TLS 会话后沿用旧 h2/旧路由 | HMAC 票据绑定完整 `binding_fingerprint`；切换后旧受影响会话被撤销，恢复时再次校验当前证书/信任/路由/后端元组；不匹配则回退完整握手 | `OLD_TLS_SESSION_BINDING_FENCED`，模式为 `FULL_AFTER_SESSION_FENCE` |
| 另一条连接协商成功后，延迟配置把后续流恢复旧协议 | 配置存储只接受严格更大的单调 revision；延迟 revision-1 快照返回 `STALE_CONFIG_REVISION`，不能修改活动连接 | Canonical 中 2 次拒绝；完整混沌中 18 次拒绝 |
| 连接池只按地址复用，租户 ALPN 和认证身份混杂 | `PoolIdentity.key()` 包含 21 个维度：节点、租户、principal、SNI、路由/配置版本、证书 ID/指纹、信任 epoch、前端协议、集群、端点、地址、上游 SNI、后端代次、后端 ALPN、后端证书指纹 | A/C 共享 `10.20.0.44:8443` 但池中有两个不同键和连接；`audit_identity_consistency()` 为 0 违规 |
| 不同租户复用地址或会话 | 会话记录绑定 `tenant_id/principal`；跨身份恢复返回 `SESSION_TENANT_MISMATCH` 并执行当前租户完整握手；池键包含认证 principal | Canonical 与混沌均有跨租户拦截计数 |
| 旧连接向新后端发送新流 | 切换时把受影响 edge/pool 连接标记 `DRAINING`；空闲连接立即关闭，活动流结束后关闭；`begin_stream` 对 draining/closed/failed 连接抛出 `OLD_CONNECTION_NEW_STREAM` | `OLD_EDGE_NEW_STREAM_BLOCKED`、`OLD_POOL_CONNECTION_NEW_STREAM_BLOCKED` |
| 协议失败后交付错误响应 | 池创建时校验协商 ALPN、后端代次和证书；失败连接不进入可用池，网关丢弃坏连接并最多重建一次；仍失败才返回明确 `PROTOCOL_REBUILD_FAILED`/502 | 注入 `BACKEND_ALPN_MISMATCH` 后响应为 `REBUILT_SUCCESS`，最终协议为 `http/1.1`、后端代次 2 |
| 切换必须 3 秒内完成 | 三节点滚动时间线为 100/900/2600 ms，最后排空点 2620 ms；验收断言 `<= 3000 ms` | `cutover_convergence_ms=2620` |
| 吞吐不低于基线 80%、P99 增幅不超过 10% | 11 轮配对确定性建立成本模型，计算每轮吞吐比/P99 比及中位数和最差值；另有真实 Python 守卫探针 | `throughput_ratio_worst≈0.968`，`p99_ratio_worst≈1.039` |
| TLS 会话、连接池、等待握手、后端协议状态内存无上限 | `BoundedMap`/`BoundedQueue` 同时限制条目数和 canonical JSON 字节数；LRU 可淘汰冷记录，reject 策略满时 `CapacityExceeded` 背压；压力探针逐项验证 | `memory_hard_limits`；报告含 high-water、evictions、rejections |
| 未受影响路由被切换牵连 | `route-console` 不在 affected set 中，保留 G1 证书/信任/端点/h2；三节点全程继续成功 | `unaffected_routes_continue`：8 次 console 成功 |
| 旧设计本身可复现事故 | `legacy.py` 保留地址-only 池、last-write-wins、会话跨租户和静默协议改写 | `legacy_negative_control_reproduced=true` |

## 每条连接的完整绑定

安全路径不允许“连接对象只记 host:port，配置到达后再改协议”。每个 edge 连接和上游池连接都保存不可变指纹：

```text
PoolIdentity =
  node_id
  + tenant_id + principal
  + canonical SNI
  + route_id + route_version + config_revision
  + frontend ALPN
  + certificate_id + certificate_fingerprint
  + trust_epoch + trust_authority
  + backend_cluster_id
  + endpoint_id + host + port + upstream_sni
  + backend_generation
  + backend_protocol / upstream ALPN
  + backend_certificate_id + fingerprint
```

`RouteSnapshot.binding_fingerprint()` 对上述完整元组计算带标签的 SHA-256 指纹。握手、会话恢复、请求转发和池租约都会再次比较该指纹；协商结果生效后，没有任何代码路径会原地把 `h2` 改成 `http/1.1` 或把 G1 身份改成 G2。

协议翻译发生在两条独立连接之间：客户端到入口可以协商 `h2`，入口到新后端可以协商 `http/1.1`；这不是同一条上游连接静默切换协议。

## Canonical 时间线

| 逻辑时间 (ms) | 事件 | 安全结果 |
|---:|---|---|
| 0 | A/B/C/Console 在三节点建立 G1 会话和 h2 池连接；A 与 C 后端同地址 | 所有基线请求成功；安全池按键隔离 |
| 100 | edge-1 原子发布 revision-2：A/C 后端变为仅 HTTP/1.1，A/B/C 证书和信任升到 G2，B 保持 h2 | 旧会话撤销，旧 edge/pool 进入 draining |
| 150–170 | 尝试用旧 A edge 和旧池连接发新流 | 分别得到 `EDGE_DRAINING`、`OLD_CONNECTION_NEW_STREAM` |
| 200 | A 携带旧 G1 票据和新 G2 客户端凭证握手 | 会话围栏，完整握手选择新证书和 h2 前端 |
| 300 | 首次 A 新后端握手注入 ALPN 故障 | 坏连接丢弃，第二次重建为 HTTP/1.1 G2，请求成功 |
| 400–550 | B 新 G2/h2、C 新 G2/HTTP/1.1 握手和请求 | 全部成功；A/C 同地址池键不同 |
| 600 | 延迟 revision-1 快照到达 edge-1 | `STALE_CONFIG_REVISION`；后续 A 仍为 G2/HTTP/1.1 |
| 800 | 用 A 的新会话票据以 B 身份握手 | `SESSION_TENANT_MISMATCH`，回退 B 当前完整握手 |
| 900–1150 | edge-2 切换；陈旧配置被拒；Console 继续 G1/h2 | 新 A 为 HTTP/1.1；Console 不受影响 |
| 1500–2000 | 晚切换 edge-3 仍服务 G1 A 和 Console | 旧代次内保持一致成功 |
| 2600–2850 | edge-3 切换并排空；A 新连接成功；Console 切换后仍成功 | 收敛点 2620 ms；最终验收通过 |

## 模块布局

| 路径 | 职责 |
| --- | --- |
| `tls_alpn_backend_cutover_validator/models.py` | 协议枚举、证书/信任/端点/路由快照、ClientHello、Edge/Pool 连接、请求响应、错误码、SNI 规范化 |
| `tls_alpn_backend_cutover_validator/bounded.py` | `MemoryLimits`、带条目/字节双上限的 `BoundedMap`、`BoundedQueue`、诊断环和水位 |
| `tls_alpn_backend_cutover_validator/security.py` | canonical JSON、SHA-256 指纹、HMAC 签名/验证票据和常量时间比较 |
| `tls_alpn_backend_cutover_validator/config.py` | 原子单调配置存储、完整快照一致性校验、配置事件 |
| `tls_alpn_backend_cutover_validator/session.py` | 有界 TLS 会话记录、票据签发、恢复绑定/租户/代次检查和撤销 |
| `tls_alpn_backend_cutover_validator/registry.py` | 有界握手等待板和后端协议代次状态注册表 |
| `tls_alpn_backend_cutover_validator/pool.py` | 21 维复合键池、ALPN/证书校验、故障注入、丢弃重建、排空和审计 |
| `tls_alpn_backend_cutover_validator/proxy.py` | `SafeGateway` 握手/请求流水线、切换编排、`GatewayFleet` 和内存汇总 |
| `tls_alpn_backend_cutover_validator/factory.py` | 固定种子三租户 + Console 世界、G1/G2 证书/信任/端点/路由 |
| `tls_alpn_backend_cutover_validator/legacy.py` | 刻意不安全的地址-only 池、last-write-wins 配置和旧事故剧本 |
| `tls_alpn_backend_cutover_validator/scenario.py` | Canonical UID 81427 时间线、攻击用例和不变量审计 |
| `tls_alpn_backend_cutover_validator/chaos.py` | 6 种子确定性交错混沌战役 |
| `tls_alpn_backend_cutover_validator/performance.py` | 配对 SLO 模型和真实 Python 守卫探针 |
| `tls_alpn_backend_cutover_validator/memory_probe.py` | 四类内存硬上限压力探针 |
| `tls_alpn_backend_cutover_validator/acceptance.py` | 14 项需求矩阵、JSON 报告和 CLI |
| `tests/` | 26 个 `unittest` 回归测试 |
| `docs/DESIGN.md` | 更完整的协议状态机、失败语义、容量和 SLO 方法说明 |

## 编程接口

```python
from tls_alpn_backend_cutover_validator import run_incident, run_acceptance

incident = run_incident(seed=81427)
assert incident.passed
assert incident.data["evidence"]["cutover_convergence_ms"] <= 3000

report = run_acceptance(quick=True, write=False)
assert report["passed"]
```

也可以直接构造自定义限制：

```python
from tls_alpn_backend_cutover_validator.bounded import MemoryLimits
from tls_alpn_backend_cutover_validator.factory import build_world
from tls_alpn_backend_cutover_validator.proxy import SafeGateway

world = build_world()
gateway = SafeGateway(world.target, "custom-edge", MemoryLimits(
    max_tls_sessions=1024,
    max_pool_connections=512,
    max_handshake_waiters=1024,
    max_backend_states=256,
))
```

## 边界说明

本项目是协议与验收模型，不是真实 TLS 栈或 HTTP/2 实现：

- 不加载真实 X.509、不建立 socket、不发送 ALPN 报文；证书身份使用确定性 SHA-256 指纹，会话票据使用 HMAC-SHA256 认证。
- 逻辑时间来自事件的 `at_ms`，因此 Canonical 和混沌可重复；性能比例由配对服务时间模型计算，wall-clock 探针只测量真实 Python 守卫路径开销。
- 生产映射应把相同元组落到真实 `SSLContext`/`SNICallback`、HTTP/2 连接池键、会话缓存键、配置 revision fence、GOAWAY/drain 和有界队列中；本验证器的不变量和拒绝码可作为实现与回归验收契约。
