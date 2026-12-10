# ECC Poison Page Offline Planner

主机内存控制器连续报告可纠正 ECC（CE）后升级为不可纠正 ECC（UCE）时的故障页下线、
引用屏障、NUMA 迁移协调与量化验收工具。

本仓库是**纯 Python 标准库实现的离线规划器和确定性安全参考模型**：不访问真实
`/dev/mem`、EDAC、`memory_failure` 接口、DMA 硬件、进程地址空间或 NUMA 迁移引擎，
也不会在生产机执行下线/迁移。它把题述竞态建模为可重复运行的状态机和事故场景，
输出可供外部内核/控制面执行的有序计划，并验证以下底线：

- 含故障数据的 PFN 永久进入隔离台账，绝不回到普通分配池。
- UCE 数据只能产生显式、可计数、可告警的检测错误，不能静默交付给服务。
- 每个逻辑页同一时刻只有一个已提交权威副本；迁移必须先复制、校验、再 epoch CAS。
- DMA、进程映射、NUMA 迁移和新分配必须按“围栏 → 排空/屏障 → 校验 → 提交 → 刷新/重映射 → 隔离/回收”的顺序通过闸门。
- 处置在 5 秒时限内收敛；内存恢复、P99 延迟和三类辅助内存均有可检查阈值。

## 复现的事故

内置 `run_incident()` 复现题述链路：

1. PFN `20000` 先出现两次 CE 增长，同时 PFN `20001` 也出现 CE 增长。
2. `20000` 上已有一个未提交的 NUMA 迁移：4096 字节副本已复制完成，但权威 epoch 尚未切换。
3. 同一故障页同时被两个进程映射、一个 DMA 租约和该 NUMA 迁移引用。
4. DMA 传输在 UCE 前处于运行状态；UCE 后又有新的 DMA 访问、显式 PFN 分配和旧页回收尝试。
5. 两个服务映射在刷新前读取旧围栏页，得到显式 `UncorrectableDataError`。
6. 控制器排空 DMA、屏障映射、校验已完成的迁移副本并原子提交到 PFN `20002`。
7. 服务映射刷新到新权威，DMA 租约重映射；旧故障 PFN `20000` 永久隔离。
8. 另一个 CE 页通过分块迁移、脏区间追赶和校验后提交到 PFN `20003`，旧 CE 源页也隔离。
9. 最终所有竞态尝试均被拒绝，24 个不同种子的混沌运行全部通过。

## 核心不变量

- **毒页池闸门**：`MemoryPool` 的普通分配只从 `FREE` 帧和回收栈取 PFN；`QUARANTINED` 帧不在空闲计数中，`allocate_fixed(quarantined_pfn)` 必然抛出 `PageAccessBlocked`，`recycle()` 返回 `QUARANTINED_ECC_PAGE_NEVER_POOL`。
- **显式数据错误**：直接读取毒页或未刷新到权威的映射时，控制器增加 `detected_data_errors` 并抛出 `UncorrectableDataError`；成功读取必须匹配校验和。模型中 `silent_corrupt_deliveries` 恒为 0。
- **单权威迁移**：`LogicalAuthority` 保存唯一 `authority_pfn` 和单调 `epoch`；`commit_migration()` 只接受 `VERIFIED` 迁移，并在锁内完成 epoch CAS。未校验、校验失败或重复迁移不能提交。
- **复制完整性**：迁移按固定带宽分块复制；迁移期间源页写入会记录 dirty range，校验前追赶复制；目标 CRC 与源当前 CRC 不一致时进入 `VERIFICATION_FAILED`。
- **访问顺序屏障**：UCE 报告立即隔离 PFN 并围栏映射/DMA；随后必须终止或排空 outstanding DMA、屏障进程映射，才允许校验和提交权威切换。
- **陈旧映射处理**：旧 epoch 映射默认自动刷新到当前权威并返回新数据；显式 `refresh=False` 时抛出 `StaleMappingError`，由客户端重试。旧物理 PFN 在隔离后不可直接读取。
- **引用回收条件**：回收旧帧前自动统计 `ACTIVE/DRAINING` 引用和未终态迁移；仍有映射、DMA、迁移或 ECC 标记时拒绝回收。
- **固定内存上限**：离线页、迁移帧、错误样本和事件日志均使用固定容量；配置超限时控制器抛出 `MemoryCapExceeded`，而不是无限增长。错误样本只保存紧凑 syndrome/计数元数据，不保存故障页 payload。
- **线程安全**：控制器和内存台账使用 `RLock`；并发测试启动 16 个线程同时尝试分配毒 PFN、读毒页、回收和普通分配，未出现错误回收或毒页再分配。

## 量化验收结果

以下数值来自当前仓库的确定性验收报告 `artifacts/acceptance-report.json`，可由 `python3 run_acceptance.py` 复现：

| 契约 | 要求 | 内置场景实测 | 结果 |
| --- | --- | --- | --- |
| 故障收敛时间 | `<= 5.0s` | `0.80s` 虚拟时间 | PASS |
| 可用内存恢复比例 | `>= 0.90` | `0.999992`（130034/130035 页） | PASS |
| 普通分配 P99 增幅 | `<= 15%` | ratio `1.029637`（105.2827µs → 108.4030µs） | PASS |
| 未检测数据错误 | `0` | `0`；显式检测错误 3 次 | PASS |
| 故障页再分配 | `0` | PFN `20000` 保持 `quarantined` | PASS |
| 双权威逻辑页 | `0` | 2/2 逻辑页各只有一个权威 PFN | PASS |
| 离线页内存上限 | `<= 64 页 / 262144 B` | 峰值 2 页 / `8192 B` | PASS |
| 迁移页内存上限 | `<= 64 帧 / 262144 B` | 峰值 4 帧 / `16384 B` | PASS |
| 错误样本上限 | `<= 262144 B` | 5 条 / `960 B` 计费 | PASS |
| 随机混沌 | 所有种子通过 | 24/24 | PASS |
| 单元/不变量测试 | 全部通过 | 27/27 `unittest`，同样通过 `pytest` | PASS |

P99 数值来自 20,000 个确定性分配样本的同一序列成本模型：普通快路径只增加 O(1) 的隔离集合/epoch 检查和锁开销；它不是内核真实分配器 trace。生产化时应把 `budget.benchmark_allocation_p99()` 替换为内核 allocator 或真实服务的 P99 采样。

## 快速运行

环境要求：Python 3.10+，仅标准库；可选 `pytest`，但不需要安装任何依赖。

```bash
# 编译、27 个 unittest、示例计划 CLI、完整验收报告
bash run_checks.sh

# 仅运行测试
python3 -m unittest discover -s tests -p 'test_*.py' -v

# pytest 也兼容
pytest -q

# 生成 artifacts/acceptance-report.json（含 24 个混沌种子）
python3 run_acceptance.py --output artifacts/acceptance-report.json

# 查看示例输入对应的有序处置计划
python3 -m ecc_poison_planner plan examples/incident.json

# 运行 canonical 事故并打印精简 JSON 摘要
python3 -m ecc_poison_planner demo
```

验收器退出码为 0 当且仅当全部检查和混沌种子通过；报告顶层包含 `ok`、`passed`、`total`、`failed` 和逐项 `checks`。

## 目录结构

- `ecc_poison_planner/models.py` — 枚举、配置、ECC 事件、帧、引用、DMA、迁移、事故和异常。
- `ecc_poison_planner/memory.py` — 物理帧台账、普通分配池、隔离集合和回收闸门。
- `ecc_poison_planner/budget.py` — 三类内存上限台账、最近秩 P99 和确定性延迟模型。
- `ecc_poison_planner/planner.py` — 纯函数规划器：JSON/dict 输入 → 有序动作、依赖、闸门和契约。
- `ecc_poison_planner/controller.py` — 线程安全协调内核：围栏、引用、DMA、迁移状态机、epoch 提交和收敛检查。
- `ecc_poison_planner/simulator.py` — 题述竞态的确定性时间线、服务读取审计和检查项。
- `ecc_poison_planner/acceptance.py` — 主事故 + 混沌 + JSON 报告 CLI。
- `ecc_poison_planner/cli.py` / `__main__.py` — `plan`、`demo`、`validate` 命令。
- `examples/incident.json` — 含 CE/UCE、映射、DMA、NUMA 迁移和对抗竞态的示例输入。
- `tests/` — 规划顺序、迁移协议、毒页闸门、并发竞争、容量上限和端到端验收测试。

## 输入格式

`plan` 命令接受如下 JSON（时间单位由调用方定义；示例使用虚拟秒）：

```jsonc
{
  "config": {
    "deadline_seconds": 5.0,
    "tick_seconds": 0.1,
    "migration_bandwidth_bytes_per_tick": 1024,
    "max_offline_pages": 64,
    "max_migration_frames": 64,
    "max_error_samples": 1024,
    "error_sample_cap_bytes": 262144,
    "memory_recovery_ratio": 0.9,
    "p99_increase_limit_ratio": 0.15
  },
  "events": [
    {"event_id": "ecc-ce-1", "time": 0.1, "pfn": 20000, "severity": "correctable", "count": 3},
    {"event_id": "ecc-uce-1", "time": 1.0, "pfn": 20000, "severity": "uncorrectable", "count": 1, "syndrome": "UCE cacheline 0x40"}
  ],
  "mappings": [
    {"id": "map-postgres-main", "pid": 1001, "pfn": 20000, "logical_page_id": "db-page-77"}
  ],
  "dma_leases": [
    {"id": "dma-mlx5-0", "device": "mlx5_0", "pfn": 20000}
  ],
  "migrations": [
    {"id": "numa-mig-db-page-77", "source_pfn": 20000, "target_pfn": 20002, "status": "copy_complete"}
  ],
  "services": [{"id": "postgres-primary", "pid": 1001, "critical": true}]
}
```

规划器输出 13 个 UCE 关键动作（检测、围栏、样本、分配器屏障、DMA 排空、映射屏障、加入迁移、校验副本、原子提交、刷新/重映射、永久隔离、安全回收、SLO 校验），并为额外 CE 页生成软下线迁移动作。每个动作都带稳定 `action_id`、顺序、相对截止时间、`depends_on` 和 `safety_gate`，可直接作为外部工作流的 DAG。

## 编程接口

```python
from ecc_poison_planner import plan_incident, run_incident, run_acceptance

plan = plan_incident("examples/incident.json")
assert plan["summary"]["critical_incidents"] == 1

result = run_incident(seed=20261210)
assert result.success
assert result.report["slo"]["convergence_seconds"] <= 5.0

acceptance = run_acceptance("artifacts/acceptance-report.json", chaos_cases=24)
assert acceptance.ok
```

直接使用协调内核时，典型顺序是：

```python
controller.report_ecc_event(uce_event)
controller.quiesce_dma(pfn)
controller.barrier_mappings(pfn)
controller.verify_migration(migration_id)
controller.commit_migration(migration_id)
controller.read_mapping(map_id)          # 自动刷新到新权威
controller.remap_dma_lease(dma_id, target_pfn)
controller.converge_incident(incident_id, recovered=True)
```

若没有已校验的替代副本，控制器不会提升任何未校验副本；应调用 `converge_incident(..., recovered=False, data_loss_detected=True)`，并由服务侧把 UCE 作为可观测错误处理，而不是继续返回旧页或损坏数据。

## 生产化映射

- `FENCE_PHYSICAL_PAGE` / `PERMANENTLY_OFFLINE_FAULT_PAGE` 对应 EDAC/内存故障处理、`PG_hwpoison`、`memory_failure()`/soft-offline 与伙伴系统隔离。
- `BARRIER_PROCESS_MAPPINGS` 对应 `try_to_unmap`、`rmap` 遍历、页表条目清除和进程 SIGBUS/SIGSEGV 或可恢复的映射重建。
- `QUIESCE_AND_REVOKE_DMA` 对应设备驱动停止 DMA、IOMMU 映射撤销/重映射和 DMA 租约/在途请求排空。
- `JOIN_ACTIVE_NUMA_MIGRATION` / `ATOMIC_COMMIT_UNIQUE_AUTHORITY` 对应 NUMA balancing/migration 的 copy-verify-commit 与页表 epoch/代次切换。
- `BARRIER_NORMAL_ALLOCATOR` 对应把故障 PFN 从 free area、per-CPU page list 和回收栈中移除，并在分配快路径检查 poison/offline 集合。
- 本仓库的 CRC、虚拟时钟和延迟成本模型应替换为真实 ECC syndrome、页面校验、内核时间戳和分配/服务 P99 采样；状态机顺序、CAS 闸门和容量上限可保留。

## 验证入口

- `bash run_checks.sh`：编译、27 个测试、示例计划和完整验收。
- `python3 run_acceptance.py --output artifacts/acceptance-report.json`：生成机器可读报告；`--chaos-cases 0 --no-chaos` 可只跑主事故。
- `tests/test_safety_protocol.py`：迁移校验、脏页追赶、毒页闸门、DMA 屏障、并发竞争和容量上限。
- `tests/test_acceptance_scenario.py`：端到端 SLO、JSON 报告、CLI 和模块入口。
