# AetherDB — Production-Grade Embedded & Replicated Transactional SQL + Time-Series Storage Engine (Pure C++20)

## 1. Mission & Non-Functional Requirements
Build **AetherDB**, a complete, headless (ZERO GUI), zero-third-party-dependency transactional relational SQL + analytical time-series database engine and replicated storage node written in clean, modern **C++20**, built with **CMake + Ninja + Clang (`clang++ -std=c++20 -Wall -Wextra`)** under Linux/WSL2 (`/mnt/f/SoftwareDevelop/aetherdb`).

### Hard Engineering Constraints
- **Target Engineering Depth & Scale**: A genuine medium-sized systems codebase (~100,000–200,000 lines of real, idiomatic, compilable C++20 across modular headers `include/aether/...` and implementation files `src/...`). **STRICTLY ZERO fake filler, ZERO dead code, ZERO TODOs, ZERO stubbed functions, ZERO unimplemented `throw NotImplemented` placeholders.** Every declared function, operator, SQL construct, storage structure, optimizer rule, Raft state transition, and protocol message MUST have a full, working, production-quality implementation.
- **Zero External Third-Party Dependencies**: Only C++20 standard library and POSIX/Linux syscalls (`pthreads`, `open/pread/pwrite/fsync`, BSD sockets).
- **Zero GUI**: Strictly headless libraries (`libaether_core.a` / modular static libs) + headless CLI & server binary (`aetherdb`).
- **Build Target**: Must configure & compile cleanly via WSL2 CMake + Ninja + `/usr/lib/llvm-23/bin/clang++` (or `clang++`) into `build/aetherdb` with zero compiler errors.
- **Strict Separation of Duties**: Production implementation MUST NOT contain self-authored test files; formal verification will be run independently by clean-room verifiers.

---

## 2. Required Architecture (14 Coupled Subsystems)

### Subsystem 1: `common/` — Core Primitives, Memory, Encoding, Compression & Observability
- Strongly typed `Status` / `Result<T>` error propagation with structured error codes and error context chains.
- Arena allocator, fixed-size slab/pool allocator, aligned buffer pool, intrusive doubly-linked list & hash map helpers.
- Hardware/table-accelerated CRC32C, XXHash64, MurmurHash3, SHA-256 checksums.
- Binary codecs: LEB128/varint, zigzag encoding, byte-order-preserving sortable key encoding (`OrderPreservingEncoder` for `INT64`, `DOUBLE`, `BOOL`, `VARCHAR`, `DECIMAL128`, `TIMESTAMP`, `NULL`), bit-stream reader/writer.
- Block compression codecs: full LZ4-compatible fast frame/block compressor & decompressor, dictionary/RLE/delta encoding for columnar/time-series blocks.
- Deterministic virtual clock, structured metrics registry (counters, gauges, HDR histograms), ring-buffer structured logger, and deterministic fault-injection hooks (simulated I/O failure, crash point triggers).

### Subsystem 2: `storage/wal/` — ARIES Write-Ahead Log & Crash Recovery
- Segmented append-only WAL files with magic header, sequence number, 4KB-block aligned records, CRC32C per-record checksum, fragmented multi-block record support.
- Record types: `BEGIN`, `COMMIT`, `ABORT`, `PREPARE`, `INSERT`, `UPDATE`, `DELETE`, `CLR` (Compensation Log Record), `PAGE_SPLIT`, `CHECKPOINT_BEGIN`, `CHECKPOINT_END`, `DDL`.
- Group commit manager (batched `fsync` with leader/follower queue).
- Full 3-phase **ARIES Crash Recovery** engine:
  1. **Analysis** (reconstruct Active Transaction Table & Dirty Page Table from last checkpoint);
  2. **Redo** (repeating history from minimum `recLSN`, idempotent via `pageLSN`);
  3. **Undo** (rolling back uncommitted transactions in reverse LSN order while emitting CLRs so crashes mid-recovery are idempotent).
- Log truncation, archive rotation, and WAL inspection/dump decoder.

### Subsystem 3: `storage/pager/` — Slotted-Page Buffer Pool & Disk Manager
- Fixed 8KB page layout with page header (`page_id`, `page_lsn`, `page_type`, `checksum`, `slot_count`, `free_space_offset`, `flags`).
- Slotted-page heap storage supporting variable-length tuples, in-page compaction/defragmentation, tombstone pointers, and multi-page overflow chains for large values/BLOBs.
- Thread-safe Buffer Pool Manager with configurable frame count, partitioned hash page table, **LRU-K (K=2)** replacement policy, reader-writer page latches, pin counts, dirty-page tracking, background checkpoint flusher, and Free Space Map (FSM) + Extent/Free-list page allocator.

### Subsystem 4: `storage/btree/` — Concurrent Latch-Coupled B+Tree Index Engine
- Persistent page-backed B+Tree supporting arbitrary composite variable-length keys (using `OrderPreservingEncoder`), unique and non-unique secondary indexes.
- Concurrency via optimistic latch crabbing (shared root-to-leaf descent for search/non-splitting inserts, exclusive fallback on split/merge).
- Full leaf/internal node split, underflow borrow/redistribute, node merge, root height shrink, prefix key compression, bidirectional leaf sibling links (`prev_page`, `next_page`).
- Forward & reverse range iterators (`>=`, `>`, `<=`, `<`, prefix scan, point lookup) and structural integrity verifier (`ValidateTree()`).

### Subsystem 5: `storage/lsm/` — LSM-Tree Engine for High-Throughput Append & Analytical Workloads
- Lock-free / rw-locked SkipList MemTable + immutable MemTable flush queue.
- Persistent SSTable format: data blocks (compressed via LZ4), restart-point prefix-compressed keys, per-table Bloom filter (configurable bits-per-key), index block, fence pointers, footer with magic & CRC32C.
- Manifest file (atomic version edits tracking L0..L6 SSTable sets) + crash-safe MANIFEST recovery.
- Leveled compaction scheduler (L0->L1 merge, L_i->L_{i+1} overlapping range compaction, tombstone dropping at bottommost level, snapshot-aware version retention).
- Multi-way merging iterator across MemTable + Immutable MemTables + L0 + L1..Ln.

### Subsystem 6: `txn/` — MVCC + Serializable Snapshot Isolation (SSI) Transaction Manager
- Multi-Version Concurrency Control (MVCC): tuple version headers (`xmin`, `xmax`, `cid`, `undo_ptr`, `prev_version`), ReadView/Snapshot visibility rules for `READ COMMITTED`, `REPEATABLE READ`, and `SERIALIZABLE`.
- Serializable Snapshot Isolation (SSI) via SIREAD predicate locks + rw-antidependency tracking (`in_conflict`, `out_conflict`) detecting dangerous structures (`T1 -rw-> T2 -rw-> T3`) and aborting with `E_SERIALIZATION_FAILURE`.
- Row-level lock manager with wait-for graph cycle deadlock detector.
- Nested `SAVEPOINT`, `ROLLBACK TO SAVEPOINT`, `RELEASE SAVEPOINT`, and background MVCC version garbage collector (Vacuum).

### Subsystem 7: `catalog/` — Persistent System Catalog & Table Statistics
- Persistent metadata tables stored in AetherDB itself (`__sys_databases`, `__sys_tables`, `__sys_columns`, `__sys_indexes`, `__sys_constraints`, `__sys_views`, `__sys_sequences`, `__sys_stats`).
- Rich SQL data type system: `BOOLEAN`, `TINYINT`, `SMALLINT`, `INT`, `BIGINT`, `FLOAT`, `DOUBLE`, `DECIMAL(p,s)`, `VARCHAR(n)`, `TEXT`, `BLOB`, `DATE`, `TIMESTAMP`, `INTERVAL`, `UUID`, `JSON`.
- Constraints: `NOT NULL`, `DEFAULT`, `PRIMARY KEY`, `UNIQUE`, `CHECK`, `FOREIGN KEY` (`RESTRICT`, `CASCADE`, `SET NULL`), auto-increment sequences.
- `ANALYZE` statistics collector: row counts, distinct counts (HyperLogLog / exact), null fractions, equi-depth histograms, MCV (Most Common Values) lists for cost-based query optimization.

### Subsystem 8: `sql/lexer_parser/` — Full SQL Lexer & Recursive-Descent + Pratt AST Parser
- Complete SQL-92/PostgreSQL-dialect tokenizer with exact line/column source spans, string escapes, dollar-quoted strings, hex/numeric/interval/timestamp literals, SQL comments.
- Complete AST & parser supporting:
  - DDL: `CREATE/DROP DATABASE`, `CREATE/ALTER/DROP TABLE` (constraints, `IF NOT EXISTS`, `ADD/DROP/RENAME COLUMN`), `CREATE [UNIQUE] INDEX`, `CREATE/DROP VIEW`, `CREATE/DROP SEQUENCE`, `CREATE TIMESERIES TABLE`.
  - DML: `INSERT ... VALUES / SELECT / ON CONFLICT DO UPDATE|NOTHING`, `UPDATE ... SET ... WHERE`, `DELETE FROM ... WHERE`.
  - Queries: `WITH [RECURSIVE] CTE`, `SELECT [DISTINCT]`, `FROM` with multi-way `INNER/LEFT/RIGHT/FULL OUTER/CROSS/ASOF JOIN`, `WHERE`, `GROUP BY`, `HAVING`, `WINDOW` functions (`ROW_NUMBER`, `RANK`, `DENSE_RANK`, `LAG`, `LEAD`, `FIRST_VALUE`, `LAST_VALUE`, `SUM/AVG/COUNT/MIN/MAX OVER (PARTITION BY ... ORDER BY ... ROWS/RANGE BETWEEN ...)`), `ORDER BY ... NULLS FIRST|LAST`, `LIMIT / OFFSET`, `UNION [ALL] / INTERSECT / EXCEPT`, correlated & uncorrelated subqueries (`IN`, `EXISTS`, `ANY/ALL`, scalar subqueries), `CASE WHEN`, `CAST`, `COALESCE`, `NULLIF`, `LIKE / ILIKE / SIMILAR TO`, `BETWEEN`, `IS [NOT] NULL`.
  - Transactions & Admin: `BEGIN [ISOLATION LEVEL ...]`, `COMMIT`, `ROLLBACK`, `SAVEPOINT`, `EXPLAIN [ANALYZE]`, `ANALYZE`, `VACUUM`, `CHECKPOINT`, `SHOW TABLES / DESCRIBE`.

### Subsystem 9: `sql/binder_optimizer/` — Semantic Binder, Logical Planner & Cost-Based Optimizer
- Name resolution across catalogs, schemas, table aliases, CTEs, subqueries, and correlated outer references.
- Strict type checking & implicit/explicit coercion matrix + built-in scalar/aggregate/date/string/math/JSON function registry (60+ built-in functions).
- Rule-based logical optimizer (fixed-point rewrite passes): constant folding, algebraic expression simplification, predicate pushdown (through projections, joins, views, filters), projection pruning (column elimination), subquery decorrelation/unnesting (semi-join / anti-join conversion), redundant sort/limit elimination, `OR`-to-`IN` normalization.
- Cost-based physical optimizer: DP/bushy join ordering (Selinger-style DP for <=8 relations + greedy fallback), cardinality estimation using catalog histograms/MCV, physical operator selection (SeqScan vs IndexScan vs IndexOnlyScan vs LSMRangeScan, HashJoin vs SortMergeJoin vs NestedLoopJoin, HashAgg vs StreamAgg).
- Formatted `EXPLAIN` and `EXPLAIN ANALYZE` tree renderer (text + JSON).

### Subsystem 10: `sql/executor/` — Vectorized & Volcano Physical Query Execution Engine
- Full expression evaluator supporting all SQL types, three-valued NULL logic (`TRUE`/`FALSE`/`UNKNOWN`), arithmetic, comparisons, pattern matching, date/interval math, string & JSON path functions, casts.
- Physical operators: `SeqScan`, `IndexScan`, `IndexOnlyScan`, `LSMRangeScan`, `ValuesScan`, `Filter`, `Project`, `HashJoin` (with grace-hash spill to disk when exceeding memory budget), `SortMergeJoin`, `NestedLoopJoin`, `Semi/AntiJoin`, `HashAggregate` (with grouping sets & spill), `StreamAggregate`, `ExternalMergeSort` (memory-bounded k-way merge sort), `TopN` (bounded heap), `WindowExec`, `Distinct`, `SetOp` (`UNION/INTERSECT/EXCEPT`), `LimitOffset`, `CteScan` (including recursive CTE fixed-point execution), `InsertExec`, `UpdateExec`, `DeleteExec`, `ConstraintEnforcer` (PK/UNIQUE/CHECK/FK enforcement).

### Subsystem 11: `timeseries/` — Native High-Compression Time-Series Engine
- Dedicated time-series chunks partitioned by `(metric/series_id, time_bucket)` backed by the LSM engine.
- **Gorilla compression**: delta-of-delta timestamp bit-packing + XOR leading/trailing-zero IEEE-754 float64 value compression (lossless bit-exact roundtrip).
- Time-series query primitives: `TIME_BUCKET(interval, ts)`, `FIRST/LAST(val, ts)`, `RATE()`, `DELTA()`, `INTERPOLATE` (linear / LOCF), continuous downsampling rollups, TTL retention policy pruning, and `ASOF JOIN` execution.

### Subsystem 12: `raft/` — Deterministic Raft Consensus & Replicated State Machine
- Full Raft consensus protocol core decoupled from wall-clock and real sockets (`RaftNode`, `RaftLog`, `StateMachine` interface, `Transport` interface):
  - Leader election, randomized election timeout, **Pre-Vote** extension, term monotonicity, `RequestVote` & `AppendEntries` RPCs.
  - Log replication, commit index advancement, conflict fast-backtracking (`ConflictTerm` / `ConflictIndex`), persistent state (`currentTerm`, `votedFor`, `log`) persisted via WAL/storage.
  - Log compaction & `InstallSnapshot` chunked RPC.
  - Linearizable reads via `ReadIndex` quorum heartbeat confirmation.
  - Single-server membership change (`AddServer` / `RemoveServer`).
- Built-in deterministic in-process simulated cluster harness (`SimulatedNetwork` supporting message delay, drop, duplication, reorder, asymmetric network partitions, node crash & restart from persistent storage) AND real TCP Raft transport for multi-node mode.

### Subsystem 13: `protocol/` — Binary Wire Protocol & Multi-Client Headless TCP Server
- Framing & message codec (PostgreSQL-v3-inspired length-prefixed typed messages: `Startup`, `AuthOk`, `Query`, `Parse`, `Bind`, `Execute`, `Describe`, `Sync`, `RowDescription`, `DataRow`, `CommandComplete`, `ReadyForQuery`, `ErrorResponse`, `Terminate`).
- Multi-threaded TCP server (`epoll`/poll event loop + worker thread pool), per-connection session state (current DB, active transaction, prepared statements, session variables), graceful shutdown, and native C++ client library (`AetherClient`).

### Subsystem 14: `cli/` — Headless CLI & Database Administration Tool (`aetherdb`)
- Single clean CLI binary `build/aetherdb` supporting:
  - `aetherdb --help` / `--version`
  - `aetherdb --db <dir> -c "<SQL>"` (single/multi-statement batch execution)
  - `aetherdb --db <dir> -f <script.sql>` (script file execution)
  - `aetherdb --db <dir> --format <table|csv|json>`
  - `aetherdb --db <dir>` (interactive REPL when stdin is TTY, piped stdin batch execution when non-TTY)
  - `aetherdb server --db <dir> --listen <host:port> [--raft-id N --raft-peers ...]`
  - `aetherdb admin --db <dir> <checkpoint|vacuum|inspect-wal|verify-btree|stats>`
  - `aetherdb raft-sim --nodes 5 --steps 5000 --seed 42 --json` (runs deterministic multi-node Raft fault-injection simulation and reports Election Safety, Log Matching, Leader Completeness, and State Machine Safety metrics).

---

## 3. Acceptance Criteria
1. **100% Clean Native Build**: Configures and compiles with zero errors under WSL2 Clang 23 + CMake + Ninja (`build/aetherdb` + static libraries).
2. **Zero Placeholders**: Zero `TODO`, `FIXME`, `NotImplemented`, or empty stub methods anywhere in `include/` or `src/`.
3. **Full End-to-End Correctness**: Every single subsystem (ARIES crash recovery after simulated hard kill, B+Tree split/merge/validate, LSM compaction & Bloom filter, MVCC/SSI serializability & deadlock abort, SQL joins/aggregates/window functions/CTEs/subqueries/optimizer EXPLAIN, Gorilla time-series bit-exact roundtrip & ASOF JOIN, Raft 5-node partition/crash simulation safety invariants, TCP wire protocol server/client roundtrip, CLI batch/JSON/admin commands) works genuinely end-to-end and passes independent Clean-Room Formal Verification.
