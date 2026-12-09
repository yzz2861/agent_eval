# Python 系统与存储评测题库

本目录收录 100 道评测题及其固定初始快照。questions.json 中的每个题面均为一段连续文本。

难度分布为地狱 96 道、困难 4 道。

| 题号 | 场景 | 子方向 | 难度 | 初始快照 |
| --- | --- | --- | --- | --- |
| ds-20261210-agent-eval-python-storage100-001 | WAL 长备份期间的前台访问与完整镜像 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/654fd90c9615a1fa13eb3710b48615196a184cd8) |
| ds-20261210-agent-eval-python-storage100-002 | 取消在线备份时目标库发布与句柄状态 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/654fd90c9615a1fa13eb3710b48615196a184cd8) |
| ds-20261210-agent-eval-python-storage100-003 | 连接复用中隔离协程事务的提交归属 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/654fd90c9615a1fa13eb3710b48615196a184cd8) |
| ds-20261210-agent-eval-python-storage100-004 | WAL 调度积压下的可恢复小批移交 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/e73cdba596e24c92ab53a19f183d648355f9d3a2) |
| ds-20261210-agent-eval-python-storage100-005 | 两个命名队列在同一 WAL 中原子移交 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/e73cdba596e24c92ab53a19f183d648355f9d3a2) |
| ds-20261210-agent-eval-python-storage100-006 | 只查少量字段时的扩展跳读与结构合法性 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/905b937af35759240c3e98fb27b21c73d6b7befd) |
| ds-20261210-agent-eval-python-storage100-007 | 无效 UTF-8 留档模式的字节保真与片段隔离 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/905b937af35759240c3e98fb27b21c73d6b7befd) |
| ds-20261210-agent-eval-python-storage100-008 | TDMS 中间错误段的可验证恢复与样本缺口 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be038428a71a93acdd473370a38d092c46dbafa0) |
| ds-20261210-agent-eval-python-storage100-009 | TDMS 每个片段的标定历史与随机读取 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be038428a71a93acdd473370a38d092c46dbafa0) |
| ds-20261210-agent-eval-python-storage100-010 | TDMS 字符串范围表逆序造成相邻数据合并 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be038428a71a93acdd473370a38d092c46dbafa0) |
| ds-20261210-agent-eval-python-storage100-011 | TDMS 断电尾段元信息的可靠性分层 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be038428a71a93acdd473370a38d092c46dbafa0) |
| ds-20261210-agent-eval-python-storage100-012 | TDMS 追加主文件时既有索引的尾部一致性 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be038428a71a93acdd473370a38d092c46dbafa0) |
| ds-20261210-agent-eval-python-storage100-013 | 带保留位的小范围编码、缓冲交界和失败原子性 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/9e449b54c43dff0d42a24322f093355ac2096ca3) |
| ds-20261210-agent-eval-python-storage100-014 | 字节序转换的完整组校验和片段输出 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/9e449b54c43dff0d42a24322f093355ac2096ca3) |
| ds-20261210-agent-eval-python-storage100-015 | 失败的复合位读需要游标原子性及低开销确认 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/85dcda59fc59b9fe6109b532b1b88f07be84ed89) |
| ds-20261210-agent-eval-python-storage100-016 | 受控区域批量改写与超边界时的全批撤回 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/85dcda59fc59b9fe6109b532b1b88f07be84ed89) |
| ds-20261210-agent-eval-python-storage100-017 | FoxPro 备注分段读取与记录级故障归属 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/1461c4d8368fdf271ee84a162010839f72d7835b) |
| ds-20261210-agent-eval-python-storage100-018 | DBF 部分字段读取时的备注文件按需解析 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/1461c4d8368fdf271ee84a162010839f72d7835b) |
| ds-20261210-agent-eval-python-storage100-019 | 损坏 SHX 索引局部恢复与后续几何对齐 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/d83f1b192caf626b6e5199bee29f97afa23d3ec3) |
| ds-20261210-agent-eval-python-storage100-020 | 失真空间包围盒下的真实坐标核验与重复查询 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/d83f1b192caf626b6e5199bee29f97afa23d3ec3) |
| ds-20261210-agent-eval-python-storage100-021 | 组合写入几何与属性的失败原子性 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/d83f1b192caf626b6e5199bee29f97afa23d3ec3) |
| ds-20261210-agent-eval-python-storage100-022 | WAL 写者暂停时按 SQL 作用分类只读 CTE | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/c1089a7cad8dd7a23d975839bc1452073cbd4057) |
| ds-20261210-agent-eval-python-storage100-023 | 写回显结果的 WAL 提交边界及队列内存 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/c1089a7cad8dd7a23d975839bc1452073cbd4057) |
| ds-20261210-agent-eval-python-storage100-024 | WAL 快照过时后的可重放事务请求、争用与回调 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/c1089a7cad8dd7a23d975839bc1452073cbd4057) |
| ds-20261210-agent-eval-python-storage100-025 | 已提交状态与失败通知的持久待交付队列 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/c1089a7cad8dd7a23d975839bc1452073cbd4057) |
| ds-20261210-agent-eval-python-storage100-026 | 发布列变化与大表回填之间的 WAL 双代视图 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/c1089a7cad8dd7a23d975839bc1452073cbd4057) |
| ds-20261210-agent-eval-python-storage100-027 | 外置值截断后拒绝采纳错误大小并保持缓存可用 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/ddd7d29052db0cc525d9841e4733b3f951c3167e) |
| ds-20261210-agent-eval-python-storage100-028 | 修复操作遇到尚未发布的缓存文件的并发保护 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/ddd7d29052db0cc525d9841e4733b3f951c3167e) |
| ds-20261210-agent-eval-python-storage100-029 | 游标重开后延续原 WAL 视图且控制长快照占用 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/ddd7d29052db0cc525d9841e4733b3f951c3167e) |
| ds-20261210-agent-eval-python-storage100-030 | 按标签驱逐的版本边界与写者交错 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/ddd7d29052db0cc525d9841e4733b3f951c3167e) |
| ds-20261210-agent-eval-python-storage100-031 | WAL 库持续写入时的只读完整性核验 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/ddd7d29052db0cc525d9841e4733b3f951c3167e) |
| ds-20261210-agent-eval-python-storage100-032 | 正在读外置值的空间租约和 WAL 重开核算 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/ddd7d29052db0cc525d9841e4733b3f951c3167e) |
| ds-20261210-agent-eval-python-storage100-033 | ISO 文件范围计划与镜像布局代际 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/4772407f7c5a3c8cef633f97acc941a233e94b9e) |
| ds-20261210-agent-eval-python-storage100-034 | 同一镜像上的成员流游标隔离与并行短读 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/4772407f7c5a3c8cef633f97acc941a233e94b9e) |
| ds-20261210-agent-eval-python-storage100-035 | ISO 成员两种读接口的局部短读和位置等价 | 畸形字节流对抗编解码 | 困难 | [打开](https://github.com/yzz2861/agent_eval/commit/4772407f7c5a3c8cef633f97acc941a233e94b9e) |
| ds-20261210-agent-eval-python-storage100-036 | ISO 原地编辑失败后多个命名空间的一致性 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/4772407f7c5a3c8cef633f97acc941a233e94b9e) |
| ds-20261210-agent-eval-python-storage100-037 | ISO 配对编码尺寸冲突和多命名空间验证 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/4772407f7c5a3c8cef633f97acc941a233e94b9e) |
| ds-20261210-agent-eval-python-storage100-038 | 镜像输出与读取原始镜像指向同一文件 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/4772407f7c5a3c8cef633f97acc941a233e94b9e) |
| ds-20261210-agent-eval-python-storage100-039 | LSM 合并长操作与前台持久写 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b9dee40aa206fb0fa4330bf8f5fb35e7acae1702) |
| ds-20261210-agent-eval-python-storage100-040 | 损坏较新 SSTable 时旧版本与删除状态保护 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b9dee40aa206fb0fa4330bf8f5fb35e7acae1702) |
| ds-20261210-agent-eval-python-storage100-041 | 活跃表换代时失败写出与 WAL 回收的提交边界 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b9dee40aa206fb0fa4330bf8f5fb35e7acae1702) |
| ds-20261210-agent-eval-python-storage100-042 | 合并文件已经写出但目录提交失败的活动视图 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b9dee40aa206fb0fa4330bf8f5fb35e7acae1702) |
| ds-20261210-agent-eval-python-storage100-043 | 并发确认吞吐、实际同步成本和重开验证 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b9dee40aa206fb0fa4330bf8f5fb35e7acae1702) |
| ds-20261210-agent-eval-python-storage100-044 | 窄区间扫描的文件持有及并发回收 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b9dee40aa206fb0fa4330bf8f5fb35e7acae1702) |
| ds-20261210-agent-eval-python-storage100-045 | 扫描已开始后的写覆盖与可见集冻结 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b9dee40aa206fb0fa4330bf8f5fb35e7acae1702) |
| ds-20261210-agent-eval-python-storage100-046 | 大 WAL 启动恢复、资源预算与可重开性 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b9dee40aa206fb0fa4330bf8f5fb35e7acae1702) |
| ds-20261210-agent-eval-python-storage100-047 | 内存覆盖值删除后较旧 SSTable 版本复现 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/281079a0991f32e80273b10e6fa20af48102c10d) |
| ds-20261210-agent-eval-python-storage100-048 | 清库代际与已启动合并的发布交错 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/281079a0991f32e80273b10e6fa20af48102c10d) |
| ds-20261210-agent-eval-python-storage100-049 | 独立打开者之间的写权限和丢失确认 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/281079a0991f32e80273b10e6fa20af48102c10d) |
| ds-20261210-agent-eval-python-storage100-050 | 日志头和正文末尾欠写时的确认前缀恢复 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/281079a0991f32e80273b10e6fa20af48102c10d) |
| ds-20261210-agent-eval-python-storage100-051 | 数据段索引偏移与实际记录身份核对 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/281079a0991f32e80273b10e6fa20af48102c10d) |
| ds-20261210-agent-eval-python-storage100-052 | 数据段丢失派生索引后的在线重建与发布 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/281079a0991f32e80273b10e6fa20af48102c10d) |
| ds-20261210-agent-eval-python-storage100-053 | 有序合并的首批交付、跨 SSTable 覆盖与提前退出 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/281079a0991f32e80273b10e6fa20af48102c10d) |
| ds-20261210-agent-eval-python-storage100-054 | B 树只更新少量页时双文件检查点的 I/O 控制 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b03d1a87a94a86a126eb098335df29420aad545a) |
| ds-20261210-agent-eval-python-storage100-055 | 提交写失败后撤回两棵 B 树的未确认变更 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b03d1a87a94a86a126eb098335df29420aad545a) |
| ds-20261210-agent-eval-python-storage100-056 | 同索引桶合法对象的稳定查询与检查点恢复 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b03d1a87a94a86a126eb098335df29420aad545a) |
| ds-20261210-agent-eval-python-storage100-057 | 二级 B 树索引单独缺失时的读写并行修复 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b03d1a87a94a86a126eb098335df29420aad545a) |
| ds-20261210-agent-eval-python-storage100-058 | 提交与准备状态交错时增量 WAL 加载的内存约束 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b03d1a87a94a86a126eb098335df29420aad545a) |
| ds-20261210-agent-eval-python-storage100-059 | B 树尾页短写的物理缺失与已提交逻辑内容核对 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b03d1a87a94a86a126eb098335df29420aad545a) |
| ds-20261210-agent-eval-python-storage100-060 | LSM 扫描慢客户端与写入确认之间的锁生命周期 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/5db473c062b40cb686a3df620a352215bcf08252) |
| ds-20261210-agent-eval-python-storage100-061 | 未决旧批次与后续单笔 WAL 记录在重启时混淆 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/5db473c062b40cb686a3df620a352215bcf08252) |
| ds-20261210-agent-eval-python-storage100-062 | 同键并发更新导致二级索引保留中间值 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/5db473c062b40cb686a3df620a352215bcf08252) |
| ds-20261210-agent-eval-python-storage100-063 | 长快照存活期间的历史版本清理 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/5db473c062b40cb686a3df620a352215bcf08252) |
| ds-20261210-agent-eval-python-storage100-064 | MVCC 跨键读依赖与并发提交校验 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/5db473c062b40cb686a3df620a352215bcf08252) |
| ds-20261210-agent-eval-python-storage100-065 | 两阶段提交恢复中单个损坏决议的隔离 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/5db473c062b40cb686a3df620a352215bcf08252) |
| ds-20261210-agent-eval-python-storage100-066 | 用户值和删除状态在 WAL、SSTable 与快照里的表示冲突 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/5db473c062b40cb686a3df620a352215bcf08252) |
| ds-20261210-agent-eval-python-storage100-067 | 定位靠后区间时的多层读放大和覆盖语义 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be20b3752d2d3c3d226d04972a182707241fbd81) |
| ds-20261210-agent-eval-python-storage100-068 | 刷新旧内存视图时追加到当前日志的新写入丢失 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be20b3752d2d3c3d226d04972a182707241fbd81) |
| ds-20261210-agent-eval-python-storage100-069 | 合并发布覆盖已完成的独立新段 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be20b3752d2d3c3d226d04972a182707241fbd81) |
| ds-20261210-agent-eval-python-storage100-070 | 迭代存活期间的数据段退役与后续回收 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be20b3752d2d3c3d226d04972a182707241fbd81) |
| ds-20261210-agent-eval-python-storage100-071 | 活库目录拷贝与 WAL 轮换后的可核对备份边界 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be20b3752d2d3c3d226d04972a182707241fbd81) |
| ds-20261210-agent-eval-python-storage100-072 | 已准备事务的提交重试、意向锁与实际值 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/5db473c062b40cb686a3df620a352215bcf08252) |
| ds-20261210-agent-eval-python-storage100-073 | 迟到准备消息不得复活已提交事务的意向 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/5db473c062b40cb686a3df620a352215bcf08252) |
| ds-20261210-agent-eval-python-storage100-074 | 持久准备状态下的独立键冲突检查成本 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/5db473c062b40cb686a3df620a352215bcf08252) |
| ds-20261210-agent-eval-python-storage100-075 | 持久准备元信息和提交快照在范围扫描中的隔离 | WAL/LSM 并发与崩溃恢复 | 困难 | [打开](https://github.com/yzz2861/agent_eval/commit/5db473c062b40cb686a3df620a352215bcf08252) |
| ds-20261210-agent-eval-python-storage100-076 | 副本日志确认与活状态应用进度的重试边界 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/5db473c062b40cb686a3df620a352215bcf08252) |
| ds-20261210-agent-eval-python-storage100-077 | 替换未提交尾项时保住持久的已确认日志前缀 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/5db473c062b40cb686a3df620a352215bcf08252) |
| ds-20261210-agent-eval-python-storage100-078 | 固定长度字段的有界填充、短目标检查及后续字段位置 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/ec09a8f90cce700dbc1a0fe689062ca14b1e25b8) |
| ds-20261210-agent-eval-python-storage100-079 | 不可回卷输入上的嵌套读区间与父流后续状态 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/ec09a8f90cce700dbc1a0fe689062ca14b1e25b8) |
| ds-20261210-agent-eval-python-storage100-080 | 已建立子流对应的源被缩短时的读区间证据 | 畸形字节流对抗编解码 | 困难 | [打开](https://github.com/yzz2861/agent_eval/commit/ec09a8f90cce700dbc1a0fe689062ca14b1e25b8) |
| ds-20261210-agent-eval-python-storage100-081 | 不可回卷输入中保留结束符并可交给下一个字段 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/ec09a8f90cce700dbc1a0fe689062ca14b1e25b8) |
| ds-20261210-agent-eval-python-storage100-082 | 多字节采集组循环变换、跨块尾部和原始字节保真 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/ec09a8f90cce700dbc1a0fe689062ca14b1e25b8) |
| ds-20261210-agent-eval-python-storage100-083 | 未写满的编码位在预览过程中被提前落盘 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/ec09a8f90cce700dbc1a0fe689062ca14b1e25b8) |
| ds-20261210-agent-eval-python-storage100-084 | TDMS 主档分次落盘与索引引用的同步验证 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be038428a71a93acdd473370a38d092c46dbafa0) |
| ds-20261210-agent-eval-python-storage100-085 | 主档及侧车追加不同格式代时的双端判定 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be038428a71a93acdd473370a38d092c46dbafa0) |
| ds-20261210-agent-eval-python-storage100-086 | 碎片很多的 TDMS 原始通道重组与资源边界 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be038428a71a93acdd473370a38d092c46dbafa0) |
| ds-20261210-agent-eval-python-storage100-087 | 字符串段的 UTF-8 字节偏移、分批编码和截断行为 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be038428a71a93acdd473370a38d092c46dbafa0) |
| ds-20261210-agent-eval-python-storage100-088 | 异步连接的排队取消、已开始事务和下一次成功提交 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/654fd90c9615a1fa13eb3710b48615196a184cd8) |
| ds-20261210-agent-eval-python-storage100-089 | 有活跃旧消费者时 WAL 队列的序号换代 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/e73cdba596e24c92ab53a19f183d648355f9d3a2) |
| ds-20261210-agent-eval-python-storage100-090 | 跨 SQLite 参数上限的批量结果与单一快照 | WAL/LSM 并发与崩溃恢复 | 困难 | [打开](https://github.com/yzz2861/agent_eval/commit/e73cdba596e24c92ab53a19f183d648355f9d3a2) |
| ds-20261210-agent-eval-python-storage100-091 | DBF 物理记录数、文件头声明和可接续复核 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/1461c4d8368fdf271ee84a162010839f72d7835b) |
| ds-20261210-agent-eval-python-storage100-092 | 混合位序的保留位校验和截断位置 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/9e449b54c43dff0d42a24322f093355ac2096ca3) |
| ds-20261210-agent-eval-python-storage100-093 | 归档内同名图层的身份和三件套来源验证 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/d83f1b192caf626b6e5199bee29f97afa23d3ec3) |
| ds-20261210-agent-eval-python-storage100-094 | 大型 ZIP 目录输出时的成员身份、结束证据与堆峰值 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/0e57160c7e44e5eacd1bb68f7c6394ed79c80770) |
| ds-20261210-agent-eval-python-storage100-095 | 异步订阅退出后 WAL 检查点前进且旧视图不被污染 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/654fd90c9615a1fa13eb3710b48615196a184cd8) |
| ds-20261210-agent-eval-python-storage100-096 | TDMS 多段倒序稀疏采样、转换口径与短尾 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/be038428a71a93acdd473370a38d092c46dbafa0) |
| ds-20261210-agent-eval-python-storage100-097 | 位串内相对记录对齐、有限搜索范围和读位置 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/85dcda59fc59b9fe6109b532b1b88f07be84ed89) |
| ds-20261210-agent-eval-python-storage100-098 | 主目录损坏时较旧有效备份不得触发新段误清理 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/b9dee40aa206fb0fa4330bf8f5fb35e7acae1702) |
| ds-20261210-agent-eval-python-storage100-099 | 异步写队列的成功水位和同调用方可等待读取 | WAL/LSM 并发与崩溃恢复 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/c1089a7cad8dd7a23d975839bc1452073cbd4057) |
| ds-20261210-agent-eval-python-storage100-100 | 属性删标和尾部缺行在几何配对中的独立辨认 | 畸形字节流对抗编解码 | 地狱 | [打开](https://github.com/yzz2861/agent_eval/commit/d83f1b192caf626b6e5199bee29f97afa23d3ec3) |
