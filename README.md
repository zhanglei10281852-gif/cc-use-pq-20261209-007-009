# 探脉台架运行取证

设备维修技师可以用这套工具判断换件后出现的偏差究竟来自哪件探头，或核实该工况的采证是否完整。台架运行本项目自建的合成程序和共享库。每个步骤执行参考函数与可拆换探头函数，记录返回值、实际调用的函数入口地址以及当时的 Linux 内存映射。案卷保留对应的 ELF 工件和原始记录，另一名技师可以脱离原台架复核。

## 运行环境

使用预装 Linux x86-64、Node.js 22.23.4、npm 10.9.9、GCC 12.2.0 和 GNU binutils 2.40 的镜像。项目无需额外 npm 依赖。运行 `npm run build` 构建台架及两个探头样件，运行 `npm test` 执行自动化测试，运行 `npm run acceptance` 走通采证、换件、离线复核和中断处置。

## 日常操作

通过 `node bin/pulse-bench.js help` 查阅命令格式。用 `capture` 运行并封存一个台架工况。正常工况始终使用参考探头，混合工况在中段换入替代探头后换回，中断工况在中段发出观测后、发出闭合结果前停止。输入值和读数均由随项目提供的合成样件产生。

用 `review` 离线重算已归档工况，`evidence` 查询工件清单、进程退出状态和案卷摘要，`windows` 按角色查看可归属的有限代码窗口。用 `compare` 对照两次独立采集的同一输入，分别看工件身份、入口字节与量值差异。用 `worklist` 一次办理多个维修工单。工单文件是版本为 1 的小型 JSON，`orders` 列表中的每项包含 `ticket`、`reference` 和 `candidate`。用 `audit` 清点本地案柜并发现不可读或异常条目。

## 工单签核与独立查验（工单 009）

在同一维修工单从原件探头切换到候选件、签核与普通查阅交错发生时，系统把每份人工签核绑定到**唯一一次真实运行和唯一一份可复核案卷**，并支持之后由另一名复核员脱离原台架独立重算。

三种角色通过每次调用显式声明（`--as maintainer|signer|reviewer`，或环境变量 `PULSE_ROLE`；操作者用 `--operator <name>` 或 `PULSE_OPERATOR`）。不带角色时保持原有受信柜机入口的全部行为，现有命令与测试不变。

| 角色 | 能做什么 | 不能做什么 |
| --- | --- | --- |
| `maintainer` 普通维修员 | `ticket status` 查看工单各版本的处理结论、签核/待核/待查验状态与证据缺口；`signoff show/list` 查签发标识的结论级视图；`worklist`、`help` | `review`/`evidence`/`windows`/`compare` 等原始记录与工件字节入口、`sign`、`verify`、工单登记 |
| `signer` 签核技师 | 全部证据查阅（含原始记录、代码窗口字节）、采集、`ticket init/attach`、`sign-brief` 预签披露、`sign` 人工签核 | 办理独立查验记录 |
| `reviewer` 独立复核员 | 全部证据查阅、`compare`、`verify` 独立查验并出具 `confirmed/incomplete/discrepancy` 记录 | 办理签核、登记工单版本 |

典型流程（`npm run acceptance:009` 会用真实台架运行完整走一遍，并把案卷留在 `evidence/workorder-009/`）：

```sh
# 两个班次的真实运行：原件（reference 全程 reference.so）与候选件（mixed 在 reload 实际调用 offset.so，偏差 +4）
node bin/pulse-bench.js capture reference  cabinet wo009-original
node bin/pulse-bench.js capture mixed      cabinet wo009-candidate
node bin/pulse-bench.js capture interrupted cabinet wo009-attempt   # 中断尝试，留下采证缺口

node bin/pulse-bench.js ticket init   cabinet WO-009 --title "工单009" --operator shift-a
node bin/pulse-bench.js ticket attach  cabinet WO-009 wo009-original --slot original --kind release --operator linqian
# 签核完成前先看清楚待签的是哪次运行、哪份证据
node bin/pulse-bench.js sign-brief     cabinet WO-009 wo009-original --as signer --operator linqian
node bin/pulse-bench.js sign          cabinet WO-009 wo009-original --as signer --operator linqian --note "前班签核"
# 另一班在同一工单提交候选新证据（中断件以 kind=attempt 登记为缺口，不参与发布覆盖）
node bin/pulse-bench.js ticket attach  cabinet WO-009 wo009-candidate --slot candidate --kind release --operator shift-b
node bin/pulse-bench.js ticket attach  cabinet WO-009 wo009-attempt --slot other --kind attempt --operator shift-b

# 普通维修员的当前状态视图：旧签核只覆盖原件版本，候选件显示 awaiting-signoff
node bin/pulse-bench.js ticket status  cabinet WO-009 --as maintainer --operator wang
# 以下入口对 maintainer 一律拒绝（退出码 1，无 JSON 输出）
node bin/pulse-bench.js windows        cabinet wo009-candidate probe --as maintainer
node bin/pulse-bench.js sign           cabinet WO-009 wo009-candidate --as maintainer --operator wang

# 独立复核员按归档字节重算实际运行件，并分别查验旧签核与新证据
node bin/pulse-bench.js compare        cabinet wo009-original wo009-candidate --as reviewer --operator zhoudu
node bin/pulse-bench.js verify         cabinet WO-009 SIGN-xxxxxxxxxxxxxxxx --as reviewer --operator zhoudu
node bin/pulse-bench.js verify         cabinet WO-009 wo009-candidate --as reviewer --operator zhoudu

# 候选件随后单独签核，得到另一个签发标识；同一版本并发签核只收敛到同一标识与同一证书
node bin/pulse-bench.js sign           cabinet WO-009 wo009-candidate --as signer --operator linqian
node bin/pulse-bench.js verify         cabinet WO-009 <候选 SIGN-ID> --as reviewer --operator zhoudu
```

关键不变量：

- **标识即绑定**：签发标识 `SIGN-<16hex>` 由 `SHA256(工单 | 案卷 envelope digest)` 派生，查验标识 `CHK-<16hex>` 由 `SHA256(工单 | 案卷 digest | 复核员)` 派生。一个签发标识只能查到一份案卷 digest、一份重算结论；后到的候选证据不会改写旧签核的证明范围。
- **并发安全**：签核证书与查验记录以临时文件 + 硬链接 + `O_EXCL` 落盘（同标识并发提交只有一个创建者，其余读取同一证书并幂等返回）；工单台账用每工单互斥锁做读-改-写与原子替换，不会丢失追加或产生重复引用。
- **版本视图**：`ticket status` 逐版本给出 `awaiting-signoff`（仅新采集）、`signed-awaiting-check`（已签待查验）、`signed-verified`（签核并通过独立查验）、`evidence-gap`（采证未闭合/归属不足，禁止签核）与 `evidence-unavailable`（案卷缺失或损坏），并汇总 `partially-signed` 等工单状态；`audit` 会校验 `workorders/tickets/*.json` 台账。
- **最小可见**：maintainer 视图只含结构化处理结论（处置、量值、工件名/Build ID/SHA-256、步骤归属），不含 stdout/stderr 原始记录、映射与入口地址，也不含 ELF 字节或代码窗口 hex；原始内容仍受柜内 `0700/0600` 文件权限与信封完整性保护，只有 `signer`/`reviewer` 角色入口可取。

柜内新增布局：`workorders/tickets/<TICKET>.json`（工单台账信封）、`workorders/signoffs/<SIGN-ID>.json`（不可变签核证书，内含签核时的完整结论快照与 `assessmentDigest`）、`workorders/checks/<CHK-ID>.json`（不可变独立查验记录）、`workorders/locks/`（互斥锁）。

`npm run acceptance:009` 走通上述带并发签核与越权拒绝断言的完整过程；`npm test` 包含 `tests/signoff.test.js` 的 12 个用例（真实台架端到端、跨进程并发、角色边界、篡改拒绝、审计集成）。

每件案卷通过本工具一次写入，存放在支持硬链接和同步写入的本地 Linux 文件系统。报告分别给出测量偏差、工件归属与采证是否闭合；中断后仅列已闭合的步骤。无法验明案卷的内容时，复核拒绝出具维修结论。摘要用于核对受信任案柜内的数据一致性。台架以自己的样件为观测对象，使用实际执行的函数入口与内核映射定位代码。

