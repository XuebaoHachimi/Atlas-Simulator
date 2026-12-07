# Atlas Simulator CLI 与 Python SDK

`atlas-sim` 面向本机模拟器自动化。源码位于 `tools/atlas-sim/`，Python SDK 只依赖标准库。macOS 上的运行、持久化和 APFS 快照由 Atlas Simulator Runtime 与已安装的 Engine 提供。

```sh
SIM=./tools/atlas-sim/bin/atlas-sim
"$SIM" --help
"$SIM" doctor --json
"$SIM" firmware list --json
```

| 环境变量 | 默认值 |
| --- | --- |
| `ATLAS_SIM_ENGINE` | 优先 `/Applications/Atlas Simulator.app/Contents/Resources/Engine`，目录不存在时回退到 `/Applications/Azki Simulator.app/Contents/Resources/Engine`。设置此变量可覆盖自动探测。 |
| `ATLAS_SIM_LIBRARY` | `~/Library/Application Support/com.hachimi.atlas.simulator/FirmwareLibrary` |
| `ATLAS_SIM_APP_INSTANCES` | `~/Library/Application Support/AtlasSimulator/Instances`，可指定目录或 `instances.json` |
| `ATLAS_SIM_RUNTIME` | 当前仓库的 `Sources/AzkiSimulator/Runtime/azki-simulator.py` |
| `ATLAS_SIM_HOME` | `~/.atlas-sim` |

使用非默认固件库时，同时设置 `ATLAS_SIM_APP_INSTANCES` 才能同步。只设置 `ATLAS_SIM_LIBRARY` 时，实例创建只写 CLI。同步基线、解绑记录和删除记录按 App 实例清单与固件库路径配对保存。

自定义 App 清单的目录用 `.atlas-library-binding.json` 保存共享配对，切换 `ATLAS_SIM_HOME` 也会沿用。已有非空清单缺少配对文件时，CLI 会根据原生的同级 `Instances` 与 `FirmwareLibrary` 布局，或旧同步记录及实际存储证据确认归属。归属无法确认时，清单和旧删除记录均会保留。

入口优先选择 Engine 的 `python/bin/python3.12`，否则使用 PATH 中的 Python 3.10+。MP4 需要提供 `libx264` 的 `ffmpeg`。崩溃地址符号化可用 `arm-none-eabi-addr2line` 或 `llvm-addr2line`。

## 会话与数据

```sh
"$SIM" instance create band --profile 'miwear.watch.p67cn@3.101.043@a4ce85647786'
"$SIM" up band --json
"$SIM" status band --json
"$SIM" wait-frame --session band --timeout 30 --mask -o /tmp/band-first.png --json
"$SIM" down band --commit --tail-frame /tmp/band-last.png --export-logs /tmp/band-logs --json
```

使用 `firmware list` 获取已导入的精确 profile，`firmware inspect FILE` 检查固件，`firmware import FILE [--model MODEL]` 导入。实例创建生成固定 UUID。会话可按别名、会话 UUID、实例 UUID 或 App 显示名称选择。

`doctor`、`status` 和 `firmware list` 会报告当前引擎路径、固件精确 ID、AP SHA-256 与能力诊断。可用 `ATLAS_SIM_ENGINE="$PWD/dist/Engine" "$SIM" firmware capabilities PROFILE [PROFILE ...] --json` 离线预检指定固件。全部指定 profile 的 AP、NOR 布局和虚拟对端通过检查时退出码为 `0`。

- `instance list` 合并 CLI 和 App 的记录。 `instance create` 默认同步到 App。 `--no-sync-app` 只写 CLI，之后可用 `instance sync` 显式双向同步。App 原名会保留，CLI 别名使用 ASCII。
- `instance delete TARGET` 删除闲置实例及其实例数据。 `--keep-app` 只解绑 CLI 别名并保留 App 记录及磁盘数据，后续同步会保留解绑状态。遇到 `instance_busy` 时先在原启动方完成停机结算。
- 对已存在的实例，`up NAME --profile PROFILE` 可切换同一硬件型号的固件版本。未知别名配合 `--profile` 可启动临时实例。App 实例尚未选择固件时，需要传入 `--profile`。ESP32 实例在 App 内启动。固件不支持虚拟蓝牙对端时，会忽略继承的虚拟身份，并拒绝命令行显式指定的虚拟身份。
- 启动参数按显式 CLI 参数、外部参数设置、App 记录、Runtime 默认值的顺序生效。可用 `--skip-oobe` / `--no-skip-oobe` 及成对的 `--virtual-serial` / `--virtual-address` 覆盖，覆盖值会随本次冷重启继承。
- `up` 在同一启动代际等待控制端点、首个有效帧和受支持的虚拟蓝牙端点。`readiness.bluetooth` 会区分可配对、待确认和已认证可传输。`--gdb-wait` 暂停 CPU，只等控制端点。用 `wait-frame` 验证非黑画面，用业务回执验证设备行为。
- `down --commit` 等进程组确认回收，检查原事务的 `transactionID` 和 `committed: true`，再归档日志、退出 helper、释放容器。提交和归档意图在发送 `stop` 前落盘。中断后可直接用 `down NAME` 接续，容器释放前会重新验证所有登记的最终归档。
- Runtime 已写入可核验的回滚回执时，使用 `down NAME --discard` 归档并释放。结果未知时保留会话与事务 ID。没有会话和事务的失败准备记录自动回收。
- 首次停机时，持久实例执行 `down` 会保留原事务并返回 `stopped_uncommitted`。用 `down --commit` 接续。 `reboot` 提交并冷启动同一实例 UUID。
- `ps` 列出 CLI 会话、当前固件库中已核验的运行中 GUI 会话和显式借用记录。可直接用 App 名称或 UUID 执行 `status`、截图、交互、装包及参数命令。同名会话请使用会话 UUID 选择。 `attach --auto` 登记所有发现的 GUI 会话。 `attach ABSOLUTE_PATH [--alias ALIAS]` 独立核验并借用指定目录，适用于自动发现范围以外的会话。 `detach` 仅移除登记，停机、重启和恢复快照由原启动方操作。

## 命令速查

以下与会话相关的命令均可加 `--session band`。

| 任务 | 命令与回执 |
| --- | --- |
| 截图 | `screenshot --mask -o frame.png` 用 Runtime 稳定帧读取器。PNG 遮罩外围为透明。 |
| 等画面 | `wait-frame --timeout 20` 等非黑首帧。 `--changed` 等可见像素变化，`--baseline screenshot.json` 可与同一会话、同一代际的截图 JSON 比较。 |
| 定时录制 | `record --seconds 5 --fps 10 --mask -o clip.mp4`。遮罩外围为黑色。 `.gif` 和省略扩展名使用内置 GIF 编码。 |
| 后台录制 | `record start -o clip.mp4 --keyframes-dir frames` 返回 `record_id`。 `record stop RECORD_ID` 等到封装完成。结束录制后再停机。 |
| 手势 | `tap 50 50 --pct`、`swipe 20 400 20 80`、`drag 20 350 50 80 --hold-ms 250`、`long-press 50 50 --pct --ms 1800`。超长拖动保持同一接触，最终只释放一次。 |
| 按键 | `button lower --clicks 2`、`button crown`，支持情况由 Runtime 硬件能力决定。 |
| 日志 | `logs --name uart2.log`、`logs -f`、`logs export OUTPUT_DIR`、`wait-log --name uart2.log --regex 'ready\|boot'`。归档原子发布到新目录，接续已有归档须匹配会话、代际和文件摘要。清单区分缺失与零字节。旧 GUI 的 bridge 流标为 `bridge_limited`，可能受历史窗口限制。 |
| 表盘和快应用 | `pkg inspect FILE [--profile PROFILE]`、`pkg install FACE.bin --select`、`pkg list --kind watchface`、`pkg select FACE_ID`、`pkg uninstall PACKAGE [--fingerprint HEX]`。快应用支持原生安装和卸载。 |
| 参数 | `param list --instance band`、`param set --instance band boot.skipOOBE true`、`param set --live heartRate 90`、`adc get` 或 `adc set '[...]'`。参数值为 JSON。 |
| 快照 | `snapshot save band baseline [--force]`、`snapshot list band`、`snapshot restore band baseline`、`snapshot delete band baseline`。保存、恢复、删除前先完成停机与事务提交。保存与恢复支持 `--timeout SECONDS`。 |
| 调试 | `up band --gdb [--gdb-port PORT] [--gdb-wait]`、`gdb band`、`crash-report REPORT_DIR [--elf FILE]`。GDB 地址固定为回环。崩溃清单区分故障与退出时的寄存器、SCB、串口线索和缺失项，并检查退出后的有效末帧。 |

`frame_sha256` 是完整 RGB 像素哈希，`visible_pixel_sha256` 是物理裁切内的像素哈希。画面等待以会话 ID、启动代际和可见哈希作为比较元组，`non_black_ratio` 仅统计可见像素。

## 给自动化与 Agent

`--json` 可以放在命令前后。普通命令输出一个 JSON 对象，`logs -f --json` 输出逐行 JSON，`mcp` 输出 JSON-RPC。退出码为 `0` 成功或命令声明的已受理状态、`1` 运行/验收失败、`2` 参数错误、`3` 超时、`4` 设备操作结果未知、`130` 用户中断。

- `accepted` 表示后台录制已启动。文件证据以 `record stop` 返回的 `completed` 为准。
- 表盘安装以原生安装器回执 `guestInstallerAccepted: true` 为准。 `--select` 会核对源包 ID 和 SHA-256，激活设备分配的 ID，再读回该条目的 `current: true`。
- `pkg connect` 等待固件认证和传输就绪。`n67 3.1.175` 首次配对时，在模拟器画面点蓝色确认键。无界面自动化可传 `--confirm 249 435`，Q66 .139 使用 `--confirm 106 477`。CLI 仅在同一连接代次等待配对确认时点击一次。使用 `down --commit` 或 `reboot` 将配对状态和设备存储一并提交。
- 安装回执必须匹配操作 ID 和源包 `sourcePackageSHA256`。提交应答丢失时，还须匹配 Runtime 回传的请求 UUID。旧 Runtime 无法确认归属时，CLI 返回 `unknown_outcome`，保留暂存路径和摘要，跳过自动选择。库存回查结果单独记录在 `inventory_evidence`。
- `stopped_uncommitted` 表明进程组已经回收，工作存储仍待提交或诊断。查看 `transactionID` 和 `receipt`。

SDK 与 CLI 共用实现。可以在仓库根目录调用 SDK。

```sh
PYTHONPATH=tools/atlas-sim python3 -B - <<'PY'
from atlas_sim.session import Simulator
from atlas_sim import vision

sim = Simulator()
print(sim.status("band"))
print(vision.capture(sim.env, sim.client("band"), "/tmp/band.png", mask=True))
PY
```

MCP 客户端将 `command` 指向 `bin/atlas-sim` 的绝对路径，`args` 配置为 `["mcp"]`。 `tools/list` 提供参数 schema。 `screenshot` 返回 PNG image content 和文件元数据。`logs` 返回日志文件位置、字节数、SHA-256 和最多 4096 字节的预览。错误的结构化文本与 CLI JSON 共用 SDK 状态。

## 快应用安装读回与 interconnect

先在内建链路安装应用，并保存回执。

```sh
"$SIM" -s band pkg connect --timeout 90 --json
"$SIM" -s band pkg install ./app.rpk --receipt ./app-install.json --timeout 180 --json
OP=$(jq -r .operationID ./app-install.json)
PACKAGE=$(jq -r .readbackReceipt.package_name ./app-install.json)
"$SIM" -s band interconnect open "$PACKAGE" "$OP" --json > ./app-bridge.json
BRIDGE=$(jq -r .bridgeID ./app-bridge.json)
GEN=$(jq -r .generation ./app-bridge.json)
PING=$(printf '%s' '{"type":"probe_ping","id":"hello"}' | xxd -p -c 1024)
"$SIM" -s band interconnect send "$BRIDGE" "$PACKAGE" "$GEN" "$PING" --json
"$SIM" -s band interconnect poll "$BRIDGE" "$PACKAGE" "$GEN" --json
"$SIM" -s band interconnect close "$BRIDGE" --json
```

RPK 安装器返回成功后，运行器查原固件的快应用库存，要求目标包名、版本和非空实际指纹。运行器先同步写入私有 `quickapp-install-<operationID>.json`，再报告完成。 `readbackReceipt` 含 `package_name`、`version_code`、`actual_fingerprint`、源文件 SHA-256、回执文件 SHA-256、实例和连接代次。回执文件使用去掉 `file`、`sha256` 后的字段，按键排序，写为紧凑 JSON 加换行。 `--receipt` 将安装证据保存到会话目录之外，停机清理后仍可审阅。

从 `atlas-hub/tools/sim_e2e/miwear_sim_bridge.py` 对接时，可通过现有控制 socket 直接调用下表中的方法。用 `pkg install` 返回的操作 ID 立即调用 `external-open`。运行器要求目标 RPK 的已完成安装是当前代次最后一项内建业务操作，校验落盘回执后将 MiWear 业务队列交给外部桥。桥占用期间，内建安装和库存操作会被拒绝。关闭桥会释放并断开该代次，旧回执无法授权新连接。

| 方法 | `arguments` 与结果 |
| --- | --- |
| `external-open` | `packageName`、`installOperationID` → `bridgeID`、`sessionID`、`generation`、`packageName`、`maxPayloadBytes`、`readbackReceipt`。 |
| `external-status` | `bridgeID` → 桥状态、包名和连接代次。 |
| `external-interconnect-send` | `bridgeID`、`packageName`、`generation`、`value`（十六进制，1–768 字节，上限同时受协商 MPS 约束）→ `operationID`。 |
| `external-interconnect-poll` | `bridgeID`、`packageName`、`generation` → `event: null`、`{kind: "transportAck", operationID}` 或 `{kind: "message", value}`。每次最多取出一个事件，`message.value` 是完整内容的十六进制，运行器接收上限为 16,384 字节。 |
| `external-close` | `bridgeID` → `closed: true`。掉线后也可关闭失效的桥。 |

运行器经虚拟 GATT 使用 MiWear 加密业务通道。包桥打开时为该包发布 `20/7`（`PhoneAppStatus.connected`），并用同一帧应答包名和指纹均匹配的 `20/6` 查询。发送为 `20/8`，携带目标包名、库存读回的指纹和内容。腕端可调用 `interconnect.instance().send({ data: obj })`，对应的 `20/9` 内容以原始字节交给 `poll`，按包名路由，固件若回传指纹则同时核对。 `transportAck` 只确认传输，应用层可用响应中的请求序号确认业务完成。现有表盘管理器继续使用原生 `external-open`（无包名）与 `external-request` 的原始 ATT 转发。

关闭包桥后可运行 `pkg uninstall "$PACKAGE"`。运行器在收到卸载传输确认或对应的业务终态后读取快应用库存，等目标包消失才返回 `guestUninstallVerified: true`。卸载回执提供 `installerTerminalObserved` 和 `inventoryReadbacks`。

## 五机型矩阵

以 [recipes/atlas-hub-matrix.example.json](recipes/atlas-hub-matrix.example.json) 为模板。每行提供 Atlas Hub 的 `manager.bin`、和该 BIN 同批生成的 `manifest.json`，以及 `manifest.json` 引用的固件宿主 profile JSON。路径可写为配方相对路径或绝对路径。各行锁定 `p67 3.101.043`（build 5）、`n67 3.1.175`（6）、`n66 3.1.32`（8）、`o66 3.1.28`（9）和 `q66 4.100.139`（10）。Q66 模板使用该 AP 上可选的 `q66glt` 模拟硬件预设。

```sh
"$SIM" matrix run ./tools/atlas-sim/recipes/atlas-hub-matrix.example.json \
  --jobs 1 --preflight-only --output /tmp/atlas-hub-preflight --json
"$SIM" matrix run ./tools/atlas-sim/recipes/atlas-hub-matrix.example.json \
  --jobs 1 --output /tmp/atlas-hub-acceptance --json
```

预检重新计算五份 AP 的 SHA-256，并核实宿主 profile 的 build ID、表盘 ID、profile SHA-256 和生产清单中的 BIN SHA-256。 `--preflight-only` 到此结束。执行模式逐行创建独立实例，提交并归档后立即删除本轮实例。P67 在首帧后额外等待 90 秒再连接，给原固件完成冷启动。开跑前在 4 GiB 下限之上预留 2 GiB，每行回收后再次检查磁盘。回收或磁盘检查失败会阻止后续行启动。报告为 `summary.json`、`report.md` 和每行的 `device.json`。

## 离线单测

```sh
python3 -B -m unittest discover -s tools/atlas-sim/tests -p 'test_*.py' -v
```
