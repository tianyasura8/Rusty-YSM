# YSMSync 插件适配 Rusty-YSM 方案

> 输入：`YSMSync-main.zip`（Paper/Leaf 26.2 服务端插件，包名 `moe.meowrealms.ysmsync`，版本 1.2.x）
> 目标：让 Rusty-YSM（Horizon 原生 Rust 移植的 OpenYSM 客户端）能与该插件通信，完成握手、模型下载、模型切换与动画/状态同步。
> 本文只记录已从源码核实的事实与缺口；未实现部分标注为待确认，不假设 Horizon 内部 API。

## 1. 插件身份

| 项 | 值 | 来源 |
| --- | --- | --- |
| 服务端类型 | Paper / Leaf / Purpur 系 Bukkit 插件，Java 25，MC 26.2 | `plugin.yml`、README.md |
| 协议通道 | `yes_steve_model:2_6_0` | `ModernYsmProtocol.CHANNEL` |
| 协议版本串 | `2.6.0` | `ModernYsmProtocol.VERSION` |
| 协议族 | ModernYSM / OpenYSM 2.6.x 客户端协议（非旧版 YSM 自有协议） | `ModernYsmManager` |
| 模型格式 | YSM 二进制序列化，格式版本 32；服务端缓存经 `YsmCrypt.encryptServerCache` 加密 | `ModelManagerModelSource.kt` |
| 附带能力 | Web 门户（HTTP 25584，Cookie 会话）、模型上传、限速、授权/收藏模型 | `web/`、README.md |

插件内有两套并存的网络代码：

- `network/packet/`：旧版 YSM 协议（注册表 ID 51/52/1/2/4/21/3/5/7/6/8/9/17/19/18）。
- `modernysm/`：ModernYSM 2.6.x 适配层，`modernYsmEnabled = true` 时所有通道消息独立分派到这里，旧解析器不参与。

适配 Rusty-YSM 只需要实现 `modernysm/` 这一层；旧协议包可以忽略。

## 2. 线上协议契约

### 2.1 分层结构

```
传输层 payload（可选 VarInt 长度前缀，payloadWrapped=true）
└─ 外层帧: [discriminator: u8][body]
   ├─ 明文控制包: body 直接是字段编码
   └─ 加密容器(包 1/2): body = YsmCrypt 密文；解密后明文尾部 56 字节 = 下一把会话密钥
       └─ 内层: garbage header(16~63 随机字节) + inner packet id + inner body
```

- 长度前缀判据（`ModernYsmManager.unwrapPayload`）：首字节解出的 VarInt 恰好等于剩余字节数则剥壳，否则视为裸数据。
- 编码基元与 Minecraft FriendlyByteBuf 对齐：VarInt、VarLong、UTF（VarInt 长度 + UTF-8）、bool、byte、short、int、float、byte array。
- 模型分块上限 `MAX_CHUNK_BYTES = 32_000`；密钥固定 56 字节；客户端缓存密钥由种子 `114514L` 的 `java.util.Random` 生成。

### 2.2 握手与模型下发流程（服务端主动发起）

```
服务端                                         客户端(Rusty-YSM 待实现)
 │ 进服延迟 20 tick
 │── S2C 51 VersionCheck("2.6.0") ───────────→│
 │── S2C 1 加密容器(inner 0x01 公钥交换) ─────→│ 解密取尾部 56B = key1，syncStep=2
 │←─ C2S 2 加密容器(inner 0x02 Pong) ──────────│ 尾部 56B = clientNextKey
 │── S2C 3 目录(用 clientNextKey 加密) ────────→│ 解析模型目录 + ModelPack 元数据
 │←─ C2S 4 请求模型(逐个 hash1/hash2) ────────│
 │── S2C 5 模型分块(用 key1 加密) ────────────→│ 按 hash 重组缓存 → 转码/解密 → 加载模型
```

状态机阶段（对应插件 `ModernYsmSession.step`）：0 已发 51；1 已发 01；2 已发目录；3 分块传输中。客户端必须按阶段选择解密密钥，顺序错误时解密静默返回 null。

### 2.3 外层包 ID 表

| ID | 方向 | 名称 | 插件实现状态 |
| --- | --- | --- | --- |
| 1 | S2C | 模型同步载荷（加密容器：公钥交换/目录/分块） | 完整 |
| 2 | C2S | 模型同步载荷（加密容器：Pong/模型请求） | 完整 |
| 3 | S2C | 执行 Molang | 最小处理，可忽略 |
| 4 | S2C | 设置实体模型与贴图 | 完整（广播，含自己） |
| 5 | C2S | 请求切换模型 | 完整 |
| 6 | S2C | 授权模型列表 | 未实现，可忽略 |
| 7 | C2S | 播放额外动画（按 Z） | 完整 |
| 8 | S2C | 收藏模型列表 | 未实现，可忽略 |
| 9 | C2S | 设置收藏模型 | 未实现，可忽略 |
| 15 | C2S | 完成反馈 | 未实现，可忽略 |
| 16 | S2C | 弹射物模型 | 未实现，可忽略 |
| 17 | C2S | 请求执行 Molang | 未实现，可忽略 |
| 18 | C2S | 动画表达式同步 | 未实现，可忽略 |
| 19 | S2C | 动画表达式同步 | 未实现，可忽略 |
| 21 | S2C | 玩家状态（动画/飞行/血量/输入/Molang 变量） | 动画切换路径完整；其余 flag 未实现 |
| 22 | S2C | 载具模型 | 未实现，可忽略 |
| 23 | C2S | 挥手 | 未实现，可忽略 |
| 51 | S2C | 版本检查 | 完整 |
| 52 | C2S | 版本上报 | 完整（只记录版本） |
| 70–74 | C2S/S2C | 模型上传链路 | 未实现，可忽略 |

### 2.4 关键包字段（已核对编码）

**S2C 51 VersionCheck**：`u8 id=51`，UTF version，可选 UTF brand。

**S2C 4 SetModelAndTexture**（`S2CEntityModelSelectionDataPacket` + 内嵌状态包）：

```
u8    id=4
VarInt entityId
UTF   modelId
UTF   textureId
bool  disabled
// 内嵌 SyncPlayerState：
VarInt entityId
short flags   // 选择包固定 0
```

**S2C 21 SyncPlayerState**（`DispatchServerDrivenProperty`）：

```
u8    id=21
VarInt entityId
short variant(flags)
// 按 variant 位可选字段：
bit 1  flying: bool
bit 2  effects: VarInt size + (VarInt effectId, byte level)[]
bit 3  expLevel: VarInt
bit 4  foodLevel: VarInt
bit 5  health: VarInt
bit 6  maxHealth: VarInt
bit 7  xxa: byte   (输入 ×127)
bit 8  yya: byte
bit 9  zza: byte
bit 10 shieldCooldown: bool
bit 11 extraAnimation: UTF
bit 12 molangVars: Int modelHashShort + VarInt size + (UTF key, float value)[]
```

动画切换专用标志：`flags & 2048 (0x0800)` 时后跟 UTF `modelSwitchId`；空串表示停止当前额外动画。插件 `handlePlayAnimation`：`animationIndex == -1` 停止；`entityId != -1` 为女仆实体，普通玩家忽略。

**C2S 5 SwitchModel**：UTF modelId，UTF textureId。
**C2S 7 PlayAnimation**：VarInt animationIndex，UTF category，可选 VarInt entityId（缺省 -1）。
**C2S 52 VersionReport**：UTF version。

**内层加密容器包 ID**：`0x01` 公钥交换；`0x02` Pong；`3` 目录；`4` 请求模型；`5` 模型分块。

**目录（内层 3）字段**：VarLong folderHash（固定 0），serverKey[56]，clientKey[56]，VarInt count；每条：VarLong hash1，VarLong hash2，UTF modelId，VarInt isAuth，VarInt isCustomSkinModel，VarInt version；其后 ModelPack 列表（folderPath、图标字节+宽高+格式、名称/描述、多语言表）。

**模型分块（内层 5）字段**：VarLong hash1，VarLong hash2，VarInt totalSize，VarInt offset，VarInt sendSize，`sendSize` 字节载荷。

### 2.5 模型缓存格式

- 缓存文件名：`%016x%016x`（hash1、hash2，32 位十六进制）。
- 缓存内容：`YsmCrypt.encryptServerCache(YSMBinarySerializer.serialize(model, 32, true), cacheKey, hash1, hash2)`。
- 客户端侧 OpenYSM 流程：服务端缓存 → `transcodeServerDataToClientCache` → 客户端缓存密钥解密 → YSM 二进制反序列化。
- `misc/1_alex`、`misc/2_steve` 为内置皮肤模型，客户端需走原版皮肤渲染路径，不加载替换模型。

## 3. Rusty-YSM 现状对照

### 3.1 已有可复用能力

| 能力 | 位置 | 说明 |
| --- | --- | --- |
| YSM 二进制几何/动画解析 | `engine/src/ysm_binary.rs` | 856 行，格式 16–32，骨骼/立方体/关键帧/动画文件 |
| `.ysm` 文件解密（crypto v3） | `engine/src/ysm.rs` | XChaCha20 参数化轮数 + CityHash + MT19937 twister + ruzstd；`decrypt_file` |
| 内存模型包加载 | `engine/src/bundle.rs::ModelBundle::from_ysm` | 输入完整 `.ysm` 字节，产出 main/arm/动画/纹理 |
| 模型/片段/动画器/Molang 子集 | `engine/src/ysm.rs`、`lib.rs`、`molang.rs` | Model、Clip、ClipSet、Animator、PlayerState |
| 多人运行时状态 | `mixins/openysm/runtime.rs::CLOUD` | `HashMap<u32, (String, Loaded)>`；`Loaded` 含 model/clip/clips/playing/animators/motion/display_state/texture |
| 现有多人数据源 | `cloud_tick.rs` + `runtime.rs::cloud_update` | 读 `SPM_BRIDGE_DIR` 下 `request.json`/`state.json` 文件桥；无网络协议层 |
| 资源后台加载 | `engine/src/resources.rs::ResourceService` | 单请求/代际淘汰；当前 loader 绑定文件路径，未暴露内存字节入口 |

### 3.2 缺口清单（适配必须补齐）

1. **传输通道**：Rusty-YSM 现有 mixin 注入点没有 Minecraft 自定义 payload 收发钩子（`horizon-mixin.toml` 8 个注入点均为渲染/命令/聊天/皮肤 tick）。需要在 Horizon 网络层找到注册/接收 `yes_steve_model:2_6_0` 通道、以及发送 C2S 帧的入口；该 API 需对照 Horizon 固定提交 `ba6344a5…` 源码确认。
2. **会话密码学 `YsmCrypt`**：插件依赖 `rip.ysm.security.YsmCrypt` / `YSMByteBuf`（编译在 `libs/ysm-core-pure.jar`）。文件级 v3 解密原语（Cipher、Twister、CityHash）可复用，但会话层密钥交换、`encryptServerCache`、`transcodeServerDataToClientCache`、尾部 56B nextKey 语义是另一套容器，需要单独移植并做交叉向量测试。
3. **线编解码层**：VarInt/VarLong/UTF/byte array、garbage header、外层 discriminator 分派、可选长度前缀剥壳。
4. **目录与分块重组**：解析目录条目；按 hash1/hash2 缓存分块，校验 totalSize/offset，重组完整服务端缓存。
5. **服务端缓存解码到 `ModelBundle`**：现有 `from_ysm` 只吃普通 `.ysm` 文件；服务端缓存（格式版本 32、cacheKey + hash 派生）需要新增解码路径，产出与 `ModelBundle` 一致的 main/arm/动画/纹理。
6. **运行时映射**：S2C 4 → 按 entityId 写入/更新 `CLOUD.models` 的 `Loaded`（modelId/textureId/disabled）；S2C 21 动画标志 → 额外动画片段切换；状态字段（flying/health/food/输入/Molang 变量）映射到现有 `motion`/`display_state` JSON 或 `PlayerState`。
7. **动画状态机与 Molang 变量**：Rusty-YSM 尚未移植动画控制器；插件 bit 12 的 Molang 变量同步、bit 11 的 extraAnimation 需要先确定落到现有片段变量表还是扩展 `Loaded`。
8. **皮肤模型回退**：`misc/1_alex`、`misc/2_steve` 不替换模型，保持 Horizon 原版皮肤。
9. **实体身份对齐**：插件用 Bukkit entityId；Rusty-YSM `CLOUD` 键是 Horizon mob id，`cloud_tick.rs` 已有 id↔UUID 映射，接入时需确认 entityId 与 mob id 的对应关系。

## 4. 候选适配路线

### 路线 A：客户端原生协议模块（推荐）

在 engine crate 新增 `modernysm` 模块，runtime 新增会话状态，新增一个网络 mixin 注入点。

数据流：

```
Horizon payload 通道
  → modernysm::codec 解帧 / 剥长度前缀
  → modernysm::session 状态机（51 → 01 → 02 → 03 → 05）
  → catalog / chunk reassembler → server-cache 解码 → ModelBundle
  → runtime::CLOUD 按 entityId 装载 Loaded；S2C 4/21 更新选择与动画/状态
  → 现有 render.rs / cloud_tick 渲染链路不变
```

模块划分建议：

- `engine/src/modernysm/mod.rs`：会话状态机与公共类型。
- `engine/src/modernysm/codec.rs`：FriendlyByteBuf 风格读写、garbage header、长度前缀。
- `engine/src/modernysm/crypt.rs`：`YsmCrypt` 会话密钥与服务端缓存容器。注意 `ysm.rs` 的 CityHash/轮数是 `.ysm` 文件 v3 的改版常量，会话层保留原始 OpenYSM 算法，不复用该文件的原语。
- `engine/src/modernysm/catalog.rs`：目录条目、ModelPack 元数据。
- `engine/src/modernysm/chunks.rs`：分块重组与完整性校验。
- `engine/src/modernysm/decoder.rs`：服务端缓存 → `ModelBundle`。
- `mixins/openysm/modernysm_net.rs`（新 helper）：通道收发与向 runtime 投递事件；对应新的 horizon-mixin 注入点。

优点：无外部进程，实时同步，与现有 `Loaded`/渲染链路直接对接；缺点：依赖找到 Horizon payload 网络钩子，会话密码学需要交叉验证。

### 路线 B：外部桥接进程 + 复用现有文件桥

独立进程实现 ModernYSM 协议（仍需完整 MC play 协议才能作为客户端收插件消息），解码后按现有 `state.json` schema 写回 `SPM_BRIDGE_DIR`，`cloud_update` 不改。

优点：协议代码隔离在 Rust/Python 外部工程，mod 内改动最小；缺点：进程仍要实现 Minecraft 登录/play 协议与实体跟踪，外部依赖更重，且文件轮询有 500ms 延迟；只有在路线 A 确认 Horizon 无法注册 payload 通道时才退回此路线。

## 5. 分阶段实施与验收

### P1 编解码 + 密码学基线（已落地，离线单测通过）
- `engine/src/modernysm/mod.rs`：通道/版本/外层包 ID/内层包 ID 常量。
- `engine/src/modernysm/codec.rs`：VarInt/VarLong、UTF-8、字节数组、BE 定宽整数、garbage header、可选 VarInt 长度前缀 wrap/unwrap。
- `engine/src/modernysm/crypt.rs`：原始 CityHash64、MT19937-64、OpenYSM XChaCha20（动态轮数/分块重派生）、会话包加解密与完整性校验、模型哈希、服务端缓存签名校验、服务端→客户端缓存转码、客户端缓存解密剥 padding（返回 zstd 帧，解压留给 P2）。
- 单测：codec 7 例、crypt 7 例，覆盖往返、nextKey 保留、篡改拒绝、哈希稳定性、缓存转码往返。
- 待 P2 前补齐：与 JVM/官方 OpenYSM 的字节级交叉向量（当前仅自洽往返）；`packet_decrypt` 在完整性不符时返回 `Err`，比 Java 仅打印堆栈更严格；会话 nextKey 目前用确定性派生占位，接入网络层后替换为 OS 安全随机数；缓存头部按磁盘实际布局解析 9 个 VarInt。
- 验收：纯离线单测覆盖握手 01/02/03/05 报文构造与解析，不依赖游戏。

### P2 目录 + 分块 + 模型解码（已落地，离线单测通过）
- `modernysm/catalog.rs`：目录包（内层 3）条目、Pack 封面/名称/描述/多语言翻译，以及模型请求包（内层 4）哈希对列表的编解码。
- `modernysm/chunks.rs`：分块包（内层 5）编解码；`ChunkReassembler` 按哈希对收集分片，校验总量、偏移、越界与重叠，补齐后按偏移拼接。
- `modernysm/decoder.rs`：Zstandard 缓存帧解压（字节预算限制），再交给 `ModelBundle::from_serialized_model` 组装；`bundle.rs` 抽出 `from_parsed` 复用二进制模型装配。
- 单测：目录/请求往返、分片乱序重组、越界与重叠拒绝、空/损坏 zstd 帧拒绝。
- 待补：真实服务端缓存 fixture 跑通 `ModelBundle` 解析（当前工程无 zstd 压缩器，解压 happy-path 留待联调）；`misc` 皮肤模型 fixture 与骨骼/纹理/片段数量核对放到 P3 联调。
- 验收：离线重组一个完整模型包，几何骨骼数、纹理、动画片段与插件侧信息一致。

### P3 传输接入与运行时装载（engine 会话状态机已落地，运行时渲染对接留待联调）
- `modernysm/session.rs`：客户端会话状态机。外层 1 加密容器按 key1/clientNextKey/公钥依次尝试解密；内层 01 握手收 key1、内层 3 目录入库、内层 5 分块收齐后做签名校验→缓存转码→解压→`ModelBundle` 登记；外层 4 选择包解析 entity/modelId/textureId/disabled 与 `misc/` 皮肤模型标记；外层 21 记录 entity/flags；出站 pong（内层 02，带 nextKey）、模型请求（内层 04）、版本上报（52）帧构造；`reset()` 清空密钥/目录/分块/缓存/选择。
- `runtime.rs`：`MODERN` thread-local 会话；`modernysm_receive` 投递报文并回传出站帧，`modernysm_selection` 读取选择，`modernysm_reset` 断连清理。
- `modernysm_net.rs` + `horizon-mixin.toml`：HEAD 注入 `remote::Game::handle_packet`，仅放行 `yes_steve_model:2_6_0` CustomPayload；其余包不改动。
- 单测：会话 7 例（版本记录、握手 key1 与 pong 一次性、目录条目入库、皮肤模型选择、状态标志、坏缓存拒绝事件、reset 清理）；全 crate 74 通过，唯一既有失败为 `numeric_animation_interpolates`（动画插值快照问题，与本次无关）。
- 待联调补齐：选择事件映射进 `CLOUD.models` 的 `Loaded` 槽位与图集纹理槽；entityId↔Horizon mob id 对齐；真实缓存 happy-path fixture；`handle_packet` 注入的绑定类型待 Horizon staged check 编译确认。
- 验收（待 P5 真机）：mock 服务端推送目录/分块/选择包后远端 mob 显示模型；断连/退服状态清理正确。

### P4 状态包解析、上行帧与远端模型槽位（已落地，真机联调留 P5）
- `session.rs`：`PlayerState{entity,flags,animation}`；S2C 21 在 `flags & 2048 (FLAG_MODEL_SWITCH)` 时跟随 UTF 动画名（空串为停止），否则无该字段；`states` 注册表与 `state(entity)` 查询；`entry_by_model_id` / `bundle_for_model` 按模型 id 反查目录条目与缓存。
- 出站帧：`switch_model_frame`（C2S 5 明文：UTF modelId、UTF textureId）；`play_animation_frame`（C2S 7：VarInt 片段序号、UTF category、可选 VarInt entityId，普通玩家省略）；版本上报（52）沿用 P3。
- `runtime.rs`：`MODERN_MODELS`（entity→`Loaded`）、`MODERN_TEXTURE`、脏标记三个 thread-local；选择/`ModelReady` 事件经 `loaded_from_bundle` 装配远端实体模型（远端身体不保留第一人称手臂，片段集暂缓），`misc/` 皮肤模型与 disabled 选择移除槽位；`modernysm_update` 把缓存纹理写入 `openysm/modernysm` 图集槽；`render` 在云端桥之前优先咨询 ModernYSM 槽；`sync_players` 清理离开实体；`modernysm_reset` 同时清空模型槽与纹理。
- `pack_tick.rs` 每 tick 调用 `modernysm_update`；`texture.rs` 预留 ModernYSM 纹理图集槽。
- `modernysm_reset.rs` HEAD 注入 `remote::Game::leave_server`，退服/回标题时清空会话、模型槽与纹理。
- 单测：状态包动画解析（带/不带标志位）、选模与动画帧编码往返；engine crate 75 通过，唯一既有失败仍为 `numeric_animation_interpolates`，clippy 干净；staged Horizon 客户端 `cargo check` 通过（会话/选择事件先收集成自有数据再装配，避免缓存 bundle 借用与会话守卫冲突；engine 重新导出 `Session/Selection/SessionEvent/PlayerState`）。
- 待 P5：`PlayerState` 的 health/food/flying/输入标志与 Molang 变量映射到 `motion`/`display_state`；实体 id↔Horizon mob id 真机对齐；片段播放（clip）随服务端动画触发；未实现的 3、6/8/9/15–19、22/23、70–74 包安全忽略。

### P5 联机联调与边界
- 对接真实 Paper/Leaf 26.2 服务端；核对 entityId↔mob id、超时重连、目录变更重同步、限速分块、授权模型与错误回退。
- 记录与 OpenYSM 官方客户端的行为差异（控制器、音效、粒子、手臂动画等 RustYSM 既有限制）。
- VM 实测记录：staged 客户端二进制编译链接成功（openysm engine 已接入），无独显时 llvmpipe 软光栅可走完渲染管线；本机缺少 `horizon-prepare` 生成的 prepared vanilla resources（facts.json、block-tags.json、注册表导出与 vanilla 资源包），且仅有 Java 11 JRE、无 JDK，启动在资源版本校验阶段停止，尚未进入登录与 play 阶段。离线 mock 服务端用例覆盖握手→Pong→目录→模型请求→选模→状态包；engine 76 通过，唯一既有失败为 `numeric_animation_interpolates`（动画插值快照，与本次适配无关）。
- 待真机前置条件：在已通过官方启动器准备资源、或运行过 `horizon-prepare` 的桌面环境启动客户端；先确认服务端协议版本与 Horizon 26.3 兼容、online-mode 配置正确，以及 `yes_steve_model:2_6_0` CustomPayload 通道在服务端与反代链路上放行。

## 6. 待确认项

1. Horizon 固定提交源码是否在本地可查？路线 A 的网络 mixin 目标函数名需要从 Horizon 源码确认，不能凭空编造。
2. 目标联机对象就是这套 Paper 26.2 插件服务端；需确认 Horizon 客户端协议版本与服务端兼容。
3. 是否需要模型上传链路（C2S 70–74）？按插件现状未实现，默认跳过。
4. `YsmCrypt` 参考来源：优先取上游 ModernYSM/OpenYSM 仓库源码；若不可得，再用反编译器（Vineflower/CFR）读取 `ysm-core-pure.jar` 的 `rip/ysm/security/*`，并在仓库内记录反编译对应关系。
