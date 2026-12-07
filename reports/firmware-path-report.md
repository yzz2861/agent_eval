# 设备固件站级外部名字：load/dump 路径对照报告

生成时间：2026-12-08T04:34:40+08:00
运行环境：Python 3.12.13，Marshmallow 4.3.1
源码位置：`/Users/bill/领域专项项目/state/agent-eval-queue-20261208.K9ZheDfH/workspaces/ds20261207-agent-eval-pybackend130-075/src/marshmallow/__init__.py`
复现命令：`PYTHONPATH=src ./.venv/bin/python firmware_path_audit.py`

## 1. 实际结论

- 成功入站按站级 data_key 查找；字段先写入扁平属性 firmware_speed，post_load 边界原像证明原始输入使用站级外部名字，而不是 pad.speed。
- 故障批次下标 1 的同一项同时出现旧别名 'pad.speed' 和缺失字段 'station_01_firmware_speed'，可分别按入站标签定位。
- 成功导出使用 many=True；外层保留 pad 对象，Nested(only=('speed',)) 只输出站级 speed data_key，revision/checksum 被 only 裁剪，ingest_receipt 因 load_only 不导出。
- 校验失败时 post_load 不执行；ValidationError.valid_data 是错误前的部分结果，不能当作 load 成功返回。
- dump 不做字段校验；坏字符串探针在 Float 序列化转换时抛出真实 ValueError，报告按实际异常记录。

## 2. 核心路径对照

| 站点 | 入站 data_key | 字段即时写入 | post_load 后路径 | 导出读取 | 导出名称路径 | 故障标签 |
| --- | --- | --- | --- | --- | --- | --- |
| ST-01 | `station_01_firmware_speed` | `firmware_speed` | `pad.speed` | `pad.speed` | `pad.station_01_firmware_speed` | 旧别名 `pad.speed`；缺 `station_01_firmware_speed` |
| ST-02 | `station_02_firmware_speed` | `firmware_speed` | `pad.speed` | `pad.speed` | `pad.station_02_firmware_speed` | 旧别名 `pad.speed`；缺 `station_02_firmware_speed` |

边界方向：

```text
原始 list item
  -> schema.load(many=True)
       按 data_key 查站级外部标签
       按 attribute 写即时路径
       成功后 post_load 记录原像并改写为 pad.speed
内部 pad.speed
  -> StationExportSchema.dump(many=True)
       Nested(only=('speed',))
       输出 pad.<站级 data_key>
```

## 3. 实际调用状态

| 操作 | 调用 | 状态 | 耗时ms | 结果/错误要点 |
| --- | --- | --- | --- | --- |
| ST-01 入站成功：load(many=True) | `StationIngestSchema_st01().load(success_batch, many=True)` | 成功 | 0.069 | 返回 2 项 |
| ST-01 导出成功：dump(many=True，Nested only=speed) | `StationExportSchema_st01().dump(loaded_batch, many=True)` | 成功 | 0.048 | 返回 2 项 |
| ST-02 入站成功：load(many=True) | `StationIngestSchema_st02().load(success_batch, many=True)` | 成功 | 0.028 | 返回 1 项 |
| ST-02 导出成功：dump(many=True，Nested only=speed) | `StationExportSchema_st02().dump(loaded_batch, many=True)` | 成功 | 0.028 | 返回 1 项 |
| ST-01 列表故障项：旧别名误用且站级 data_key 缺失 | `StationIngestSchema_st01().load(failure_batch, many=True)` | ValidationError | 0.042 | {1: {'station_01_firmware_speed': ['Missing data for required field.'], 'pad.speed': ['Unknown field.']}} |
| ST-01 导出失败探针：内部 speed 为不可转换字符串 | `StationExportSchema_st01().dump(probe_objects, many=True)` | 运行异常 | 0.029 | could not convert string to float: 'not-a-number' |

## 4. 列表内故障项定位

| 定位维度 | 报告值 |
| --- | --- |
| 列表下标 | 1 |
| 原始项路径 | `failure_batch[1]` |
| 实际误用旧入站标签 | `pad.speed` |
| 期望但缺失的 data_key | `station_01_firmware_speed` |
| 旧别名错误路径 | `messages['1']['pad.speed']` |
| 缺字段错误路径 | `messages['1']['station_01_firmware_speed']` |
| 内部属性路径 | `pad.speed`（故障项未写入） |
| 入站字段即时写入属性 | `firmware_speed`（故障项缺字段，未写入） |
| post_load 后/导出读取路径 | `pad.speed`（故障项不进入 post_load） |
| 导出名称契约 | `station_01_firmware_speed` |
| 导出路径契约 | `pad.station_01_firmware_speed` |
| post_load 边界记录数 | 0 |

真实 ValidationError.messages：

```json
{
  "station_01_firmware_speed": [
    "Missing data for required field."
  ],
  "pad.speed": [
    "Unknown field."
  ]
}
```
ValidationError.valid_data 中故障下标 1 的部分写入：

```json
{
  "station_code": "ST-01",
  "station_name": "北门站-别名与缺字段故障项",
  "firmware_revision": "legacy-firmware-revision",
  "firmware_checksum": null
}
```

存在校验错误时 POST_LOAD 钩子不会执行；valid_data 是 post_load 前的部分结果。

## 5. 入站字段写入对照

| 站点 | Schema | 声明字段 | 类型 | data_key | attribute | 即时写入路径 | post_load 目标 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ST-01 | StationIngestSchema_st01 | station_code | String | `stationCode` | `station_code` | `station_code` |  |
| ST-01 | StationIngestSchema_st01 | station_name | String | `stationName` | `station_name` | `station_name` |  |
| ST-01 | StationIngestSchema_st01 | firmware_speed | Float | `station_01_firmware_speed` | `firmware_speed` | `firmware_speed` | `pad.speed` |
| ST-01 | StationIngestSchema_st01 | firmware_revision | String | `station_01_firmware_revision` | `firmware_revision` | `firmware_revision` | `pad.revision` |
| ST-01 | StationIngestSchema_st01 | firmware_checksum | String | `station_01_firmware_checksum` | `firmware_checksum` | `firmware_checksum` | `pad.checksum` |
| ST-02 | StationIngestSchema_st02 | station_code | String | `stationCode` | `station_code` | `station_code` |  |
| ST-02 | StationIngestSchema_st02 | station_name | String | `stationName` | `station_name` | `station_name` |  |
| ST-02 | StationIngestSchema_st02 | firmware_speed | Float | `station_02_firmware_speed` | `firmware_speed` | `firmware_speed` | `pad.speed` |
| ST-02 | StationIngestSchema_st02 | firmware_revision | String | `station_02_firmware_revision` | `firmware_revision` | `firmware_revision` | `pad.revision` |
| ST-02 | StationIngestSchema_st02 | firmware_checksum | String | `station_02_firmware_checksum` | `firmware_checksum` | `firmware_checksum` | `pad.checksum` |

## 6. 导出路径与排除原因

| 站点 | 层级/字段 | 类型 | data_key | 读取路径 | 导出路径 | 状态 | 实际观察 | 原因 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ST-01 | export_field<br>station_code | String | `stationCode` | `station_code` | `stationCode` | 参与导出 | 出现 | 顶层导出字段位于 dump_fields。 |
| ST-01 | export_field<br>station_name | String | `stationName` | `station_name` | `stationName` | 参与导出 | 出现 | 顶层导出字段位于 dump_fields。 |
| ST-01 | export_nested_parent<br>pad | Nested | `pad` | `pad` | `pad` | 保留 Nested 容器 | 出现 | Nested 容器保留；子字段过滤条件 only=['speed'] |
| ST-01 | export_nested_child<br>speed | Float | `station_01_firmware_speed` | `pad.speed` | `pad.station_01_firmware_speed` | 参与导出 | 出现 | 由 Nested(only=['speed']) 选中。 |
| ST-01 | export_nested_child<br>revision | String | `station_01_firmware_revision` | `pad.revision` | `pad.station_01_firmware_revision` | 被 Nested(only) 排除 | 未出现 | Nested(only=['speed']) 仅选择 ['speed']；声明子字段 'revision' 被过滤。 |
| ST-01 | export_nested_child<br>checksum | String | `station_01_firmware_checksum` | `pad.checksum` | `pad.station_01_firmware_checksum` | 被 Nested(only) 排除 | 未出现 | Nested(only=['speed']) 仅选择 ['speed']；声明子字段 'checksum' 被过滤。 |
| ST-01 | export_field<br>ingest_receipt | String | `ingestReceipt` | `ingest_receipt` | `ingestReceipt` | 因 load_only 排除 | 未出现 | load_only=True，Schema._serialize 不会遍历该字段。 |
| ST-02 | export_field<br>station_code | String | `stationCode` | `station_code` | `stationCode` | 参与导出 | 出现 | 顶层导出字段位于 dump_fields。 |
| ST-02 | export_field<br>station_name | String | `stationName` | `station_name` | `stationName` | 参与导出 | 出现 | 顶层导出字段位于 dump_fields。 |
| ST-02 | export_nested_parent<br>pad | Nested | `pad` | `pad` | `pad` | 保留 Nested 容器 | 出现 | Nested 容器保留；子字段过滤条件 only=['speed'] |
| ST-02 | export_nested_child<br>speed | Float | `station_02_firmware_speed` | `pad.speed` | `pad.station_02_firmware_speed` | 参与导出 | 出现 | 由 Nested(only=['speed']) 选中。 |
| ST-02 | export_nested_child<br>revision | String | `station_02_firmware_revision` | `pad.revision` | `pad.station_02_firmware_revision` | 被 Nested(only) 排除 | 未出现 | Nested(only=['speed']) 仅选择 ['speed']；声明子字段 'revision' 被过滤。 |
| ST-02 | export_nested_child<br>checksum | String | `station_02_firmware_checksum` | `pad.checksum` | `pad.station_02_firmware_checksum` | 被 Nested(only) 排除 | 未出现 | Nested(only=['speed']) 仅选择 ['speed']；声明子字段 'checksum' 被过滤。 |
| ST-02 | export_field<br>ingest_receipt | String | `ingestReceipt` | `ingest_receipt` | `ingestReceipt` | 因 load_only 排除 | 未出现 | load_only=True，Schema._serialize 不会遍历该字段。 |

## 7. 成功导出快照

### ST-01 导出成功：dump(many=True，Nested only=speed)

```json
[
  {
    "stationCode": "ST-01",
    "stationName": "北门站",
    "pad": {
      "station_01_firmware_speed": 128.5
    }
  },
  {
    "stationCode": "ST-01",
    "stationName": "北门站",
    "pad": {
      "station_01_firmware_speed": 132.25
    }
  }
]
```

### ST-02 导出成功：dump(many=True，Nested only=speed)

```json
[
  {
    "stationCode": "ST-02",
    "stationName": "南门站",
    "pad": {
      "station_02_firmware_speed": 241.75
    }
  }
]
```

## 8. post_load 边界原像

以下快照区分原始输入、字段写入后和 hook 改写后。

### ST-01 入站成功：load(many=True)

边界项 #1：原始 original_data

```json
{
  "stationCode": "ST-01",
  "stationName": "北门站",
  "station_01_firmware_speed": 128.5,
  "station_01_firmware_revision": "st-01-firmware-1.2.1",
  "station_01_firmware_checksum": "sha256:st-01:1"
}
```
字段反序列化后、post_load 改写前：

```json
{
  "station_code": "ST-01",
  "station_name": "北门站",
  "firmware_speed": 128.5,
  "firmware_revision": "st-01-firmware-1.2.1",
  "firmware_checksum": "sha256:st-01:1"
}
```
post_load 改写后：

```json
{
  "station_code": "ST-01",
  "station_name": "北门站",
  "pad": {
    "speed": 128.5,
    "revision": "st-01-firmware-1.2.1",
    "checksum": "sha256:st-01:1"
  }
}
```
边界项 #2：原始 original_data

```json
{
  "stationCode": "ST-01",
  "stationName": "北门站",
  "station_01_firmware_speed": 132.25,
  "station_01_firmware_revision": "st-01-firmware-1.2.2",
  "station_01_firmware_checksum": "sha256:st-01:2"
}
```
字段反序列化后、post_load 改写前：

```json
{
  "station_code": "ST-01",
  "station_name": "北门站",
  "firmware_speed": 132.25,
  "firmware_revision": "st-01-firmware-1.2.2",
  "firmware_checksum": "sha256:st-01:2"
}
```
post_load 改写后：

```json
{
  "station_code": "ST-01",
  "station_name": "北门站",
  "pad": {
    "speed": 132.25,
    "revision": "st-01-firmware-1.2.2",
    "checksum": "sha256:st-01:2"
  }
}
```
### ST-02 入站成功：load(many=True)

边界项 #1：原始 original_data

```json
{
  "stationCode": "ST-02",
  "stationName": "南门站",
  "station_02_firmware_speed": 241.75,
  "station_02_firmware_revision": "st-02-firmware-1.2.1",
  "station_02_firmware_checksum": "sha256:st-02:1"
}
```
字段反序列化后、post_load 改写前：

```json
{
  "station_code": "ST-02",
  "station_name": "南门站",
  "firmware_speed": 241.75,
  "firmware_revision": "st-02-firmware-1.2.1",
  "firmware_checksum": "sha256:st-02:1"
}
```
post_load 改写后：

```json
{
  "station_code": "ST-02",
  "station_name": "南门站",
  "pad": {
    "speed": 241.75,
    "revision": "st-02-firmware-1.2.1",
    "checksum": "sha256:st-02:1"
  }
}
```
## 9. Dump 失败边界

| 字段 | 值 |
| --- | --- |
| 操作 | `StationExportSchema_st01().dump(probe_objects, many=True)` |
| 状态 | 运行异常 |
| 异常类型 | ValueError |
| 异常消息 | could not convert string to float: 'not-a-number' |

完整机器可读结果见 reports/firmware-path-report.json。

