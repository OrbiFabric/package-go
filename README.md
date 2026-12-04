# package-go

> **OrbiFabric Package Protocol 2.0 官方 Go Reference Implementation / SDK**  
> English: [README.en.md](README.en.md)

Module path：`github.com/orbifabric/package-go`

规范仓库：[github.com/OrbiFabric/package-spec](https://github.com/OrbiFabric/package-spec)

## 定位

`package-go` 是 Package 2.0 的官方 Go 参考实现。**它不是规范权威本身。** Packtell 将成为它的第一个生产级消费者：Package detection、open、scan、diff、version/history、verify、import、export、Directory/ZIP codec 等能力都应通过本 SDK，而不是在 Packtell 内再维护第二套协议实现。

Authority：Package Specification → Schemas → Canonical/Crypto Rules → Conformance Vectors → Go Reference Implementation。

## 计划能力

```text
package-go
├── protocol/model
├── tree
├── version/history
├── content/object
├── metadata/provenance
├── verify/signing ports
├── diff
├── import/export planning
├── codec/directory
├── codec/zip
└── conformance support
```

第一阶段计划 API 方向：

- `Detect` / `Open` / `Inspect`
- `Scan` / `Diff`
- `ReadVersion` / `ReadHistory` / `MaterializeVersion`
- `Validate` / `VerifyVersion`
- `PlanExport` / `Export`
- `ReadImport` / `PlanImport`
- Directory / ZIP codec
- Shared conformance runner helpers

## Host Ports

SDK 必须保持 Provider-neutral。第三方存储、签名服务与产品数据库通过 Host ports 接入，例如：

```go
// conceptual only; exact API will be frozen during implementation.
type ContentResolver interface {
    Resolve(ctx context.Context, contentID ContentID) (ReadableContent, error)
}

type Signer interface {
    Profile(ctx context.Context) (SigningProfile, error)
    Sign(ctx context.Context, subject SignedSubject) (SignatureEnvelope, error)
}
```

Packtell 可以在 Host 层实现 Local / Google Drive / OneDrive / Dropbox resolver，以及 local-device / OrbiFabric-official signer。`package-go` 本身不得 import Wails、Packtell SQLite、Provider OAuth SDK 或 OrbiFabric Cloud client。

## 1.x Clean Break

Package 1.x 是未发布开发协议。`package-go` **不实现 1.x reader、writer、migration 或 legacy fallback**。成熟的 SHA-256、Merkle、Ed25519、canonical JSON、safe archive 与 signer/trust 思想可以迁移，但公开 API 从 2.0 开始。

## CLI / MCP / Web

后续 `orbipkg` CLI 与可选 MCP adapter 应直接复用 `package-go`。浏览器验证器应由独立 JavaScript 实现消费同一 `package-spec` schemas/vectors，而不是把 Go 行为当作标准。

## Status

**SDK foundation、core model、tree inspection、线性 Version lifecycle、签名/Evidence 和 Directory/ZIP 已实现；API 暂未冻结。** 模块提供受限 JSON 输入、format/capability 识别、独立结果维度、显式可取消 Host ports 及内容流 hash/size 校验。规范锁定 `b5345575d66b5eba116a8ef0733aab9b53d550c5`；机器资产原样嵌入供离线一致性开发使用（基础 67 个与单版本交付 63 个文件，其中 3 个两边相同，合计正好是上游 127 个机器文件）。完整 Complete-profile verification/codec 与七级 Linux conformance 已实现；此次 UTC 切换的实际验证与消费者交接见 [UTC cutover](docs/utc-cutover.md)。Core IDs、Package/Version/manifest、空目录、保持 identity 的 working proposals 与精确 Unicode 16 NFC 已实现。参见 [foundation contract](docs/foundation.md) 、[core model](docs/model.md) 与 [tree/Working Tree contract](docs/tree.md)。Root safety、HEAD、snapshot scan/diff、unsigned isolated commits 与全历史 object verification/reconstruction 已实现。参见 [history/commit contract](docs/history.md)。Portable metadata、notes/tags projection、bounded event NDJSON、provenance relationships、optional facts/extension preservation 与 Host fact-selection plans 已实现；参见 [portable memory](docs/portable-memory.md)。独立 canonical JSON、VersionSubject、strict signature verification 与 selected Signer/trust reports 已实现；参见 [canonical/signature contract](docs/signatures.md)。Delivery references/digests、四种独立 evidence subjects、离线校验、purpose-bound issuer trust 与显式临时 status query 已实现；参见 [delivery/evidence](docs/delivery-evidence.md)。 单版本交付表示（package-spec `b5345575` 第 12 章：计划、表示签名、带新结果维度的验证、未签名附加信息维度与只改附加信息的重写、产物摘要与身份读取、单版本交付回执，以及“保存为我的 Package”计划）已在 `CapabilityVersionDelivery` 之后实现；见 [version delivery](docs/version-delivery.md)。

## License

本项目采用 **Apache License 2.0**。详情见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。

后续 Go 源码可以使用简短 SPDX 标识：`SPDX-License-Identifier: Apache-2.0`。
