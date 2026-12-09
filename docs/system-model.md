# System Model 仕様 v0.1

## 1. 目的と互換性

System Model は、Go や TypeScript の構文木そのものではなく、ポリシー評価に必要な構造・意味情報を表す公開 JSON 契約である。正本の JSON Schema は [`schemas/system-model-0.1.schema.json`](../schemas/system-model-0.1.schema.json) とする。互換性を壊す変更ではスキーマ版を上げ、旧版を黙って解釈し直さない。

モデルには `metadata`、`nodes`、`edges`、`facts`、`evidence`、`coverage`、`diagnostics` を必ず含める。フィールドの形は Schema が検査し、ID の一意性、参照先の存在、coverage の重複、パスの安全性、言語固有の値の意味は Model Builder（I03）が検証する。

## 2. トップレベル要素

| 要素 | 用途 |
|---|---|
| `metadata` | スキーマ版、生成器、リポジトリ相対ルート、言語、解析条件 |
| `nodes` | package、file、function、type、component、operation、data、resource 等の対象 |
| `edges` | `depends_on`、`calls`、`implements`、`flows_to` 等の関係 |
| `facts` | `database.write`、`auth.authorize` 等の意味的な事実 |
| `evidence` | 相対ソース位置、設定宣言、導出元などの根拠 |
| `coverage` | 機能・範囲ごとの complete / partial / unsupported / error |
| `diagnostics` | 解析失敗、除外、未解決参照などの診断 |

`nodes` と `evidence` は ID をキーとするオブジェクト、他の要素は配列とする。オブジェクトのキーと内包要素の `id` は一致しなければならない。

## 3. ID、参照、出力の決定性

- Node ID は `node:<language>:<fully-qualified-symbol>` の形式を基本とする。file や synthetic node も同じ名前空間で衝突しない ID を持つ。
- Edge、fact、evidence の ID は意味上の識別情報と相対ソース位置から決定的に生成する。解析順序、map の反復順、実行時刻を ID に含めない。
- `from`、`to`、`subject`、`related`、`evidence_ids`、`derived_from` は存在する ID のみ参照する。同じ ID はモデル全体で再利用しない。
- 配列は ID 順に整列し、JSON オブジェクトのキーは辞書順で出力する。解析時間など再現性を壊す値はモデルに含めない。
- `location.path` はリポジトリルートからの相対パスとし、絶対パス、`..` による逸脱、ソース断片、機密値を出力しない。

## 4. 由来と確実性

`provenance` は `extracted`（Analyzer が抽出）、`declared`（利用者設定から適用）、`derived`（他の事実から導出）のいずれかを表す。`certainty` は `exact`、`possible`、`unknown` を表す。静的に確定した呼び出し先は、実行時に必ず呼ばれるという意味ではない。

情報が取れない場合に、空配列を「該当する事実がない」と扱ってはならない。対応機能と範囲を `coverage` に `partial`、`unsupported`、`error` として記録する。該当 feature の coverage がない場合も、Evaluator は必要情報不足として PASS を返さない。

## 5. 語彙

### 5.1 Node kind

共通 kind は `repository`、`package`、`file`、`function`、`method`、`type`、`interface`、`field`、`api`、`component`、`operation`、`data`、`resource` とする。Analyzer 固有の追加 kind は `language_specific.<name>` を用い、ポリシーが言語固有 kind に依存しないようにする。

Node の `attributes` は名前空間ごとの object とする。`codepolicy` は共有分類（layer、component、sensitivity、owner、role、domain operation 等）、言語名 (`go`、`typescript`) は言語固有属性に使う。宣言された分類は `facts` にも `provenance: declared` と根拠を付けて記録し、推論結果と区別する。

### 5.2 Edge と fact

Edge kind と fact kind は小文字のドット区切り名とし、Analyzer が特定のポリシー ID をハードコードせず、共通概念を追加できる語彙にする。標準語彙は以下のとおり。

| 領域 | 標準 kind の例 |
|---|---|
| 構造・呼び出し | edge `contains`、`depends_on`、`calls`、`implements`、`references` |
| 経路・データ | edge `cfg.successor`、`flows_to`、`aliases`、`transforms`、fact `validation.succeeds` |
| 通信 | fact `network.request`、`component.communication`、`trace.propagate` |
| Database | fact `database.read`、`database.write`、`transaction.begin`、`transaction.commit`、`transaction.rollback`、`lock.acquire`、`lock.release` |
| Security / privacy | fact `auth.authenticate`、`auth.authorize`、`input.validate`、`crypto.encrypt`、`data.classification`、`data.mask`、`data.access` |
| 副作用・信頼性 | fact `log.write`、`file.read`、`file.write`、`cache.read`、`cache.write`、`resource.acquire` / `resource.release`（`attributes.codepolicy.release_guarantee` / `resource_release_guarantee`）、`reliability.timeout`、`reliability.panic`（`attributes.codepolicy.source_scope`）、`retry.boundary`（`attributes.codepolicy.retry_limit_resolution`）、retry loop (`calls` edge `attributes.go.retry_loop_resolution` / `attributes.typescript.retry_loop_resolution`)、`circuit_breaker.protect`、`error.handled`（`attributes.codepolicy.handling`） |
| API・観測性・domain | fact `api.route`、`api.response`、`audit.write`、`metric.record`、`domain.operation`、`domain.state.write`、`domain.factory.create` |

Fact の `subject` は意味を持つ node（通常は operation または function）を指し、対象・呼び出し・値の node は `related` で結ぶ。追加属性は `attributes.codepolicy` に共通属性を、他の namespace に拡張属性を置く。機密値やリテラル本文を属性に複製しない。

### 5.3 Coverage

標準 feature は `source_files`、`syntax`、`types`、`symbols`、`dependencies`、`call_graph`、`control_flow`、`data_flow`、`semantic_operations`、`security_configuration`、`credential_literals`、`component_communication`、`transaction_state`、`resource_state`、`classifications`、`api_contracts`、`security_flows`、`privacy_flows`、`reliability`、`observability`、`domain_constraints` とする。

標準 scope は `repository`、`package`、`file`、`symbol`、`component`、`dependency_endpoints`、`api_endpoints` とする。repository 以外は `scope_id` で対象を示す。各 feature/scope の組は重複してはならない。`status` が `complete` 以外なら、理由コードと説明を含める。

少なくとも次の要求情報を標準 feature で表現できる。

| ポリシー領域 | 主な必要 feature |
|---|---|
| COM-01–08 | dependencies、call_graph、component_communication、classifications |
| DB-01–10 | call_graph、control_flow、data_flow、semantic_operations、transaction_state、resource_state、classifications |
| ARCH-01–09 | dependencies、call_graph、control_flow、semantic_operations、classifications |
| SEC-01–05, SEC-07–11 | control_flow、data_flow、semantic_operations、api_contracts、security_flows、classifications |
| SEC-06 | security_configuration、semantic_operations |
| SEC-09 | credential_literals、classifications |
| DATA-01–08 | data_flow、semantic_operations、api_contracts、privacy_flows、classifications |
| REL-01–10 | call_graph、control_flow、data_flow、semantic_operations、resource_state、reliability |
| API-01–08 | types、call_graph、control_flow、semantic_operations、api_contracts |
| OBS-01–06 | call_graph、data_flow、semantic_operations、security_flows、observability |
| DOM-01–09 | types、call_graph、control_flow、data_flow、semantic_operations、transaction_state、observability、domain_constraints |

個別 Manifest が要求する feature/scope と coverage status の照合は Policy Evaluator の責務である。表は解析情報を整理するものであり、ポリシー条件をAnalyzerに実装する指示ではない。

## 6. Go / TypeScript モデル例

[`schemas/examples/go.json`](../schemas/examples/go.json) と [`schemas/examples/typescript.json`](../schemas/examples/typescript.json) は同じ `log.write` 概念を、それぞれの言語の symbol とソース位置で表す。双方を同一 Schema で検証する。例は出力形式の確認用で、手書きモデルの評価を source-to-evaluation acceptance の代用にはしない。

## 7. Schema と追加検証

JSON Schema は型・必須フィールド・閉じたトップレベル形・各 record の形を検査する。I03 の Go validator はさらに参照整合性、全 ID の一意性、map key と `id` の一致、相対パスの root containment、重複 coverage、status/reason の条件、安定出力を検証する。Policy Evaluator は I03 の検証を通過したモデルだけを受け入れる。


SEC-09 uses the `credential_literals` feature and the `security_role: "credential"` classification. Go extraction records source identity and location only; literal contents are deliberately omitted from the System Model and policy findings. Unclassified credential-like identifiers produce UNKNOWN for owner review.
