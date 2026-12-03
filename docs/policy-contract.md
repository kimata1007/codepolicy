# Policy evaluation contract v0.1

## 評価
OPA / Rego v1 を使用する。System Model を input とし、各ポリシーの manifest で query、id、severity、必要な coverage を宣言する。独自 DSL は作らない。

```yaml
id: ARCH-001
query: data.codepolicy.architecture.domain_independence.result
severity: error
requires:
  - feature: dependencies
    coverage: complete
  - feature: classification
    coverage: complete
```

## 結果
query は単一の object {violations: [...], unknowns: [...]} を返す。各 finding は message、subject、関連 ID、evidence を持つ。undefined、不正な型、コンパイルエラーは ERROR。配列順はレポーターで安定化する。

| Status | 意味 |
|---|---|
| PASS | 必要情報が充足され、違反なし |
| FAIL | 定義された違反あり |
| UNKNOWN | 必要情報が不足、または不確実な候補あり |
| ERROR | 評価・解析・設定エラー |
| SKIP | 明示的に対象外 |

優先順位 ERROR > FAIL > UNKNOWN > PASS。FAIL でも unknowns は保持する。必要 coverage を満たさない場合も、利用可能な事実を評価して確定違反を報告できるようにする。PASS は解析範囲内の判定であり、実行時の安全性の証明ではない。

## Rego 例
```rego
package codepolicy.architecture.domain_independence

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [v |
    some e in input.edges
    e.kind == "depends_on"
    e.certainty == "exact"
    input.nodes[e.from].attributes.layer == "domain"
    input.nodes[e.to].attributes.layer == "infrastructure"
    v := {"message": "Forbidden dependency", "subject": e.from, "evidence": e.evidence}
]

unknowns := [u |
    some e in input.edges
    e.kind == "depends_on"
    input.nodes[e.from].attributes.layer == "domain"
    object.get(input.nodes[e.to].attributes, "layer", "") == ""
    u := {"message": "Unknown target layer", "subject": e.to}
]
```
例は直接依存のみ。分類されていない source、動的呼び出し等は manifest の coverage または追加 unknowns により処理する。

## CLI
- codepolicy analyze . --output system.json
- codepolicy test . --policy ./policies --fail-on-unknown
- codepolicy test --model system.json
- codepolicy inspect system.json

終了コード: 0 許容、1 違反、2 エラー、3 UNKNOWN (fail-on-unknown 指定時)。優先順位 2 > 1 > 3 > 0。
JSON と text を MVP で提供。SARIF は将来。

## 安全性・再現性
ポリシーのコンパイル、入力・出力スキーマ検証、評価タイムアウトを実装する。HTTP、時刻、乱数等の built-in を制限する。任意の外部ポリシーを信頼しない。資源制限は別プロセスも検討する。
OPA のバージョン、ポリシー内容、解析設定を固定する。実行時間等の非決定的なメタデータは比較対象から除外する。

## Conftest 連携
JSON を外部評価可能にする。Conftest の deny/warn 規約には adapter を用意する。UNKNOWN の評価は独自 result contract と同一ではないため、明示的に扱う。

## テスト
Rego の正常・違反・不足情報 fixture、undefined/型不正、評価タイムアウト、coverage 不足、終了コードの組み合わせをテストする。例示コードは実装前の仕様案で、実行検証は実装 PR で行う。
