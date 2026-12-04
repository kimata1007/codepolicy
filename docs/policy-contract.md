# CodePolicy — ポリシー評価仕様

## 1. 目的と責務

[システム設計](design.md) に基づき、ソースコードから構築された System Model に対して、利用者が定義した実装上の制約を評価するための契約を定める。

利用者はコードの解析処理を実装するのではなく、モデルに含まれる事実を参照して Rego で制約を記述する。Language Analyzer と Model Builder は事実、根拠、解析範囲を提供し、Policy Evaluator は OPA を用いて判定する。Policy Evaluator は解析範囲も確認し、ポリシーごとの判定結果を返す。独立した結果集約機構は設けない。

本仕様はアプリケーションコードのポリシー評価に限定する。インフラ構成の取り込み、実行時の認可、機能テストの実行は対象外とする。

## 2. 評価入力

OPA の input には、検証済みの System Model 全体を渡す。各ポリシーに対してコードの再解析は行わない。

System Model は metadata、nodes、edges、facts、evidence、coverage、diagnostics を持つ。詳細なフィールド、ID、参照、確実性の表現は System Model 仕様で定義する。本書の JSON と Rego は評価契約を説明するための例であり、モデルスキーマを独立して確定するものではない。

ポリシーが使用するモデルのバージョンと必要な解析機能を宣言する。対応しないモデルバージョンや不正なモデルは ERROR とする。正当なモデルに必要な解析情報が存在しない場合は UNKNOWN とする。

## 3. ポリシーの定義

ポリシーは Rego v1 のモジュールと、その評価に必要な Policy Manifest（YAML）から構成する。Manifest を設ける目的は、ポリシーが必要とする解析機能と範囲を評価前に明示し、解析不足による誤った PASS を防ぐことである。メタデータは制約を記述する独自 DSL ではなく、評価対象の選択、互換性確認、解析範囲の確認に使用する。

### 3.1 メタデータ

```yaml
id: ARCH-001
title: Domain dependency boundary
query: data.codepolicy.architecture.domain_boundary.result
model_version: "0.1"
requires:
  - feature: dependencies
    scope: repository
    coverage: complete
  - feature: layer_classification
    scope: dependency_endpoints
    coverage: complete
```

| 項目 | 意味 |
|---|---|
| id | ポリシーを一意に識別する ID |
| title | 利用者向けの名称 |
| query | OPA で評価する単一の結果ドキュメント |
| model_version | 対応する System Model のバージョン |
| requires | PASS を判断するために必要な解析機能・範囲・充足条件 |

ID の重複、不正な query、未知のメタデータ項目などは設定エラーとする。requires の feature と scope の語彙は System Model 仕様と共有する。

### 3.2 Rego の責務

Rego はモデル内の事実から違反条件と判定不能条件を記述する。ソースコードの解析、外部通信、モデルの変更は行わない。

query は単一のオブジェクトを返す。

```json
{
  "violations": [],
  "unknowns": []
}
```

両方のフィールドを必須とする。配列の要素は finding オブジェクトとする。違反なしを表す場合も undefined ではなく空配列を返す。

## 4. Finding の契約

| 項目 | 必須 | 内容 |
|---|---|---|
| message | 必須 | 違反または判定不能の理由 |
| subject | 必須 | 対象を識別するモデル内の ID |
| related | 任意 | 関連するモデル内の ID の配列 |
| evidence | 違反では必須 | モデル内の根拠に対応するソース位置・導出経路 |
| reason | UNKNOWN で必須 | 未分類、未解決、解析機能不足などの理由コード |

根拠はモデルに存在する情報に基づく。存在しない ID やソース位置を返さない。確定した違反には少なくとも一つの根拠を必要とする。判定不能で位置を特定できない場合はその理由を報告する。モデル全体の coverage 不足は Policy Evaluator が別途診断として記録する。

## 5. 評価結果

| 状態 | 意味 |
|---|---|
| PASS | 要求された解析範囲が充足され、違反も判定不能項目も存在しない |
| FAIL | ポリシーで定義した違反条件を満たす事実が存在する |
| UNKNOWN | 必要な解析情報が不足している、または判定不能項目が存在する |
| ERROR | 設定、モデル検証、コンパイル、評価、結果検証に失敗した |

評価の優先順位は ERROR > FAIL > UNKNOWN > PASS とする。ポリシーを選択しなかった場合は評価対象外として扱い、PASS には数えない。

### 5.1 評価手順

1. モデルとポリシーメタデータを検証する。
2. Rego モジュールをコンパイルし、query を準備する。
3. 必要な coverage とモデルが提供する coverage を照合する。
4. 有効なモデルに対して query を評価する。coverage が不足していても、既知の事実から違反を検出できるよう評価する。
5. 結果が単一の定義済みオブジェクトであり、契約と参照整合性を満たすことを確認する。
6. violations、unknowns、coverage 診断から状態を決定する。

不足した feature を持つモデルは、スキーマ上の空集合や不明値など正当な形で表現する。coverage 不足は空集合を根拠とした PASS を許可しない。個別ポリシーの不正な query や undefined は UNKNOWN ではなく ERROR とする。

FAIL と UNKNOWN の根拠が共存する場合は、状態を FAIL とし、双方を報告する。PASS は指定された解析条件とポリシーの範囲内の判定であり、プログラム全体の正当性を証明するものではない。

## 6. 具体例：アーキテクチャの依存制約

### 6.1 ポリシー

ドメイン層から永続化実装層への直接依存を禁止する。これはアプリケーション内部のレイヤーに対する制約であり、インフラ構成の検証ではない。

### 6.2 System Model の入力例

```json
{
  "nodes": {
    "node:go:internal/domain": {
      "id": "node:go:internal/domain",
      "kind": "package",
      "name": "domain",
      "language": "go",
      "attributes": {"codepolicy": {"layer": "domain"}},
      "evidence_ids": ["evidence:domain-package"]
    },
    "node:go:internal/persistence": {
      "id": "node:go:internal/persistence",
      "kind": "package",
      "name": "persistence",
      "language": "go",
      "attributes": {"codepolicy": {"layer": "persistence"}},
      "evidence_ids": ["evidence:persistence-package"]
    }
  },
  "edges": [
    {
      "id": "edge:domain-to-persistence",
      "kind": "depends_on",
      "from": "node:go:internal/domain",
      "to": "node:go:internal/persistence",
      "provenance": "extracted",
      "certainty": "exact",
      "evidence_ids": ["evidence:domain-import"],
      "attributes": {}
    }
  ],
  "evidence": {
    "evidence:domain-package": {"id": "evidence:domain-package", "kind": "source.declaration", "extractor": "go.symbols"},
    "evidence:persistence-package": {"id": "evidence:persistence-package", "kind": "source.declaration", "extractor": "go.symbols"},
    "evidence:domain-import": {
      "id": "evidence:domain-import",
      "kind": "source.import",
      "extractor": "go.dependencies",
      "location": {"path": "internal/domain/order.go", "start_line": 5}
    }
  }
}
```

説明に必要なフィールドのみ抜粋している。

### 6.3 Rego

```rego
package codepolicy.architecture.domain_boundary

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

layer(id) := object.get(input.nodes[id], ["attributes", "codepolicy", "layer"], "")

evidence_for(e) := [input.evidence[id] | some id in e.evidence_ids]

violations := [v |
    some e in input.edges
    e.kind == "depends_on"
    e.certainty == "exact"
    layer(e.from) == "domain"
    layer(e.to) == "persistence"
    v := {
        "message": "Domain depends on persistence implementation",
        "subject": e.from,
        "related": [e.to],
        "evidence": evidence_for(e)
    }
]

unknowns := array.concat(unclassified, uncertain)

unclassified := [u |
    some e in input.edges
    e.kind == "depends_on"
    not known_irrelevant(e)
    not classified(e)
    u := {
        "message": "Dependency layer is unknown",
        "reason": "unclassified_layer",
        "subject": e.from,
        "related": [e.to],
        "evidence": evidence_for(e)
    }
]

classified(e) if {
    layer(e.from) != ""
    layer(e.to) != ""
}

known_irrelevant(e) if {
    layer(e.from) != ""
    layer(e.from) != "domain"
}

known_irrelevant(e) if {
    layer(e.to) != ""
    layer(e.to) != "persistence"
}

uncertain := [u |
    some e in input.edges
    e.kind == "depends_on"
    e.certainty != "exact"
    layer(e.from) == "domain"
    layer(e.to) == "persistence"
    u := {
        "message": "Possible forbidden dependency",
        "reason": "uncertain_dependency",
        "subject": e.from,
        "related": [e.to],
        "evidence": evidence_for(e)
    }
]
```

この例は直接依存のみを評価する。未分類の依存や不確実な依存を判定不能として返す。モデルに依存関係そのものが欠落している場合は、requires と coverage の照合で UNKNOWN とする。

### 6.4 結果例

```json
{
  "policy_id": "ARCH-001",
  "status": "FAIL",
  "violations": [
    {
      "message": "Domain depends on persistence implementation",
      "subject": "node:go:internal/domain",
      "related": ["node:go:internal/persistence"],
      "evidence": [{
        "id": "evidence:domain-import",
        "kind": "source.import",
        "extractor": "go.dependencies",
        "location": {"path": "internal/domain/order.go", "start_line": 5}
      }]
    }
  ],
  "unknowns": [],
  "coverage_diagnostics": []
}
```

## 7. ポリシーの再利用

同じ System Model に対して、依存関係、データフロー、副作用などを対象に複数のポリシーを評価できる。ポリシーは対象リポジトリに固有の分類や許可条件を利用できるが、言語固有の構文や解析器の内部表現への依存は避ける。

共通の意味を持つ事実について同じ Rego ポリシーを異なる言語に適用する。解析能力が異なる場合も、無条件に同一の判定を保証せず coverage を用いて区別する。

## 8. 実行と出力

評価結果は CLI から確認でき、機械可読な JSON として取得できる。違反理由、対象、根拠、未解析範囲を出力する。生成済みモデルを再評価できる。

終了コードは 0（許容）、1（違反）、2（エラー）、3（判定不能による検証失敗）とする。複数の状態がある場合は 2 > 1 > 3 > 0 の順に選択する。CI では UNKNOWN を失敗として扱うことを既定とし、明示的な設定で許容する場合もレポートには残す。

## 9. 安全性と再現性

固定したモデル、ポリシー、OPA バージョン、評価条件から同一の判定結果を得られるようにする。HTTP、外部アクセス、時刻や乱数などの非決定的な built-in を制限し、評価タイムアウトと資源制限を設ける。信頼できないポリシーの実行は隔離を必要とする。結果の並び順を正規化し、実行時間などの計測値を判定結果の同一性から分離する。

## 10. 既存の評価基盤との互換性

System Model は JSON として公開し、OPA や Conftest から利用できる。Conftest を使用する場合は deny/warn の規約に合わせたポリシーが必要であり、CodePolicy 固有の UNKNOWN や coverage の判定が自動的に再現されるわけではない。CodePolicy の責務はアプリケーションコードのモデル化と、そのモデルに対する評価契約の提供である。

## 11. 契約のテスト

ポリシーと評価処理について、正常・違反・不足情報、未分類の依存元と依存先、不確実な依存、空集合と coverage 不足、FAIL と UNKNOWN の共存、不正な結果、undefined、タイムアウト、終了コード、同一入力に対する再現性を検証する。Rego の単体テストには opa test を利用する。

本書の例は設計を説明するものであり、実装時には確定した System Model スキーマに合わせて fixture と実行可能なポリシーテストを整備する。
