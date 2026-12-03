# Implementation plan

## MVP の目的
Go のリポジトリを対象に、独自 Rego ポリシーでコード構造・型・静的呼び出し・直接副作用を検証する。全コードの完全な意味解析は保証しない。

## ポリシーカタログ

| ID | ポリシー | フェーズ |
|---|---|---|
| CODE-001 | 禁止ライブラリ | MVP |
| CODE-002 | 指定インターフェース実装 | MVP |
| CODE-003 | 本番 panic 禁止 | MVP |
| ARCH-001 | レイヤー依存禁止 | MVP |
| ARCH-002 | Handler からの直接 DB 操作禁止 | MVP |
| ARCH-005 | 間接的な禁止依存 | MVP (静的依存) |
| ARCH-007 | 直接副作用のレイヤー制約 | MVP |
| SEC-003 | TLS 検証無効化の禁止 | MVP (静的に判定可能な設定) |
| DOM-001 | 金額型での浮動小数点禁止 | MVP (宣言した型) |
| REL-001 | 外部通信のタイムアウト | Phase 2 |
| REL-002 | Context 伝播 | Phase 2 |
| API-001 | API 実装と定義の整合性 | Phase 2 |
| SEC-001 | API 認証 | Phase 2 |
| DOM-002 | 状態更新経路 | Phase 2 |
| SEC-002 | 認可を迂回する更新経路 | Phase 3 |
| DATA-001 | PII のログ出力 | Phase 3 |
| DATA-002 | 機密情報の外部送信 | Phase 3 |
| DOM-003 | 冪等性チェック | Phase 3 (構造制約のみ) |
| DOM-004 | トランザクション境界 | Phase 3 |
| SYS-001 | DB 接続上限の整合性 | Phase 4 |
| SYS-002 | タイムアウト整合性 | Phase 4 |
| SYS-003 | IAM 権限との整合性 | Phase 4 |

## 実装 PR の順番
各 PR は小さく、テスト可能な単位とする。依存 PR がマージされてから次の base を更新する。
1. Go module / CLI skeleton / CI / AGENTS.md
2. System Model 型、JSON Schema、参照検証、golden fixture
3. Go loader と AST / 型抽出
4. 静的呼び出し・依存グラフと coverage
5. Classification / Semantic Adapters
6. OPA evaluator / manifest / 結果集約
7. 標準ポリシー / CLI 統合 / E2E fixture

## ディレクトリ案
```
cmd/codepolicy/
pkg/model/
internal/analyzer/golang/
internal/semantic/
internal/builder/
internal/evaluator/
internal/config/
internal/reporter/
internal/cli/
schemas/
policies/
examples/
testdata/
docs/
```

## MVP 受け入れ条件
- 単一 Go module を解析できる。
- JSON model を再現可能に生成し、OPA/Conftest に渡せる。
- ユーザー定義 Rego を実行できる。
- 複数ファイルの依存違反・直接副作用違反を位置付きで検出する。
- 不足情報、未対応解析、評価エラーを PASS にしない。
- 正常・違反・unknown の fixture と CLI exit code を CI で検証する。
- 対象アプリケーションを実行しない。

## 将来フェーズ
Phase 2: 動的呼び出し、基本制御フロー、ルーティング、フレームワーク adapter、SARIF。
Phase 3: 関数間 data flow、taint、認可経路、トランザクション、契約変更。業務正当性そのものは保証しない。
Phase 4: Terraform Plan / Kubernetes / OpenAPI の取り込みと横断整合性。インフラ単体は Conftest に委譲。
Phase 5: TypeScript 等の追加 Analyzer。共通スキーマと言語別 coverage を維持。

## 未決定
Go の最低バージョン、OPA バージョン、ライセンス、性能目標、スキーマ詳細、対応言語の順番、既存ツールとの実証比較。設計を固定しすぎず、MVP の fixture と利用体験から判断する。
