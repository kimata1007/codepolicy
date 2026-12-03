# CodePolicy 実装設計 v0.1

## 目的
Conftest for Application Code。Go のリポジトリ全体から静的に取得できる事実を共通の System Model に変換し、OPA/Rego で組織・プロジェクト固有のポリシーを評価する。将来は多言語対応する。インフラ単体の検証は Conftest 等に委譲する。Lean、形式証明、機能テストの代替、実行時監視は対象外。

## 構成
```
Repository -> Loader -> Go Analyzer -> Semantic Adapters
           -> Model Builder -> System Model (JSON)
           -> OPA/Rego -> Result Aggregator -> CLI / CI
```

| コンポーネント | 責務 |
|---|---|
| Loader | go.mod、パッケージ、ビルド条件を解決 |
| Analyzer | AST、型、静的呼び出し、依存関係を抽出 |
| Semantic Adapter | 解決済みシンボルを操作分類へ変換 |
| Model Builder | ID、参照、分類、根拠、解析範囲を正規化 |
| Evaluator | Rego v1 をコンパイル・評価 |
| Reporter | 結果、位置、未解析範囲、終了コード |

## System Model
公開 API としてバージョン管理する。言語固有 AST をそのまま公開せず、共通概念と名前空間付き拡張を分離する。

- metadata: schema_version、解析器/Go バージョン、対象、GOOS/GOARCH、build tags、tests
- nodes: repository/module/package/file/function/method/type/interface/field/variable/constant
- edges: contains/imports/depends_on/calls/implements/references
- facts: effects、型利用、代入、呼び出し位置。将来 data_flow/control_flow/endpoint
- evidence: リポジトリ相対パス、開始・終了位置、抽出器
- coverage: 機能別・対象範囲別の complete/partial/unsupported と理由
- diagnostics: 解析時エラー、除外、未解決対象

Node ID はパッケージ完全修飾名、種別、シンボルを基に衝突しないよう定義する。匿名関数等の ID は位置を含める。すべての edge 参照を検証する。出力順を固定し、時刻や絶対パスをモデルの同一性に含めない。
certainty は exact/possible/declared/unknown を区別する。exact は指定解析条件下での事実であり、実行時に必ず起こるという意味ではない。

## Go Analyzer
MVP は単一 Go module、単一ビルド構成、テスト除外を既定とする。go/packages、go/ast、go/types、golang.org/x/tools/go/ssa、go/callgraph を利用する。
1. packages.Load で構文と型情報を取得し、エラーを記録。
2. ローカルパッケージの宣言、型、import を抽出。
3. 静的に解決できる呼び出しを抽出。外部シンボルは参照先として登録。
4. 標準ライブラリの呼び出しを意味的に分類。
5. coverage を確定し、モデルを検証する。

動的ディスパッチ、reflection、cgo、別 build tag、外部実装は完全解析しない。未解決呼び出しを明示する。アプリケーションや go generate は実行しない。依存取得は制御し、信頼できないコードは隔離環境で扱う。

## Semantic classification
標準ライブラリの解決済みシンボルを使う。database/sql、net/http、os、os/exec、log/slog、crypto/tls を初期候補とする。SQL の内容が不明な ExecContext は database.write と断定せず database.execute 等とする。
レイヤー、機密データ、業務操作などは利用者が設定で宣言する。未分類は unknown。排他的分類の競合は設定エラー。

## 拡張
Analyzer は言語ごとに AnalysisRequest -> AnalysisResult を返し、Model Builder が統合する。言語ごとの能力差を coverage に保持する。Semantic Adapter はライブラリ/フレームワーク別に追加する。初期段階では外部動的プラグイン、グラフ DB、独自 DSL を導入しない。

## 将来
制御フロー、データフロー、認可経路、API 契約、インフラとの境界を段階的に追加する。モデルは OPA/Conftest から直接利用可能にする。
