# ADR-0001: MCP のプロトコル層を nlink-jp/mcp にする — 新旧両方の時代を話す

| 項目 | 値 |
|-------|-----|
| Status | **Accepted**（2026-11-28） |
| Date | 2026-11-28 |
| Binds | otx-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | 組織 ADR-030（MCP の実装は新旧両方の時代を話し、プロトコル層は nlink-jp/mcp だけから取る）。issue nlink-jp/otx-lookup#1 |

## Context

`internal/mcp/server.go` は手書きの stdio MCP サーバだった。旧方式（`initialize` の握手）だけを話すので、2026-07-28 版の
新方式専用のクライアントからはつながらない。otx-lookup は家系 B（lookup 2 系統。`internal/mcp.Server{…}.Serve` の形。nlink-jp/mcp の文書 server-migration §1）の
一員で、参照実装は shodan-lookup（その ADR-0001）である。2026-11-27 に測り直した実際の相手の記録は asn-lookup の ADR-0001 にある
（Claude Code 2.1.311・gem-agent・lagent は、どれも両対応）。

## Decision

> 決定 1（`(*Server).Serve` の形を残す）・2（`Workers`・`QueueDepth`・ログ）・3（`decodeArgs` による厳格な解釈と isError の文）と 6（信号で取り消す ctx を `Serve` に渡す）は、ADR-0002 で置き換えた。サーバは `(*Server).Build` と mcptool の `serve.Run` で動き（信号も `serve.Run` が受け持つ）、引数は mcptool が読み、引数の誤りは `invalid_argument` から mcptool の `invalid_arguments`・`missing_argument` になって、名前を `details.argument` に挙げる（OTX の失敗のコードはいまのまま）。選択肢は mcptool の既定になり、値は同じである。

共通の方針（nlink-jp/mcp の `docs/ja/server-migration.ja.md`、v0.3.0）に、shodan-lookup と同じく従う。

1. **外から見える形は変えない（方針 §2）。** `(*Server).Serve(ctx, stdin, stdout)` の形を残す。中身は
   `server.ToolServer` で、`toolDefinitions()` の順に登録し、各ツールのハンドラから `callTool(ctx, name, args)` を呼ぶ。
   手書きの読み書きのループ・握手・`rpcError` は消す。
2. **選択肢（方針 §2）**: `Workers` は 1、`QueueDepth` は 256、ログは stderr への slog（Warn 以上）。名前・版・
   instructions はいまのまま渡す。
3. **ツールの失敗（方針 §3）**: `decodeArgs` による厳格な解釈と、isError の文はいまのまま。引数の名前は正確に照合する
   ようになる。
4. **変わる振る舞い（方針 §4）**:
   - 未知のツールは、ツールの名前を挙げた isError の `invalid_argument` ではなく -32602 になる。
   - initialize の前の `tools/*` と未知メソッドは -32602 になる（未知メソッドは -32601 だった）。オブジェクトでない `arguments` も -32602 になる。
   - `"id":null` の要求は -32600 になる（id が null の `tools/call` は通知として扱って答えず、`initialize`・`ping`・`tools/list` には id null で答えていた）。`"jsonrpc"` の無い要求も -32600 になる。
   - バッチは -32600 になる（parse error だった）。parse error の答えは「parse error」だけになり、デコーダの詳しい文は付かない。16 MiB を超えた行は -32600 を返して読み続ける（これまでは誤りで止まった）。
   - ツールの panic は -32603 で答えて続ける。実行中の呼び出しの後ろで待てるのは 256 件で、それを超えると -32603「server busy」になる。
   - 版は 2024-11-05 固定から、旧方式の交渉と新方式に変わる。
5. **取り消し（方針 §5）**: `notifications/cancelled` で呼び出しの ctx が取り消されるようになる。取り消された呼び出しは OTX への要求を止める（エンジンの ctx が終わることを試験で確かめた）。後の段での取り消しも、不完全な答えを作らずに止める。劣化した結果は保存せず、キャッシュは一時ファイルに丸ごと書いてから rename するので、項目が半端になることはない。
6. **シグナル（方針 §2）**: `mcp` サブコマンドは、SIGINT と SIGTERM で取り消される ctx を `Serve` に渡す。
7. **依存と版**: `github.com/nlink-jp/mcp` を足す。minor を上げる（v0.3.0）。

## 見つけた不具合（それぞれ別の fix コミットで直した）

- 大文字小文字の違う引数名（`{"Indicator": ...}`）が、宣言された引数として受け付けられていた。どのツールでも、名前を挙げて断るようにした。
- `mcp` が `context.Background()` で動いていたため、SIGINT・SIGTERM でプロセスが殺され、後片づけが走らなかった。シグナルで ctx を取り消すようにした。
- `get_usage` と `cache_status` が、どんな引数も受け付けていた。get_usage は引数の検査の前に答え、cache_status は引数を読んでいなかった。どちらも、他のツールと同じく、宣言していない引数を名前を挙げて断る（組織 ADR-021 §4）。
- `cache clear` が、途中で終わったプロセス（シャットダウンの猶予を過ぎた SIGTERM・クラッシュ）の書き込みが残す一時ファイルを消していなかった。それも消し、数えるのは項目だけにした。

## Consequences

- 新方式専用のクライアントからもつながる。旧方式のクライアントには、これまでどおり答える。
- プロトコル層の更新はモジュールから届く。
- 試験は、要求をモジュールの `client` で流し直して動かす。プロトコルの細かな振る舞いの試験は外し（モジュールが試験している）、探りのクライアント 3 種の組み合わせを足した。

## Alternatives considered

| 案 | 採らない理由 |
|---|---|
| 手書きの層に `server/discover` を足す | ADR-030 §6 が禁じる、握手の写しが残る |
| `QueueDepth` を既定の 16 にする | 並べて送られた 17 件目が「server busy」で断られる。移行前は待たせていた |

## References

- 組織 ADR-030、ADR-025、ADR-021 §4
- nlink-jp/mcp v0.3.0: `docs/ja/server-migration.ja.md`
- shodan-lookup ADR-0001（家系 B の参照実装）、asn-lookup ADR-0001（測り直した実際の相手）
- issue nlink-jp/otx-lookup#1
