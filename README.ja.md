# otx-lookup

**OTX のコミュニティ報告（pulse）から、IoC にキャンペーンの文脈を与える CLI 兼ローカル MCP サーバー。**

同じ棚に並ぶ他の lookup ツールは、いずれも「1 つの IoC → 1 つの属性」に答える — 帰属（[asn-lookup](https://github.com/nlink-jp/asn-lookup)）、登録情報（[whois-lookup](https://github.com/nlink-jp/whois-lookup)）、評判（[abuse-lookup](https://github.com/nlink-jp/abuse-lookup)）、関係（[rdns-lookup](https://github.com/nlink-jp/rdns-lookup)）、現在の解決結果（[doh-lookup](https://github.com/nlink-jp/doh-lookup)）、ハッシュの正体（[malware-lookup](https://github.com/nlink-jp/malware-lookup)）、URL の挙動（[urlscan-lookup](https://github.com/nlink-jp/urlscan-lookup)）。しかしトリアージの本題である「**この IoC は既知のキャンペーンの一部なのか**」に答えられるものは、そこに無い。

otx-lookup は [LevelBlue Open Threat Exchange](https://otx.alienvault.com/) に投稿されたコミュニティ報告 — pulse — を読み、その IoC について何が主張されているかを示す。**アドバーサリ、マルウェアファミリ、ATT&CK テクニック、標的業種・標的国、誰がいつ報告したか**。そこから同じ pulse に載る他の IoC へピボットすれば、孤立したアラートがキャンペーンの一部として見えてくる。

第三者インデックスを読むだけなので、**調査対象にパケットが一切届かない**。`rdns-lookup` と同様、トリアージの初手に置ける。**API キーは任意** — すべての indicator section と pulse 詳細は匿名で引ける。

> **このツールが返すのは「主張」であって「判定」ではない。** pulse はコミュニティ投稿であり質はまちまちである。作者・投票数・誤検知フラグ・検証記録を結果に併記するので、重みはあなたが決める。otx-lookup が IoC を悪性と断定することはない。

## インストール

```bash
brew install nlink-jp/tap/otx-lookup   # ビルド済み・Developer ID 署名 + notarize 済み・arm64 macOS
```

```bash
make build  # → dist/otx-lookup
```

## 使い方

```bash
# IoC のキャンペーン文脈 — 型は形から自動判定される
otx-lookup lookup 203.0.113.10
otx-lookup lookup evil.example.com
otx-lookup lookup 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
otx-lookup lookup CVE-2021-44228

# 姉妹ツールと重複する section は既定で出さない。必要なら明示する
otx-lookup lookup 203.0.113.10 --sections reputation,passive_dns

# 設定済みの API キーを使わずに照会する（OTX アカウントに記録させない）
otx-lookup lookup 203.0.113.10 --anonymous

# pulse を読み、そこに載る IoC へピボットする（API キー不要）
otx-lookup pulse 693096c1cabeccbc6b3a5def
otx-lookup pulse 693096c1cabeccbc6b3a5def --indicators

# pulse 検索（API キー必須）
otx-lookup search "qakbot"

# 機械可読出力。複数対象のときは JSONL
otx-lookup lookup --json 203.0.113.10
otx-lookup lookup --json 203.0.113.10 evil.example.com

# バルク入力: 引数・ファイル・標準入力。レート予算に対してペーシングする
otx-lookup lookup --input targets.txt
cut -d, -f2 alerts.csv | otx-lookup lookup --json

# キャッシュ
otx-lookup cache status
otx-lookup cache clear

# 設定したキーは実際に効いているか
otx-lookup auth check
```

### 既定で出さない section と、その理由

OTX には姉妹ツール 4 本と重複する section がある。既定で出すと同じ問いに答えが 2 つ並び、どちらを信じるかの根拠が無くなる。よって `--sections` によるオプトインとする。

| Section | 担当ツール | OTX 版が「セカンドオピニオン」に留まる理由 |
|---|---|---|
| `reputation` | abuse-lookup | AbuseIPDB は報告元が辿れてスコアが付く |
| `passive_dns` | rdns-lookup | この問いのために作られた 60 億件のインデックス |
| `malware` / `analysis` | malware-lookup | 3 ソースを重ねて 1 つの判定にしている |
| `url_list` | urlscan-lookup | 実際に URL を読み込んだサンドボックス |

OTX にしか無いもの — pulse とそこにぶら下がる情報 — が既定で得られるものである。

### ドメインを 2 回引くことがある理由

OTX には名前の型が `domain` と `hostname` の 2 つあり、pulse はそのどちらか一方
にしか索引されない。**しかもどちらの endpoint も 200 を返す**ので、間違った方を
引くと 0 件が返り、それが「きれいな IoC」と見分けられない。

| 名前 | `domain` として | `hostname` として |
|---|---|---|
| `paypal.com` | 50 pulses | 0 |
| `bbc.co.uk` | 22 pulses | 0 |
| `www.bbc.co.uk` | 0 | 50 pulses |

区別は「登録可能ドメインか、サブドメイン付きの名前か」であり、ラベル数では決まら
ない（`bbc.co.uk` は 3 ラベルだがドメイン、`mail.google.com` は 3 ラベルだが
ホスト名）。よって形はどちらを先に引くかを決めるだけで、先に引いた方が 0 件なら
もう一方も引く。どちらが答えたかは結果に併記する。

```
bbc.co.uk  [domain]  22 pulses held, 1 shown  CAPPED
  resolved: asked as hostname, then domain; domain answered
```

### 終了コード

| Code | 意味 |
|---|---|
| 0 | 全対象の照会が完了した（pulse 0 件も正常な答え） |
| 1 | 上流障害で一部が引けなかった（引けた分は出力する） |
| 2 | エラー — 入力不正、設定不正 |

**0 件を「きれい」と報告するのは、全ての照会が成功したときだけである。** 1 つでも
失敗していれば結果に `INCONCLUSIVE` を付け、終了コードは 1 になる。「どの報告にも
無い」と「訊けなかった」はデータ上は同一で意味は正反対なので、同じ出力にはしない。

## MCP サーバー

サーバーは、プロトコルの新旧両方の時代を話します。2026-07-28 版（`server/discover` で探るクライアント）と、
それより前の `initialize` の握手（2025-11-25・2025-06-18・2024-11-05）です。パイプで流し込んだ要求には、
入力の終わりで終了する前にすべて答えます。

```bash
otx-lookup mcp
```

ツール: `lookup_indicator` / `get_pulse` / `search_pulses` / `cache_status` / `get_usage`。**まず `get_usage` を呼ぶこと** — 完全なリファレンス、結果スキーマ、エラー復旧表が返る。tool エラーは構造化 JSON（`{code, message, details}`）で、引数の誤りは `invalid_arguments`（必須の引数が無ければ `missing_argument`）として `details.argument` に名前を挙げる（名前は大文字小文字まで正確に照合）。pulse が 0 件なのは正常な結果であってエラーではない。結果は常にインラインで返る — サーバーはファイルを書かずパス引数も取らないので、ファイルシステムを持たないクライアントでも動作する。応答量は呼び出し側が決める: `limit` が pulse 一覧を、`get_pulse` は `limit` + `page` で indicator をページングし、`context_top` / `references_top` が集計の打ち切りを制御する。

Claude Code への登録:

```json
{
  "mcpServers": {
    "otx-lookup": {
      "command": "otx-lookup",
      "args": ["mcp"]
    }
  }
}
```

## 設定

**優先順位: フラグ > 環境変数 > 設定ファイル > 組み込み既定。** 設定ファイルは任意。[config.example.toml](config.example.toml) を参照。

| 設定 | TOML | Env | 既定 |
|---|---|---|---|
| API キー | `[api] key` | `OTX_LOOKUP_API_KEY` / `OTX_API_KEY` | (なし) |
| API ルート | `[api] base_url` | `OTX_LOOKUP_BASE_URL` | `https://otx.alienvault.com/api/v1` |
| 表示 pulse 件数 | `[query] default_limit` | `OTX_LOOKUP_DEFAULT_LIMIT` | `10` |
| キャッシュ TTL（時間） | `[cache] ttl_hours` | `OTX_LOOKUP_CACHE_TTL_HOURS` | `24` |
| キャッシュ dir | `[cache] dir` | `OTX_LOOKUP_CACHE_DIR` | `~/.cache/otx-lookup` |
| ネットワークタイムアウト | `[network] timeout_seconds` | `OTX_LOOKUP_TIMEOUT_SECONDS` | `30` |
| 1 時間あたり要求予算 | `[ratelimit] max_per_hour` | `OTX_LOOKUP_MAX_PER_HOUR` | (キーの有無から決定) |

`OTX_LOOKUP_API_KEY` に加えて `OTX_API_KEY` も受け付ける。公式 OTX SDK 群が慣習的に使っている変数名であり、それ用に整えた環境がそのまま動くようにするため。

### API キーで何が変わり、何は変わらないか

[otx.alienvault.com](https://otx.alienvault.com/) の無料アカウントでキーが 1 本発行される。OTX にスコープの概念は無いので、そのキーはアカウント全体の権限を持つ。キーが無い場合:

| | 匿名 | キーあり |
|---|---|---|
| indicator の全 section（全型） | 可 | 可 |
| pulse 詳細・関連 pulse | 可 | 可 |
| pulse が抱える IoC 一覧 | 可 — 詳細応答が内包している | 可、**さらに正確な総数** |
| pulse 検索 | 不可 | 可 |
| レート上限 | 1,000 req/h | 10,000 req/h |

**ピボットはキー無しで動く** — ここが重要である。pulse 詳細の応答は pulse の IoC を内包しているので、`pulse <id> --indicators` は匿名で返る。ただし詳細応答には**総数が無い**（件数もページカーソルも無い）。途中で切れた集合と完全な集合が区別できないということなので、otx-lookup は推測せずそう言う。

```
indicators: 4 returned; the total is unknown — the pulse detail reports none,
            and the endpoint that does needs an API key
```

キーがあればページング対応の endpoint が答え、件数は正確になる（`indicators: 4 of 4090`）。

キーを付けた照会は OTX アカウントに記録される。キーを必要としない照会について、意図的にキーを使わないのが `--anonymous` である。

**打ち間違えたキーは黙って失敗する。** indicator 照会は匿名で通るので、キーが不正でも成功し、`authenticated` と表示される — これは「キーが送られた」しか意味しない。上流に問い合わせて確かめる唯一のコマンドが `auth check` である。

```
$ otx-lookup auth check
API key: valid  (account analyst, id 1234567)
  member since: 3344 days ago
  rate ceiling: 10000 requests/hour
  unlocks:      pulse search and the exact indicator total of a pulse
```

状態は `valid` / `rejected` / `unreachable` / `absent` の 4 値である。「訊けなかった」と「キーが悪い」は別物なので潰さない。exit 0 は `valid` のときだけなので、`otx-lookup auth check && ...` とスクリプトに書いて安全である。キー未設定のときはローカルで答え、リクエストを消費しない。

## 規約と帰属

**OTX は非商用利用に限り無料**（[End User Agreement](https://www.levelblue.com/legal/otx-eula-terms)）。OTX のデータを自前のツールに組み込むこと自体は DirectConnect API の本来用途だが、非商用制限の遵守は利用者の責任である。

本ツールは API を直接叩き、SDK を依存に持たない。公式の [OTX-Go-SDK](https://github.com/AlienVault-OTX/OTX-Go-SDK)（Apache-2.0）はリクエスト形式の参考にした。同 SDK が実装しているのは `users/me` / `subscriptions` / `pulses/{id}` のみで、最終コミットは Go modules 以前のものである。

## ライセンス

MIT — [LICENSE](LICENSE) を参照。
