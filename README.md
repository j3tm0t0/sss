# sss
STS Session Sustainer

MFA 付きの STS セッショントークン (`sts get-session-token`) を取得し、`~/.aws/credentials` の指定プロファイルを書き換える。`sesstok $(uvx mfa otp xxx)` を 1 コマンドにまとめたもの。

IAM のアクセスキーと TOTP のシードは macOS の login keychain (service `sss`) に置く (Linux は後述)。launchd のエージェントは GUI のログインセッションで動き、そこでは keychain がアンロック済みなので、定期実行ならパスワードを聞かれない。SSH 越しの作業では keychain に触らず、更新済みの `~/.aws/credentials` を読むだけで済む。

## インストール

```sh
brew install j3tm0t0/tap/sss
# または
go install github.com/j3tm0t0/sss@latest   # clone して go install . でもよい
```

brew で入れた場合、`sss install` は `<prefix>/bin/sss` のパスを plist に書くので、`brew upgrade` してもエージェントは動き続ける (upgrade 後に `sss install` を打ち直す必要はない)。

## 初期設定

**SSH ではなく Mac の Terminal.app で実行する。** keychain の確認ダイアログが出ることがある。

プロファイル名を指定して実行すると、アクセスキー ID、シークレットアクセスキー、MFA デバイスの ARN、TOTP シード (base32) を順に聞かれる。シークレットと TOTP シードは入力しても画面に表示されない。

```sh
sss init example-org-mfa
sss refresh -f example-org-mfa   # 値が正しければ STS からトークンが取れる
```

- 値はフラグでも渡せる: `-access-key-id`、`-mfa-serial`
- TOTP シードは、IAM で MFA デバイスを登録するときに「シークレットキーを表示」で出る文字列。AWS では登録時にしか表示されないので、手元に残っていなければ MFA デバイスを登録し直す
- 標準入力が端末でないときは、聞かれる順に 1 行ずつ読む

### 登録済みのプロファイルを変える

もう一度 `sss init <profile>` を実行する。今の値が `[...]` で表示され、何も入力せずに Enter を押すと今の値のまま残る。アクセスキーをローテーションするときは、アクセスキー ID とシークレットだけを入力すればよい。アクセスキー ID を変えたときは、シークレットは前の値を使わず、必ず入力を求める。

### sesstok / mfa から取り込む

sesstok の rc ファイルと、`mfa set <key>` で keychain に入れた TOTP シードを取り込むこともできる。

```sh
sss init -rc ~/.sesstok.example.rc -mfa-key example
```

- プロファイル名は rc の `profileName` を使う。別名にしたいときは最後に名前を付ける
- 取り込んだあとは、rc ファイルも `mfa.cli` の keychain 項目も sss は使わない
- `sss otp <profile>` が `uvx mfa otp <key>` と同じ値を出すことを確認しておく

設定は `~/.config/sss/config.json` に保存する。最後に発行したトークンの有効期限、連続して失敗した回数、MFA デバイスごとに最後に使った TOTP の時刻は `~/.config/sss/state.json` に保存する。秘密情報はどちらにも入らない。state.json が壊れていたら `state.json.corrupt` に移し、全プロファイルを取り直す。

```json
{
  "refresh_before": "2h",
  "profiles": [
    { "name": "example-org-mfa" },
    { "name": "another-org-mfa", "duration": 43200 }
  ]
}
```

- `duration` を省略すると 129600 秒 (36 時間、IAM ユーザーで指定できる最大値)
- `refresh_before` の時間を切ったら更新する (既定 2h)
- `credentials_file` で書き込み先を変えられる (既定 `~/.aws/credentials`)
- プロファイル名に使えるのは英数字と `. _ @ + -`

## 使い方

```sh
sss                 # 期限が近いプロファイルだけ更新 (sss refresh と同じ)
sss refresh -f      # 期限に関係なく全部更新
sss refresh example-org-mfa
sss status          # 有効期限の一覧
sss remove old-org-mfa   # keychain と設定から削除 (credentials のセクションは残す)
```

`~/.aws/credentials` は対象セクションの `aws_access_key_id` / `aws_secret_access_key` / `aws_session_token` の行だけを書き換える。コメントや他のセクションはそのまま残る。書き込んだファイルの権限は常に 0600 になる。credentials ファイルの値が、state に記録したアクセスキー ID やセッショントークンのハッシュと違うとき (手で sesstok を実行した、Dropbox の競合で戻った、など) も更新する。

同時に複数の sss が動いたときは、`~/.config/sss/lock` のロックで 1 つずつ実行する。同じ MFA デバイスで同じ TOTP コードを 2 回使うと AWS が拒否するので、前回と同じ 30 秒の区間なら次の区間まで待つ。

## Linux (ヘッドレス)

keychain の代わりに `~/.config/sss/secrets/<profile>.json` (権限 0600) に IAM キーと TOTP シードを置き、定期実行は systemd の user timer で行う。macOS 以外で試したのは Ubuntu 26.04 (systemd 259) のみ。

```sh
sss init example-org-mfa                        # 平文の 0600 ファイル (既定)
sss init -store systemd-creds example-org-mfa   # systemd-creds で暗号化
sss install                                    # ~/.config/systemd/user/sss.{service,timer}
sudo loginctl enable-linger $USER              # ログアウト後・再起動後も動かす
journalctl --user -u sss                       # ログ。通知の代わりにここへ出る
```

- 平文のファイルは、同じユーザーのプロセスなら読める。平文の `~/.aws/credentials` と同じ条件なので、リスクは変わらない
- `-store systemd-creds` は `systemd-creds encrypt --user` を使う (systemd 256 以降)。ディスクごと持ち出されたときには効くが、同じホストの同じユーザーには効かない。TPM2 があれば鍵はそこに結びつく
- `-store` を省略した再実行は、そのプロファイルの今の保護方式のまま。方式を変えるときだけ指定する
- `-mfa-key` (`mfa set` の取り込み) は macOS の keychain を読むので Linux では使えない
- `notify-send` と D-Bus のセッションがあれば通知を出し、無ければ stderr (= journal) に出す

## launchd で定期実行 (macOS)

```sh
sss install                 # 900 秒ごと + ログイン時に sss refresh -notify
sss install -interval 600
sss uninstall
```

`~/Library/LaunchAgents/com.j3tm0t0.sss.plist` を作って `launchctl bootstrap` する。ログは `~/Library/Logs/sss.log`。失敗したときは macOS の通知を出すが、スリープ復帰直後はネットワークがつながる前に実行されて失敗することが多いので、同じプロファイルが 3 回続けて失敗するか、トークンの残りが `refresh_before` の半分を切るまでは通知しない。設定ファイルの誤りなど、プロファイルを処理する前のエラーはすぐ通知する。バイナリを置き直したら `sss install` をもう一度実行する (plist に絶対パスを書いているため)。

## 注意

- GUI でログインしていない Mac (再起動後にログインしていない Mac mini など) では、エージェントは動かない
- `~/.aws` を Dropbox で複数の Mac と共有している場合、エージェントを入れるのは 1 台だけにする。複数台で書き込むと競合コピーができる
- keychain は Mac ごとなので、`sss init` もエージェントを入れる Mac で実行する
- login keychain に「一定時間操作がなければロック」を設定しない。ロックされるとエージェントが keychain を読めず、確認ダイアログを 2 分待ってから失敗する
- `~/.aws` が Dropbox にあるので、発行したセッショントークンは Dropbox のバージョン履歴にも残る

## keychain のアクセス制御について

keychain の項目は `/usr/bin/security` で作るので、作成したアプリとして `security` が許可される。launchd からダイアログなしで読めるのはこのため。ただし、同じユーザー権限で動くプロセスなら、どれでも `security find-generic-password -s sss -a <profile> -w` で IAM キーと TOTP シードを読める。

sss のバイナリだけを許可するには、Security.framework を直接呼び、署名が変わらないバイナリ (Developer ID 署名) にする必要がある。自分でビルドしたバイナリは、ビルドのたびに署名が変わり、許可のダイアログが出直す。同じユーザー権限のプロセスなら、平文の `~/.aws/credentials` も以前の sesstok の rc ファイルも読めるので、今の方式でもリスクは大きく増えないと判断している。

`sss init` で keychain を書き換えるときは、まず `<profile>.new` という一時的な項目に書いて読み戻せることを確かめ、それから本来の項目を置き換える。途中で失敗しても、新しい値は `<profile>.new` に残る。もう一度 `sss init <profile>` を実行すると、その値が既定値として表示される。
