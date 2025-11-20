# QKD Stage94 — AES-GCM × TCP メッセンジャー

## 概要
Stage94 では、QKD（量子鍵配送）で生成された鍵 `final_key.bin` を用いて、
AES-GCM による改ざん検知付きのメッセージ暗号化と、
TCP 通信による実戦的なメッセージ送受信を実装しています。

---

## 🔐 特徴（実戦レベル）
- AES-GCM（改ざん検知付き）
- QKD鍵をSHA-256でAESキーに変換
- TCPパケット構造（version / nonce / ciphertext length / body）
- 受信側は完全な read_exact 実装でメッセージ復元
- 複数メッセージを連続処理（チャット構造）
- LAN内の別デバイスからアクセス可能（0.0.0.0）
- 暗号プロトコルを自作（TLSの内部構造と同じ）

---

## 📁 ファイル構成
- `final_key.bin` … Stage90で生成したQKD鍵
- `protocol.py` … パケット構造 + AES-GCM暗号/復号
- `stage92_client.py` … クライアント（送信側）
- `stage92_server.py` … サーバー（受信側）

---

## ▶ 使い方

### 1. サーバー起動（受信側）
python stage94_server.py

shell
コードをコピーする

### 2. クライアント起動（送信側）
python stage94_client.py

yaml
コードをコピーする

---

## ✨ 実現したこと
Stage94 は本格的な暗号プロトコルを自作しており、
TLS 1.3 の基礎構造に近い、安全な通信システムとなっています。
