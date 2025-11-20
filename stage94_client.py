# stage94_client.py
#
# Stage94: LAN 対応チャットクライアント
#  - 起動時に接続先サーバーIPアドレスを入力
#    （同じPCなら Enter で 127.0.0.1 を使用）
#  - ニックネームを付けてメッセージ送信
#  - QKD鍵から導出した AES-256-GCM 鍵で暗号化して送信

import socket

from aes_utils import load_qkd_key, derive_aes_key, encrypt_with_aes_gcm
from protocol import build_packet

PORT = 9000


def main() -> None:
    print("=== Stage94 クライアント（QKD鍵 × AES-GCM × LANチャット）===")

    server_ip = input("接続先サーバーIPアドレス（同じPCなら Enter）： ").strip()
    if not server_ip:
        server_ip = "127.0.0.1"

    nickname = input("あなたのニックネーム： ").strip()
    if not nickname:
        nickname = "User"

    # 1. QKD鍵 → AES鍵
    try:
        qkd_key = load_qkd_key()
    except FileNotFoundError as e:
        print("❌ final_key.bin が見つかりません。Stage92 からコピーしてください。")
        print(e)
        return

    aes_key = derive_aes_key(qkd_key)
    print("✅ QKD鍵から AES-256 鍵を導出しました。")

    # 2. サーバーへ接続
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            print(f"\n📤 サーバー {server_ip}:{PORT} に接続しています...")
            s.connect((server_ip, PORT))
            print("✅ 接続完了。メッセージを送信できます。")
            print("   終了したいときは `exit` か空行で Enter。\n")

            while True:
                msg = input("> ").strip()
                if msg == "" or msg.lower() == "exit":
                    print("🔚 接続を終了します。")
                    break

                # ニックネーム付きのメッセージ本文
                full_message = f"[{nickname}] {msg}"
                plaintext = full_message.encode("utf-8")

                nonce, ciphertext = encrypt_with_aes_gcm(plaintext, aes_key)
                packet = build_packet(nonce, ciphertext)

                try:
                    s.sendall(packet)
                except OSError as e:
                    print(f"❌ 送信中にエラーが発生しました: {e}")
                    break

                print(f"✅ 送信完了（nonce={len(nonce)}B, ciphertext={len(ciphertext)}B, "
                      f"packet={len(packet)}B）")

    except OSError as e:
        print(f"❌ サーバーへの接続に失敗しました: {e}")
        return

    print("✅ Stage94 クライアントを終了します。")


if __name__ == "__main__":
    main()
