# stage94_server.py
#
# Stage94: LAN 対応チャットサーバー
#  - QKD鍵から導出した AES-256-GCM 鍵でメッセージを復号
#  - 1つの接続で複数メッセージを受信
#  - クライアントが切断したら次のクライアントを待つ
#  - 受信メッセージをログファイル(stage94_server.log)にも保存する

import socket
import struct
from datetime import datetime
from typing import Optional, Tuple

from aes_utils import load_qkd_key, derive_aes_key, decrypt_with_aes_gcm
from protocol import parse_packet, PROTOCOL_VERSION

HOST = "0.0.0.0"   # LAN 全インターフェースで待ち受け
PORT = 9000
LOG_FILE = "stage94_server.log"


def read_exact(conn: socket.socket, nbytes: int) -> Optional[bytes]:
    """
    TCPストリームから、ちょうど nbytes バイト分だけ読み取る。
    接続が途中で切れた場合は None を返す。
    """
    data = b""
    while len(data) < nbytes:
        chunk = conn.recv(nbytes - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def peek_header(header: bytes) -> Tuple[int, int, int]:
    """ヘッダ6バイトから (version, nonce_len, ciphertext_len) を取り出す。"""
    if len(header) != 6:
        raise ValueError("ヘッダ長が不正です。")
    version, nonce_len, ciphertext_len = struct.unpack("!BBI", header)
    return version, nonce_len, ciphertext_len


def log_message(remote: str, message: str) -> None:
    """受信メッセージをログファイルに追記する。"""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{now}] from {remote}: {message}\n"
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line)


def handle_client(conn: socket.socket, addr, aes_key: bytes) -> None:
    """1クライアント分の処理を行う。"""
    remote = f"{addr[0]}:{addr[1]}"
    print(f"\n📡 クライアント接続: {remote}")
    print("   クライアントが `exit` するか接続を切るまでメッセージを受信します。")

    while True:
        # まずヘッダ6バイト
        header = read_exact(conn, 6)
        if header is None:
            print(f"🔚 接続終了: {remote}")
            break

        try:
            version, nonce_len, ciphertext_len = peek_header(header)
        except ValueError as e:
            print(f"❌ ヘッダ解析に失敗: {e}")
            break

        if version != PROTOCOL_VERSION:
            print(f"⚠ 想定外のプロトコルバージョン: {version}")
            break

        body_len = nonce_len + ciphertext_len

        body = read_exact(conn, body_len)
        if body is None:
            print(f"⚠ メッセージ途中で接続が切断されました: {remote}")
            break

        packet = header + body
        print(f"\n📦 パケット受信({remote}): {len(packet)}B "
              f"(nonce={nonce_len}, ciphertext={ciphertext_len})")

        # パケット解析
        try:
            _, nonce, ciphertext = parse_packet(packet)
        except ValueError as e:
            print(f"❌ パケット解析に失敗: {e}")
            break

        # 復号
        try:
            plaintext = decrypt_with_aes_gcm(nonce, ciphertext, aes_key)
        except Exception as e:
            print("❌ 復号に失敗しました（鍵が違う・改ざんなど）。")
            print(e)
            break

        try:
            message = plaintext.decode("utf-8")
        except UnicodeDecodeError:
            message = plaintext.decode("utf-8", errors="replace")

        print("📩 受信メッセージ:")
        print("----------------------------------------")
        print(message)
        print("----------------------------------------")

        # ログにも保存
        log_message(remote, message)

    print(f"✅ クライアント処理終了: {remote}")


def main() -> None:
    # 1. QKD鍵 → AES鍵
    try:
        qkd_key = load_qkd_key()
    except FileNotFoundError as e:
        print("❌ final_key.bin が見つかりません。Stage92 からコピーしてください。")
        print(e)
        return

    aes_key = derive_aes_key(qkd_key)
    print("✅ QKD鍵から AES-256 鍵を導出しました。")

    # 2. サーバー起動
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((HOST, PORT))
            s.listen(5)
        except OSError as e:
            print(f"❌ ポート {PORT} をバインドできません: {e}")
            return

        print(f"✅ Stage94 サーバー待ち受け中: {HOST}:{PORT}")
        print("   同じPCからは 127.0.0.1、LAN内からはこのPCのIPアドレスで接続できます。")
        print("   Ctrl+C でサーバー全体を終了します。")

        while True:
            try:
                conn, addr = s.accept()
            except KeyboardInterrupt:
                print("\n🛑 Ctrl+C が押されたため、サーバーを終了します。")
                break

            with conn:
                handle_client(conn, addr, aes_key)

    print("✅ Stage94 サーバーを終了しました。")


if __name__ == "__main__":
    main()
