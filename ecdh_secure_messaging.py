from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

# 1. FUNGSI BANTU
def generate_keypair(nama: str) -> tuple:
    """Bangkitkan key pair X25519 untuk satu pihak."""
    private_key = X25519PrivateKey.generate()
    public_key  = private_key.public_key()
    pub_bytes   = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    print(f"[{nama}] Public Key : {pub_bytes.hex()}")
    return private_key, pub_bytes


def derive_session_key(shared_secret: bytes, info: bytes = b"session-key") -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,   # 256-bit AES key
        salt=None,
        info=info,
    )
    return hkdf.derive(shared_secret)


def compute_shared_secret(private_key, peer_pub_bytes: bytes, nama: str) -> bytes:
    """Hitung raw shared secret dari private key sendiri dan public key lawan."""
    peer_pub      = X25519PublicKey.from_public_bytes(peer_pub_bytes)
    shared_secret = private_key.exchange(peer_pub)
    print(f"[{nama}] Shared Secret : {shared_secret.hex()}")
    return shared_secret


def tampilkan_key_derivation(shared_alice: bytes, shared_bob: bytes) -> tuple:
    """Langkah 5 — tampilkan proses HKDF secara eksplisit."""
    print("\n[LANGKAH 5] Key Derivation — HKDF-SHA256")
    print("  Input   : raw shared secret (hasil ECDH, belum aman dipakai langsung)")
    print("  Proses  : HKDF-SHA256 | length=32 byte | info=b'session-key'")
    print("  Output  : session key 256-bit siap pakai sebagai kunci AES-256")
    print()

    key_alice = derive_session_key(shared_alice)
    key_bob   = derive_session_key(shared_bob)

    print(f"  Shared Secret (Alice) : {shared_alice.hex()}")
    print(f"  Shared Secret (Bob  ) : {shared_bob.hex()}")
    print(f"  Session Key   (Alice) : {key_alice.hex()}")
    print(f"  Session Key   (Bob  ) : {key_bob.hex()}")
    print(f"  Session Key sama?     : {key_alice == key_bob}")
    return key_alice, key_bob


def encrypt_message(session_key: bytes, plaintext: bytes, nama: str) -> dict:
    """Enkripsi pesan dengan AES-256-GCM. Nonce baru dibangkitkan setiap pesan."""
    aesgcm = AESGCM(session_key)
    nonce  = os.urandom(12)          # 96-bit nonce acak per pesan
    ct     = aesgcm.encrypt(nonce, plaintext, None)
    print(f"[{nama}] Pesan asli  : \"{plaintext.decode()}\"")
    print(f"[{nama}] Nonce       : {nonce.hex()}")
    print(f"[{nama}] Ciphertext  : {ct.hex()}")
    return {"nonce": nonce, "ciphertext": ct}


def decrypt_message(session_key: bytes, package: dict, nama: str) -> bytes:
    """Dekripsi paket ciphertext menggunakan session key dan nonce yang tersimpan."""
    aesgcm    = AESGCM(session_key)
    plaintext = aesgcm.decrypt(package["nonce"], package["ciphertext"], None)
    print(f"[{nama}] Terdekripsi : \"{plaintext.decode()}\"")
    return plaintext


def separator(judul: str = ""):
    garis = "─" * 60
    if judul:
        print(f"\n{'─'*20} {judul} {'─'*20}")
    else:
        print(f"\n{garis}")

# 2. SESI UTAMA

def sesi_utama():
    separator("SESI 1: ECDH Key Exchange")

    # 2a. Generate key pair masing-masing pihak
    print("\n[LANGKAH 1] Generate Key Pair")
    alice_priv, alice_pub = generate_keypair("Alice")
    bob_priv,   bob_pub   = generate_keypair("Bob")

    # 2b. Pertukaran kunci publik & hitung raw shared secret
    print("\n[LANGKAH 2] Key Exchange — Hitung Shared Secret")
    shared_alice = compute_shared_secret(alice_priv, bob_pub,   "Alice")
    shared_bob   = compute_shared_secret(bob_priv,   alice_pub, "Bob  ")
    print(f"\n  Shared Secret sama? : {shared_alice == shared_bob}")

    # derive session key 
    session_key = derive_session_key(shared_alice)

    separator("ENKRIPSI & DEKRIPSI")
    print("\n[LANGKAH 3] Alice mengenkripsi pesan")
    pesan = b"Halo Bob, ini pesan rahasia dari Alice!"
    paket = encrypt_message(session_key, pesan, "Alice")

    print("\n[LANGKAH 4] Bob mendekripsi pesan")
    decrypt_message(session_key, paket, "Bob  ")

    # LANGKAH 5 — Key Derivation
    separator("KEY DERIVATION")
    alice_key, bob_key = tampilkan_key_derivation(shared_alice, shared_bob)
    assert alice_key == bob_key, "ERROR: Session key tidak sama!"

    return alice_key

# 3. DEMO ISOLASI SESI BARU

def demo_isolasi(session_key_lama: bytes):
    separator("SESI 2: Isolasi Session Key (Forward Secrecy)")

    print("\n[INFO] Membangkitkan key pair BARU untuk sesi baru...")
    alice_priv_baru, alice_pub_baru = generate_keypair("Alice (baru)")
    bob_priv_baru,   bob_pub_baru   = generate_keypair("Bob   (baru)")

    # Hitung shared secret baru
    shared_alice_baru = compute_shared_secret(alice_priv_baru, bob_pub_baru,   "Alice (baru)")
    shared_bob_baru   = compute_shared_secret(bob_priv_baru,   alice_pub_baru, "Bob   (baru)")
    alice_key_baru = derive_session_key(shared_alice_baru)
    bob_key_baru   = derive_session_key(shared_bob_baru)

    print("\n[VERIFIKASI ISOLASI]")
    print(f"  Session Key lama  : {session_key_lama.hex()[:32]}...")
    print(f"  Session Key baru  : {alice_key_baru.hex()[:32]}...")
    print(f"  Key berbeda?      : {session_key_lama != alice_key_baru}")

    # Buat ciphertext baru dengan session key baru
    print("\n[LANGKAH 5] Alice (sesi baru) enkripsi pesan baru")
    pesan_baru = b"Ini pesan di sesi baru."
    paket_baru = encrypt_message(alice_key_baru, pesan_baru, "Alice (baru)")

    # Coba dekripsi paket BARU dengan key LAMA → harus gagal
    print("\n[LANGKAH 6] Coba dekripsi paket baru dengan session key LAMA → gagal")
    try:
        aesgcm = AESGCM(session_key_lama)
        aesgcm.decrypt(paket_baru["nonce"], paket_baru["ciphertext"], None)
        print("  [ERROR] Seharusnya gagal! Ada kekeliruan.")
    except Exception as e:
        print(f"  [GAGAL seperti yang diharapkan] Exception: {type(e).__name__}")
        print("  → Pesan lama TIDAK bisa didekripsi dengan session key berbeda ")

    # Dekripsi dengan key baru → berhasil
    print("\n[LANGKAH 7] Dekripsi paket baru dengan session key BARU → berhasil")
    decrypt_message(bob_key_baru, paket_baru, "Bob (baru)")


if __name__ == "__main__":
    print("=" * 62)
    print("  SIMULASI SECURE MESSAGING — ECDH + AES-256-GCM")
    print("=" * 62)

    session_key_lama = sesi_utama()
    demo_isolasi(session_key_lama)

    separator()
    print("\n[SELESAI] Simulasi berhasil dijalankan.")
    print("=" * 62)