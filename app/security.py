import ipaddress
import socket
from urllib.parse import urlparse
from cryptography.fernet import Fernet
from .config import settings


# ============================================================
# NETWORK RANGES
# ============================================================
LOCAL_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),      # localhost
    ipaddress.ip_network("10.0.0.0/8"),       # private
    ipaddress.ip_network("172.16.0.0/12"),    # private
    ipaddress.ip_network("192.168.0.0/16"),   # private
    ipaddress.ip_network("169.254.0.0/16"),   # link-local
    ipaddress.ip_network("::1/128"),          # IPv6 localhost
    ipaddress.ip_network("fc00::/7"),         # IPv6 private
    ipaddress.ip_network("fe80::/10"),        # IPv6 link-local
]

# Hostname khusus yang selalu diblokir (metadata server cloud)
ALWAYS_BLOCKED_HOSTNAMES = [
    "metadata.google.internal",
    "metadata.amazonaws.com",
]


def _is_local_ip(ip: ipaddress._BaseAddress) -> bool:
    """Cek apakah IP termasuk range lokal/private."""
    for net in LOCAL_NETWORKS:
        if ip in net:
            return True
    return False


def validate_target_url(url: str, allow_local: bool = False):
    """
    Validasi URL target.
    
    Args:
        url: URL yang akan divalidasi
        allow_local: 
            - True  → izinkan scan localhost/private IP
            - False → blokir localhost/private IP (untuk production)
    
    Returns:
        (is_valid: bool, message: str)
    """
    try:
        parsed = urlparse(url)
    except Exception as e:
        return False, f"URL tidak valid: {e}"

    if parsed.scheme not in ("http", "https"):
        return False, "Hanya scheme http:// atau https:// yang diizinkan"

    hostname = parsed.hostname
    if not hostname:
        return False, "Hostname tidak ditemukan"

    # ============================================================
    # ALWAYS BLOCKED: metadata server cloud (tidak pernah boleh)
    # ============================================================
    if hostname.lower() in ALWAYS_BLOCKED_HOSTNAMES:
        return False, f"Hostname '{hostname}' selalu diblokir (metadata server)"

    # ============================================================
    # MODE SCAN LOKAL
    # ============================================================
    if allow_local:
        # Kalau allow_local=True, izinkan semua (kecuali metadata di atas)
        # Skip DNS resolution untuk localhost supaya cepat
        if hostname.lower() == "localhost":
            return True, "OK (local scan mode)"
        
        # Untuk IP private/local langsung izinkan
        try:
            ip = ipaddress.ip_address(hostname)
            if _is_local_ip(ip):
                return True, "OK (local scan mode)"
        except ValueError:
            pass
        
        # Kalau domain publik, tetap resolve untuk cek
        try:
            infos = socket.getaddrinfo(hostname, None)
            ips = {info[4][0] for info in infos}
        except socket.gaierror:
            return False, f"Tidak bisa resolve hostname: {hostname}"

        # Di mode lokal, kita izinkan juga domain yang resolve ke IP privat
        # (mis. `myapp.local` → 127.0.0.1)
        return True, "OK (local scan mode)"

    # ============================================================
    # MODE SCAN ONLINE (default, blokir lokal)
    # ============================================================
    if hostname.lower() == "localhost":
        return False, (
            "Target 'localhost' diblokir. "
            "Aktifkan 'Allow Local Scan' di Pengaturan jika ingin scan aplikasi lokal."
        )

    # Cek apakah hostname adalah IP private langsung
    try:
        ip = ipaddress.ip_address(hostname)
        if _is_local_ip(ip):
            return False, (
                f"IP {ip} adalah alamat lokal/privat dan diblokir. "
                "Aktifkan 'Allow Local Scan' di Pengaturan jika ingin scan lokal."
            )
    except ValueError:
        # Bukan IP literal, lanjut resolve DNS
        pass

    # Resolve DNS dan cek IP
    try:
        infos = socket.getaddrinfo(hostname, None)
        ips = {info[4][0] for info in infos}
    except socket.gaierror:
        return False, f"Tidak bisa resolve hostname: {hostname}"

    for ip_str in ips:
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if _is_local_ip(ip):
            return False, (
                f"Hostname '{hostname}' resolve ke IP lokal {ip} dan diblokir. "
                "Aktifkan 'Allow Local Scan' di Pengaturan jika ingin scan lokal."
            )

    return True, "OK"


# ============================================================
# ENCRYPTION
# ============================================================
def _get_fernet() -> Fernet:
    key = settings.encryption_key
    if not key:
        import base64, hashlib
        h = hashlib.sha256(settings.secret_key.encode()).digest()
        key = base64.urlsafe_b64encode(h).decode()
    return Fernet(key.encode() if isinstance(key, str) else key)


def encrypt_api_key(plain: str) -> str:
    return _get_fernet().encrypt(plain.encode()).decode()


def decrypt_api_key(cipher: str) -> str:
    return _get_fernet().decrypt(cipher.encode()).decode()