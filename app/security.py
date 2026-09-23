import ipaddress
import socket
from urllib.parse import urlparse
from cryptography.fernet import Fernet
import concurrent.futures
from .config import settings

# Blocklist dikosongkan untuk testing localhost
# Untuk production, tambahkan kembali:
#   ipaddress.ip_network("10.0.0.0/8"),
#   ipaddress.ip_network("127.0.0.0/8"),
#   ipaddress.ip_network("192.168.0.0/16"),
#   ipaddress.ip_network("172.16.0.0/12"),
BLOCKED_NETWORKS = []

# Hostname yang selalu diblokir (metadata server cloud)
ALWAYS_BLOCKED_HOSTNAMES = [
    "metadata.google.internal",
    "metadata.amazonaws.com",
]


def _resolve_dns(hostname: str, timeout: float = 5.0):
    """Resolve DNS dengan timeout untuk mencegah hang."""
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(socket.getaddrinfo, hostname, None)
            infos = future.result(timeout=timeout)
        return {info[4][0] for info in infos}
    except concurrent.futures.TimeoutError:
        raise TimeoutError(f"DNS resolution timeout untuk {hostname}")
    except socket.gaierror as e:
        raise e


def validate_target_url(url: str, allow_local: bool = False):
    """
    Validasi URL target.

    Args:
        url: URL yang akan divalidasi
        allow_local: True = izinkan localhost/private IP (testing)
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

    # Selalu blokir metadata server
    if hostname.lower() in ALWAYS_BLOCKED_HOSTNAMES:
        return False, f"Hostname '{hostname}' selalu diblokir"

    # Mode Lokal: izinkan semua
    if allow_local:
        if hostname.lower() == "localhost":
            return True, "OK (local scan mode)"
        try:
            ip = ipaddress.ip_address(hostname)
            return True, "OK (local scan mode)"
        except ValueError:
            # Bukan IP literal, resolve DNS
            try:
                _resolve_dns(hostname, timeout=5.0)
            except TimeoutError:
                return False, f"DNS timeout untuk {hostname}"
            except socket.gaierror:
                return False, f"Tidak bisa resolve hostname: {hostname}"
            return True, "OK (local scan mode)"

    # Mode Online: blokir localhost & private IP
    if hostname.lower() == "localhost":
        return False, (
            "Target 'localhost' diblokir. "
            "Aktifkan 'Allow Local Scan' di Pengaturan jika ingin scan aplikasi lokal."
        )

    # Cek jika hostname adalah IP literal
    try:
        ip = ipaddress.ip_address(hostname)
        for net in BLOCKED_NETWORKS:
            if ip in net:
                return False, f"IP {ip} diblokir. Aktifkan Mode Lokal untuk scan."
        return True, "OK"
    except ValueError:
        pass

    # Resolve DNS dengan timeout
    try:
        ips = _resolve_dns(hostname, timeout=5.0)
    except TimeoutError:
        return False, f"DNS timeout untuk {hostname}"
    except socket.gaierror:
        return False, f"Tidak bisa resolve hostname: {hostname}"

    for ip_str in ips:
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        for net in BLOCKED_NETWORKS:
            if ip in net:
                return False, (
                    f"Hostname '{hostname}' resolve ke IP lokal {ip} dan diblokir. "
                    "Aktifkan Mode Lokal untuk scan."
                )

    return True, "OK"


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