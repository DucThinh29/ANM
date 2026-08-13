from typing import Tuple
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256, HMAC
from Crypto.Random import get_random_bytes


class CryptoConfig:
    MAGIC = b'FILEAES1'      
    SALT_SIZE = 16           
    IV_SIZE = 16             
    HMAC_SIZE = 32          
    PBKDF2_ITERATIONS = 200_000  
    AES_KEY_SIZE = 32        
    HMAC_KEY_SIZE = 32       
    BLOCK_SIZE = 16          



class CryptoError(Exception):
    pass


class DecryptionError(CryptoError):
    pass


class IntegrityError(CryptoError):
    pass



def derive_keys(password: str, salt: bytes) -> Tuple[bytes, bytes]:
    """
    Sinh khóa từ mật khẩu sử dụng PBKDF2-HMAC-SHA256
    
    Args:
        password: Mật khẩu người dùng
        salt: Salt ngẫu nhiên (16 bytes)
    
    Returns:
        Tuple (encryption_key, mac_key):
            - encryption_key: 32 bytes cho AES-256
            - mac_key: 32 bytes cho HMAC-SHA256
    
    Lưu ý:
        PBKDF2 được khuyến nghị bởi NIST SP 800-132
        200,000 iterations cung cấp bảo mật tốt (2024)
    """
    total_key_length = CryptoConfig.AES_KEY_SIZE + CryptoConfig.HMAC_KEY_SIZE
    
    derived_key = PBKDF2(
        password.encode('utf-8'),
        salt,
        dkLen=total_key_length,
        count=CryptoConfig.PBKDF2_ITERATIONS,
        hmac_hash_module=SHA256
    )
    
    encryption_key = derived_key[:CryptoConfig.AES_KEY_SIZE]
    mac_key = derived_key[CryptoConfig.AES_KEY_SIZE:]
    
    return encryption_key, mac_key


def pkcs7_pad(data: bytes, block_size: int = CryptoConfig.BLOCK_SIZE) -> bytes:
    """
    Thêm padding PKCS#7 chuẩn
    
    Args:
        data: Dữ liệu cần padding
        block_size: Kích thước block (mặc định 16 cho AES)
    
    Returns:
        Dữ liệu đã được padding
    
    Ví dụ:
        b'hello' (5 bytes) -> b'hello\x0b\x0b\x0b...\x0b' (16 bytes)
    """
    pad_length = block_size - (len(data) % block_size)
    padding = bytes([pad_length]) * pad_length
    return data + padding


def pkcs7_unpad(data: bytes, block_size: int = CryptoConfig.BLOCK_SIZE) -> bytes:
    """
    Loại bỏ padding PKCS#7 và xác thực tính hợp lệ
    
    Args:
        data: Dữ liệu đã padding
        block_size: Kích thước block
    
    Returns:
        Dữ liệu gốc (không có padding)
    
    Raises:
        ValueError: Nếu padding không hợp lệ
    """
    if not data:
        raise ValueError("Dữ liệu trống")
    
    pad_length = data[-1]
    
    # Kiểm tra pad_length hợp lệ
    if pad_length < 1 or pad_length > block_size:
        raise ValueError(f"Padding length không hợp lệ: {pad_length}")
    
    # Xác thực pattern padding
    padding = data[-pad_length:]
    if padding != bytes([pad_length]) * pad_length:
        raise ValueError("Padding pattern không đúng")
    
    return data[:-pad_length]


def encrypt_data(plaintext: bytes, password: str) -> bytes:
    """
    Mã hóa dữ liệu sử dụng AES-256-CBC với xác thực HMAC
    
    Quy trình:
    1. Sinh salt và IV ngẫu nhiên
    2. Derive keys từ password + salt
    3. Padding dữ liệu (PKCS#7)
    4. Mã hóa với AES-256-CBC
    5. Tạo HMAC cho header + ciphertext (Encrypt-then-MAC)
    
    Args:
        plaintext: Dữ liệu gốc
        password: Mật khẩu mã hóa
    
    Returns:
        Dữ liệu đã mã hóa với cấu trúc:
        [MAGIC(8) | SALT(16) | IV(16) | CIPHERTEXT(n) | HMAC(32)]
    """
    salt = get_random_bytes(CryptoConfig.SALT_SIZE)
    iv = get_random_bytes(CryptoConfig.IV_SIZE)
    
    encryption_key, mac_key = derive_keys(password, salt)
    
    padded_data = pkcs7_pad(plaintext)
    cipher = AES.new(encryption_key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(padded_data)
    
    header = CryptoConfig.MAGIC + salt + iv
    
    hmac = HMAC.new(mac_key, digestmod=SHA256)
    hmac.update(header + ciphertext)
    tag = hmac.digest()
    
    encrypted_blob = header + ciphertext + tag
    
    return encrypted_blob


def decrypt_data(encrypted_blob: bytes, password: str) -> bytes:
    """
    Giải mã dữ liệu đã được mã hóa bởi encrypt_data()
    
    Quy trình:
    1. Parse header (magic, salt, IV)
    2. Kiểm tra HMAC trước (xác thực tính toàn vẹn)
    3. Giải mã với AES-256-CBC
    4. Loại bỏ padding
    
    Args:
        encrypted_blob: Dữ liệu đã mã hóa
        password: Mật khẩu giải mã
    
    Returns:
        Dữ liệu gốc
    
    Raises:
        DecryptionError: Nếu file không đúng định dạng
        IntegrityError: Nếu HMAC không hợp lệ (sai mật khẩu hoặc bị sửa đổi)
    """
    min_length = (len(CryptoConfig.MAGIC) + CryptoConfig.SALT_SIZE + 
                  CryptoConfig.IV_SIZE + CryptoConfig.HMAC_SIZE)
    
    if len(encrypted_blob) < min_length:
        raise DecryptionError(
            f"File quá ngắn ({len(encrypted_blob)} bytes). "
            f"Cần ít nhất {min_length} bytes."
        )
    
    offset = 0
    
    magic = encrypted_blob[offset:offset + len(CryptoConfig.MAGIC)]
    if magic != CryptoConfig.MAGIC:
        raise DecryptionError(
            "Không phải file được mã hóa bởi chương trình này. "
            f"Magic header: {magic.hex()}"
        )
    offset += len(CryptoConfig.MAGIC)
    
    salt = encrypted_blob[offset:offset + CryptoConfig.SALT_SIZE]
    offset += CryptoConfig.SALT_SIZE
    
    iv = encrypted_blob[offset:offset + CryptoConfig.IV_SIZE]
    offset += CryptoConfig.IV_SIZE
    
    hmac_tag = encrypted_blob[-CryptoConfig.HMAC_SIZE:]
    ciphertext = encrypted_blob[offset:-CryptoConfig.HMAC_SIZE]
    
    encryption_key, mac_key = derive_keys(password, salt)
    
    hmac = HMAC.new(mac_key, digestmod=SHA256)
    hmac.update(encrypted_blob[:-CryptoConfig.HMAC_SIZE])
    
    try:
        hmac.verify(hmac_tag)
    except ValueError:
        raise IntegrityError(
            "Xác thực HMAC thất bại. "
            "Nguyên nhân có thể: mật khẩu sai hoặc file đã bị chỉnh sửa."
        )
    
    cipher = AES.new(encryption_key, AES.MODE_CBC, iv)
    padded_plaintext = cipher.decrypt(ciphertext)
    
    try:
        plaintext = pkcs7_unpad(padded_plaintext)
    except ValueError as e:
        raise DecryptionError(f"Lỗi khi loại bỏ padding: {e}")
    
    return plaintext


def get_file_info(encrypted_blob: bytes) -> dict:
    """
    Lấy thông tin metadata từ file đã mã hóa (không cần mật khẩu)
    
    Args:
        encrypted_blob: Dữ liệu đã mã hóa
    
    Returns:
        Dictionary chứa thông tin:
        - is_valid: File có đúng định dạng không
        - version: Phiên bản định dạng
        - encrypted_size: Kích thước phần mã hóa (bytes)
        - total_size: Tổng kích thước file (bytes)
    """
    info = {
        'is_valid': False,
        'version': None,
        'encrypted_size': 0,
        'total_size': len(encrypted_blob)
    }
    
    if len(encrypted_blob) < len(CryptoConfig.MAGIC):
        return info
    
    magic = encrypted_blob[:len(CryptoConfig.MAGIC)]
    if magic == CryptoConfig.MAGIC:
        info['is_valid'] = True
        info['version'] = magic.decode('ascii')
        
        header_size = (len(CryptoConfig.MAGIC) + CryptoConfig.SALT_SIZE + 
                      CryptoConfig.IV_SIZE)
        info['encrypted_size'] = len(encrypted_blob) - header_size - CryptoConfig.HMAC_SIZE
    
    return info
import os

def encrypt_file(input_path: str, output_path: str, password: str,
                 progress_callback=None) -> dict:
    """Mã hóa file cấp độ file, GUI sử dụng hàm này"""
    
    if not os.path.exists(input_path):
        raise FileNotFoundError(f"Không tìm thấy file: {input_path}")
    
    # Đọc file vào bộ nhớ
    with open(input_path, "rb") as f:
        data = f.read()
    
    input_size = len(data)
    
    # Callback tiến trình (0%)
    if progress_callback:
        progress_callback(10)
    
    # Mã hóa bằng hàm bytes-level
    encrypted_blob = encrypt_data(data, password)
    
    # Callback (50%)
    if progress_callback:
        progress_callback(50)
    
    # Ghi ra file đích
    with open(output_path, "wb") as f:
        f.write(encrypted_blob)
    
    # Callback (100%)
    if progress_callback:
        progress_callback(100)
    
    return {
        "input_size": input_size,
        "output_size": len(encrypted_blob),
        "output_path": output_path,
    }


def decrypt_file(input_path: str, output_path: str, password: str,
                 progress_callback=None) -> dict:
    """Giải mã file cấp độ file, GUI sử dụng hàm này"""
    
    if not os.path.exists(input_path):
        raise FileNotFoundError(f"Không tìm thấy file: {input_path}")
    
    with open(input_path, "rb") as f:
        encrypted_blob = f.read()
    
    input_size = len(encrypted_blob)
    
    if progress_callback:
        progress_callback(10)
    
    # Giải mã
    plaintext = decrypt_data(encrypted_blob, password)
    
    if progress_callback:
        progress_callback(60)
    
    with open(output_path, "wb") as f:
        f.write(plaintext)
    
    if progress_callback:
        progress_callback(100)
    
    return {
        "input_size": input_size,
        "output_size": len(plaintext),
        "output_path": output_path,
    }
