import os
import tkinter as tk
from tkinter import filedialog, messagebox

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256, HMAC
from Crypto.Random import get_random_bytes


MAGIC = b'FILEAES1'  # 8 byte để nhận dạng định dạng file
SALT_SIZE = 16       # 16 byte salt
IV_SIZE = 16         # 16 byte IV cho AES-CBC
HMAC_SIZE = 32       # 32 byte HMAC-SHA256
PBKDF2_ITER = 200_000  # Số vòng lặp PBKDF2 (tăng = an toàn hơn nhưng chậm hơn)


def derive_keys(password: str, salt: bytes):
    """
    Từ mật khẩu (string) + salt → sinh ra 64 byte key bằng PBKDF2-HMAC-SHA256
    Chia thành:
        - 32 byte đầu: key mã hóa AES-256
        - 32 byte sau: key HMAC-SHA256
    """
    key = PBKDF2(
        password.encode('utf-8'),
        salt,
        dkLen=64,
        count=PBKDF2_ITER,
        hmac_hash_module=SHA256
    )
    enc_key = key[:32]
    mac_key = key[32:]
    return enc_key, mac_key


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data:
        raise ValueError("Dữ liệu trống, không thể bỏ padding.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Padding không hợp lệ.")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Padding không hợp lệ (pattern sai).")
    return data[:-pad_len]


def encrypt_bytes(plaintext: bytes, password: str) -> bytes:
    salt = get_random_bytes(SALT_SIZE)
    enc_key, mac_key = derive_keys(password, salt)

    iv = get_random_bytes(IV_SIZE)

    padded = pkcs7_pad(plaintext, 16)
    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(padded)

    header = MAGIC + salt + iv

    h = HMAC.new(mac_key, digestmod=SHA256)
    h.update(header + ciphertext)
    tag = h.digest()

    return header + ciphertext + tag


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    min_len = len(MAGIC) + SALT_SIZE + IV_SIZE + HMAC_SIZE
    if len(blob) < min_len:
        raise ValueError("File mã hóa quá ngắn, có thể bị lỗi.")

    magic = blob[:len(MAGIC)]
    if magic != MAGIC:
        raise ValueError("Không đúng định dạng file mã hóa của chương trình.")

    offset = len(MAGIC)
    salt = blob[offset:offset + SALT_SIZE]
    offset += SALT_SIZE
    iv = blob[offset:offset + IV_SIZE]
    offset += IV_SIZE

    tag = blob[-HMAC_SIZE:]
    ciphertext = blob[offset:-HMAC_SIZE]

    enc_key, mac_key = derive_keys(password, salt)

    h = HMAC.new(mac_key, digestmod=SHA256)
    h.update(blob[:-HMAC_SIZE])  # header + ciphertext
    try:
        h.verify(tag)
    except ValueError:
        raise ValueError("HMAC không hợp lệ: mật khẩu sai hoặc file đã bị sửa.")

    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
    padded = cipher.decrypt(ciphertext)
    plaintext = pkcs7_unpad(padded, 16)
    return plaintext


def encrypt_file(input_path: str, output_path: str, password: str):
    with open(input_path, 'rb') as f:
        data = f.read()
    blob = encrypt_bytes(data, password)
    with open(output_path, 'wb') as f:
        f.write(blob)


def decrypt_file(input_path: str, output_path: str, password: str):
    with open(input_path, 'rb') as f:
        blob = f.read()
    data = decrypt_bytes(blob, password)
    with open(output_path, 'wb') as f:
        f.write(data)


class EncryptorApp:
    def __init__(self, master):
        self.master = master
        master.title("Mã hóa tệp tin cá nhân - AES + SHA256")
        master.resizable(False, False)

        frame_file = tk.LabelFrame(master, text="1. Chọn tệp", padx=10, pady=10)
        frame_file.grid(row=0, column=0, padx=10, pady=5, sticky="ew")

        tk.Label(frame_file, text="File nguồn:").grid(row=0, column=0, sticky="w")
        self.entry_input = tk.Entry(frame_file, width=50)
        self.entry_input.grid(row=0, column=1, padx=5)
        tk.Button(frame_file, text="Chọn...", command=self.browse_input).grid(row=0, column=2)

        tk.Label(frame_file, text="File đích:").grid(row=1, column=0, sticky="w")
        self.entry_output = tk.Entry(frame_file, width=50)
        self.entry_output.grid(row=1, column=1, padx=5)
        tk.Button(frame_file, text="Chọn...", command=self.browse_output).grid(row=1, column=2)

        frame_pass = tk.LabelFrame(master, text="2. Mật khẩu", padx=10, pady=10)
        frame_pass.grid(row=1, column=0, padx=10, pady=5, sticky="ew")

        tk.Label(frame_pass, text="Nhập mật khẩu:").grid(row=0, column=0, sticky="w")
        self.entry_password = tk.Entry(frame_pass, show="*", width=30)
        self.entry_password.grid(row=0, column=1, padx=5)

        tk.Label(frame_pass, text="Nhập lại mật khẩu:").grid(row=1, column=0, sticky="w")
        self.entry_password_confirm = tk.Entry(frame_pass, show="*", width=30)
        self.entry_password_confirm.grid(row=1, column=1, padx=5)

        frame_mode = tk.LabelFrame(master, text="3. Chọn chế độ", padx=10, pady=10)
        frame_mode.grid(row=2, column=0, padx=10, pady=5, sticky="ew")

        self.mode_var = tk.StringVar(value="encrypt")
        tk.Radiobutton(frame_mode, text="Mã hóa", variable=self.mode_var, value="encrypt").grid(row=0, column=0, sticky="w")
        tk.Radiobutton(frame_mode, text="Giải mã", variable=self.mode_var, value="decrypt").grid(row=0, column=1, sticky="w")

        frame_action = tk.Frame(master, padx=10, pady=10)
        frame_action.grid(row=3, column=0, padx=10, pady=5, sticky="ew")

        self.btn_run = tk.Button(frame_action, text="Thực hiện", width=15, command=self.run)
        self.btn_run.pack(side=tk.LEFT)

        self.status_label = tk.Label(master, text="Sẵn sàng.", anchor="w")
        self.status_label.grid(row=4, column=0, padx=10, pady=5, sticky="ew")

    def browse_input(self):
        path = filedialog.askopenfilename(title="Chọn file nguồn")
        if path:
            self.entry_input.delete(0, tk.END)
            self.entry_input.insert(0, path)

            if self.mode_var.get() == "encrypt":
                self.entry_output.delete(0, tk.END)
                self.entry_output.insert(0, path + ".enc")
            else:
                if path.endswith(".enc"):
                    self.entry_output.delete(0, tk.END)
                    self.entry_output.insert(0, path[:-4])
                else:
                    self.entry_output.delete(0, tk.END)
                    self.entry_output.insert(0, path + ".dec")

    def browse_output(self):
        path = filedialog.asksaveasfilename(title="Chọn file đích")
        if path:
            self.entry_output.delete(0, tk.END)
            self.entry_output.insert(0, path)

    def run(self):
        input_path = self.entry_input.get().strip()
        output_path = self.entry_output.get().strip()
        password = self.entry_password.get()
        password_confirm = self.entry_password_confirm.get()
        mode = self.mode_var.get()

        if not input_path or not os.path.exists(input_path):
            messagebox.showerror("Lỗi", "File nguồn không tồn tại.")
            return
        if not output_path:
            messagebox.showerror("Lỗi", "Hãy chọn file đích.")
            return
        if not password:
            messagebox.showerror("Lỗi", "Mật khẩu không được để trống.")
            return
        if mode == "encrypt" and password != password_confirm:
            messagebox.showerror("Lỗi", "Mật khẩu nhập lại không khớp.")
            return

        try:
            self.btn_run.config(state=tk.DISABLED)
            self.status_label.config(text="Đang xử lý...")

            if mode == "encrypt":
                encrypt_file(input_path, output_path, password)
                self.status_label.config(text="Đã mã hóa xong.")
                messagebox.showinfo("Thành công", f"Đã mã hóa file:\n{input_path}\n→\n{output_path}")
            else:
                decrypt_file(input_path, output_path, password)
                self.status_label.config(text="Đã giải mã xong.")
                messagebox.showinfo("Thành công", f"Đã giải mã file:\n{input_path}\n→\n{output_path}")

        except Exception as e:
            self.status_label.config(text="Lỗi.")
            messagebox.showerror("Lỗi", f"Đã xảy ra lỗi:\n{e}")
        finally:
            self.btn_run.config(state=tk.NORMAL)


if __name__ == "__main__":
    root = tk.Tk()
    app = EncryptorApp(root)
    root.mainloop()
