import os
import threading
import tkinter as tk
from tkinter import filedialog, messagebox
import customtkinter as ctk
import random
import re
from PIL import Image, ImageTk, ImageDraw

# Import logic từ file crypto_core.py
from .crypto_core import (
    encrypt_file, decrypt_file, 
    IntegrityError, DecryptionError
)

# --- CẤU HÌNH GIAO DIỆN ---
ctk.set_appearance_mode("Light")
ctk.set_default_color_theme("blue")

class BubbleBackground(tk.Canvas):
    """Vẽ nền Gradient và bong bóng khử răng cưa"""
    def __init__(self, master, width, height, **kwargs):
        super().__init__(master, width=width, height=height, highlightthickness=0, **kwargs)
        self.width = width
        self.height = height
        
        self.image = Image.new("RGB", (width, height))
        self.draw = ImageDraw.Draw(self.image)
        self.draw_gradient()
        self.draw_bubbles()
        
        self.bg_photo = ImageTk.PhotoImage(self.image)
        self.create_image(0, 0, image=self.bg_photo, anchor="nw")

    def draw_gradient(self):
        r1, g1, b1 = 102, 126, 234 
        r2, g2, b2 = 118, 75, 162
        for y in range(self.height):
            r = int(r1 + (r2 - r1) * y / self.height)
            g = int(g1 + (g2 - g1) * y / self.height)
            b = int(b1 + (b2 - b1) * y / self.height)
            self.draw.line([(0, y), (self.width, y)], fill=(r, g, b))

    def draw_bubbles(self):
        for _ in range(40):
            x = random.randint(0, self.width)
            y = random.randint(0, self.height)
            r = random.randint(20, 90)
            self.draw.ellipse([(x-r, y-r), (x+r, y+r)], outline=(255, 255, 255), width=2)

class BeautifulApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        # 1. Cửa sổ: LANDSCAPE (Nằm ngang)
        self.title("SecurePass Pro Desktop")
        self.w_width, self.w_height = 1000, 700 
        self.geometry(f"{self.w_width}x{self.w_height}")
        self.resizable(False, False)

        # Biến cờ để chặn click khi đang chuyển tab (FIX LỖI NHẢY TAB)
        self.is_animating = False 

        # 2. Nền Background
        self.bg_canvas = BubbleBackground(self, self.w_width, self.w_height)
        self.bg_canvas.place(x=0, y=0, relwidth=1, relheight=1)

        # 3. Main Card: VERTICAL (Đứng) - Nhỏ hơn cửa sổ
        self.card_width = 500
        self.card_height = 650
        
        self.card = ctk.CTkFrame(self, fg_color="white", corner_radius=30, 
                                 width=self.card_width, height=self.card_height)
        self.card.place(relx=0.5, rely=0.5, anchor="center")
        self.card.pack_propagate(False)

        # Tiêu đề
        ctk.CTkLabel(self.card, text="SECURE FILE SYSTEM", font=("Century Gothic", 22, "bold"), text_color="#444").pack(pady=(20, 10))

        # --- TAB SWITCHER ---
        self.tab_frame = ctk.CTkFrame(self.card, fg_color="transparent", width=self.card_width, height=50)
        self.tab_frame.pack(pady=5)

        # Nút tab (Chia đôi chiều rộng card: 500 / 2 = 250)
        btn_w = 200
        btn_h = 45
        
        self.btn_encrypt = ctk.CTkButton(self.tab_frame, text="MÃ HÓA", width=btn_w, height=btn_h,
                                         font=("Arial", 15, "bold"), corner_radius=22,
                                         command=lambda: self.switch_tab("encrypt"))
        self.btn_encrypt.place(x=35, y=2)
        
        self.btn_decrypt = ctk.CTkButton(self.tab_frame, text="GIẢI MÃ", width=btn_w, height=btn_h,
                                         font=("Arial", 15, "bold"), corner_radius=22,
                                         command=lambda: self.switch_tab("decrypt"))
        self.btn_decrypt.place(x=265, y=2)

        # --- SLIDER CONTAINER ---
        self.slider_width = self.card_width
        self.slider_height = 500 
        
        self.slider_frame = ctk.CTkFrame(self.card, fg_color="transparent", 
                                       width=self.slider_width, height=self.slider_height)
        self.slider_frame.pack(pady=10, fill="both", expand=True)

        # Tạo 2 Form
        self.form_encrypt = self.create_encrypt_form(self.slider_frame, self.slider_width, self.slider_height)
        self.form_decrypt = self.create_decrypt_form(self.slider_frame, self.slider_width, self.slider_height)

        # KHỞI TẠO: MÃ HÓA
        self.current_mode = "encrypt"
        
        # Vị trí ban đầu tuyệt đối
        self.form_encrypt.place(x=0, y=0) 
        self.form_decrypt.place(x=self.slider_width, y=0) # Giấu bên phải

        self.update_tab_visuals()

    # ================= UI BUILDER (1 CỘT DỌC) =================

    def create_encrypt_form(self, parent, w, h):
        """Form Mã hóa"""
        frame = ctk.CTkFrame(parent, fg_color="transparent", width=w, height=h)
        
        # Căn giữa (Width 500 -> Center 250)
        center_x = 250
        input_w = 380
        
        # 1. FILE INPUT
        y_pos = 10
        ctk.CTkLabel(frame, text="FILE CẦN MÃ HÓA", font=("Arial", 11, "bold"), text_color="#555").place(relx=0.5, y=y_pos, anchor="center")
        y_pos += 25
        self.enc_input = ctk.CTkEntry(frame, placeholder_text="Chọn file...", width=input_w - 50, height=40, 
                                      fg_color="#f7f7f7", border_width=0, text_color="#333", corner_radius=15)
        self.enc_input.place(x=60, y=y_pos)
        ctk.CTkButton(frame, text="📂", width=45, height=40, corner_radius=15, fg_color="#e0e0e0", text_color="#333", hover_color="#d0d0d0",
                      command=lambda: self.browse(self.enc_input, True)).place(x=400, y=y_pos)

        # 2. FILE OUTPUT
        y_pos += 70
        ctk.CTkLabel(frame, text="NƠI LƯU KẾT QUẢ (.enc)", font=("Arial", 11, "bold"), text_color="#555").place(relx=0.5, y=y_pos, anchor="center")
        y_pos += 25
        self.enc_output = ctk.CTkEntry(frame, placeholder_text="Tự động...", width=input_w - 50, height=40, 
                                       fg_color="#f7f7f7", border_width=0, text_color="#333", corner_radius=15)
        self.enc_output.place(x=60, y=y_pos)
        ctk.CTkButton(frame, text="💾", width=45, height=40, corner_radius=15, fg_color="#e0e0e0", text_color="#333", hover_color="#d0d0d0",
                      command=lambda: self.browse_save(self.enc_output)).place(x=400, y=y_pos)

        # 3. MẬT KHẨU
        y_pos += 70
        ctk.CTkLabel(frame, text="MẬT KHẨU", font=("Arial", 11, "bold"), text_color="#555").place(x=60, y=y_pos)
        ctk.CTkLabel(frame, text="NHẬP LẠI", font=("Arial", 11, "bold"), text_color="#555").place(x=260, y=y_pos)
        y_pos += 25
        
        self.enc_pass = ctk.CTkEntry(frame, placeholder_text="Pass...", show="•", width=190, height=40, 
                                     fg_color="#f7f7f7", border_width=2, border_color="#667eea", text_color="#333", corner_radius=15)
        self.enc_pass.place(x=60, y=y_pos)
        self.enc_pass.bind("<KeyRelease>", self.check_strength)

        self.enc_conf = ctk.CTkEntry(frame, placeholder_text="Confirm...", show="•", width=190, height=40, 
                                     fg_color="#f7f7f7", border_width=0, text_color="#333", corner_radius=15)
        self.enc_conf.place(x=260, y=y_pos)

        # 4. ĐỘ MẠNH
        y_pos += 50
        ctk.CTkLabel(frame, text="Độ mạnh:", font=("Arial", 11), text_color="#777").place(x=60, y=y_pos)
        self.lbl_strength_text = ctk.CTkLabel(frame, text="...", font=("Arial", 11, "bold"), text_color="gray")
        self.lbl_strength_text.place(x=120, y=y_pos)
        
        self.progress_strength = ctk.CTkProgressBar(frame, width=390, height=6, corner_radius=3, progress_color="#eee")
        self.progress_strength.place(x=60, y=y_pos + 25)
        self.progress_strength.set(0)

        # 5. NÚT
        self.btn_run_enc = ctk.CTkButton(frame, text="THỰC HIỆN MÃ HÓA", width=300, height=50, corner_radius=25,
                                         fg_color="#667eea", hover_color="#5a6fd6", font=("Arial", 15, "bold"),
                                         command=self.run_encrypt)
        self.btn_run_enc.place(relx=0.5, y=y_pos + 80, anchor="center")

        return frame

    def create_decrypt_form(self, parent, w, h):
        """Form Giải mã"""
        frame = ctk.CTkFrame(parent, fg_color="transparent", width=w, height=h)
        
        center_x = 250
        input_w = 380

        # 1. FILE INPUT
        y_pos = 30
        ctk.CTkLabel(frame, text="FILE CẦN GIẢI MÃ (.enc)", font=("Arial", 11, "bold"), text_color="#555").place(relx=0.5, y=y_pos, anchor="center")
        y_pos += 25
        self.dec_input = ctk.CTkEntry(frame, placeholder_text="Chọn file .enc...", width=input_w - 50, height=40, 
                                      fg_color="#f7f7f7", border_width=0, text_color="#333", corner_radius=15)
        self.dec_input.place(x=60, y=y_pos)
        ctk.CTkButton(frame, text="📂", width=45, height=40, corner_radius=15, fg_color="#e0e0e0", text_color="#333", hover_color="#d0d0d0",
                      command=lambda: self.browse(self.dec_input, False)).place(x=400, y=y_pos)

        # 2. FILE OUTPUT
        y_pos += 80
        ctk.CTkLabel(frame, text="NƠI LƯU KẾT QUẢ", font=("Arial", 11, "bold"), text_color="#555").place(relx=0.5, y=y_pos, anchor="center")
        y_pos += 25
        self.dec_output = ctk.CTkEntry(frame, placeholder_text="Lưu tại...", width=input_w - 50, height=40, 
                                       fg_color="#f7f7f7", border_width=0, text_color="#333", corner_radius=15)
        self.dec_output.place(x=60, y=y_pos)
        ctk.CTkButton(frame, text="💾", width=45, height=40, corner_radius=15, fg_color="#e0e0e0", text_color="#333", hover_color="#d0d0d0",
                      command=lambda: self.browse_save(self.dec_output)).place(x=400, y=y_pos)

        # 3. MẬT KHẨU
        y_pos += 80
        ctk.CTkLabel(frame, text="MẬT KHẨU GIẢI MÃ", font=("Arial", 11, "bold"), text_color="#555").place(relx=0.5, y=y_pos, anchor="center")
        y_pos += 25
        self.dec_pass = ctk.CTkEntry(frame, placeholder_text="Nhập mật khẩu...", show="•", width=390, height=40, 
                                     fg_color="#f7f7f7", border_width=2, border_color="#E94057", text_color="#333", corner_radius=15)
        self.dec_pass.place(x=60, y=y_pos)

        # 4. NÚT
        self.btn_run_dec = ctk.CTkButton(frame, text="THỰC HIỆN GIẢI MÃ", width=300, height=50, corner_radius=25,
                                         fg_color="#E94057", hover_color="#d63046", font=("Arial", 15, "bold"),
                                         command=self.run_decrypt)
        self.btn_run_dec.place(relx=0.5, y=y_pos + 100, anchor="center")

        return frame

    # ================= LOGIC CHUYỂN TAB AN TOÀN =================

    def switch_tab(self, target_mode):
        # NẾU ĐANG CHẠY ANIMATION THÌ KHÔNG LÀM GÌ CẢ (CHẶN LỖI)
        if self.is_animating: return 
        if self.current_mode == target_mode: return
        
        self.current_mode = target_mode
        self.update_tab_visuals()
        
        # Bắt đầu animation
        self.animate_slide()

    def animate_slide(self):
        self.is_animating = True # Khóa nút
        
        # Xác định vị trí đích
        w = self.slider_width
        
        # Biến đếm frame (0 -> 20)
        self.anim_step = 0
        self.anim_total_steps = 15 # Số frame (càng cao càng mượt nhưng chậm)
        
        # Tọa độ khởi điểm
        self.start_x_enc = self.form_encrypt.winfo_x()
        self.start_x_dec = self.form_decrypt.winfo_x()
        
        # Tọa độ đích
        if self.current_mode == "encrypt":
            self.target_x_enc = 0
            self.target_x_dec = w
        else:
            self.target_x_enc = -w
            self.target_x_dec = 0
            
        self.perform_animation_step()

    def perform_animation_step(self):
        if self.anim_step >= self.anim_total_steps:
            # Kết thúc: Gán cứng vị trí đích
            self.form_encrypt.place(x=self.target_x_enc, y=0)
            self.form_decrypt.place(x=self.target_x_dec, y=0)
            self.is_animating = False # Mở khóa
            return

        # Tính toán vị trí trung gian (Linear Interpolation)
        t = self.anim_step / self.anim_total_steps
        # Hiệu ứng Ease Out (nhanh rồi chậm dần)
        t = 1 - (1 - t) * (1 - t) 
        
        curr_enc = self.start_x_enc + (self.target_x_enc - self.start_x_enc) * t
        curr_dec = self.start_x_dec + (self.target_x_dec - self.start_x_dec) * t
        
        self.form_encrypt.place(x=int(curr_enc), y=0)
        self.form_decrypt.place(x=int(curr_dec), y=0)
        
        self.anim_step += 1
        self.after(10, self.perform_animation_step)

    def update_tab_visuals(self):
        if self.current_mode == "encrypt":
            self.btn_encrypt.configure(fg_color="#667eea", text_color="white", hover_color="#5a6fd6")
            self.btn_decrypt.configure(fg_color="#f0f0f0", text_color="#999", hover_color="#e0e0e0")
        else:
            self.btn_encrypt.configure(fg_color="#f0f0f0", text_color="#999", hover_color="#e0e0e0")
            self.btn_decrypt.configure(fg_color="#E94057", text_color="white", hover_color="#d63046")

    # ================= LOGIC KHÁC =================
    def check_strength(self, event=None):
        pwd = self.enc_pass.get()
        if not pwd:
            self.progress_strength.set(0)
            self.lbl_strength_text.configure(text="...", text_color="gray")
            self.progress_strength.configure(progress_color="#eee")
            return

        score = 0
        if len(pwd) >= 8: score += 1
        if re.search(r"[A-Z]", pwd): score += 1
        if re.search(r"[a-z]", pwd): score += 1
        if re.search(r"\d", pwd): score += 1
        if re.search(r"[!@#$%^&*(),.?\":{}|<>]", pwd): score += 1

        if score < 2:
            self.lbl_strength_text.configure(text="Yếu", text_color="#E94057") 
            self.progress_strength.configure(progress_color="#E94057")
            self.progress_strength.set(0.25)
        elif score < 3:
            self.lbl_strength_text.configure(text="Trung bình", text_color="#F27121") 
            self.progress_strength.configure(progress_color="#F27121")
            self.progress_strength.set(0.50)
        elif score < 4:
            self.lbl_strength_text.configure(text="Khá", text_color="#3498db") 
            self.progress_strength.configure(progress_color="#3498db")
            self.progress_strength.set(0.75)
        else:
            self.lbl_strength_text.configure(text="Mạnh", text_color="#2ecc71") 
            self.progress_strength.configure(progress_color="#2ecc71")
            self.progress_strength.set(1.0)

    def browse(self, entry, is_encrypt):
        path = filedialog.askopenfilename()
        if path:
            entry.delete(0, "end")
            entry.insert(0, path)
            if is_encrypt:
                self.enc_output.delete(0, "end")
                self.enc_output.insert(0, path + ".enc")
            elif path.endswith(".enc"):
                self.dec_output.delete(0, "end")
                self.dec_output.insert(0, path[:-4])

    def browse_save(self, entry):
        path = filedialog.asksaveasfilename()
        if path:
            entry.delete(0, "end")
            entry.insert(0, path)

    def run_encrypt(self):
        inp = self.enc_input.get()
        out = self.enc_output.get()
        pwd = self.enc_pass.get()
        conf = self.enc_conf.get()
        
        if not all([inp, out, pwd]): return messagebox.showerror("Lỗi", "Vui lòng điền đủ thông tin")
        if pwd != conf: return messagebox.showerror("Lỗi", "Mật khẩu xác nhận không khớp")
        
        self.btn_run_enc.configure(state="disabled", text="ĐANG MÃ HÓA...")
        threading.Thread(target=self.process, args=(True, inp, out, pwd)).start()

    def run_decrypt(self):
        inp = self.dec_input.get()
        out = self.dec_output.get()
        pwd = self.dec_pass.get()

        if not all([inp, out, pwd]): return messagebox.showerror("Lỗi", "Vui lòng điền đủ thông tin")
        
        self.btn_run_dec.configure(state="disabled", text="ĐANG GIẢI MÃ...")
        threading.Thread(target=self.process, args=(False, inp, out, pwd)).start()

    def process(self, is_encrypt, inp, out, pwd):
        try:
            if is_encrypt:
                encrypt_file(inp, out, pwd) 
                msg = "Đã mã hóa thành công!"
            else:
                decrypt_file(inp, out, pwd) 
                msg = "Đã giải mã thành công!"
            self.after(0, lambda: self.finish(True, msg, is_encrypt))
        except Exception as e:
            self.after(0, lambda: self.finish(False, str(e), is_encrypt))

    def finish(self, success, msg, is_encrypt):
        btn = self.btn_run_enc if is_encrypt else self.btn_run_dec
        orig_text = "THỰC HIỆN MÃ HÓA" if is_encrypt else "THỰC HIỆN GIẢI MÃ"
        btn.configure(state="normal", text=orig_text)
        
        if success:
            messagebox.showinfo("Thành công", msg)
        else:
            messagebox.showerror("Lỗi", msg)

def run_gui():
    app = BeautifulApp()
    app.mainloop()

if __name__ == "__main__":
    run_gui()