import sys
from src.gui import run_gui


def main():
    """Hàm chính khởi chạy ứng dụng"""
    print("=" * 60)
    print("ỨNG DỤNG MÃ HÓA FILE")
    print("AES-256-CBC + HMAC-SHA256")
    print("=" * 60)
    print()
    
    try:
        run_gui()
    except KeyboardInterrupt:
        print("\n\nỨng dụng đã được đóng.")
        sys.exit(0)
    except Exception as e:
        print(f"\n[LỖI] Không thể khởi chạy ứng dụng: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
    