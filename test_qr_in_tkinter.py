#!/usr/bin/env python3
"""Test QR Code Generation in Tkinter Window"""

import tkinter as tk
from tkinter import messagebox

def test_qr_generation():
    """Test QR code generation in a Tkinter window"""
    
    root = tk.Tk()
    root.title("QR Code Test")
    root.geometry("400x500")
    root.configure(bg='#1a1a2e')
    
    # QR display area
    qr_frame = tk.Frame(root, bg='white', relief='solid', bd=2)
    qr_frame.pack(pady=20)
    
    qr_label = tk.Label(qr_frame, text="Click Generate to create QR code", 
                       font=('Arial', 10), bg='white', fg='black', 
                       width=30, height=15)
    qr_label.pack(padx=10, pady=10)
    
    # Secret key display
    secret_var = tk.StringVar()
    secret_entry = tk.Entry(root, textvariable=secret_var, 
                           font=('Courier New', 10), 
                           state='readonly', width=40)
    secret_entry.pack(pady=10)
    
    def generate_qr():
        """Generate QR code"""
        try:
            import pyotp
            import qrcode
            from PIL import Image as PILImage, ImageTk
            
            print("✅ All libraries imported successfully")
            
            # Generate secret
            secret = pyotp.random_base32()
            secret_var.set(secret)
            print(f"✅ Secret generated: {secret}")
            
            # Create TOTP URI
            totp = pyotp.TOTP(secret)
            uri = totp.provisioning_uri(name="TestUser", issuer_name="DataGuardian")
            print(f"✅ URI created: {uri[:50]}...")
            
            # Generate QR code
            qr = qrcode.QRCode(
                version=1,
                error_correction=qrcode.constants.ERROR_CORRECT_L,
                box_size=10,
                border=4,
            )
            qr.add_data(uri)
            qr.make(fit=True)
            
            # Create image
            img = qr.make_image(fill_color="black", back_color="white")
            print(f"✅ QR image created: {type(img)}")
            
            # Convert to PIL Image
            if hasattr(img, 'convert'):
                img = img.convert('RGB')
                print(f"✅ Converted to RGB")
            
            # Resize
            img = img.resize((250, 250), PILImage.Resampling.LANCZOS)
            print(f"✅ Resized to 250x250")
            
            # Convert to PhotoImage
            photo = ImageTk.PhotoImage(img)
            print(f"✅ PhotoImage created")
            
            # Update label
            qr_label.config(image=photo, text="")
            qr_label.image = photo  # Keep reference
            
            print("✅ QR code displayed successfully!")
            messagebox.showinfo("Success", "QR code generated successfully!")
            
        except ImportError as e:
            error_msg = f"Missing library: {e}\n\nInstall with:\npip install pyotp qrcode[pil] pillow"
            print(f"❌ {error_msg}")
            messagebox.showerror("Import Error", error_msg)
            
        except Exception as e:
            error_msg = f"Error: {e}"
            print(f"❌ {error_msg}")
            import traceback
            traceback.print_exc()
            messagebox.showerror("Error", error_msg)
    
    # Generate button
    tk.Button(root, text="🔄 Generate QR Code", command=generate_qr,
             bg='#2a5298', fg='white', font=('Arial', 12, 'bold'),
             relief='flat', padx=30, pady=10, cursor='hand2').pack(pady=20)
    
    # Close button
    tk.Button(root, text="Close", command=root.destroy,
             bg='#555555', fg='white', font=('Arial', 10, 'bold'),
             relief='flat', padx=20, pady=8, cursor='hand2').pack()
    
    root.mainloop()

if __name__ == "__main__":
    print("=" * 60)
    print("QR Code Generation Test in Tkinter")
    print("=" * 60)
    test_qr_generation()
