#!/usr/bin/env python3
"""Test QR Code Generation"""

try:
    print("Testing QR code generation...")
    print()
    
    # Test imports
    print("1. Testing pyotp import...")
    import pyotp
    print("   ✅ pyotp imported successfully")
    
    print("2. Testing qrcode import...")
    import qrcode
    print("   ✅ qrcode imported successfully")
    
    print("3. Testing PIL import...")
    from PIL import Image as PILImage
    print("   ✅ PIL.Image imported successfully")
    
    print("4. Testing ImageTk import...")
    from PIL import ImageTk
    print("   ✅ PIL.ImageTk imported successfully")
    
    print()
    print("5. Generating test QR code...")
    
    # Generate secret
    secret = pyotp.random_base32()
    print(f"   Secret generated: {secret[:10]}...")
    
    # Create TOTP
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name="TestUser", issuer_name="DataGuardian")
    print(f"   URI created: {uri[:50]}...")
    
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
    print(f"   QR image created: {type(img)}")
    
    # Convert to PIL Image
    if hasattr(img, 'convert'):
        img = img.convert('RGB')
        print(f"   Converted to RGB: {type(img)}")
    
    # Resize
    img = img.resize((250, 250), PILImage.Resampling.LANCZOS)
    print(f"   Resized to 250x250")
    
    # Save test image
    img.save("test_qr_code.png")
    print(f"   ✅ Saved to test_qr_code.png")
    
    print()
    print("=" * 60)
    print("✅ ALL TESTS PASSED!")
    print("QR code generation is working correctly.")
    print("=" * 60)
    
except ImportError as e:
    print(f"❌ Import Error: {e}")
    print()
    print("Install missing packages:")
    print("pip install pyotp qrcode[pil] pillow")
    
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()
