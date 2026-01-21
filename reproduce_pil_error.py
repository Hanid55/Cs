
import os
from PIL import Image, UnidentifiedImageError

# Create a fake image (text file renamed)
fake_img_path = "test_files/fake_image.png"
with open(fake_img_path, "w") as f:
    f.write("This is not an image, just text.")

try:
    with Image.open(fake_img_path) as img:
        print(f"Format: {img.format}")
        img.getdata()
except UnidentifiedImageError:
    print("Caught UnidentifiedImageError")
except OSError as e:
    print(f"Caught OSError: {e}")
except Exception as e:
    print(f"Caught generic Exception: {type(e).__name__}: {e}")
