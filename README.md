# Secure LSB Steganography

A Python command-line tool for securely hiding text messages within images using **Least Significant Bit (LSB)** steganography, enhanced with cryptographic encryption and pseudo-random pixel sequencing.

This project provides a robust and secure method for data hiding, moving far beyond basic LSB techniques to protect your secret messages from both visual and statistical analysis.

## 🌟 Features

-   **🔐 Strong Encryption**: Uses the `cryptography` library's Fernet symmetric encryption to securely encrypt your message before hiding it.
-   **🔑 Password Protection**: A single password is used for both encryption and decryption, serving two critical purposes:
    1.  Deriving the cryptographic key for message encryption.
    2.  Seeding a pseudo-random number generator to scramble the order of pixels used for hiding.
-   **🎲 Pseudo-Random Pixel Sequencing**: The message is not hidden sequentially. Instead, it's scattered across the image in a deterministic but random-looking order, making it significantly harder to detect.
-   **💻 Command-Line Interface**: A simple and intuitive CLI for both encrypting and decrypting messages.
-   **🛡️ Error Handling**: Provides clear feedback for common errors, such as incorrect passwords or messages that are too large for the carrier image.

## 📦 Installation

1.  Clone the repository or download the `secure_steganography.py` script.
2.  Make sure you have Python 3.7 or newer installed.
3.  Install the required dependencies using pip:

    ```bash
    pip install Pillow cryptography
    ```

## 🚀 Usage

### Encrypting a Message

To hide a message inside an image, use the `encrypt` command. You must provide the input image, your secret message, a password, and an output path for the new image.

```bash
python secure_steganography.py encrypt -i <input_image> -m "<your_secret_message>" -p "<your_password>" -o <output_image>
```

**Example:**

```bash
python secure_steganography.py encrypt -i original.png -m "This is a top secret message!" -p "MySecretPassword123" -o secret_image.png
```

### Decrypting a Message

To extract a hidden message, use the `decrypt` command with the image containing the secret and the correct password.

```bash
python secure_steganography.py decrypt -i <input_image> -p "<your_password>"
```

**Example:**

```bash
python secure_steganography.py decrypt -i secret_image.png -p "MySecretPassword123"
```

**Expected Output:**

```
Hidden message found:
'This is a top secret message!'
```

**Image Integrity**: The output image must be saved in a **lossless format** like **PNG** or **BMP**. Saving as a **JPEG** will compress the image and destroy the hidden data.