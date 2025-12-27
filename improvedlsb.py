# secure_steganography.py

import argparse
import os
import random
from PIL import Image
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64

# A unique delimiter to mark the end of the hidden message.
DELIMITER = "###END###"

def derive_key(password: str, salt: bytes):
    """Derives a cryptographic key from a password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # Fernet uses a 256-bit (32-byte) key
        salt=salt,
        iterations=480000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    return key

def message_to_binary(message):
    """Convert a string to a binary string."""
    if isinstance(message, str):
        return ''.join([format(ord(char), '08b') for char in message])
    elif isinstance(message, bytes) or isinstance(message, bytearray):
        return ''.join([format(byte, '08b') for byte in message])
    else:
        raise TypeError("Input type must be str, bytes, or bytearray")

def binary_to_message(binary_string):
    """Convert a binary string back to a string."""
    message = ""
    for i in range(0, len(binary_string), 8):
        byte = binary_string[i:i+8]
        message += chr(int(byte, 2))
    return message

def generate_pixel_sequence(width, height, password):
    """
    Generates a reproducible pseudo-random sequence of all pixel coordinates.
    This sequence is used to determine the order in which pixels are modified.
    """
    # Create a list of all possible (x, y) coordinates
    pixels = [(x, y) for x in range(width) for y in range(height)]
    
    # Seed the random number generator with the password hash
    # This ensures the same password always produces the same sequence
    random.seed(password)
    
    # Shuffle the list of pixels in place
    random.shuffle(pixels)
    
    return pixels

def encrypt(image_path, message, password, output_path):
    """
    Hides an encrypted message inside an image using LSB steganography.

    Args:
        image_path (str): The path to the original image.
        message (str): The secret message to hide.
        password (str): The password to encrypt the message and generate the pixel sequence.
        output_path (str): The path to save the new image with the hidden message.
    """
    try:
        img = Image.open(image_path)
    except FileNotFoundError:
        print(f"Error: The file '{image_path}' was not found.")
        return

    # --- SECURITY LAYER 1: Encrypt the message ---
    # Generate a random salt for key derivation
    salt = os.urandom(16)
    key = derive_key(password, salt)
    f = Fernet(key)
    
    # Encrypt the message
    encrypted_message_bytes = f.encrypt(message.encode())
    
    # Prepend the salt to the encrypted message so we can extract it later
    # The salt is not secret, it just needs to be available for decryption
    payload_to_hide = salt + encrypted_message_bytes

    # --- Convert to binary and prepare for hiding ---
    full_message = payload_to_hide + DELIMITER.encode()
    binary_message = message_to_binary(full_message)

    # --- Check capacity ---
    max_message_size = img.width * img.height * 3
    if len(binary_message) > max_message_size:
        raise ValueError(f"Message is too long to be hidden in this image. "
                         f"Max capacity is {max_message_size} bits, "
                         f"but message is {len(binary_message)} bits.")

    # --- SECURITY LAYER 2: Use a pseudo-random pixel sequence ---
    pixel_sequence = generate_pixel_sequence(img.width, img.height, password)
    
    data_index = 0
    pixels = img.load()

    for x, y in pixel_sequence:
        if data_index >= len(binary_message):
            break

        r, g, b = pixels[x, y]

        # Modify the Red channel's LSB
        if data_index < len(binary_message):
            r = (r & 0xFE) | int(binary_message[data_index])
            data_index += 1

        # Modify the Green channel's LSB
        if data_index < len(binary_message):
            g = (g & 0xFE) | int(binary_message[data_index])
            data_index += 1

        # Modify the Blue channel's LSB
        if data_index < len(binary_message):
            b = (b & 0xFE) | int(binary_message[data_index])
            data_index += 1
        
        # Update the pixel with the modified values
        pixels[x, y] = (r, g, b)

    img.save(output_path)
    print(f"Message successfully hidden in '{output_path}'.")


def decrypt(image_path, password):
    """
    Extracts and decrypts a hidden message from an image.

    Args:
        image_path (str): The path to the image with the hidden message.
        password (str): The password to decrypt the message.

    Returns:
        str: The extracted secret message, or None if failed.
    """
    try:
        img = Image.open(image_path)
    except FileNotFoundError:
        print(f"Error: The file '{image_path}' was not found.")
        return None

    # --- Use the same pseudo-random pixel sequence to read data ---
    pixel_sequence = generate_pixel_sequence(img.width, img.height, password)
    
    binary_message = ""
    pixels = img.load()

    for x, y in pixel_sequence:
        r, g, b = pixels[x, y]
        
        # Extract LSB from Red, Green, and Blue channels
        binary_message += str(r & 1)
        binary_message += str(g & 1)
        binary_message += str(b & 1)

    # --- Convert binary to bytes ---
    full_payload_bytes = bytearray()
    for i in range(0, len(binary_message), 8):
        byte_str = binary_message[i:i+8]
        if len(byte_str) < 8: break
        full_payload_bytes.append(int(byte_str, 2))

    # --- Find delimiter and extract the actual encrypted payload ---
    delimiter_bytes = DELIMITER.encode()
    delimiter_index = full_payload_bytes.find(delimiter_bytes)
    if delimiter_index == -1:
        print("No hidden message found or incorrect password.")
        return None
        
    payload_with_salt = full_payload_bytes[:delimiter_index]

    # --- SECURITY LAYER 1: Decrypt the message ---
    try:
        # Extract the salt (first 16 bytes) and convert to bytes
        salt = bytes(payload_with_salt[:16])
        encrypted_message = bytes(payload_with_salt[16:])
        
        # Derive the key using the extracted salt and provided password
        key = derive_key(password, salt)
        f = Fernet(key)
        
        # Decrypt the message
        decrypted_message_bytes = f.decrypt(encrypted_message)
        
        return decrypted_message_bytes.decode()

    except Exception as e:
        print(f"Failed to decrypt. The password may be incorrect. Error: {e}")
        return None


def main():
    """Main function to parse arguments and call encrypt/decrypt."""
    parser = argparse.ArgumentParser(description="Secure LSB Steganography Tool")
    subparsers = parser.add_subparsers(dest='command', required=True, help='Sub-command help')

    # --- Encrypt subparser ---
    encrypt_parser = subparsers.add_parser('encrypt', help='Hide a message in an image.')
    encrypt_parser.add_argument('-i', '--image', required=True, help='Path to the input image.')
    encrypt_parser.add_argument('-m', '--message', required=True, help='The secret message to hide.')
    encrypt_parser.add_argument('-p', '--password', required=True, help='Password for encryption.')
    encrypt_parser.add_argument('-o', '--output', required=True, help='Path to save the output image.')

    # --- Decrypt subparser ---
    decrypt_parser = subparsers.add_parser('decrypt', help='Extract a message from an image.')
    decrypt_parser.add_argument('-i', '--image', required=True, help='Path to the input image.')
    decrypt_parser.add_argument('-p', '--password', required=True, help='Password for decryption.')

    args = parser.parse_args()

    if args.command == 'encrypt':
        try:
            encrypt(args.image, args.message, args.password, args.output)
        except ValueError as e:
            print(f"Error: {e}")
        except Exception as e:
            print(f"An unexpected error occurred during encryption: {e}")

    elif args.command == 'decrypt':
        try:
            hidden_message = decrypt(args.image, args.password)
            if hidden_message is not None:
                print("Hidden message found:")
                print(f"'{hidden_message}'")
        except Exception as e:
            print(f"An unexpected error occurred during decryption: {e}")


if __name__ == "__main__":
    main()