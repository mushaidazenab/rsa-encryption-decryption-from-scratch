# RSA Cryptosystem & Operation D-Mail

A C++17 implementation of the RSA encryption algorithm built from scratch, paired with an interactive Steins;Gate-themed web visualizer (**Operation D-Mail**) that lets you generate keys, send secret messages, test how tampering affects ciphertext, and crack a small public key.

## What's Inside

### C++ Program

- **`rsa.h` & `rsa.cpp`** — The core RSA engine. Handles prime checks, key generation, modular math, and converting text messages into encrypted numeric blocks (and back).

- **`test_rsa.cpp`** — Automated checks to make sure every part of the math and encryption works properly.

- **`demo.cpp`** — A simple terminal app where you can enter primes, generate a key pair, and encrypt/decrypt your own messages.

- **`break_key.cpp`** — Demonstrates why small RSA keys are unsafe by factoring a small modulus $n$ to uncover the private key and read a secret message.

### Interactive Web Lab

- **`index_ui/index.html`** — A browser-based visual walkthrough (_Operation D-Mail_) where you can step through key creation, watch how changing one letter scrambles the ciphertext, and crack a toy key in real time.

## UI Preview

![Operation D-Mail Hero](assets/image.png)

### Key Forging & Extended Euclidean Math

![Key Forging](assets/image1.png)

### Message Encryption

![Encryption](assets/image2.png)

### Ciphertext Tampering & Avalanche

![Tampering](assets/image3.png)

### Toy Key Cracking

![Cracking](assets/image4.png)

## How to Run

Compile and run the C++ programs from your terminal:

```bash
# Run the test suite
g++ -std=c++17 -O2 rsa.cpp test_rsa.cpp -o test_rsa
./test_rsa

# Run the interactive message demo
g++ -std=c++17 -O2 rsa.cpp demo.cpp -o demo
./demo

# Run the key-cracking script
g++ -std=c++17 -O2 rsa.cpp break_key.cpp -o break_key
./break_key
```

To open the web visualizer, open `index_ui/index.html` in a browser (or via Live Server).

## `break_key` Output

```text
Public key:  n = 1000036000099, e = 65537
Recovered p: 1000003
Recovered q: 1000033
Private key: d = 983264276609
Decrypted:   NUMBERTHEORYISFUNX
```
