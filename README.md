# RSA Implementation Project

## Project Overview
This project implements modular arithmetic, prime checking, RSA key generation, block/text encryption and decryption, and small-modulus factorization (`break_key`) in C++17.

## Files Included
- `rsa.h` — Function declarations and `uint64` type definition.
- `rsa.cpp` — Implementation of modular arithmetic (`mul_mod`, `mod_exp`, `gcd`, `extended_gcd`, `mod_inverse`), primality check (`is_prime`), key generation (`generate_keys`), block encryption/decryption (`encrypt`, `decrypt`), and text encryption/decryption (`block_size`, `encrypt_text`, `decrypt_text`).
- `test_rsa.cpp` — Unit tests and exception checks covering `B0`–`B8`.
- `demo.cpp` — Interactive demonstration for key generation and text encryption/decryption.
- `break_key.cpp` — Factors the target modulus `n`, computes private exponent `d`, and decrypts the ciphertext.
- `README` — Build instructions and `break_key` output.

## Compile and Run Commands

### 1. Run Unit Tests (`test_rsa`)
```powershell
g++ -std=c++17 -O2 rsa.cpp test_rsa.cpp -o test_rsa
.\test_rsa.exe
```

### 2. Run Interactive Demo (`demo`)
```powershell
g++ -std=c++17 -O2 rsa.cpp demo.cpp -o demo
.\demo.exe
```

### 3. Run Key-Breaking Program (`break_key`)
```powershell
g++ -std=c++17 -O2 rsa.cpp break_key.cpp -o break_key
.\break_key.exe
```

## `break_key` Output
```text
p = 1000003
q = 1000033
private key d = 983264276609
decrypted message = NUMBERTHEORYISFUNX
```
````[cite: 3]
