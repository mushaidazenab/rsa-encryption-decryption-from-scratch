#include "rsa.h"
#include <iostream>
#include <stdexcept>
#include <cctype>

using namespace std;

// B0
uint64 mul_mod(uint64 a, uint64 b, uint64 m)
{
    a = a % m;
    b = b % m;

    uint64 result = 0;

    while (b > 0)
    {
        if (b % 2 == 1)
        {
            result = (result + a) % m;
        }

        a = (a + a) % m;
        b = b / 2;
    }

    return result;
}

// B2
uint64 gcd(uint64 a, uint64 b)
{
    while (b != 0)
    {
        uint64 temp = a % b;

        a = b;
        b = temp;
    }

    return a;
}

// B4
uint64 mod_inverse(uint64 a, uint64 m)
{
    long long s, t;

    long long g = extended_gcd(
        (long long)a, (long long)m, s, t);

    if (g != 1)
    {
        throw invalid_argument("no inverse");
    }

    long long r = s % (long long)m;

    if (r < 0)
    {
        r += (long long)m;
    }

    return (uint64)r;
}

// B6
void generate_keys(uint64 p, uint64 q, uint64 e,
    uint64& n, uint64& d)
{
    if (!is_prime(p) || !is_prime(q))
    {
        throw invalid_argument("p or q is not prime");
    }

    if (p == q)
    {
        throw invalid_argument("p and q cannot be equal");
    }

    uint64 phi = (p - 1) * (q - 1);

    if (e <= 1 || e >= phi || gcd(e, phi) != 1)
    {
        throw invalid_argument("invalid e");
    }

    uint64 newn = p * q;
    uint64 newd = mod_inverse(e, phi);

    n = newn;
    d = newd;
}

// B8
int block_size(uint64 n)
{
    if (25 >= n)
    {
        throw invalid_argument("n is too small");
    }

    uint64 z = 25;
    int k = 1;

    while (k < 9)
    {
        uint64 next = z * 100 + 25;

        if (next >= n)
        {
            break;
        }

        z = next;
        k++;
    }

    return k;
}

string encrypt_text(string text, uint64 n, uint64 e)
{
    int k = block_size(n);

    string clean = "";

    for (int i = 0; i < text.length(); i++)
    {
        if (isalpha((unsigned char)text[i]))
        {
            clean = clean + (char)toupper((unsigned char)text[i]);
        }
    }

    while (clean.length() % k != 0)
    {
        clean = clean + 'X';
    }

    string result = "";
    int digits = to_string(n).length();

    for (int i = 0; i < clean.length(); i = i + k)
    {
        uint64 M = 0;

        for (int j = 0; j < k; j++)
        {
            M = M * 100 + (clean[i + j] - 'A');
        }

        uint64 C = encrypt(M, n, e);

        string block = to_string(C);

        while (block.length() < digits)
        {
            block = '0' + block;
        }

        if (result != "")
        {
            result = result + ' ';
        }

        result = result + block;
    }

    return result;
}

string decrypt_text(string blocks, uint64 n, uint64 d)
{
    int k = block_size(n);

    string result = "";
    uint64 num = 0;

    for (int i = 0; i <= blocks.length(); i++)
    {
        if (i == blocks.length() || blocks[i] == ' ')
        {
            uint64 M = decrypt(num, n, d);

            string letters = "";

            for (int j = 0; j < k; j++)
            {
                uint64 value = M % 100;

                if (value > 25)
                {
                    throw invalid_argument("wrong key");
                }

                letters = (char)('A' + value) + letters;

                M = M / 100;
            }

            result = result + letters;

            num = 0;
        }
        else
        {
            if (!isdigit((unsigned char)blocks[i]))
            {
                throw invalid_argument("invalid ciphertext");
            }

            num = num * 10 + (blocks[i] - '0');
        }
    }

    return result;
}