#include "rsa.h"
#include <iostream>
#include <stdexcept>
#include <cctype>
#include <vector>

using namespace std;

// B0
uint64 mul_mod(uint64 a, uint64 b, uint64 m)
{

    if (m == 0)
    {
        throw invalid_argument("modulus must be positive");
    }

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

// B1
uint64 mod_exp(uint64 b, uint64 n, uint64 m)
{
    if (m == 0)
    {
        throw invalid_argument("modulus must be positive");
    }

    uint64 result = 1 % m;
    uint64 power = b % m;

    while (n > 0)
    {
        if (n % 2 == 1)
        {
            result = mul_mod(result, power, m);
        }
        power = mul_mod(power, power, m);
        n = n / 2;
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

// B3
long long extended_gcd(long long a, long long b, long long &s, long long &t)
{
    vector<long long> quotients;
    long long r0 = a;
    long long r1 = b;

    while (r1 != 0)
    {
        quotients.push_back(r0 / r1);
        long long nextR = r0 % r1;
        r0 = r1;
        r1 = nextR;
    }
    // when r1 reaches zero, r0 holds gcd

    long long x = 1;
    long long y = 0;
    // current remainder = 1*r_prev + 0*r_curr
    //=> x = 1, y = 0 => (1, 0)

    for (size_t i = quotients.size(); i > 0; i--)
    {
        long long q = quotients[i - 1];
        long long nextX = y;
        // r_next = r_prev - q*r_curr
        long long nextY = x - q * y;
        x = nextX;
        y = nextY;
    }

    s = x;
    t = y;
    return r0;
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

// B5
bool is_prime(uint64 n)
{
    if (n < 2)
    {
        return false;
    }

    for (uint64 d = 2; d <= n / d; d++)
    {
        if (n % d == 0)
        {
            return false;
        }
    }

    return true;
}
// B6
void generate_keys(uint64 p, uint64 q, uint64 e,
                   uint64 &n, uint64 &d)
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
// B7
uint64 encrypt(uint64 M, uint64 n, uint64 e)
{
    if (M >= n) // M must be less than n for rsa to work
    {
        throw invalid_argument("message block out of range");
    }

    return mod_exp(M, e, n); // returns M^emod n
}

uint64 decrypt(uint64 C, uint64 n, uint64 d)
{
    if (C >= n)
    {
        throw invalid_argument("ciphertext block out of range");
    }

    return mod_exp(C, d, n); // returns C^d mod n
}

// B8
// basically checks how many characters long a word can be without exceeding n
// since M < n always
int block_size(uint64 n)
{
    if (25 >= n) // even z wont fit -- upper limit is Z since Z has the largest code
    {
        throw invalid_argument("n is too small");
    }

    uint64 z = 25; // biggest one letter number possible
    int k = 1;

    while (k < 9) // k can be atmost 9 to stay within 64 bit range
    {
        uint64 next = z * 100 + 25; // adds another 25 onto the end

        if (next >= n) // next = M if M exceeds n, stop
        {
            break;
        }

        z = next;
        k++;
    }

    return k; // returns how many characters we can safely append without 64 bit overflow
}
string encrypt_text(const string &text, uint64 n, uint64 e)
{
    int k = block_size(n); // how many letters can safely fit in one block

    string clean = "";

    for (int i = 0; i < text.length(); i++)
    {
        if (isalpha((unsigned char)text[i]))
        {
            clean = clean + (char)toupper((unsigned char)text[i]);
        }
    }

    // each block needs exactly k letters
    //  if cleaned text ! a multiple of k then append X till it is
    while (clean.length() % k != 0)
    {
        clean = clean + 'X';
    }

    string result = "";
    int digits = to_string(n).length();

    // pack k letters into one number M
    for (int i = 0; i < clean.length(); i = i + k)
    {
        uint64 M = 0;

        for (int j = 0; j < k; j++)
        {
            // convert each letter into 00-25
            M = M * 100 + (uint64)(clean[i + j] - 'A');
        }

        // encrypt that number
        uint64 C = encrypt(M, n, e);

        string block = to_string(C);

        // zero pad so every block has same width
        while (block.length() < digits)
        {
            block = '0' + block;
        }

        // add spaces bw blocks
        if (result != "")
        {
            result = result + ' ';
        }

        result = result + block;
    }

    return result;
}

string decrypt_text(const string &blocks, uint64 n, uint64 d)
{
    int k = block_size(n); // how many letters each decrypted block represents

    if (blocks.empty())
    {
        throw invalid_argument("empty ciphertext");
    }

    string result = "";
    uint64 num = 0;
    bool hasDigits = false;

    for (int i = 0; i <= blocks.length(); i++)
    {
        if (i == blocks.length() || blocks[i] == ' ')
        {
            if (hasDigits)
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
                hasDigits = false;
            }
        }
        else
        {
            if (!isdigit((unsigned char)blocks[i]))
            {
                throw invalid_argument("invalid ciphertext");
            }

            num = num * 10 + (uint64)(blocks[i] - '0');
            hasDigits = true;
        }
    }

    return result;
}
