#include "rsa.h"
#include <iostream>
#include <cassert>
#include <stdexcept>

using namespace std;

int main()
{
    // B0
    cout << "mul_mod tests:" << endl;

    assert(mul_mod(7, 8, 5) == 1);
    cout << "mul_mod(7,8,5) passed" << endl;

    assert(mul_mod(0, 99, 7) == 0);
    cout << "mul_mod(0,99,7) passed" << endl;

    assert(mul_mod(123456789012ULL,
                   987654321098ULL,
                   1000036000099ULL) == 813538246183ULL);

    cout << "large mul_mod test passed" << endl;

    // B1
    cout << endl
         << "mod_exp tests:" << endl;

    assert(mod_exp(3, 644, 645) == 36);
    cout << "mod_exp(3,644,645) passed" << endl;

    assert(mod_exp(1819, 13, 2537) == 2081);
    cout << "mod_exp(1819,13,2537) passed" << endl;

    assert(mod_exp(5, 0, 7) == 1);
    cout << "mod_exp(5,0,7) passed" << endl;

    assert(mod_exp(2, 1000000000ULL, 1000000007ULL) == 140625001ULL);
    cout << "large mod_exp test passed" << endl;

    // B2
    cout << endl
         << "gcd tests:" << endl;

    assert(gcd(252, 198) == 18);
    cout << "gcd(252,198) passed" << endl;

    assert(gcd(13, 2436) == 1);
    cout << "gcd(13,2436) passed" << endl;

    assert(gcd(17, 0) == 17);
    cout << "gcd(17,0) passed" << endl;

    // B3
    cout << endl
         << "extended_gcd tests:" << endl;

    long long s = 0, t = 0;
    long long g = extended_gcd(252, 198, s, t);
    assert(g == 18 && s == 4 && t == -5);
    cout << "extended_gcd(252,198) passed" << endl;

    g = extended_gcd(4620, 101, s, t);
    assert(g == 1 && s == -35 && t == 1601);
    cout << "extended_gcd(4620,101) passed" << endl;

    // B4
    cout << endl
         << "mod_inverse tests:" << endl;

    assert(mod_inverse(3, 7) == 5);
    cout << "mod_inverse(3,7) passed" << endl;

    assert(mod_inverse(101, 4620) == 1601);
    cout << "mod_inverse(101,4620) passed" << endl;

    assert(mod_inverse(13, 2436) == 937);
    cout << "mod_inverse(13,2436) passed" << endl;

    bool threw = false;

    try
    {
        mod_inverse(2, 6);
    }
    catch (const invalid_argument &)
    {
        threw = true;
    }

    assert(threw);
    cout << "mod_inverse(2,6) passed" << endl;

    // B5
    cout << endl
         << "is_prime tests:" << endl;

    assert(is_prime(2) && is_prime(2539) && is_prime(1000003));
    cout << "prime is_prime tests passed" << endl;

    assert(!is_prime(0) && !is_prime(1) && !is_prime(2537) && !is_prime(561));
    cout << "composite/edge is_prime tests passed" << endl;

    // B6
    cout << endl
         << "generate_keys tests:" << endl;

    uint64 n, d;

    generate_keys(43, 59, 13, n, d);

    assert(n == 2537 && d == 937);
    cout << "generate_keys(43,59,13) passed" << endl;

    threw = false;

    try
    {
        generate_keys(42, 59, 13, n, d);
    }
    catch (const invalid_argument &)
    {
        threw = true;
    }

    assert(threw);
    cout << "generate_keys(42,59,13) passed" << endl;

    threw = false;

    try
    {
        generate_keys(43, 43, 13, n, d);
    }
    catch (const invalid_argument &)
    {
        threw = true;
    }

    assert(threw);
    cout << "generate_keys(43,43,13) passed" << endl;

    threw = false;

    try
    {
        generate_keys(43, 59, 2, n, d);
    }
    catch (const invalid_argument &)
    {
        threw = true;
    }

    assert(threw);
    cout << "generate_keys(43,59,2) passed" << endl;

    // B7
    cout << endl
         << "encrypt and decrypt tests:" << endl;

    assert(encrypt(1819, 2537, 13) == 2081);
    cout << "encrypt(1819,2537,13) passed" << endl;

    assert(encrypt(1415, 2537, 13) == 2182);
    cout << "encrypt(1415,2537,13) passed" << endl;

    assert(decrypt(981, 2537, 937) == 704);
    cout << "decrypt(981,2537,937) passed" << endl;

    assert(decrypt(461, 2537, 937) == 1115);
    cout << "decrypt(461,2537,937) passed" << endl;

    threw = false;
    try
    {
        encrypt(2537, 2537, 13);
    }
    catch (const invalid_argument &)
    {
        threw = true;
    }
    assert(threw);
    cout << "encrypt out-of-range exception test passed" << endl;

    threw = false;
    try
    {
        decrypt(2537, 2537, 937);
    }
    catch (const invalid_argument &)
    {
        threw = true;
    }
    assert(threw);
    cout << "decrypt out-of-range exception test passed" << endl;

    // B8
    cout << endl
         << "block_size tests:" << endl;

    assert(block_size(2537) == 2);
    cout << "block_size(2537) passed" << endl;

    cout << endl
         << "encrypt_text tests:" << endl;

    assert(encrypt_text("STOP", 2537, 13) == "2081 2182");
    cout << "encrypt_text(STOP) passed" << endl;

    assert(encrypt_text("Stop!", 2537, 13) == "2081 2182");
    cout << "encrypt_text(Stop!) passed" << endl;

    assert(encrypt_text("abc", 2537, 13) == "0001 0027");
    cout << "encrypt_text(abc) passed" << endl;

    cout << endl
         << "decrypt_text tests:" << endl;

    assert(decrypt_text("0981 0461", 2537, 937) == "HELP");
    cout << "decrypt_text(0981 0461) passed" << endl;

    assert(decrypt_text(
               encrypt_text("DISCRETE", 2537, 13),
               2537, 937) == "DISCRETE");

    cout << "encrypt and decrypt DISCRETE passed" << endl;

    cout << endl
         << "exception tests:" << endl;

    threw = false;

    try
    {
        block_size(25);
    }
    catch (const invalid_argument &)
    {
        threw = true;
    }

    assert(threw);
    cout << "block_size exception test passed" << endl;

    cout << endl
         << "All tests passed" << endl;

    return 0;
}