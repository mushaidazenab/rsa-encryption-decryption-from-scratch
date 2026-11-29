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

    // B2
    cout << endl
         << "gcd tests:" << endl;

    assert(gcd(252, 198) == 18);
    cout << "gcd(252,198) passed" << endl;

    assert(gcd(13, 2436) == 1);
    cout << "gcd(13,2436) passed" << endl;

    assert(gcd(17, 0) == 17);
    cout << "gcd(17,0) passed" << endl;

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
         << "all tests passed" << endl;

    return 0;
}