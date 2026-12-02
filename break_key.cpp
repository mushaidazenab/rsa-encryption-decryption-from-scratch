#include "rsa.h"
#include <iostream>
#include <string>

using namespace std;

int main()
{
    uint64 n = 1000036000099ULL;
    uint64 e = 65537;

    string ciphertext =
        "0614157364221 0502078796304 0031583460315";

    uint64 p = 0;

    for (uint64 i = 2; i <= n / i; i++)
    {
        if (n % i == 0)
        {
            p = i;
            break;
        }
    }

    uint64 q = n / p;

    uint64 phi = (p - 1) * (q - 1);

    uint64 d = mod_inverse(e, phi);

    string message = decrypt_text(ciphertext, n, d);

    cout << "p = " << p << endl;
    cout << "q = " << q << endl;
    cout << "private key d = " << d << endl;
    cout << "decrypted message = " << message << endl;

    return 0;
}
