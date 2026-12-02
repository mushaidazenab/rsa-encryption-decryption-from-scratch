// demo.cpp
#include "rsa.h"
#include <iostream>
#include <string>
#include <cctype>
using namespace std;
int main()
{
    uint64 p, q, e, n = 0, d = 0;
    while (true)
    {
        cout << "Enter p q e: ";
        if (!(cin >> p >> q >> e))
            return 0;
        try
        {
            generate_keys(p, q, e, n, d);
            break;
        }
        catch (const invalid_argument& ex)
        {
            cout << "Error: " << ex.what() << endl;
        }
    }
    cout << "Public key: n = " << n << ", e = " << e << endl;
    cout << "Private key: d = " << d << endl;
    cout << "Block size: " << block_size(n) << " letters" << endl;
     
    string line;
    getline(cin, line);
    cout << "Message: ";
    getline(cin, line);
   

    string cleaned;
    for (char c : line)
        if (isalpha((unsigned char)c))
            cleaned += (char)toupper((unsigned char)c);
    cout << "Cleaned: " << cleaned << endl;

    if (cleaned.empty())
    {
        cout << "No letters found in message. Use A-Z only." << endl;
        return 1;
    }

    int k = block_size(n);
    while (cleaned.size() % k != 0)
        cleaned += 'X';
    cout << "Plaintext blocks:";
    for (int i = 0; i < cleaned.size(); i += k)
    {
        uint64 M = 0;
        for (int j = 0; j < k; j++)
            M = M * 100 + (uint64)(cleaned[i + j] - 'A');
        cout << " " << M;
    }
    cout << endl;

    string cipher = encrypt_text(line, n, e);
    cout << "Ciphertext: " << cipher << endl;
    cout << "Decrypted: " << decrypt_text(cipher, n, d) << endl;
    return 0;
}
