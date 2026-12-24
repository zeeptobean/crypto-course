#include <iostream>
#include "prng.hpp"
#include "ubigint2.hpp"
#include "uint512.hpp"

UBigInt2<8> modular_exponentiation_ubigint2(UBigInt2<8> base, UBigInt2<8> exponent, const UBigInt2<8>& mod) {
    UBigInt2<8> result = 1;
    base = base % mod;
    for(int i = 0; i < 512; i++) {
        if(exponent.get_bit(i)) {
            result.mul_mod(base, mod);
        }
        base.mul_mod(base, mod);
    }
    return result;
}

UBigInt2<8> generate_ubigint2(PRNG& prng, size_t bit_length = 512) {
    assert(bit_length <= 512);
    UBigInt2<8> result;
    for(int i = 0; i < 8; i++) {
        result.set_limb(i, prng.next_u64());
    }
    size_t word_index = (bit_length-1) / 64;
    size_t bit_index = (bit_length-1) % 64;
    for(size_t i = word_index + 1; i < 8; i++) {
        result.set_limb(i, 0);
    }
    if(bit_index < 63) {
        auto& tval = result.get_limb(word_index);
        tval &= (1ULL << (bit_index + 1)) - 1;
    }
    auto& tval = result.get_limb(word_index);
    tval |= (1ULL << bit_index);    // force exact bit length
    return result;
}

uint512_t modular_exponentiation_uint512t(uint512_t base, uint512_t exponent, const uint512_t& mod) {
    uint512_t result = 1;
    base = base % mod;
    for(int i = 0; i < 512; i++) {
        if(getbit_uint512(exponent, i)) {
            result = mul_mod_uint512(result, base, mod);
        }
        base = mul_mod_uint512(base, base, mod);
    }
    return result;
}

uint512_t generate_uint512(PRNG& prng, size_t bit_length = 512) {
    assert(bit_length <= 512);
    uint512_t result;
    for(int i = 0; i < 8; i++) {
        result.v[i] = prng.next_u64();
    }
    size_t word_index = (bit_length-1) / 64;
    size_t bit_index = (bit_length-1) % 64;
    for(size_t i = word_index + 1; i < 8; i++) {
        result.v[i] = 0;
    }
    if (bit_index < 63) result.v[word_index] &= (1ULL << (bit_index + 1)) - 1;
    result.v[word_index] |= (1ULL << bit_index);    // force exact bit length
    return result;
}

int main() {
    PRNG prng;
    uint512_t a = generate_uint512(prng);
    uint512_t b = generate_uint512(prng);
    uint512_t m = generate_uint512(prng);
    

    UBigInt2<8> a2 = UBigInt2<8>(to_string_uint512(a));
    UBigInt2<8> b2 = UBigInt2<8>(to_string_uint512(b));
    UBigInt2<8> m2 = UBigInt2<8>(to_string_uint512(m));

    std::cout << "uint512_t a: \t\t" << a << std::endl;
    std::cout << "UBigInt2<8> a2: \t" << a2.to_hex_string() << std::endl;
    std::cout << "uint512_t b: \t\t" << b << std::endl;
    std::cout << "UBigInt2<8> b2: \t" << b2.to_hex_string() << std::endl;
    std::cout << "uint512_t m: \t\t" << m << std::endl;
    std::cout << "UBigInt2<8> m2: \t" << m2.to_hex_string() << std::endl;

    uint512_t ans = modular_exponentiation_uint512t(a, b, m);
    UBigInt2<8> ans2 = modular_exponentiation_ubigint2(a2, b2, m2);

    std::cout << "uint512_t ans: \t\t" << ans << std::endl;
    std::cout << "UBigInt2<8> ans2: \t" << ans2.to_hex_string() << std::endl;
}