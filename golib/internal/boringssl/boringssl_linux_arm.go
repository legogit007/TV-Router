package boringssl

/*
#cgo CPPFLAGS: -I${SRCDIR}/src/include -DNDEBUG -DOPENSSL_STATIC_ARMCAP -DBORINGSSL_IMPLEMENTATION
#cgo CXXFLAGS: -std=c++17 -fno-exceptions -fno-rtti -fvisibility=hidden
#cgo LDFLAGS: -static-libstdc++
#cgo noescape tvr_seal
#cgo nocallback tvr_seal
#cgo noescape tvr_open
#cgo nocallback tvr_open
#include "aead.h"
*/
import "C"

import "unsafe"

const overhead = 16

func ptr(b []byte) *C.uint8_t { return (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(b))) }

// Seal encrypts plaintext into out, which is 16 bytes longer. The two may start
// at the same place; no other overlap is allowed. On failure out is zeroed.
func Seal(out []byte, key *[32]byte, nonce, plaintext, additionalData []byte) bool {
	if len(out) != len(plaintext)+overhead || len(nonce) != 12 {
		return false
	}
	return C.tvr_seal(ptr(out), ptr(key[:]), ptr(nonce), ptr(plaintext), C.size_t(len(plaintext)),
		ptr(additionalData), C.size_t(len(additionalData))) == 1
}

// Open checks ciphertext, which ends with its tag, and decrypts it into out,
// which is 16 bytes shorter. Overlap as in Seal. On failure out is zeroed.
func Open(out []byte, key *[32]byte, nonce, ciphertext, additionalData []byte) bool {
	if len(ciphertext) != len(out)+overhead || len(nonce) != 12 {
		return false
	}
	return C.tvr_open(ptr(out), ptr(key[:]), ptr(nonce), ptr(ciphertext), C.size_t(len(ciphertext)),
		ptr(additionalData), C.size_t(len(additionalData))) == 1
}
