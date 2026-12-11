package integrations

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
)

// OpenSSLAES encrypts like CryptoJS.AES.encrypt(plain, passphrase).toString() and
// `openssl enc -aes-256-cbc -md md5`: random 8-byte salt, key and IV from
// EVP_BytesToKey (MD5, one round), PKCS#7 padding, base64 of "Salted__"+salt+ciphertext.
// Some device web UIs (NanoKVM) expect the login password in this form with a key that
// is public in their frontend; this is transport obfuscation, not secrecy.
func OpenSSLAES(plain, pass string) string {
	salt := make([]byte, 8)
	if _, err := rand.Read(salt); err != nil {
		panic(err)
	}
	return openSSLAESSalt(plain, pass, salt)
}

func openSSLAESSalt(plain, pass string, salt []byte) string {
	var d, prev []byte
	for len(d) < 48 {
		h := md5.New()
		h.Write(prev)
		h.Write([]byte(pass))
		h.Write(salt)
		prev = h.Sum(nil)
		d = append(d, prev...)
	}
	block, _ := aes.NewCipher(d[:32])
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	buf := append([]byte(plain), make([]byte, pad)...)
	for i := len(plain); i < len(buf); i++ {
		buf[i] = byte(pad)
	}
	cipher.NewCBCEncrypter(block, d[32:48]).CryptBlocks(buf, buf)
	return base64.StdEncoding.EncodeToString(append(append([]byte("Salted__"), salt...), buf...))
}
