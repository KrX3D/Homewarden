package integrations

import "testing"

func TestOpenSSLAES(t *testing.T) {
	// printf secret123 | openssl enc -aes-256-cbc -md md5 -S 0102030405060708 -pass pass:nanokvm-sipeed-2024
	got := openSSLAESSalt("secret123", "nanokvm-sipeed-2024", []byte{1, 2, 3, 4, 5, 6, 7, 8})
	if want := "U2FsdGVkX18BAgMEBQYHCInTEXVRScsZ2uIXrzEb9wU="; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	if a, b := OpenSSLAES("x", "k"), OpenSSLAES("x", "k"); a == b {
		t.Fatal("salt is not random")
	}
}
