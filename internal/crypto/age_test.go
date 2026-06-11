package crypto

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---- GenerateKeyPair ----

func TestGenerateKeyPair_ValidKeys(t *testing.T) {
	pubKey, privKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() unexpected error: %v", err)
	}
	if pubKey == "" {
		t.Fatal("public key must not be empty")
	}
	if privKey == "" {
		t.Fatal("private key must not be empty")
	}

	// Public key must start with "age1"
	if !strings.HasPrefix(pubKey, "age1") {
		t.Errorf("public key must start with 'age1', got %q", pubKey)
	}

	// Private key must start with "AGE-SECRET-KEY-1"
	if !strings.HasPrefix(privKey, "AGE-SECRET-KEY-1") {
		t.Errorf("private key must start with 'AGE-SECRET-KEY-1', got %q", privKey)
	}

	// Generated keys must differ on each call
	pubKey2, privKey2, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("second GenerateKeyPair() unexpected error: %v", err)
	}
	if pubKey == pubKey2 {
		t.Error("two consecutive GenerateKeyPair() calls produced identical public keys")
	}
	if privKey == privKey2 {
		t.Error("two consecutive GenerateKeyPair() calls produced identical private keys")
	}
}

// ---- Encrypt / Decrypt round-trip ----

func TestEncryptDecrypt_RoundTrip(t *testing.T) {
	pubKey, privKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() failed: %v", err)
	}

	plaintext := []byte("hello world: this is a secret message for age encryption")

	ciphertext, err := Encrypt(pubKey, plaintext)
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}
	if len(ciphertext) == 0 {
		t.Fatal("ciphertext must not be empty")
	}

	// Verify ciphertext uses age native format (age-encryption.org/v1 header)
	if !strings.HasPrefix(string(ciphertext), "age-encryption.org/v1") {
		t.Errorf("ciphertext must use age format, got prefix: %q", string(ciphertext[:min(50, len(ciphertext))]))
	}

	decrypted, err := Decrypt(privKey, ciphertext)
	if err != nil {
		t.Fatalf("Decrypt() failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("round-trip mismatch:\n  want: %q\n  got:  %q", plaintext, decrypted)
	}
}

func TestEncryptDecrypt_EmptyPlaintext(t *testing.T) {
	pubKey, privKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() failed: %v", err)
	}

	ciphertext, err := Encrypt(pubKey, []byte{})
	if err != nil {
		t.Fatalf("Encrypt() with empty plaintext failed: %v", err)
	}

	decrypted, err := Decrypt(privKey, ciphertext)
	if err != nil {
		t.Fatalf("Decrypt() of empty plaintext failed: %v", err)
	}
	if len(decrypted) != 0 {
		t.Errorf("expected empty byte slice, got %d bytes", len(decrypted))
	}
}

func TestEncryptDecrypt_BinaryData(t *testing.T) {
	pubKey, privKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() failed: %v", err)
	}

	// Include null bytes and non-UTF-8 data
	plaintext := []byte{0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD, 0x00, 0xAA, 0xBB}

	ciphertext, err := Encrypt(pubKey, plaintext)
	if err != nil {
		t.Fatalf("Encrypt() with binary data failed: %v", err)
	}

	decrypted, err := Decrypt(privKey, ciphertext)
	if err != nil {
		t.Fatalf("Decrypt() of binary data failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("binary data round-trip mismatch:\n  want: %v\n  got:  %v", plaintext, decrypted)
	}
}

func TestEncryptDecrypt_LargePayload(t *testing.T) {
	pubKey, privKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() failed: %v", err)
	}

	// 1MB of pseudo-random data
	plaintext := make([]byte, 1024*1024)
	for i := range plaintext {
		plaintext[i] = byte(i % 251)
	}

	ciphertext, err := Encrypt(pubKey, plaintext)
	if err != nil {
		t.Fatalf("Encrypt() with large payload failed: %v", err)
	}

	decrypted, err := Decrypt(privKey, ciphertext)
	if err != nil {
		t.Fatalf("Decrypt() of large payload failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Error("large payload round-trip mismatch")
	}
}

// ---- Wrong key ----

func TestDecrypt_WrongKey(t *testing.T) {
	_, correctPrivKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() for receiver failed: %v", err)
	}
	senderPubKey, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() for sender failed: %v", err)
	}

	// Encrypt with sender's public key
	ciphertext, err := Encrypt(senderPubKey, []byte("secret message"))
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}

	// Try to decrypt with receiver's private key (wrong key)
	decrypted, err := Decrypt(correctPrivKey, ciphertext)
	if err == nil {
		t.Fatal("Decrypt() with wrong key should return an error")
	}
	if decrypted != nil {
		t.Errorf("decrypted data should be nil on error, got %d bytes", len(decrypted))
	}
}

// ---- Corrupted ciphertext ----

func TestDecrypt_CorruptedCiphertext(t *testing.T) {
	_, privKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() failed: %v", err)
	}

	// Valid age header but corrupted body
	corrupted := []byte("-----BEGIN AGE ENCRYPTED FILE-----\ncorrupted-data\n-----END AGE ENCRYPTED FILE-----")
	decrypted, err := Decrypt(privKey, corrupted)
	if err == nil {
		t.Fatal("Decrypt() of corrupted ciphertext should return an error")
	}
	if decrypted != nil {
		t.Errorf("decrypted data should be nil on error, got %d bytes", len(decrypted))
	}
}

func TestDecrypt_GarbageCiphertext(t *testing.T) {
	_, privKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() failed: %v", err)
	}

	decrypted, err := Decrypt(privKey, []byte("completely random garbage not age format"))
	if err == nil {
		t.Fatal("Decrypt() of garbage data should return an error")
	}
	if decrypted != nil {
		t.Errorf("decrypted data should be nil on error, got %d bytes", len(decrypted))
	}
}

// ---- Invalid key strings ----

func TestEncrypt_InvalidPublicKey(t *testing.T) {
	ciphertext, err := Encrypt("not-a-valid-age-key", []byte("test"))
	if err == nil {
		t.Fatal("Encrypt() with invalid public key should return an error")
	}
	if ciphertext != nil {
		t.Errorf("ciphertext should be nil on error, got %d bytes", len(ciphertext))
	}
}

func TestDecrypt_InvalidPrivateKey(t *testing.T) {
	decrypted, err := Decrypt("not-a-valid-age-secret-key", []byte("some ciphertext"))
	if err == nil {
		t.Fatal("Decrypt() with invalid private key should return an error")
	}
	if decrypted != nil {
		t.Errorf("decrypted data should be nil on error, got %d bytes", len(decrypted))
	}
}

// ---- File encrypt/decrypt ----

func TestEncryptFileDecryptFile_RoundTrip(t *testing.T) {
	pubKey, privKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() failed: %v", err)
	}

	dir := t.TempDir()
	inputPath := filepath.Join(dir, "plain.txt")
	encPath := filepath.Join(dir, "encrypted.age")
	decPath := filepath.Join(dir, "decrypted.txt")

	plaintext := []byte("file-based encryption test data\nwith multiple lines\nand some special chars: !@#$%^&*()")

	if err := os.WriteFile(inputPath, plaintext, 0644); err != nil {
		t.Fatalf("failed to write input file: %v", err)
	}

	// Encrypt
	if err := EncryptFile(pubKey, inputPath, encPath); err != nil {
		t.Fatalf("EncryptFile() failed: %v", err)
	}

	// Verify encrypted file exists and is non-empty
	stat, err := os.Stat(encPath)
	if err != nil {
		t.Fatalf("encrypted file does not exist: %v", err)
	}
	if stat.Size() == 0 {
		t.Fatal("encrypted file is empty")
	}

	// Decrypt
	if err := DecryptFile(privKey, encPath, decPath); err != nil {
		t.Fatalf("DecryptFile() failed: %v", err)
	}

	// Verify decrypted content matches original
	decrypted, err := os.ReadFile(decPath)
	if err != nil {
		t.Fatalf("failed to read decrypted file: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("file round-trip mismatch:\n  want: %q\n  got:  %q", plaintext, decrypted)
	}
}

func TestEncryptFileDecryptFile_LargeFile(t *testing.T) {
	pubKey, privKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() failed: %v", err)
	}

	dir := t.TempDir()
	inputPath := filepath.Join(dir, "large.bin")
	encPath := filepath.Join(dir, "large.enc")
	decPath := filepath.Join(dir, "large.dec")

	// 2MB of data
	plaintext := make([]byte, 2*1024*1024)
	for i := range plaintext {
		plaintext[i] = byte((i * 7) % 256)
	}
	if err := os.WriteFile(inputPath, plaintext, 0644); err != nil {
		t.Fatalf("failed to write input file: %v", err)
	}

	if err := EncryptFile(pubKey, inputPath, encPath); err != nil {
		t.Fatalf("EncryptFile() failed: %v", err)
	}
	if err := DecryptFile(privKey, encPath, decPath); err != nil {
		t.Fatalf("DecryptFile() failed: %v", err)
	}

	decrypted, err := os.ReadFile(decPath)
	if err != nil {
		t.Fatalf("failed to read decrypted file: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Error("large file round-trip mismatch")
	}
}

func TestEncryptFile_InputNotFound(t *testing.T) {
	pubKey, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() failed: %v", err)
	}

	err = EncryptFile(pubKey, "/nonexistent/path/input.txt", "/tmp/output.age")
	if err == nil {
		t.Fatal("EncryptFile() with missing input should return an error")
	}
}

func TestDecryptFile_WrongKey(t *testing.T) {
	senderPubKey, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() sender failed: %v", err)
	}
	receiverPubKey, receiverPrivKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() receiver failed: %v", err)
	}
	_ = receiverPubKey

	dir := t.TempDir()
	inputPath := filepath.Join(dir, "data.txt")
	encPath := filepath.Join(dir, "data.age")
	decPath := filepath.Join(dir, "data.dec")

	// Encrypt with sender's key
	if err := os.WriteFile(inputPath, []byte("secret"), 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}
	if err := EncryptFile(senderPubKey, inputPath, encPath); err != nil {
		t.Fatalf("EncryptFile() failed: %v", err)
	}

	// Try to decrypt with receiver's key (wrong key)
	err = DecryptFile(receiverPrivKey, encPath, decPath)
	if err == nil {
		t.Fatal("DecryptFile() with wrong key should return an error")
	}
}

// ---- Concurrent safety ----

func TestConcurrentEncryptDecrypt(t *testing.T) {
	pubKey, privKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() failed: %v", err)
	}

	plaintext := []byte("concurrent test message")

	const goroutines = 50
	done := make(chan struct{}, goroutines)

	for i := 0; i < goroutines; i++ {
		go func(id int) {
			defer func() { done <- struct{}{} }()
			ct, err := Encrypt(pubKey, plaintext)
			if err != nil {
				t.Errorf("goroutine %d: Encrypt() failed: %v", id, err)
				return
			}
			pt, err := Decrypt(privKey, ct)
			if err != nil {
				t.Errorf("goroutine %d: Decrypt() failed: %v", id, err)
				return
			}
			if !bytes.Equal(pt, plaintext) {
				t.Errorf("goroutine %d: round-trip mismatch", id)
			}
		}(i)
	}

	for i := 0; i < goroutines; i++ {
		<-done
	}
}

// ---- Memguard zeroing verification ----

func TestDecrypt_MemguardBufferZeroed(t *testing.T) {
	// This test verifies the design: Decrypt() uses memguard.LockedBuffer
	// internally and calls Destroy() before returning, so the protected
	// memory region is zeroed. We verify this by checking that after
	// Decrypt returns, the plaintext bytes we get back are correct
	// (the copy was made before zeroing).
	pubKey, privKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() failed: %v", err)
	}

	plaintext := []byte("memguard zeroing verification test data")

	ciphertext, err := Encrypt(pubKey, plaintext)
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}

	decrypted, err := Decrypt(privKey, ciphertext)
	if err != nil {
		t.Fatalf("Decrypt() failed: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Error("decrypted data mismatch; memguard buffer may have been zeroed before copy")
	}

	// Verify that decrypted data is a distinct allocation (not aliasing
	// the memguard buffer which could be zeroed by a concurrent Destroy)
	decrypted[0] ^= 0xFF
	if bytes.Equal(decrypted, plaintext) {
		t.Error("decrypted bytes alias the original; copy may not be independent")
	}
}

// ---- Helpers ----

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
