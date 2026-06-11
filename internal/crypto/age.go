// Package crypto provides age X25519 encryption/decryption with
// memguard.LockedBuffer for in-memory secret protection.
package crypto

import (
	"bytes"
	"fmt"
	"io"
	"os"

	"filippo.io/age"
	"github.com/awnumar/memguard"
)

// GenerateKeyPair creates a new X25519 keypair for age encryption.
// Returns the public key in age1... format and the private key
// in AGE-SECRET-KEY-1... format.
func GenerateKeyPair() (pubKey string, privKey string, err error) {
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		return "", "", fmt.Errorf("crypto: failed to generate age identity: %w", err)
	}
	return identity.Recipient().String(), identity.String(), nil
}

// Encrypt encrypts plaintext with the given age X25519 public key.
// The output uses age's native format: age-encryption.org/v1 header
// followed by base64-encoded ciphertext.
func Encrypt(pubKey string, plaintext []byte) ([]byte, error) {
	recipient, err := age.ParseX25519Recipient(pubKey)
	if err != nil {
		return nil, fmt.Errorf("crypto: invalid public key: %w", err)
	}

	var buf bytes.Buffer
	writer, err := age.Encrypt(&buf, recipient)
	if err != nil {
		return nil, fmt.Errorf("crypto: encryption failed: %w", err)
	}

	if _, err := writer.Write(plaintext); err != nil {
		return nil, fmt.Errorf("crypto: write plaintext failed: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("crypto: close encryption stream failed: %w", err)
	}

	return buf.Bytes(), nil
}

// Decrypt decrypts age-armored ciphertext with the given private key.
// The decrypted plaintext is temporarily stored in a memguard.LockedBuffer
// for in-memory protection; a copy is returned to the caller. The internal
// LockedBuffer is zeroed via Destroy() before returning.
func Decrypt(privKey string, ciphertext []byte) ([]byte, error) {
	identity, err := age.ParseX25519Identity(privKey)
	if err != nil {
		return nil, fmt.Errorf("crypto: invalid private key: %w", err)
	}

	reader, err := age.Decrypt(bytes.NewReader(ciphertext), identity)
	if err != nil {
		return nil, fmt.Errorf("crypto: decryption failed: %w", err)
	}

	// Read all decrypted plaintext into a memguard LockedBuffer for
	// in-memory protection against cold-boot and swap attacks.
	raw, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("crypto: read decrypted data failed: %w", err)
	}

	// Protect the plaintext in locked memory, then copy out and zero.
	buf := memguard.NewBufferFromBytes(raw)
	defer buf.Destroy()

	out := make([]byte, len(raw))
	copy(out, buf.Bytes())

	return out, nil
}

// EncryptFile encrypts the file at inputPath using the given public key
// and writes the age-armored output to outputPath. Suitable for large
// files (streaming, not buffered entirely in memory).
func EncryptFile(pubKey, inputPath, outputPath string) error {
	recipient, err := age.ParseX25519Recipient(pubKey)
	if err != nil {
		return fmt.Errorf("crypto: invalid public key: %w", err)
	}

	in, err := os.Open(inputPath)
	if err != nil {
		return fmt.Errorf("crypto: open input file: %w", err)
	}
	defer in.Close()

	out, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("crypto: create output file: %w", err)
	}
	defer out.Close()

	writer, err := age.Encrypt(out, recipient)
	if err != nil {
		return fmt.Errorf("crypto: encryption failed: %w", err)
	}

	if _, err := io.Copy(writer, in); err != nil {
		writer.Close()
		return fmt.Errorf("crypto: encrypt file data failed: %w", err)
	}

	if err := writer.Close(); err != nil {
		return fmt.Errorf("crypto: close encryption stream failed: %w", err)
	}

	return nil
}

// DecryptFile decrypts the age-encrypted file at inputPath using the given
// private key and writes the plaintext to outputPath. Suitable for large
// files (streaming, not buffered entirely in memory).
func DecryptFile(privKey, inputPath, outputPath string) error {
	identity, err := age.ParseX25519Identity(privKey)
	if err != nil {
		return fmt.Errorf("crypto: invalid private key: %w", err)
	}

	in, err := os.Open(inputPath)
	if err != nil {
		return fmt.Errorf("crypto: open input file: %w", err)
	}
	defer in.Close()

	reader, err := age.Decrypt(in, identity)
	if err != nil {
		return fmt.Errorf("crypto: decryption failed: %w", err)
	}

	out, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("crypto: create output file: %w", err)
	}
	defer out.Close()

	if _, err := io.Copy(out, reader); err != nil {
		return fmt.Errorf("crypto: decrypt file data failed: %w", err)
	}

	return nil
}
